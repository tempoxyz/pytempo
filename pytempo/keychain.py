"""Tempo AccountKeychain precompile: access key management and signing.

The AccountKeychain precompile manages access key authorizations and spending limits.
Access keys allow a separate key to sign transactions on behalf of a wallet.

Per Tempo spec, Keychain V2 signatures have format::

    0x04 || user_address (20 bytes) || inner_signature (65 bytes)

Where:

- 0x04 is the Keychain V2 signature type identifier
- user_address is the root account (the account the access key signs on behalf of)
- inner_signature is the secp256k1 signature from the access key (r || s || v)

The access key signs ``keccak256(0x04 || sig_hash || user_address)`` rather than
the raw sig_hash. The ``0x04`` domain separator prevents cross-scheme signature
confusion.

Total signature length: 86 bytes.

KeyAuthorization is used to provision access keys inline within a Tempo transaction.
The authorization is RLP-encoded and signed by the root account.

The full T6 RLP payload format (trailing-canonical) is::

    [chain_id, key_type, key_id, expiry?, limits?, allowed_calls?, witness?, is_admin?, account?]

pytempo's inline ``KeyAuthorization`` models the subset
``[chain_id, key_type, key_id, expiry?, limits?, witness?, is_admin?, account?]``,
where each limit is ``[token, limit, period?]``;
``allowed_calls`` is not supported inline (use
:meth:`~pytempo.contracts.AccountKeychain.authorize_key` for call scopes).
Because the wire ordering is positional, any present trailing field forces
explicit empty-string placeholders (``0x80``) for absent earlier optionals.
"""

from __future__ import annotations

from enum import IntEnum
from typing import TYPE_CHECKING, Any, ClassVar

import attrs
import rlp
from eth_account import Account
from eth_utils import keccak, to_checksum_address

from .types import (
    Address,
    BytesLike,
    Hash32,
    Selector,
    as_address,
    as_hash32,
    as_optional_address,
    as_selector,
    validate_nonempty_address,
)

if TYPE_CHECKING:
    from .models import TempoTransaction

# ---------------------------------------------------------------------------
# Signature type enum
# ---------------------------------------------------------------------------


class SignatureType(IntEnum):
    """Signature type for access keys."""

    SECP256K1 = 0
    P256 = 1
    WEBAUTHN = 2
    # A configurable account as the access key. Its owners sign for it.
    CONFIGURABLE_ACCOUNT = 3

    def to_json_name(self) -> str:
        return _SIG_TYPE_JSON_NAMES[self]


_SIG_TYPE_JSON_NAMES = {
    SignatureType.SECP256K1: "secp256k1",
    SignatureType.P256: "p256",
    SignatureType.WEBAUTHN: "webAuthn",
    SignatureType.CONFIGURABLE_ACCOUNT: "configurableAccount",
}


# ---------------------------------------------------------------------------
# Token limit
# ---------------------------------------------------------------------------


def _validate_u256(instance: object, attribute: object, value: int) -> None:
    if not (0 <= value <= 2**256 - 1):
        raise ValueError(f"limit must be in [0, 2**256 - 1], got {value}")


def _validate_u64(instance: object, attribute: object, value: int) -> None:
    if not (0 <= value <= 2**64 - 1):
        raise ValueError(f"value must be in [0, 2**64 - 1], got {value}")


def _validate_optional_u64(
    instance: object, attribute: object, value: int | None
) -> None:
    if value is not None and not (0 <= value <= 2**64 - 1):
        raise ValueError(f"value must be in [0, 2**64 - 1], got {value}")


@attrs.define(frozen=True)
class TokenLimit:
    """Token spending limit for access keys.

    Defines a per-token spending limit for an access key provisioned via key_authorization.
    This limit is enforced by the AccountKeychain precompile when the key is used.

    Args:
        token: TIP20 token address
        limit: Maximum spending amount for this token
        period: Limit period in seconds (0 = one-time / lifetime limit)
    """

    token: Address = attrs.field(
        converter=as_address, validator=validate_nonempty_address
    )
    limit: int = attrs.field(validator=_validate_u256)
    period: int = attrs.field(default=0, validator=_validate_u64)

    def to_rlp(self) -> list:
        # Wire form is [token, limit, period?] with period trailing-canonical:
        # omitted when 0 (one-off limit), matching tempo-primitives.
        if self.period == 0:
            return [bytes(self.token), self.limit]
        return [bytes(self.token), self.limit, self.period]

    @classmethod
    def from_rlp(cls, item: object) -> TokenLimit:
        """Decode a ``[token, limit, period?]`` RLP item into a TokenLimit."""
        if not isinstance(item, list) or len(item) not in (2, 3):
            raise ValueError(
                f"TokenLimit RLP must be [token, limit, period?], got {item!r}"
            )
        token = _require_rlp_bytes(item[0])
        limit = _rlp_int(item[1])
        period = _rlp_int(item[2]) if len(item) == 3 else 0
        return cls(token=token, limit=limit, period=period)


# ---------------------------------------------------------------------------
# Call scope
# ---------------------------------------------------------------------------

_WILDCARD_SELECTOR = Selector(b"\x00\x00\x00\x00")
_TIP20_PREFIX = bytes.fromhex("20C000000000000000000000")

# Allowed TIP-20 selectors for call-scoped access keys.
_TIP20_TRANSFER = Selector(bytes.fromhex("a9059cbb"))
_TIP20_APPROVE = Selector(bytes.fromhex("095ea7b3"))
_TIP20_TRANSFER_WITH_MEMO = Selector(bytes.fromhex("95777d59"))


def _validate_tip20_address(target: BytesLike) -> Address:
    addr = as_address(target)
    if not bytes(addr).startswith(_TIP20_PREFIX):
        raise ValueError(
            f"target must be a TIP20 address (prefix 0x20C0...00), "
            f"got 0x{bytes(addr)[:12].hex()}"
        )
    return addr


def _convert_addresses(
    value: tuple[Address, ...] | list[BytesLike] | None,
) -> tuple[Address, ...]:
    if value is None:
        return ()
    return tuple(as_address(v) for v in value)


@attrs.define(frozen=True)
class SelectorRule:
    """A single function-selector restriction with optional recipient filtering.

    Args:
        selector: 4-byte function selector.
        recipients: Allowed first-argument addresses. Empty means any recipient.
    """

    selector: Selector = attrs.field(converter=as_selector)
    recipients: tuple[Address, ...] = attrs.field(
        factory=tuple, converter=_convert_addresses
    )


def _convert_selector_rules(
    value: tuple[SelectorRule, ...] | list[SelectorRule] | None,
) -> tuple[SelectorRule, ...]:
    if value is None:
        return ()
    return tuple(value)


@attrs.define(frozen=True)
class CallScope:
    """Call scope restriction for access keys (TIP-1011).

    Restricts an access key to only call specific contract functions.
    Used in ``AccountKeychain.authorize_key()`` when ``allow_any_calls`` is False.

    Construct via the named constructors:

    - ``CallScope.unrestricted(target=...)`` — allow all functions on a target.
    - ``CallScope.transfer(target=...)`` — allow ``transfer`` on a TIP20 token.
    - ``CallScope.approve(target=...)`` — allow ``approve`` on a TIP20 token.
    - ``CallScope.transfer_with_memo(target=...)`` — allow ``transferWithMemo``
      on a TIP20 token.
    - ``CallScope.with_selector(target=..., selector=...)`` — allow an arbitrary
      4-byte selector on any contract.

    Args:
        target: Contract address the key is allowed to call.
        selector: 4-byte function selector (kept for backwards compatibility).
        selector_rules: Full selector rules with optional recipient filtering.
            When empty, falls back to ``selector`` as a single wildcard-recipient rule.
    """

    target: Address = attrs.field(
        converter=as_address, validator=validate_nonempty_address
    )
    selector: Selector = attrs.field(converter=as_selector)
    selector_rules: tuple[SelectorRule, ...] = attrs.field(
        factory=tuple, converter=_convert_selector_rules
    )

    def to_abi_tuple(self) -> tuple:
        """Convert to ABI-encodable tuple ``(target, [(selector, recipients), ...])``.

        If ``selector_rules`` is empty, falls back to a single rule from ``selector``
        with no recipient restriction (backwards-compatible behaviour).
        """
        rules = self.selector_rules
        if not rules:
            rules = (SelectorRule(selector=self.selector),)
        return (
            bytes(self.target),
            [(bytes(r.selector), [bytes(a) for a in r.recipients]) for r in rules],
        )

    @classmethod
    def unrestricted(cls, *, target: BytesLike) -> CallScope:
        """Allow all functions on a target (any contract, including TIP20)."""
        return cls(target=target, selector=_WILDCARD_SELECTOR)

    @classmethod
    def with_selector(
        cls,
        *,
        target: BytesLike,
        selector: BytesLike,
    ) -> CallScope:
        """Allow calls matching an arbitrary 4-byte function selector.

        Args:
            target: Contract address.
            selector: 4-byte function selector.
        """
        sel = as_selector(selector)
        rule = SelectorRule(selector=sel)
        return cls(target=target, selector=sel, selector_rules=(rule,))

    @classmethod
    def transfer(
        cls,
        *,
        target: BytesLike,
        recipients: list[BytesLike] = (),
    ) -> CallScope:
        """Allow ``transfer(address,uint256)`` on a TIP20 token target.

        Args:
            target: TIP20 token address.
            recipients: Allowed transfer recipients. Empty means any recipient.
        """
        addr = _validate_tip20_address(target)
        rule = SelectorRule(selector=_TIP20_TRANSFER, recipients=recipients)
        return cls(target=addr, selector=_TIP20_TRANSFER, selector_rules=(rule,))

    @classmethod
    def approve(
        cls,
        *,
        target: BytesLike,
        recipients: list[BytesLike] = (),
    ) -> CallScope:
        """Allow ``approve(address,uint256)`` on a TIP20 token target.

        Args:
            target: TIP20 token address.
            recipients: Allowed spender addresses. Empty means any spender.
        """
        addr = _validate_tip20_address(target)
        rule = SelectorRule(selector=_TIP20_APPROVE, recipients=recipients)
        return cls(target=addr, selector=_TIP20_APPROVE, selector_rules=(rule,))

    @classmethod
    def transfer_with_memo(
        cls,
        *,
        target: BytesLike,
        recipients: list[BytesLike] = (),
    ) -> CallScope:
        """Allow ``transferWithMemo(address,uint256,bytes32)`` on a TIP20 token target.

        Args:
            target: TIP20 token address.
            recipients: Allowed transfer recipients. Empty means any recipient.
        """
        addr = _validate_tip20_address(target)
        rule = SelectorRule(selector=_TIP20_TRANSFER_WITH_MEMO, recipients=recipients)
        return cls(
            target=addr,
            selector=_TIP20_TRANSFER_WITH_MEMO,
            selector_rules=(rule,),
        )


# ---------------------------------------------------------------------------
# Key restrictions
# ---------------------------------------------------------------------------


def _convert_token_limits(
    value: tuple[TokenLimit, ...] | list[TokenLimit] | None,
) -> tuple[TokenLimit, ...] | None:
    return None if value is None else tuple(value)


def _convert_call_scopes(
    value: tuple[CallScope, ...] | list[CallScope] | None,
) -> tuple[CallScope, ...] | None:
    return None if value is None else tuple(value)


@attrs.define(frozen=True)
class KeyRestrictions:
    """Access-key restrictions used for AccountKeychain call builders.

    Pass to :meth:`~pytempo.contracts.AccountKeychain.authorize_key` and use
    :meth:`is_call_allowed` for local permission checks.

    Args:
        expiry: Unix timestamp when the key expires.  ``None`` means never.
        limits: Optional token spending limits.
            ``None`` means unlimited, ``()`` means deny all spending.
        allowed_calls: Optional call scope allowlist.
            ``None`` means unrestricted (any call allowed), ``()`` means
            deny all calls.

    Examples::

        from pytempo import KeyRestrictions, CallScope, TokenLimit

        # Unrestricted key that expires
        r = KeyRestrictions(expiry=1893456000)

        # Scoped to TIP-20 transfers with a spending limit
        r = KeyRestrictions(
            expiry=1893456000,
            limits=[TokenLimit(token=ALPHA_USD, limit=1000)],
            allowed_calls=[CallScope.transfer(target=ALPHA_USD)],
        )
    """

    expiry: int | None = attrs.field(default=None, validator=_validate_optional_u64)
    limits: tuple[TokenLimit, ...] | None = attrs.field(
        default=None, converter=_convert_token_limits
    )
    allowed_calls: tuple[CallScope, ...] | None = attrs.field(
        default=None, converter=_convert_call_scopes
    )

    # -- Convenience constructors -------------------------------------------

    @classmethod
    def no_spending(cls) -> KeyRestrictions:
        """Deny all spending (enforce limits with an empty allowlist)."""
        return cls(limits=())

    @classmethod
    def no_calls(cls) -> KeyRestrictions:
        """Deny all calls (scoped mode with an empty allowlist)."""
        return cls(allowed_calls=())

    # -- Introspection ------------------------------------------------------

    def is_unrestricted(self) -> bool:
        """Return ``True`` if calls are unrestricted (no allowlist set)."""
        return self.allowed_calls is None

    def is_call_allowed(self, target: BytesLike, input_data: bytes = b"") -> bool:
        """Check whether a call to *target* with *input_data* is permitted.

        Resolution order (matches the Rust implementation):

        1. No scopes configured → unrestricted, always allowed.
        2. Target not in any scope → denied.
        3. Scope has no selector rules → any call to that target is allowed.
        4. Selector not in rules → denied.
        5. Rule has no recipients → any recipient is allowed.
        6. Otherwise the first ABI word after the selector must be a clean
           ABI-encoded address (upper 12 bytes zero) matching an allowed
           recipient.
        """
        if self.allowed_calls is None:
            return True

        addr = as_address(target)

        scope = next(
            (s for s in self.allowed_calls if s.target == addr),
            None,
        )
        if scope is None:
            return False

        rules = scope.selector_rules
        if not rules:
            return True

        if len(input_data) < 4:
            return False

        selector = Selector(input_data[:4])
        rule = next(
            (r for r in rules if r.selector == selector),
            None,
        )
        if rule is None:
            return False

        if not rule.recipients:
            return True

        if len(input_data) < 36:
            return False

        word = input_data[4:36]
        # Recipient-constrained selectors only permit a clean ABI-encoded
        # address: the upper 12 bytes of the word must be zero.  This mirrors
        # tempo_alloy's ``call_scopes_allow`` and the on-chain precompile, both
        # of which reject a word with dirty upper bytes before comparing the
        # recipient.  Without this guard pytempo would report a call as allowed
        # that the chain rejects.
        if any(word[:12]):
            return False
        recipient = as_address(word[12:])
        return recipient in rule.recipients

    # -- ABI encoding -------------------------------------------------------

    def to_abi_tuple(self) -> tuple:
        """Convert to ABI-encodable ``KeyRestrictions`` struct.

        Returns the tuple ``(expiry, enforceLimits, limits, allowAnyCalls,
        allowedCalls)`` expected by the ``authorizeKey`` precompile.
        """
        limit_tuples = (
            [(bytes(lim.token), lim.limit, lim.period) for lim in self.limits]
            if self.limits is not None
            else []
        )
        call_tuples = (
            [s.to_abi_tuple() for s in self.allowed_calls]
            if self.allowed_calls is not None
            else []
        )
        return (
            self.expiry if self.expiry is not None else 2**64 - 1,
            self.limits is not None,
            limit_tuples,
            self.allowed_calls is None,
            call_tuples,
        )


# ---------------------------------------------------------------------------
# Key authorization
# ---------------------------------------------------------------------------


def _convert_limits(
    value: tuple[TokenLimit, ...] | list[TokenLimit] | None,
) -> tuple[TokenLimit, ...] | None:
    return None if value is None else tuple(value)


def _convert_optional_hash32(value: BytesLike | None) -> Hash32 | None:
    return None if value is None else as_hash32(value)


def _validate_optional_expiry(
    instance: object, attribute: object, value: int | None
) -> None:
    # Wire type is Option<NonZeroU64>: 0 is not a valid expiry (use None for
    # "never expires"), and the upper bound is uint64.
    if value is not None and not (1 <= value <= 2**64 - 1):
        raise ValueError(
            f"expiry must be in [1, 2**64 - 1] when set (use None for never), "
            f"got {value}"
        )


def _rlp_int(raw: object) -> int:
    if not isinstance(raw, bytes):
        raise ValueError(f"expected RLP integer (bytes), got {type(raw).__name__}")
    return int.from_bytes(raw, "big")


def _require_rlp_bytes(raw: object) -> bytes:
    if not isinstance(raw, bytes):
        raise ValueError(f"expected RLP bytes, got {type(raw).__name__}")
    return raw


@attrs.define(frozen=True)
class KeyAuthorization:
    """Key authorization for provisioning access keys.

    Used in TempoTransaction to add a new key to the AccountKeychain precompile.
    The transaction must be signed by the root key to authorize adding this access key.

    Args:
        key_id: Key identifier (address derived from the public key)
        chain_id: Chain ID for replay protection (0 = valid on any chain)
        key_type: Type of key being authorized (SignatureType.SECP256K1, P256, or WEBAUTHN)
        expiry: Unix timestamp when key expires (None = never expires; 0 is invalid)
        limits: Token spending limits (None = unlimited, () = no spending, tuple of :class:`TokenLimit` = specific limits;
            a limit with a non-zero ``period`` resets every ``period`` seconds)
        witness: Optional T5 key-authorization witness (None = no witness; a
            32-byte value, including all-zero, marks the witness as present).
        is_admin: T6 admin key flag. Admin keys can manage other keys but must
            not carry an ``expiry`` or ``limits``.
        account: T6 optional account binding. Required for admin-signed
            authorizations; if set it must equal the target account.
    """

    key_id: Address = attrs.field(
        converter=as_address, validator=validate_nonempty_address
    )
    chain_id: int = attrs.field(default=0, validator=_validate_u64)
    key_type: SignatureType = attrs.field(
        default=SignatureType.SECP256K1, converter=SignatureType
    )
    expiry: int | None = attrs.field(default=None, validator=_validate_optional_expiry)
    limits: tuple[TokenLimit, ...] | None = attrs.field(
        default=None, converter=_convert_limits
    )
    witness: Hash32 | None = attrs.field(
        default=None, converter=_convert_optional_hash32
    )
    is_admin: bool = attrs.field(
        default=False, validator=attrs.validators.instance_of(bool)
    )
    account: Address | None = attrs.field(default=None, converter=as_optional_address)

    def __attrs_post_init__(self) -> None:
        if self.is_admin:
            if self.expiry is not None:
                raise ValueError("admin KeyAuthorization must not set expiry")
            if self.limits is not None:
                raise ValueError("admin KeyAuthorization must not set limits")

    def as_rlp_payload(self) -> list:
        """Return the RLP-encodable list representation.

        Wire order (trailing-canonical)::

            [chain_id, key_type, key_id, expiry?, limits?, allowed_calls?,
             witness?, is_admin?, account?]

        Trailing absent optionals are omitted; absent optionals that precede a
        present later field are emitted as explicit empty strings (``0x80``).
        ``allowed_calls`` is unsupported inline and is always absent.
        """
        items: list = [self.chain_id, int(self.key_type), bytes(self.key_id)]

        optionals: list[object | None] = [
            self.expiry,
            [limit.to_rlp() for limit in self.limits]
            if self.limits is not None
            else None,
            None,  # allowed_calls (unsupported inline)
            bytes(self.witness) if self.witness is not None else None,
            1 if self.is_admin else None,
            bytes(self.account) if self.account is not None else None,
        ]

        last = max(
            (i for i, value in enumerate(optionals) if value is not None),
            default=-1,
        )
        items.extend(
            value if value is not None else b"" for value in optionals[: last + 1]
        )
        return items

    @classmethod
    def from_rlp(cls, items: object) -> KeyAuthorization:
        """Decode an RLP-decoded payload list into a KeyAuthorization.

        Rejects payloads carrying ``allowed_calls`` (unsupported inline) and
        invalid admin markers.
        """
        if not isinstance(items, list):
            raise ValueError("KeyAuthorization RLP payload must be a list")
        if not (3 <= len(items) <= 9):
            raise ValueError(
                f"KeyAuthorization must have between 3 and 9 fields, got {len(items)}"
            )

        chain_id = _rlp_int(items[0])
        key_type = SignatureType(_rlp_int(items[1]))
        key_id = _require_rlp_bytes(items[2])

        tail = items[3:]

        def slot(i: int) -> object:
            return tail[i] if i < len(tail) else b""

        expiry_raw = slot(0)
        limits_raw = slot(1)
        allowed_calls_raw = slot(2)
        witness_raw = slot(3)
        is_admin_raw = slot(4)
        account_raw = slot(5)

        if allowed_calls_raw != b"":
            raise ValueError(
                "KeyAuthorization with allowed_calls is not supported by pytempo; "
                "use AccountKeychain.authorize_key() instead"
            )

        expiry = None if expiry_raw == b"" else _rlp_int(expiry_raw)

        if limits_raw == b"":
            limits = None
        elif isinstance(limits_raw, list):
            limits = tuple(TokenLimit.from_rlp(item) for item in limits_raw)
        else:
            raise ValueError("limits must be an RLP list or empty string")

        witness = (
            None if witness_raw == b"" else as_hash32(_require_rlp_bytes(witness_raw))
        )

        if is_admin_raw == b"":
            is_admin = False
        else:
            marker = _rlp_int(is_admin_raw)
            if marker != 1:
                raise ValueError(f"invalid admin key authorization marker: {marker}")
            is_admin = True

        account = None if account_raw == b"" else _require_rlp_bytes(account_raw)

        auth = cls(
            key_id=key_id,
            chain_id=chain_id,
            key_type=key_type,
            expiry=expiry,
            limits=limits,
            witness=witness,
            is_admin=is_admin,
            account=account,
        )

        # Enforce trailing-canonical RLP (mirrors Rust #[rlp(trailing(canonical))]).
        # Rejects trailing empty placeholders, explicit zero token-limit periods,
        # leading-zero integers, and any other decode/encode asymmetry.
        if rlp.encode(items) != auth.rlp_encode():
            raise ValueError("non-canonical KeyAuthorization RLP")

        return auth

    @classmethod
    def decode(cls, raw: BytesLike) -> KeyAuthorization:
        """Decode RLP-encoded bytes into a KeyAuthorization."""
        from .types import as_bytes as _as_bytes

        return cls.from_rlp(rlp.decode(_as_bytes(raw)))

    def rlp_encode(self) -> bytes:
        """RLP encode the key authorization."""
        return rlp.encode(self.as_rlp_payload())

    def signature_hash(self) -> bytes:
        """Compute the authorization message hash for signing."""
        return keccak(self.rlp_encode())

    def sign(self, private_key: str) -> SignedKeyAuthorization:
        """Sign the key authorization with the root account's private key.

        Args:
            private_key: Root account private key (hex string, as used by ``Account.from_key``)

        Returns:
            SignedKeyAuthorization that can be attached to a transaction
        """
        from .models import Signature

        msg_hash = self.signature_hash()
        account = Account.from_key(private_key)
        signed = account.unsafe_sign_hash(msg_hash)

        return SignedKeyAuthorization(
            authorization=self,
            signature=Signature(r=signed.r, s=signed.s, v=signed.v),
        )

    def sign_with(self, signer: Any) -> SignedKeyAuthorization:
        """Sign the key authorization with a root (or admin) key of any type:
        a :class:`~pytempo.signatures.Secp256k1Account`,
        :class:`~pytempo.signatures.P256Account` or
        :class:`~pytempo.signatures.WebAuthnAccount`.
        """
        return SignedKeyAuthorization(
            authorization=self, signature=signer.sign_hash(self.signature_hash())
        )


# ---------------------------------------------------------------------------
# Signed key authorization
# ---------------------------------------------------------------------------


@attrs.define(frozen=True)
class SignedKeyAuthorization:
    """Signed key authorization that can be attached to a transaction.

    Contains the key authorization and the signature from the root account.
    """

    authorization: KeyAuthorization
    signature: Any  # Signature | P256Signature | WebAuthnSignature

    @property
    def v(self) -> int:
        """Signature v value (deprecated, use ``self.signature.v``)."""
        return self.signature.v

    @property
    def r(self) -> int:
        """Signature r value (deprecated, use ``self.signature.r``)."""
        return self.signature.r

    @property
    def s(self) -> int:
        """Signature s value (deprecated, use ``self.signature.s``)."""
        return self.signature.s

    def as_rlp_payload(self) -> list:
        """Return the RLP-encodable list representation."""
        return [self.authorization.as_rlp_payload(), self.signature.to_bytes()]

    def rlp_encode(self) -> bytes:
        """RLP encode the signed key authorization."""
        return rlp.encode(self.as_rlp_payload())

    @classmethod
    def decode(cls, raw: BytesLike) -> SignedKeyAuthorization:
        """Decode RLP-encoded bytes into a SignedKeyAuthorization.

        Expects ``[authorization, signature]`` where ``signature`` is a
        primitive signature or a configurable account signature.
        """
        from .types import as_bytes as _as_bytes

        items = rlp.decode(_as_bytes(raw))
        if not isinstance(items, list) or len(items) != 2:
            raise ValueError(
                "SignedKeyAuthorization RLP must be [authorization, signature]"
            )
        from .signatures import parse_account_signature

        authorization = KeyAuthorization.from_rlp(items[0])
        signature = parse_account_signature(_require_rlp_bytes(items[1]))
        return cls(authorization=authorization, signature=signature)

    def to_json(self) -> dict:
        """Convert to JSON format for eth_estimateGas and other RPC calls.

        Returns:
            Dict with camelCase keys matching Tempo's JSON-RPC format.
        """
        result: dict = {
            "chainId": hex(self.authorization.chain_id),
            "keyType": self.authorization.key_type.to_json_name(),
            "keyId": to_checksum_address(bytes(self.authorization.key_id)),
            "signature": self._signature_json(),
        }

        # The node requires `expiry`; `null` means the key never expires.
        result["expiry"] = (
            hex(self.authorization.expiry)
            if self.authorization.expiry is not None
            else None
        )

        if self.authorization.limits is not None:
            result["limits"] = [
                {
                    "token": to_checksum_address(bytes(limit.token)),
                    "limit": hex(limit.limit),
                    **({"period": hex(limit.period)} if limit.period else {}),
                }
                for limit in self.authorization.limits
            ]

        if self.authorization.witness is not None:
            result["witness"] = "0x" + bytes(self.authorization.witness).hex()

        if self.authorization.is_admin:
            result["isAdmin"] = True

        if self.authorization.account is not None:
            result["account"] = to_checksum_address(bytes(self.authorization.account))

        return result

    def _signature_json(self) -> dict | str:
        from .models import Signature

        if isinstance(self.signature, Signature):
            return {
                "type": "secp256k1",
                "r": hex(self.signature.r),
                "s": hex(self.signature.s),
                "v": self.signature.v,
            }
        return self.signature.to_json()

    def recover_signer(self) -> str:
        """Verify the signature and return the checksummed address that signed
        this authorization: a secp256k1, P256 or WebAuthn key, or a
        configurable account whose owners approved it."""
        from .configurable_account import ConfigurableAccountSignature
        from .signatures import recover_primitive

        if isinstance(self.signature, ConfigurableAccountSignature):
            return self.signature.recover_account(self.authorization.signature_hash())
        signer, _ = recover_primitive(
            self.authorization.signature_hash(), self.signature
        )
        return signer


# ---------------------------------------------------------------------------
# Keychain signature (0x04 envelope)
# ---------------------------------------------------------------------------


@attrs.define(frozen=True)
class KeychainSignature:
    """Keychain signature: ``type || root_account (20) || inner``.

    ``type`` is ``0x04`` for V2 (the default; the access key signs
    ``keccak256(0x04 || sig_hash || root_account)``) or ``0x03`` for the
    legacy V1 envelope (the access key signs ``sig_hash`` directly). The inner
    signature is a secp256k1 :class:`~pytempo.Signature` (86 bytes in all) or a
    P256 or WebAuthn signature from :mod:`pytempo.signatures`.

    Args:
        root_account: Address of the root account the access key signs on behalf of.
        inner: The access key's signature.
        version: Keychain envelope version, 2 (default) or 1 (legacy).
    """

    TYPE_BYTE: ClassVar[int] = 0x04
    TYPE_BYTE_V1: ClassVar[int] = 0x03
    LENGTH: ClassVar[int] = 86

    root_account: Address = attrs.field(
        converter=as_address, validator=validate_nonempty_address
    )
    inner: Any  # Signature | P256Signature | WebAuthnSignature
    version: int = attrs.field(
        default=2, kw_only=True, validator=attrs.validators.in_((1, 2))
    )

    @property
    def type_byte(self) -> int:
        """The envelope's type byte: 0x04 (V2) or 0x03 (V1)."""
        return self.TYPE_BYTE if self.version == 2 else self.TYPE_BYTE_V1

    def to_bytes(self) -> bytes:
        return (
            bytes([self.type_byte]) + bytes(self.root_account) + self.inner.to_bytes()
        )

    @classmethod
    def from_bytes(cls, raw: BytesLike) -> KeychainSignature:
        """Parse a keychain signature (V2 ``0x04`` or V1 ``0x03``, any inner
        signature type). Only a V2 envelope can carry a configurable account
        signature."""
        from .signatures import parse_account_signature, parse_primitive
        from .types import as_bytes as _as_bytes

        b = _as_bytes(raw)
        if len(b) < 22:
            raise ValueError(f"keychain signature is too short: {len(b)} bytes")
        if b[0] not in (cls.TYPE_BYTE, cls.TYPE_BYTE_V1):
            raise ValueError(f"expected type byte 0x03 or 0x04, got {b[0]:#04x}")
        parse_inner = (
            parse_account_signature if b[0] == cls.TYPE_BYTE else parse_primitive
        )
        return cls(
            root_account=b[1:21],
            inner=parse_inner(b[21:]),
            version=2 if b[0] == cls.TYPE_BYTE else 1,
        )

    @classmethod
    def sign_with(
        cls,
        msg_hash: bytes,
        access_key: Any,
        root_account: BytesLike,
    ) -> KeychainSignature:
        """Sign ``msg_hash`` for ``root_account`` with an access key of any type
        (a :class:`~pytempo.signatures.P256Account`,
        :class:`~pytempo.signatures.WebAuthnAccount` or
        :class:`~pytempo.signatures.Secp256k1Account`), as a V2 envelope, as
        viem's access-key accounts sign.
        """
        from .signatures import keychain_v2_hash

        if len(msg_hash) != 32:
            raise ValueError(f"msg_hash must be 32 bytes, got {len(msg_hash)}")
        root_bytes = as_address(root_account)
        inner = access_key.sign_hash(keychain_v2_hash(msg_hash, root_bytes))
        return cls(root_account=root_bytes, inner=inner)

    def access_key_signing_hash(self, msg_hash: bytes) -> bytes:
        """Return the digest the access key signs for transaction hash *msg_hash*.

        V2: ``keccak256(0x04 || msg_hash || root_account)``; V1: ``msg_hash``.
        """
        if len(msg_hash) != 32:
            raise ValueError(f"msg_hash must be 32 bytes, got {len(msg_hash)}")
        if self.version == 1:
            return bytes(msg_hash)
        return keccak(bytes([self.TYPE_BYTE]) + msg_hash + bytes(self.root_account))

    def recover_key_id(self, msg_hash: bytes) -> str:
        """Recover the checksummed access key address that signed *msg_hash*.

        Raises:
            ValueError: If the inner signature does not recover a key.
        """
        from .configurable_account import ConfigurableAccountSignature
        from .signatures import recover_primitive

        if isinstance(self.inner, ConfigurableAccountSignature):
            return self.inner.recover_account(self.access_key_signing_hash(msg_hash))
        key_id, _ = recover_primitive(
            self.access_key_signing_hash(msg_hash), self.inner
        )
        return key_id

    @classmethod
    def sign(
        cls,
        msg_hash: bytes,
        access_key_private_key: str,
        root_account: BytesLike,
    ) -> KeychainSignature:
        """Build a Keychain V2 signature for a message hash.

        The access key signs ``keccak256(0x04 || sig_hash || user_address)``
        instead of the raw sig_hash, providing domain separation.

        Args:
            msg_hash: 32-byte transaction signature hash.
            access_key_private_key: Private key of the access key (hex string,
                as used by ``Account.from_key``).
            root_account: Address of the root account (hex string or bytes).
        """
        from .models import Signature

        if len(msg_hash) != 32:
            raise ValueError(f"msg_hash must be 32 bytes, got {len(msg_hash)}")

        root_bytes = as_address(root_account)

        signing_hash = keccak(bytes([cls.TYPE_BYTE]) + msg_hash + bytes(root_bytes))

        account = Account.from_key(access_key_private_key)
        signed_msg = account.unsafe_sign_hash(signing_hash)

        return cls(
            root_account=root_bytes,
            inner=Signature(r=signed_msg.r, s=signed_msg.s, v=signed_msg.v),
        )


# ---------------------------------------------------------------------------
# Convenience aliases / constants for backwards compat
# ---------------------------------------------------------------------------

KEYCHAIN_SIGNATURE_TYPE = KeychainSignature.TYPE_BYTE
INNER_SIGNATURE_LENGTH = 65  # r (32) + s (32) + v (1)
KEYCHAIN_SIGNATURE_LENGTH = KeychainSignature.LENGTH


# ---------------------------------------------------------------------------
# Deprecated free functions — thin wrappers for backwards compat
# ---------------------------------------------------------------------------


def create_key_authorization(
    key_id: str,
    chain_id: int = 0,
    key_type: int = SignatureType.SECP256K1,
    expiry: int | None = None,
    limits: list[dict] | None = None,
) -> KeyAuthorization:
    """Create a key authorization for provisioning an access key.

    .. deprecated::
        Use ``KeyAuthorization(...)`` directly.
    """
    token_limits = None
    if limits is not None:
        token_limits = [
            TokenLimit(token=lim["token"], limit=lim["limit"]) for lim in limits
        ]

    return KeyAuthorization(
        key_id=key_id,
        chain_id=chain_id,
        key_type=key_type,
        expiry=expiry,
        limits=token_limits,
    )


def build_keychain_signature(
    msg_hash: bytes,
    access_key_private_key: str,
    root_account: str,
) -> bytes:
    """Build a Keychain V2 signature for a message hash.

    .. deprecated::
        Use ``KeychainSignature.sign()`` instead, which returns a structured
        :class:`KeychainSignature` object.
    """
    return KeychainSignature.sign(
        msg_hash, access_key_private_key, root_account
    ).to_bytes()


def sign_tx_access_key(
    tx: TempoTransaction,
    access_key_private_key: str,
    root_account: str,
) -> TempoTransaction:
    """Sign a Tempo transaction using access key mode (Keychain signature).

    .. deprecated::
        Use ``tx.sign_access_key()`` instead.
    """
    return tx.sign_access_key(access_key_private_key, root_account)
