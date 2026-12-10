"""Configurable account signatures (TIP-1107).

A configurable account is one address that a set of weighted owner keys
controls. Its signature carries the account, the full configuration and the
owner approvals:

- Envelope: ``0x05 || rlp([account, config, signatures])``
- ``config = [salt, version, threshold, owners]``, ``owner = [address, weight]``
- Each entry of ``signatures`` is one primitive signature envelope (secp256k1,
  P256 or WebAuthn), in ascending order of the owner that signed it.
- Each owner signs
  ``keccak256("tempo:configurable-account:signature" || hash || account || uint64(version))``.

This module reads and verifies these signatures as tempo-primitives does
(``ConfigurableAccountSignature``). The verification is stateless: whether the
configuration is the one the account has on chain is state that callers must
check (``getConfigCommitment`` on the configurable account precompile). A
version-0 configuration derives the account address, so :meth:`ConfigurableAccountConfig.derive_account`
checks it without state.
"""

from __future__ import annotations

from typing import Any

import attrs
import rlp
from eth_utils import keccak, to_checksum_address

from .signatures import (
    InvalidSignatureError,
    PrimitiveSignature,
    parse_primitive,
    recover_primitive,
)
from .types import Address, BytesLike, as_address, as_bytes

SIGNATURE_TYPE_CONFIGURABLE_ACCOUNT = 0x05
KEY_TYPE_CONFIGURABLE_ACCOUNT = 3

MAX_CONFIGURABLE_ACCOUNT_OWNERS = 48
MAX_CONFIGURABLE_ACCOUNT_SIGNATURES = 8

_SIGNATURE_DOMAIN = b"tempo:configurable-account:signature"
_ACCOUNT_DOMAIN = b"tempo:configurable-account:account"
_CONFIG_DOMAIN = b"tempo:configurable-account:config"
_ZERO_ADDRESS = bytes(20)


def _as_salt(value: BytesLike) -> bytes:
    salt = as_bytes(value)
    if len(salt) != 32:
        raise InvalidSignatureError(f"salt must be 32 bytes, got {len(salt)}")
    return salt


def _validate_uint(bits: int):  # noqa: ANN202
    def validate(instance: object, attribute: attrs.Attribute, value: int) -> None:
        if not isinstance(value, int) or isinstance(value, bool):
            raise InvalidSignatureError(f"{attribute.name} must be an integer")
        if not 0 <= value < 1 << bits:
            raise InvalidSignatureError(f"{attribute.name} exceeds uint{bits}")

    return validate


def _rlp_string(item: object, name: str, length: int | None = None) -> bytes:
    if not isinstance(item, bytes):
        raise InvalidSignatureError(f"{name} must be an RLP string, got a list")
    if length is not None and len(item) != length:
        raise InvalidSignatureError(f"{name} must be {length} bytes, got {len(item)}")
    return item


def _rlp_list(item: object, name: str, length: int | None = None) -> list:
    if not isinstance(item, list):
        raise InvalidSignatureError(f"{name} must be an RLP list, got a string")
    if length is not None and len(item) != length:
        raise InvalidSignatureError(f"{name} must have {length} items, got {len(item)}")
    return item


def _rlp_uint(item: object, name: str, bits: int) -> int:
    b = _rlp_string(item, name)
    if b[:1] == b"\x00":
        raise InvalidSignatureError(f"{name} has leading zero bytes")
    if len(b) > bits // 8:
        raise InvalidSignatureError(f"{name} exceeds uint{bits}")
    return int.from_bytes(b, "big")


@attrs.define(frozen=True)
class ConfigurableAccountOwner:
    """One owner of a configurable account.

    Args:
        owner: Address of the owner's secp256k1, P256 or WebAuthn key.
        weight: What an approval from this owner counts, 1 to 255.
    """

    owner: Address = attrs.field(converter=as_address)
    weight: int = attrs.field(validator=_validate_uint(8))


def _as_owners(owners: Any) -> tuple[ConfigurableAccountOwner, ...]:
    return tuple(
        o if isinstance(o, ConfigurableAccountOwner) else ConfigurableAccountOwner(*o)
        for o in owners
    )


@attrs.define(frozen=True)
class ConfigurableAccountConfig:
    """The configuration of a configurable account, as its signature carries it.

    Args:
        salt: 32 bytes, fixed for the account's lifetime.
        version: 0 at creation, then one more for each update.
        threshold: The total owner weight an approval must reach.
        owners: The owners, in ascending order of address.
    """

    salt: bytes = attrs.field(converter=_as_salt)
    version: int = attrs.field(validator=_validate_uint(64))
    threshold: int = attrs.field(validator=_validate_uint(8))
    owners: tuple[ConfigurableAccountOwner, ...] = attrs.field(converter=_as_owners)

    def validate(self, account: BytesLike | None = None) -> int:
        """Check the owner count, order, addresses, weights and threshold, and
        return the total owner weight.

        With *account*, also reject a version-0 configuration that lists the
        account as its own owner.

        Raises:
            InvalidSignatureError: If the configuration is not valid.
        """
        named = bytes(as_address(account)) if account is not None else None
        if not self.owners:
            raise InvalidSignatureError("configurable account has no owners")
        if len(self.owners) > MAX_CONFIGURABLE_ACCOUNT_OWNERS:
            raise InvalidSignatureError(
                f"configurable account has more than {MAX_CONFIGURABLE_ACCOUNT_OWNERS} owners"
            )
        if self.threshold == 0:
            raise InvalidSignatureError("configurable account threshold is zero")
        addresses = [bytes(o.owner) for o in self.owners]
        for address in addresses:
            if address == _ZERO_ADDRESS:
                raise InvalidSignatureError("configurable account owner is zero")
            if self.version == 0 and address == named:
                raise InvalidSignatureError("configurable account owns itself")
        if any(o.weight == 0 for o in self.owners):
            raise InvalidSignatureError("configurable account owner weight is zero")
        if any(a >= b for a, b in zip(addresses, addresses[1:])):
            if len(set(addresses)) != len(addresses):
                raise InvalidSignatureError("configurable account owner is duplicated")
            raise InvalidSignatureError(
                "configurable account owners are not in ascending order"
            )
        total = sum(o.weight for o in self.owners)
        if total > 255:
            raise InvalidSignatureError("configurable account total weight exceeds 255")
        # An approval carries at most eight signatures, so the eight largest
        # weights must reach the threshold.
        largest = sorted((o.weight for o in self.owners), reverse=True)
        if self.threshold > sum(largest[:MAX_CONFIGURABLE_ACCOUNT_SIGNATURES]):
            raise InvalidSignatureError(
                "configurable account threshold exceeds the reachable weight"
            )
        return total

    def owner_weight(self, owner: BytesLike) -> int | None:
        """The weight of *owner*, or ``None`` if it is not an owner."""
        address = bytes(as_address(owner))
        for entry in self.owners:
            if bytes(entry.owner) == address:
                return entry.weight
        return None

    def _owner_set(self) -> bytes:
        return bytes([self.threshold, len(self.owners)]) + b"".join(
            bytes(o.owner) + bytes([o.weight]) for o in self.owners
        )

    def commitment(self) -> bytes:
        """The 32-byte commitment Tempo stores for this configuration, which
        ``getConfigCommitment`` returns for its account."""
        self.validate()
        return keccak(
            _CONFIG_DOMAIN
            + self.salt
            + self.version.to_bytes(8, "big")
            + self._owner_set()
        )

    def derive_account(self) -> str:
        """The checksummed address this configuration derives as a version-0
        configuration. An account keeps this address after its updates."""
        self.validate()
        account = keccak(_ACCOUNT_DOMAIN + self.salt + self._owner_set())[12:]
        if account == _ZERO_ADDRESS:
            raise InvalidSignatureError("derived configurable account is zero")
        if self.owner_weight(account) is not None:
            raise InvalidSignatureError("configurable account owns itself")
        return to_checksum_address(account)

    def as_rlp_payload(self) -> list:
        """Return the RLP-encodable list ``[salt, version, threshold, owners]``."""
        return [
            self.salt,
            self.version,
            self.threshold,
            [[bytes(o.owner), o.weight] for o in self.owners],
        ]

    @classmethod
    def from_rlp(cls, item: object) -> ConfigurableAccountConfig:
        """Build a configuration from its decoded RLP list."""
        fields = _rlp_list(item, "config", 4)
        owners = []
        for i, entry in enumerate(_rlp_list(fields[3], "config.owners")):
            pair = _rlp_list(entry, f"config.owners[{i}]", 2)
            owners.append(
                ConfigurableAccountOwner(
                    owner=_rlp_string(pair[0], f"config.owners[{i}].owner", 20),
                    weight=_rlp_uint(pair[1], f"config.owners[{i}].weight", 8),
                )
            )
        return cls(
            salt=_rlp_string(fields[0], "config.salt", 32),
            version=_rlp_uint(fields[1], "config.version", 64),
            threshold=_rlp_uint(fields[2], "config.threshold", 8),
            owners=tuple(owners),
        )

    def to_json(self) -> dict:
        """Convert to the camelCase JSON shape Tempo tools use."""
        return {
            "salt": "0x" + self.salt.hex(),
            "version": hex(self.version),
            "threshold": self.threshold,
            "owners": [
                {"owner": to_checksum_address(bytes(o.owner)), "weight": o.weight}
                for o in self.owners
            ],
        }


def _as_approvals(signatures: Any) -> tuple[PrimitiveSignature, ...]:
    return tuple(
        parse_primitive(s) if isinstance(s, (bytes, bytearray, str)) else s
        for s in signatures
    )


@attrs.define(frozen=True)
class ConfigurableAccountSignature:
    """Configurable account signature:
    ``0x05 || rlp([account, config, signatures])``.

    Building or parsing one checks its shape: a nonzero account, a valid
    configuration and one to eight owner approvals. It does not verify the
    approvals; :meth:`recover_account` does.

    Args:
        account: The configurable account this signature acts for.
        config: The account's full configuration.
        signatures: The owner approvals, each a primitive signature.
    """

    TYPE_BYTE = SIGNATURE_TYPE_CONFIGURABLE_ACCOUNT

    account: Address = attrs.field(converter=as_address)
    config: ConfigurableAccountConfig = attrs.field()
    signatures: tuple[PrimitiveSignature, ...] = attrs.field(converter=_as_approvals)

    def __attrs_post_init__(self) -> None:
        if bytes(self.account) == _ZERO_ADDRESS:
            raise InvalidSignatureError("configurable account is zero")
        self.config.validate(self.account)
        if not self.signatures:
            raise InvalidSignatureError(
                "configurable account signature has no approvals"
            )
        if len(self.signatures) > MAX_CONFIGURABLE_ACCOUNT_SIGNATURES:
            raise InvalidSignatureError(
                "configurable account signature has more than "
                f"{MAX_CONFIGURABLE_ACCOUNT_SIGNATURES} approvals"
            )

    def as_rlp_payload(self) -> list:
        """Return the RLP-encodable list ``[account, config, signatures]``."""
        return [
            bytes(self.account),
            self.config.as_rlp_payload(),
            [s.to_bytes() for s in self.signatures],
        ]

    def to_bytes(self) -> bytes:
        return bytes([self.TYPE_BYTE]) + rlp.encode(self.as_rlp_payload())

    @classmethod
    def from_bytes(cls, raw: BytesLike) -> ConfigurableAccountSignature:
        """Parse a configurable account signature (layout and configuration
        only; the approvals are not verified).

        Raises:
            InvalidSignatureError: If the envelope is malformed.
        """
        b = as_bytes(raw)
        if len(b) < 2 or b[0] != cls.TYPE_BYTE:
            raise InvalidSignatureError(
                "expected a 0x05 configurable account signature"
            )
        try:
            items = rlp.decode(b[1:])
        except rlp.exceptions.RLPException as error:
            raise InvalidSignatureError(
                f"invalid configurable account signature: {error}"
            ) from error
        fields = _rlp_list(items, "configurable account signature", 3)
        approvals = [
            parse_primitive(_rlp_string(entry, f"signatures[{i}]"))
            for i, entry in enumerate(_rlp_list(fields[2], "signatures"))
        ]
        signature = cls(
            account=_rlp_string(fields[0], "account", 20),
            config=ConfigurableAccountConfig.from_rlp(fields[1]),
            signatures=tuple(approvals),
        )
        if signature.to_bytes() != b:
            raise InvalidSignatureError(
                "non-canonical configurable account signature encoding"
            )
        return signature

    def to_json(self) -> str:
        """The JSON-RPC form: the hex of ``rlp([account, config, signatures])``,
        without the type byte, as the node returns it."""
        return "0x" + rlp.encode(self.as_rlp_payload()).hex()

    def digest(self, msg_hash: bytes) -> bytes:
        """The digest each owner signs to approve *msg_hash* for this account
        and configuration version."""
        if len(msg_hash) != 32:
            raise InvalidSignatureError("hash must be 32 bytes")
        return keccak(
            _SIGNATURE_DOMAIN
            + msg_hash
            + bytes(self.account)
            + self.config.version.to_bytes(8, "big")
        )

    def recover_owners(self, msg_hash: bytes) -> tuple[str, ...]:
        """Verify the approvals over *msg_hash* and return the checksummed
        owners that signed, in order.

        The approvals must come from owners in ascending order, reach the
        threshold, and hold no approval the threshold does not need.

        Raises:
            InvalidSignatureError: If an approval does not verify or the
                approvals are not a valid quorum.
        """
        digest = self.digest(msg_hash)
        threshold = self.config.threshold
        owners: list[str] = []
        weights: list[int] = []
        for index, approval in enumerate(self.signatures):
            owner, _ = recover_primitive(digest, approval)
            weight = self.config.owner_weight(owner)
            if weight is None:
                raise InvalidSignatureError(
                    f"approval {index} is not from an owner: {owner}"
                )
            if sum(weights) >= threshold:
                raise InvalidSignatureError("approvals exceed the threshold")
            if owners and bytes.fromhex(owners[-1][2:]) >= bytes.fromhex(owner[2:]):
                raise InvalidSignatureError(
                    "approvals are not in ascending owner order"
                )
            owners.append(owner)
            weights.append(weight)
        total = sum(weights)
        if total < threshold:
            raise InvalidSignatureError("approvals do not reach the threshold")
        # No approval can be removed from a valid quorum.
        if total >= threshold + min(weights):
            raise InvalidSignatureError("approvals exceed the threshold")
        return tuple(owners)

    def recover_account(self, msg_hash: bytes) -> str:
        """Verify the approvals over *msg_hash* and return the checksummed
        account, as tempo-primitives' ``recover_account`` does.

        This does not prove that the configuration is the account's current
        one: compare :meth:`ConfigurableAccountConfig.commitment` with the
        stored commitment, or for an unregistered account compare
        :meth:`ConfigurableAccountConfig.derive_account` with the account.

        Raises:
            InvalidSignatureError: If the approvals are not a valid quorum.
        """
        self.recover_owners(msg_hash)
        return to_checksum_address(bytes(self.account))
