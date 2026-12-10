"""
PyTempo - Web3.py extension for Tempo blockchain

Extends web3.py with native support for Tempo transactions (Type 0x76)
and other Tempo-specific features.

Usage::

    from pytempo import TempoTransaction, Call

    tx = TempoTransaction.create(
        chain_id=42429,
        gas_limit=100_000,
        max_fee_per_gas=2_000_000_000,
        calls=(Call.create(to="0xRecipient...", value=1000),),
    )
    signed_tx = tx.sign("0xPrivateKey...")
    w3.eth.send_raw_transaction(signed_tx.encode())
"""

from importlib.metadata import PackageNotFoundError
from importlib.metadata import version as _metadata_version

from .configurable_account import (
    ConfigurableAccountConfig,
    ConfigurableAccountOwner,
    ConfigurableAccountSignature,
)
from .contracts.account_keychain import AccountKeychain
from .contracts.addresses import ACCOUNT_KEYCHAIN_ADDRESS
from .keychain import (
    INNER_SIGNATURE_LENGTH,
    KEYCHAIN_SIGNATURE_LENGTH,
    KEYCHAIN_SIGNATURE_TYPE,
    CallScope,
    KeyAuthorization,
    KeychainSignature,
    KeyRestrictions,
    SelectorRule,
    SignatureType,
    SignedKeyAuthorization,
    TokenLimit,
    build_keychain_signature,
    create_key_authorization,
    sign_tx_access_key,
)
from .models import (
    AccessListItem,
    Call,
    Signature,
    TempoTransaction,
)
from .signatures import (
    InvalidSignatureError,
    P256Account,
    P256Signature,
    RecoveredSigner,
    Secp256k1Account,
    WebAuthnAccount,
    WebAuthnSignature,
    parse_signature,
    recover_signer,
)
from .types import (
    Address,
    BytesLike,
    Hash32,
    Selector,
    as_address,
    as_bytes,
    as_hash32,
    as_optional_address,
    as_selector,
    validate_nonempty_address,
)

try:
    __version__ = _metadata_version("pytempo")
except PackageNotFoundError:  # pragma: no cover - running from a source tree
    __version__ = "0.0.0"

__all__ = [
    # Types
    "Address",
    "Hash32",
    "Selector",
    "BytesLike",
    "as_address",
    "as_bytes",
    "as_hash32",
    "as_optional_address",
    "as_selector",
    "validate_nonempty_address",
    # Models
    "Call",
    "AccessListItem",
    "Signature",
    "TempoTransaction",
    # Keychain precompile
    "AccountKeychain",
    "ACCOUNT_KEYCHAIN_ADDRESS",
    # Key authorization (inline access key provisioning)
    "KeyAuthorization",
    "KeyRestrictions",
    "SignedKeyAuthorization",
    "SignatureType",
    "TokenLimit",
    "CallScope",
    "SelectorRule",
    "KeychainSignature",
    # P256, WebAuthn and signature envelopes
    "InvalidSignatureError",
    "P256Account",
    "P256Signature",
    "RecoveredSigner",
    "Secp256k1Account",
    "WebAuthnAccount",
    "WebAuthnSignature",
    "parse_signature",
    "recover_signer",
    # Configurable account signatures (TIP-1107)
    "ConfigurableAccountConfig",
    "ConfigurableAccountOwner",
    "ConfigurableAccountSignature",
    # Keychain signing (deprecated free functions)
    "KEYCHAIN_SIGNATURE_TYPE",
    "KEYCHAIN_SIGNATURE_LENGTH",
    "INNER_SIGNATURE_LENGTH",
    "build_keychain_signature",
    "create_key_authorization",
    "sign_tx_access_key",
]
