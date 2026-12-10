---
pytempo: minor
---

Added `ConfigurableAccountSignature`, `ConfigurableAccountConfig` and `ConfigurableAccountOwner` for configurable account (TIP-1107) `0x05` signatures. `TempoTransaction.decode`, `parse_signature`, `recover_signer`, `KeychainSignature.from_bytes` and `SignedKeyAuthorization.decode` now read them and verify the owner approvals, where they raised `NotImplementedError` or rejected them before. Added `SignatureType.CONFIGURABLE_ACCOUNT` for an access key that is a configurable account.
