"""Tests for configurable account (TIP-1107) signatures.

The vectors in ``testdata/moderato/configurable_account.json`` are real
transactions from the Moderato testnet (``eth_getRawTransactionByHash``). Their
senders and fee payers are the ones the node reports, and each ``commitment``
is the value ``getConfigCommitment`` returned for the account at the
transaction's block.
"""

import json
from pathlib import Path

import attrs
import pytest
import rlp
from eth_utils import to_checksum_address

from pytempo import (
    ConfigurableAccountConfig,
    ConfigurableAccountOwner,
    ConfigurableAccountSignature,
    InvalidSignatureError,
    KeychainSignature,
    P256Signature,
    Signature,
    SignatureType,
    SignedKeyAuthorization,
    TempoTransaction,
    WebAuthnSignature,
    parse_signature,
    recover_signer,
)
from pytempo.configurable_account import KEY_TYPE_CONFIGURABLE_ACCOUNT

VECTORS = json.loads(
    (Path(__file__).parent / "testdata/moderato/configurable_account.json").read_text()
)
# The two vectors that a single secp256k1 key sent.
SINGLE_KEY = {"secp256k1", "configurable_as_access_key_authorization"}
CONFIGURABLE = [name for name in VECTORS if name not in SINGLE_KEY]


def _raw(name: str) -> bytes:
    return bytes.fromhex(VECTORS[name]["raw"][2:])


def _decode(name: str) -> TempoTransaction:
    return TempoTransaction.decode(_raw(name))


def _inner(tx: TempoTransaction) -> ConfigurableAccountSignature:
    signature = tx.sender_signature
    return signature.inner if isinstance(signature, KeychainSignature) else signature


class TestDecodeTestnetTransactions:
    @pytest.mark.parametrize("name", list(VECTORS))
    def test_round_trip_and_sender(self, name):
        tx = _decode(name)
        sender = to_checksum_address(VECTORS[name]["from"])
        assert tx.encode() == _raw(name)
        assert "0x" + tx.hash().hex() == VECTORS[name]["hash"]
        assert tx.recover_sender() == sender
        assert tx.sender_address == bytes.fromhex(sender[2:])
        assert tx.recover_signer().account == sender

    @pytest.mark.parametrize("name", CONFIGURABLE)
    def test_configuration_and_quorum(self, name):
        tx = _decode(name)
        signature = _inner(tx)
        assert isinstance(signature, ConfigurableAccountSignature)
        signer = tx.recover_signer()
        assert signer.key_type == KEY_TYPE_CONFIGURABLE_ACCOUNT
        assert signer.key_id == to_checksum_address(bytes(signature.account))
        # A version-0 configuration derives its account.
        if signature.config.version == 0:
            assert signature.config.derive_account() == signer.key_id

    def test_mixed_owner_key_types(self):
        signature = _decode("configurable_mixed_owners").sender_signature
        assert signature.config.threshold == 3
        assert [o.weight for o in signature.config.owners] == [1, 1, 1]
        assert [type(s) for s in signature.signatures] == [
            WebAuthnSignature,
            P256Signature,
            Signature,
        ]
        tx_hash = _decode("configurable_mixed_owners").get_signing_hash()
        assert signature.recover_owners(tx_hash) == tuple(
            to_checksum_address(bytes(o.owner)) for o in signature.config.owners
        )

    def test_weighted_owners_need_fewer_approvals(self):
        signature = _decode("configurable_weighted").sender_signature
        assert signature.config.threshold == 4
        assert sorted(o.weight for o in signature.config.owners) == [1, 1, 2, 3]
        assert len(signature.signatures) == 2

    @pytest.mark.parametrize(
        "name",
        [
            "configurable_mixed_owners",
            "configurable_version_1",
            "configurable_weighted",
        ],
    )
    def test_commitment_matches_the_chain(self, name):
        signature = _decode(name).sender_signature
        assert "0x" + signature.config.commitment().hex() == VECTORS[name]["commitment"]

    def test_updated_configuration_keeps_its_account(self):
        signature = _decode("configurable_version_1").sender_signature
        assert signature.config.version == 1
        assert len(signature.config.owners) == 4
        assert to_checksum_address(bytes(signature.account)) == to_checksum_address(
            VECTORS["configurable_version_1"]["from"]
        )

    def test_keychain_around_a_configurable_account(self):
        tx = _decode("keychain_configurable")
        keychain = tx.sender_signature
        assert isinstance(keychain, KeychainSignature)
        assert keychain.version == 2
        signer = tx.recover_signer()
        assert signer.account == to_checksum_address(
            VECTORS["keychain_configurable"]["from"]
        )
        assert signer.key_id == to_checksum_address(bytes(keychain.inner.account))
        assert signer.keychain == 0x04

    def test_key_authorization_signed_by_the_owners(self):
        tx = _decode("configurable_key_authorization")
        authorization = tx.key_authorization
        assert isinstance(authorization.signature, ConfigurableAccountSignature)
        assert authorization.recover_signer() == tx.recover_sender()
        decoded = SignedKeyAuthorization.decode(authorization.rlp_encode())
        assert decoded == authorization
        assert authorization.to_json()["signature"] == authorization.signature.to_json()

    def test_configurable_account_authorized_as_an_access_key(self):
        # A single-key account authorizes the configurable account that then
        # signs for it in "keychain_configurable".
        tx = _decode("configurable_as_access_key_authorization")
        authorization = tx.key_authorization.authorization
        assert authorization.key_type == SignatureType.CONFIGURABLE_ACCOUNT
        assert authorization.key_type.to_json_name() == "configurableAccount"
        access_key = _decode("keychain_configurable").sender_signature.inner
        assert bytes(authorization.key_id) == bytes(access_key.account)

    def test_fee_payer_of_a_configurable_account(self):
        tx = _decode("configurable_fee_payer")
        assert tx.recover_fee_payer() == to_checksum_address(
            VECTORS["configurable_fee_payer"]["feePayer"]
        )


class TestSignatureEnvelope:
    def _signature(self) -> ConfigurableAccountSignature:
        return _decode("configurable_weighted").sender_signature

    def test_bytes_round_trip(self):
        signature = self._signature()
        raw = signature.to_bytes()
        assert raw[0] == 0x05
        assert ConfigurableAccountSignature.from_bytes(raw) == signature
        assert parse_signature(raw) == signature
        assert signature.to_json() == "0x" + raw[1:].hex()

    def test_recover_signer_from_bytes(self):
        tx = _decode("configurable_weighted")
        signer = recover_signer(tx.get_signing_hash(), tx.sender_signature.to_bytes())
        assert signer.account == tx.recover_sender()
        assert signer.keychain == 0

    def test_approvals_do_not_verify_for_another_hash(self):
        with pytest.raises(InvalidSignatureError):
            self._signature().recover_account(b"\x11" * 32)

    def test_approvals_do_not_verify_for_another_version(self):
        tx = _decode("configurable_weighted")
        signature = tx.sender_signature
        other = attrs.evolve(
            signature, config=attrs.evolve(signature.config, version=1)
        )
        with pytest.raises(InvalidSignatureError):
            other.recover_account(tx.get_signing_hash())

    def test_approvals_below_the_threshold(self):
        tx = _decode("configurable_weighted")
        signature = tx.sender_signature
        short = attrs.evolve(signature, signatures=signature.signatures[:1])
        with pytest.raises(InvalidSignatureError, match="threshold"):
            short.recover_account(tx.get_signing_hash())

    def test_approvals_out_of_order(self):
        tx = _decode("configurable_weighted")
        signature = tx.sender_signature
        swapped = attrs.evolve(signature, signatures=signature.signatures[::-1])
        with pytest.raises(InvalidSignatureError, match="ascending"):
            swapped.recover_account(tx.get_signing_hash())

    def test_approval_the_threshold_does_not_need(self):
        # Three owners signed for a threshold of 3 of 4. With a threshold of 2
        # the third approval is one too many.
        tx = _decode("configurable_version_1")
        signature = tx.sender_signature
        lower = attrs.evolve(
            signature, config=attrs.evolve(signature.config, threshold=2)
        )
        with pytest.raises(InvalidSignatureError):
            lower.recover_account(tx.get_signing_hash())

    @pytest.mark.parametrize(
        "raw",
        [
            pytest.param(b"\x05" + b"\x11" * 100, id="not-rlp"),
            pytest.param(b"\x05" + rlp.encode([b"\x22" * 20, []]), id="two-fields"),
            pytest.param(b"\x05" + rlp.encode(b"\x22" * 40), id="string"),
        ],
    )
    def test_malformed_envelopes(self, raw):
        with pytest.raises(InvalidSignatureError):
            ConfigurableAccountSignature.from_bytes(raw)

    def test_non_canonical_integer(self):
        signature = self._signature()
        payload = signature.as_rlp_payload()
        payload[1][1] = b"\x00"  # version 0 with a leading zero byte
        with pytest.raises(InvalidSignatureError):
            ConfigurableAccountSignature.from_bytes(b"\x05" + rlp.encode(payload))


class TestConfigValidation:
    A, B, C = (bytes([n]) * 20 for n in (1, 2, 3))

    def _config(self, **changes) -> ConfigurableAccountConfig:
        config = ConfigurableAccountConfig(
            salt=bytes(32),
            version=0,
            threshold=2,
            owners=(
                ConfigurableAccountOwner(self.A, 1),
                ConfigurableAccountOwner(self.B, 1),
                ConfigurableAccountOwner(self.C, 1),
            ),
        )
        return attrs.evolve(config, **changes)

    def test_valid_configuration(self):
        assert self._config().validate() == 3

    @pytest.mark.parametrize(
        "changes, message",
        [
            pytest.param({"owners": ()}, "no owners", id="empty"),
            pytest.param({"threshold": 0}, "threshold is zero", id="zero-threshold"),
            pytest.param({"threshold": 4}, "reachable", id="unreachable"),
            pytest.param(
                {"owners": ((bytes(20), 1), (B, 1))}, "owner is zero", id="zero-owner"
            ),
            pytest.param(
                {"owners": ((A, 0), (B, 2))}, "weight is zero", id="zero-weight"
            ),
            pytest.param({"owners": ((B, 1), (A, 1))}, "ascending", id="not-ascending"),
            pytest.param({"owners": ((A, 1), (A, 1))}, "duplicated", id="duplicate"),
            pytest.param(
                {"owners": ((A, 200), (B, 100))}, "exceeds 255", id="total-weight"
            ),
        ],
    )
    def test_invalid_configurations(self, changes, message):
        with pytest.raises(InvalidSignatureError, match=message):
            self._config(**changes).validate()

    def test_threshold_must_be_reachable_with_eight_approvals(self):
        owners = tuple((bytes([n]) * 20, 1) for n in range(1, 11))
        assert self._config(owners=owners, threshold=8).validate() == 10
        with pytest.raises(InvalidSignatureError, match="reachable"):
            self._config(owners=owners, threshold=9).validate()

    def test_account_cannot_own_itself_at_version_zero(self):
        with pytest.raises(InvalidSignatureError, match="owns itself"):
            self._config().validate(self.A)
        assert self._config(version=1).validate(self.A) == 3

    def test_signature_needs_one_to_eight_approvals(self):
        signature = _decode("configurable_weighted").sender_signature
        with pytest.raises(InvalidSignatureError, match="no approvals"):
            attrs.evolve(signature, signatures=())
        with pytest.raises(InvalidSignatureError, match="more than 8"):
            attrs.evolve(signature, signatures=signature.signatures * 5)
