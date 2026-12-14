<br>
<br>

<p align="center">
  <a href="https://tempo.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/tempoxyz/tempo/refs/heads/main/.github/assets/tempo-wordmark-white.svg">
      <img alt="Tempo wordmark" src="https://raw.githubusercontent.com/tempoxyz/tempo/refs/heads/main/.github/assets/tempo-wordmark-black.svg" width="360">
    </picture>
  </a>
</p>

<br>
<br>

# pytempo

pytempo is the Python SDK for [Tempo](https://tempo.com), a blockchain built for stablecoin payments. It extends [web3.py](https://web3py.readthedocs.io/) to build, sign and send Tempo transactions: TIP-20 stablecoin transfers, batched calls, fees paid in stablecoins, fee sponsorship and access keys.

## Send a stablecoin payment

```bash
pip install "pytempo[web3]"
```

This script sends 1 pathUSD, a TIP-20 stablecoin, on Moderato testnet (RPC `https://rpc.moderato.tempo.xyz`, chain ID `42431`). It funds the sender from the testnet faucet first, so any new key works:

```python
import os

from pytempo import TempoTransaction
from pytempo.contracts import PATH_USD, TIP20
from web3 import Web3

# Moderato testnet, chain ID 42431. Mainnet: https://rpc.tempo.xyz, chain ID 4217.
w3 = Web3(Web3.HTTPProvider("https://rpc.moderato.tempo.xyz"))
private_key = os.environ["PRIVATE_KEY"]  # 0x-prefixed key of a test account
account = w3.eth.account.from_key(private_key)
recipient = w3.eth.account.create().address  # replace with your recipient's address
path_usd = TIP20(PATH_USD)  # pathUSD, a TIP-20 stablecoin with 6 decimals

# Testnet only: fund the account with test stablecoins from the faucet.
funding = w3.provider.make_request("tempo_fundAddress", [account.address])
for funding_tx in funding["result"]:
    w3.eth.wait_for_transaction_receipt(funding_tx)

transfer = path_usd.transfer(to=recipient, amount=1_000_000)  # 1.00 pathUSD

# Estimate gas: an account's first transaction also pays to create the account.
draft = TempoTransaction.create(calls=(transfer,))
gas_limit = w3.eth.estimate_gas(draft.to_estimate_gas_request(account.address))

# Tempo has no native gas token: fees are paid in a USD stablecoin (fee_token).
tx = TempoTransaction.create(
    chain_id=42431,
    gas_limit=gas_limit,
    max_fee_per_gas=w3.eth.gas_price * 2,
    max_priority_fee_per_gas=w3.eth.gas_price,
    nonce=w3.eth.get_transaction_count(account.address),
    fee_token=PATH_USD,
    calls=(transfer,),
)
tx_hash = w3.eth.send_raw_transaction(tx.sign(private_key).encode())
receipt = w3.eth.wait_for_transaction_receipt(tx_hash)

balance = path_usd.balance_of(w3, account=recipient)
print(f"https://explore.testnet.tempo.xyz/tx/0x{tx_hash.hex()} status={receipt.status}")
print(f"Recipient balance: {balance / 1e6} pathUSD")
```

Run it with a new test key:

```bash
export PRIVATE_KEY=$(python -c "from eth_account import Account; print(Account.create().key.to_0x_hex())")
python send_payment.py
```

On mainnet, use `https://rpc.tempo.xyz` and chain ID `4217`, drop the faucet call, and pay fees in a stablecoin the account holds. See the [Python SDK docs](https://tempo.com/developers/docs/sdk/python) and [network details](https://tempo.com/developers/docs/quickstart/connection-details).

## Installation

```bash
pip install "pytempo[web3]"
```

Or with uv:

```bash
uv add "pytempo[web3]"
```

The `web3` extra installs web3.py for sending transactions and calling contracts. Leave it out if you only build, sign and encode transactions.

## Quick Start

### Typed Contract Helpers (v0.4.0+)

Use the built-in typed helpers for Tempo precompiles — no ABI knowledge needed:

```python
from pytempo import TempoTransaction
from pytempo.contracts import TIP20, StablecoinDEX, PATH_USD
from web3 import Web3

OUSD = "0x20c0000000000000000000006a37DA5C996874BE"  # OUSD, quoted in pathUSD

w3 = Web3(Web3.HTTPProvider("https://rpc.moderato.tempo.xyz"))

# Create a strongly-typed immutable transaction
# No patching needed - we handle encoding ourselves
tx = TempoTransaction.create(
    chain_id=42431,
    gas_limit=100_000,
    max_fee_per_gas=2_000_000_000,
    max_priority_fee_per_gas=1_000_000_000,
    nonce=0,
    calls=(
        TIP20(PATH_USD).approve(spender=StablecoinDEX.ADDRESS, amount=10**18),
        StablecoinDEX.place(token=OUSD, amount=100_000_000, is_bid=True, tick=10),
    ),
)
signed_tx = tx.sign("0xYourPrivateKey...")

# Send using web3.py
tx_hash = w3.eth.send_raw_transaction(signed_tx.encode())
```

### Manual Calls (v0.2.1+)

For arbitrary contract calls or simple transfers, use `Call.create()` directly:

```python
from pytempo import TempoTransaction, Call
from web3 import Web3

w3 = Web3(Web3.HTTPProvider("https://rpc.moderato.tempo.xyz"))

tx = TempoTransaction.create(
    chain_id=42431,
    gas_limit=100_000,
    max_fee_per_gas=2_000_000_000,
    max_priority_fee_per_gas=1_000_000_000,
    nonce=0,
    calls=(Call.create(to="0xRecipient...", value=1000),),
)
signed_tx = tx.sign("0xYourPrivateKey...")
tx_hash = w3.eth.send_raw_transaction(signed_tx.encode())
```

### Custom Fee Tokens (v0.2.1+)

```python
from pytempo.contracts import PATH_USD

tx = TempoTransaction.create(
    chain_id=42431,
    gas_limit=100_000,
    max_fee_per_gas=2_000_000_000,
    fee_token=PATH_USD,
    calls=(Call.create(to="0xRecipient...", value=1000),),
)
```

### Gas Sponsorship (v0.2.1+)

```python
from pytempo import TempoTransaction, Call

# User creates and signs a sponsored transaction
tx = TempoTransaction.create(
    chain_id=42431,
    gas_limit=100_000,
    max_fee_per_gas=2_000_000_000,
    awaiting_fee_payer=True,
    calls=(Call.create(to="0xRecipient...", value=1000),),
)
signed_tx = tx.sign("0xUserPrivateKey...")

# Fee payer signs (pays gas)
final_tx = signed_tx.sign("0xFeePayerPrivateKey...", for_fee_payer=True)

w3.eth.send_raw_transaction(final_tx.encode())
```

### Batch Multiple Calls (v0.2.1+)

```python
from pytempo import TempoTransaction, Call

tx = TempoTransaction.create(
    chain_id=42431,
    gas_limit=200_000,
    max_fee_per_gas=2_000_000_000,
    calls=(
        Call.create(to="0xAddress1...", value=100000),
        Call.create(to="0xAddress2...", value=200000, data="0xabcdef"),
    ),
)
signed_tx = tx.sign("0xPrivateKey...")
```

### Parallel Nonces (v0.2.1+)

```python
from pytempo import TempoTransaction, Call

# Use different nonce keys for parallel execution
tx1 = TempoTransaction.create(
    chain_id=42431,
    gas_limit=100_000,
    nonce=0,
    nonce_key=1,  # First parallel key
    calls=(Call.create(to="0xRecipient..."),),
)

tx2 = TempoTransaction.create(
    chain_id=42431,
    gas_limit=100_000,
    nonce=0,
    nonce_key=2,  # Second parallel key
    calls=(Call.create(to="0xRecipient..."),),
)

# Both can be executed in parallel
```

### Contract Creation (v0.2.1+)

```python
from pytempo import TempoTransaction, Call

tx = TempoTransaction.create(
    chain_id=42431,
    gas_limit=500_000,
    calls=(Call.create(to=b"", data="0x6080604052..."),),  # Empty 'to' for creation
)
signed_tx = tx.sign("0xPrivateKey...")
```

### Parsing from Dicts (v0.2.1+)

```python
from pytempo import TempoTransaction

# Supports both camelCase and snake_case keys
tx = TempoTransaction.from_dict({
    "chainId": 42431,
    "gas": 100_000,
    "maxFeePerGas": 2_000_000_000,
    "to": "0xRecipient...",
    "value": 1000,
})
```

### Type Coercion Helpers (v0.2.1+)

```python
from pytempo import as_address, as_hash32, as_bytes, as_optional_address

# Validate and convert addresses
addr = as_address("0xF0109fC8DF283027b6285cc889F5aA624EaC1F55")  # -> bytes (20)
addr = as_address(b"\x00" * 20)  # Also accepts bytes

# Optional addresses (treats empty as None)
addr = as_optional_address("0x")  # -> None
addr = as_optional_address(None)  # -> None

# Validate 32-byte hashes
h = as_hash32("0x" + "ab" * 32)  # -> bytes (32)

# Convert hex strings to bytes
data = as_bytes("0xabcdef")  # -> b'\xab\xcd\xef'
```

## API Reference

### `TempoTransaction`

Immutable, strongly-typed transaction (frozen attrs model).

**Factory Methods:**

- `TempoTransaction.create(**kwargs)` - Create with type coercion
- `TempoTransaction.from_dict(d)` - Parse from camelCase/snake_case dict

**Create Parameters:**

- `chain_id` (int) - Chain ID (default: 1)
- `gas_limit` (int) - Gas limit (default: 21_000)
- `max_fee_per_gas` (int) - Max fee per gas in wei
- `max_priority_fee_per_gas` (int) - Max priority fee per gas in wei
- `nonce` (int) - Transaction nonce
- `nonce_key` (int) - Nonce key for parallel execution
- `valid_before` (int, optional) - Expiration timestamp
- `valid_after` (int, optional) - Activation timestamp
- `fee_token` (str/bytes, optional) - Fee token address
- `awaiting_fee_payer` (bool) - Mark for fee payer signature
- `calls` (tuple[Call, ...]) - Tuple of Call objects
- `access_list` (tuple[AccessListItem, ...]) - EIP-2930 access list

> **Note (T7 / TIP-1067):** the base fee is now dynamic — it floats within a
> protocol-bounded range instead of being fixed, rising under load and decaying
> when idle. The range is capped below the old fixed base fee, so fees never
> exceed pre-T7 pricing. Still set `max_fee_per_gas` from a live fee estimate
> rather than a hardcoded constant; the `2_000_000_000` values in the examples
> above are illustrative only.

**Methods:**

- `sign(private_key, for_fee_payer=False)` - Sign transaction (returns new instance)
- `sign_access_key(access_key_private_key, root_account)` - Sign with access key (returns new instance)
- `encode()` - Encode to bytes for transmission
- `hash()` - Get transaction hash
- `get_signing_hash(for_fee_payer=False)` - Get hash to sign
- `vrs()` - Get v, r, s values
- `validate()` - Validate transaction fields

### `Call`

Single call in a batch transaction.

- `Call.create(to, value=0, data=b"")` - Create with type coercion

### `AccessListItem`

EIP-2930 access list entry.

- `AccessListItem.create(address, storage_keys=())` - Create with type coercion

### Contract Helpers

Typed call builders for Tempo precompiles and tokens:

- `TIP20` — TIP-20 token operations (transfer, approve, mint, burn, permit)
- `StablecoinDEX` — Stablecoin DEX operations (place, cancel, swap, withdraw, storage_credits query)
- `AccountKeychain` — Access key management (authorize, revoke, spending limits, queries)
- `FeeAMM` — Fee AMM liquidity operations (mint, burn, rebalance_swap)
- `FeeManager` — Fee manager operations (set fee token, distribute fees); inherits `FeeAMM`
- `Nonce` — Nonce precompile queries (get_nonce)
- `CurrentCommittee` — Current effective validator committee queries (get_committee_members)
- `StorageCredits` — T7 storage-credit accounting (set_mode, set_budget, balance/mode/budget queries)

### Storage Credits (T7 / TIP-1060, v0.6.0+)

Storage credits offset the cost of reusing previously freed storage. Each
account earns a credit when it deletes one of its own storage slots and can
apply it to a later storage creation via a per-transaction *mode*.

```python
from pytempo import TempoTransaction
from pytempo.contracts import StorageCredits, StorageCreditMode

# Read the persistent credit balance for an account
balance = StorageCredits.balance_of(w3, account="0xYourAddress...")

# Select a storage-creation mode for the current transaction.
# NOTE: mode/budget are transaction-local (reset every tx) and must come
# BEFORE the storage-creating calls they affect.
tx = TempoTransaction.create(
    chain_id=42431,
    gas_limit=200_000,
    max_fee_per_gas=2_000_000_000,
    calls=(
        StorageCredits.set_mode(StorageCreditMode.PRESERVE),
        # ... subsequent calls that create storage ...
    ),
)
```

Modes: `REFUND` (default, simulation-safe), `PRESERVE` (never consume credits),
`DIRECT` (consume synchronously; `set_budget(n)` bounds spend to `n`, while
`set_mode(DIRECT)` uses `uint64` max).

## Development

```bash
make install  # Install dependencies
make test     # Run tests
make lint     # Lint
make format   # Format code
make check    # Run all checks (lint + format-check + test)
```

## Examples

See the `examples/` directory:

- `simple_send.py` - Simple value transfer
- `basic_transaction.py` - Transaction with fee token
- `fee_payer_sponsored.py` - Gas sponsorship and call batching

## Contributing

Our contributor guidelines can be found in [`CONTRIBUTING.md`](https://github.com/tempoxyz/pytempo?tab=contributing-ov-file).

## Security

See [`SECURITY.md`](https://github.com/tempoxyz/pytempo?tab=security-ov-file). Note: Tempo is still undergoing audit and does not have an active bug bounty. Submissions will not be eligible for a bounty until audits have concluded.

## License

Licensed under either of [Apache License](./LICENSE-APACHE), Version
2.0 or [MIT License](./LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in these crates by you, as defined in the Apache-2.0 license,
shall be dual licensed as above, without any additional terms or conditions.
