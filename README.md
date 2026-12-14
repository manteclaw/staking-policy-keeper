# Staking Policy Keeper

A watchdog for your staking position's **autocompound flag**.

Many staking contracts let rewards autocompound: flag ON, claims
restake themselves; flag OFF, rewards accrue for manual harvest.
Which one you want is a policy decision — compound while you're
growing a position, harvest while you're taking income. The catch is
that the flag lives on-chain, and anything with access (a UI, another
script, a misclick) can flip it. Nothing notices until the rewards
have been going to the wrong place for weeks.

Run this keeper on a schedule. Each run it reads the flag, and if the
flag has drifted from your configured policy, it flips it back —
behind a gas guard, and verified by re-reading the chain afterwards.

## How a run works

1. **Read** the flag via your contract's getter (`eth_call`).
2. **Match?** Exit `0`, quietly. This is the normal case.
3. **Drift?** The keeper prepares the setter call, then checks the
   **gas guard**:
   - wallet balance ≥ `min_wallet_balance_wei` (never strand a wallet
     at zero to flip a flag), and
   - estimated fix cost (gas × gas price) ≤ `max_gas_cost_wei`, and
     ≤ the wallet balance.
4. **Send** the fix as a signed legacy (EIP-155) transaction — only if
   a signer key is configured (see below).
5. **Verify**: wait for the receipt, then **re-read the flag**. A
   broadcast transaction is not proof of anything; the re-read is the
   result. Exit `3` only when the re-read shows the policy restored.

Exit codes are designed for cron: alert on `1` (error) and `2` (drift
that could not be fixed), log `3` (fixed), ignore `0`.

| Exit | Meaning |
|------|---------|
| 0 | Policy satisfied, no action |
| 3 | Drift found and fixed, verified by re-read |
| 2 | Drift found but **not** fixed — dry-run, no key, or gas guard |
| 1 | Error — RPC failure, bad config, reverted/unlanded fix |

Output is one JSON line per run (state, action, gas figures, tx hash)
for easy logging and diffing.

## Install

Python 3.10+. **Standard library only** — Keccak-256, secp256k1
signing (RFC 6979), RLP, and EIP-155 transaction signing are
implemented in the file and pinned against public test vectors in
`tests/`. Nothing to pip-install, which also means nothing to
supply-chain.

## Configure

Copy the example and edit it:

```bash
cp config.example.json config.json
```

```json
{
  "rpc_url": "https://your-chain-rpc.example",
  "chain_id": 4663,
  "staking_contract": "0x...",
  "wallet_address": "0x...",
  "getter_signature": "autoCompound(address)",
  "setter_signature": "setAutoCompound(bool)",
  "getter_arg": "wallet",
  "desired": false,
  "staked_signature": "stakedOf(address)",
  "min_wallet_balance_wei": 50000000000000,
  "max_gas_cost_wei": 200000000000000,
  "gas_limit": 120000,
  "dry_run": false
}
```

The shipped example is deliberately full of placeholders, and the
keeper refuses to run until they're replaced — a config validator
checks address shape and rejects placeholder values loudly rather
than letting a typo'd run loose on a real chain.

### The signer key

The key comes **only** from the `KEEPER_PRIVATE_KEY` environment
variable:

```bash
export KEEPER_PRIVATE_KEY=0x...   # your wallet's key, set by you
python3 staking_policy_keeper.py --config config.json
```

It is never read from the config file, never written anywhere, and
never printed. The keeper also checks the key actually controls
`wallet_address` before sending anything. **Without the variable, the
keeper is read-only**: it reports drift with exit code `2` and changes
nothing. (The key must be the wallet's own — this tool exists to run
unattended against a hot wallet you control; use a dedicated wallet
with only what the position needs.)

## Adapting it to your protocol

The flag read/write is EVM-generic; what varies per protocol is the
ABI surface. That's what the config is for:

- **`getter_signature` / `setter_signature`** — the exact function
  signatures on *your* staking contract, e.g.
  `autoCompound(address)` / `setAutoCompound(bool)`. The keeper
  derives the 4-byte selectors itself (Keccak-256 of the signature),
  so you supply signatures, not selectors. Find them in the
  contract's Read/Write tabs on its block explorer, or in its ABI.
- **`getter_arg`** — `"wallet"` for per-user flags (the getter takes
  your address, as above); `"none"` for a global flag whose getter
  takes no arguments (signature like `autoCompound()`).
- **Return type** — the getter must return a bool, or a uint256 that
  is 0/1; anything else is rejected with an error rather than guessed
  at, because a misread flag is worse than no read.
- **`staked_signature`** (optional) — a `stakedOf(address)`-style
  getter whose raw value is included in the run report for context.
  Reporting only; failures here never block a fix.
- **Different mechanism entirely** (flag set via a vault, a manager
  contract, or a multi-call)? Point `staking_contract` and the
  signatures at whichever contract actually owns the flag — the
  keeper only needs one bool getter and one bool setter on one
  contract.

## Usage

```bash
python3 staking_policy_keeper.py --config config.json     # enforce
python3 staking_policy_keeper.py --config config.json --dry-run
```

Hourly from cron is a sane cadence for a flag that should never
change on its own:

```cron
43 * * * *  cd /path/to/staking-policy-keeper && KEEPER_PRIVATE_KEY=0x... python3 staking_policy_keeper.py --config config.json >> keeper.log 2>&1
```

(Better: source the key from your secret manager in the cron wrapper
rather than writing it into the crontab.)

## Limits

- Legacy (type-0) transactions only, for the widest chain
  compatibility. On chains where legacy gas pricing is pathological,
  the gas guard will (correctly) refuse most fixes — that's the guard
  doing its job; raise the cap deliberately if you disagree.
- One position per config file. Run multiple configs for multiple
  positions.
- The keeper enforces the flag; it does not claim, stake, unstake, or
  move rewards. Those are separate decisions with separate tools.
- Pure-Python signing is plenty for one transaction an hour. It is
  not a general-purpose wallet.

## Tests

```bash
python3 -m unittest discover -s tests
```

The cryptography is pinned against public vectors: Keccak-256 of the
empty string, the ERC-20 `a9059cbb` selector, the canonical
private-key-1 address, and the complete worked example from EIP-155
reproduced byte-for-byte. Config tests verify the placeholder example
is refused and defaults apply to a valid config. No network, no real
keys.

## License

MIT — see `LICENSE`.
