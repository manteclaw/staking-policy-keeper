#!/usr/bin/env python3
"""Staking policy keeper — enforces an on-chain autocompound policy.

Some staking contracts have an autocompound flag: when ON, your claim
rewards are automatically restaked; when OFF, they accrue for manual
harvest. Which one you want is a *policy* decision (compound while
growing a position, harvest while taking income). The problem: the
flag lives on-chain, UIs and other tooling can flip it, and nothing
notices until the rewards have been going to the wrong place.

This keeper is the watchdog. Run it on a schedule; each run it:

  1. Reads the position's autocompound flag from the staking contract.
  2. If the flag matches your configured policy, exits quietly (0).
  3. If the flag has drifted, flips it back — but only if the gas
     guard passes (see below) and a signer key is configured.
  4. Re-reads the flag after the transaction lands and reports the
     verified end state. A broadcast transaction is not proof; the
     re-read is.

Gas guard (both conditions must pass before any fix is sent):
  * the wallet's native balance is at least `min_wallet_balance_wei`
    (don't strand a wallet at zero to flip a flag), and
  * the estimated cost of the fix transaction (gas x gas price) is at
    most `max_gas_cost_wei` (don't pay more to correct the flag than
    the correction is worth).

Exit codes:
  0  policy satisfied, no action taken
  3  drift found and fixed (verified by re-read)
  2  drift found but NOT fixed (dry-run, no key, or gas guard tripped)
  1  error (RPC failure, bad config, fix did not land, ...)

Configuration is a JSON file (see config.example.json): RPC URL,
chain id, staking contract, wallet address, the getter/setter
function signatures for YOUR protocol, the desired flag, and the gas
guard. Nothing protocol- or account-specific is hardcoded.

The signer key comes ONLY from the KEEPER_PRIVATE_KEY environment
variable. It is never read from the config file, never written
anywhere, and never printed. If the variable is unset, the keeper
runs read-only and reports drift with exit code 2.

Standard library only — including the cryptography: Keccak-256,
secp256k1 ECDSA (RFC 6979 deterministic nonces), RLP, and EIP-155
legacy transaction signing are implemented in this file and pinned
against public test vectors in tests/. Legacy (type-0) transactions
are used for the widest chain compatibility.
"""

import hashlib
import hmac as hmac_mod
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

# ------------------------------------------------------------------ keccak

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROTC = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
         27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44]
_PILN = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
         15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1]
_MASK64 = (1 << 64) - 1


def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK64 if n else x


def _keccak_f(state):
    for rnd in range(24):
        bc = [state[i] ^ state[i + 5] ^ state[i + 10] ^ state[i + 15]
              ^ state[i + 20] for i in range(5)]
        for i in range(5):
            t = bc[(i + 4) % 5] ^ _rol(bc[(i + 1) % 5], 1)
            for j in range(0, 25, 5):
                state[j + i] ^= t
        t = state[1]
        for i in range(24):
            j = _PILN[i]
            t, state[j] = state[j], _rol(t, _ROTC[i])
        for j in range(0, 25, 5):
            bc = state[j:j + 5]
            for i in range(5):
                state[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5]
        state[0] ^= _RC[rnd]


def keccak256(data: bytes) -> bytes:
    """Original Keccak-256 (Ethereum's hash), not FIPS SHA3-256."""
    rate = 136  # bytes, for 256-bit output
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0x00)
    padded.append(0x80)
    state = [0] * 25
    for off in range(0, len(padded), rate):
        block = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[i * 8:(i + 1) * 8], "little")
        _keccak_f(state)
    out = bytearray()
    while len(out) < 32:
        for i in range(rate // 8):
            out += state[i].to_bytes(8, "little")
        if len(out) >= 32:
            break
        _keccak_f(state)
    return bytes(out[:32])


def selector(signature: str) -> bytes:
    """4-byte function selector for an ABI signature string."""
    return keccak256(signature.encode())[:4]


# ------------------------------------------------------------- secp256k1

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)


def _point_add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if p1 == p2:
        m = (3 * x1 * x1) * pow(2 * y1, -1, _P) % _P
    else:
        m = (y2 - y1) * pow(x2 - x1, -1, _P) % _P
    x3 = (m * m - x1 - x2) % _P
    y3 = (m * (x1 - x3) - y1) % _P
    return (x3, y3)


def _point_mul(k, point=_G):
    result = None
    addend = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def privkey_to_address(priv: bytes) -> str:
    d = int.from_bytes(priv, "big")
    x, y = _point_mul(d)
    pub = x.to_bytes(32, "big") + y.to_bytes(32, "big")
    return "0x" + keccak256(pub)[-20:].hex()


def _rfc6979_nonce(priv_int: int, msg_hash: bytes) -> int:
    """Deterministic ECDSA nonce per RFC 6979 (HMAC-SHA256)."""
    x = priv_int.to_bytes(32, "big")
    h1 = (int.from_bytes(msg_hash, "big") % _N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac_mod.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    k = hmac_mod.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac_mod.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac_mod.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < _N:
            return candidate
        k = hmac_mod.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac_mod.new(k, v, hashlib.sha256).digest()


def ecdsa_sign(priv: bytes, msg_hash: bytes):
    """Returns (r, s, recovery_id) with low-s normalization."""
    d = int.from_bytes(priv, "big")
    z = int.from_bytes(msg_hash, "big")
    k = _rfc6979_nonce(d, msg_hash)
    x, y = _point_mul(k)
    r = x % _N
    s = (pow(k, -1, _N) * (z + r * d)) % _N
    recid = (y & 1) | (2 if x >= _N else 0)
    if s > _N // 2:
        s = _N - s
        recid ^= 1
    return r, s, recid


# -------------------------------------------------------------------- RLP

def rlp_encode(item) -> bytes:
    if isinstance(item, int):
        if item == 0:
            return rlp_encode(b"")
        return rlp_encode(item.to_bytes((item.bit_length() + 7) // 8, "big"))
    if isinstance(item, (bytes, bytearray)):
        item = bytes(item)
        if len(item) == 1 and item[0] < 0x80:
            return item
        return _rlp_length(len(item), 0x80) + item
    if isinstance(item, (list, tuple)):
        payload = b"".join(rlp_encode(x) for x in item)
        return _rlp_length(len(payload), 0xC0) + payload
    raise TypeError(f"cannot RLP-encode {type(item)}")


def _rlp_length(length, offset):
    if length < 56:
        return bytes([offset + length])
    lb = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(lb)]) + lb


def sign_legacy_tx(priv: bytes, *, nonce, gas_price, gas_limit, to,
                   value, data, chain_id) -> bytes:
    """Sign an EIP-155 legacy transaction; returns the raw tx bytes."""
    to_bytes = bytes.fromhex(to[2:]) if to else b""
    unsigned = [nonce, gas_price, gas_limit, to_bytes, value, data,
                chain_id, 0, 0]
    sighash = keccak256(rlp_encode(unsigned))
    r, s, recid = ecdsa_sign(priv, sighash)
    v = chain_id * 2 + 35 + recid
    signed = [nonce, gas_price, gas_limit, to_bytes, value, data, v, r, s]
    return rlp_encode(signed)


# -------------------------------------------------------------------- RPC

class RpcError(Exception):
    pass


def rpc(url, method, params, timeout=30):
    body = json.dumps({"jsonrpc": "2.0", "id": 1,
                       "method": method, "params": params}).encode()
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json",
                                 "User-Agent": "staking-policy-keeper/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            out = json.loads(resp.read())
    except Exception as e:  # noqa: BLE001
        raise RpcError(f"{method}: transport error: {e}") from e
    if "error" in out and out["error"]:
        raise RpcError(f"{method}: {out['error']}")
    return out["result"]


def eth_call(url, to, data_hex):
    return rpc(url, "eth_call", [{"to": to, "data": data_hex}, "latest"])


# ------------------------------------------------------------------- ABI

def enc_address(addr: str) -> str:
    return "0" * 24 + addr[2:].lower()


def enc_bool(value: bool) -> str:
    return "0" * 63 + ("1" if value else "0")


def decode_bool_word(hexdata: str) -> bool:
    """Decode an ABI word as a boolean. Accepts a true bool encoding
    and a uint256 0/1 (some contracts return the flag as uint)."""
    if not hexdata or hexdata == "0x":
        raise RpcError("empty eth_call result (contract/address wrong?)")
    word = int(hexdata, 16)
    if word not in (0, 1):
        raise RpcError(f"getter returned {word}, not a boolean 0/1 — "
                       "check getter_signature in the config")
    return bool(word)


# ----------------------------------------------------------------- config

REQUIRED = ("rpc_url", "chain_id", "staking_contract", "wallet_address",
            "getter_signature", "setter_signature", "desired")
PLACEHOLDER_HINTS = ("REPLACE", "YOUR_", "0x0000000000000000000000000000000000000000")


def validate_address(addr, field):
    if not isinstance(addr, str) or len(addr) != 42 or not addr.startswith("0x"):
        raise SystemExit(f"config: {field} must be a 0x-prefixed 20-byte "
                         f"address, got {addr!r}")
    if any(h in addr for h in PLACEHOLDER_HINTS):
        raise SystemExit(f"config: {field} still holds a placeholder "
                         "value — put your real address in the config")
    try:
        int(addr[2:], 16)
    except ValueError:
        raise SystemExit(f"config: {field} is not valid hex: {addr!r}")
    return addr


def load_config(path):
    cfg = json.loads(Path(path).read_text())
    for field in REQUIRED:
        if field not in cfg:
            raise SystemExit(f"config: missing required field {field!r}")
    validate_address(cfg["staking_contract"], "staking_contract")
    validate_address(cfg["wallet_address"], "wallet_address")
    cfg.setdefault("getter_arg", "wallet")       # "wallet" | "none"
    cfg.setdefault("dry_run", False)
    cfg.setdefault("min_wallet_balance_wei", 0)
    cfg.setdefault("max_gas_cost_wei", 0)        # 0 = no cost cap
    cfg.setdefault("gas_limit", 120000)          # fallback if estimate fails
    cfg.setdefault("staked_signature", None)     # optional, reporting only
    cfg.setdefault("receipt_timeout_s", 180)
    if cfg["getter_arg"] not in ("wallet", "none"):
        raise SystemExit("config: getter_arg must be 'wallet' or 'none'")
    if not isinstance(cfg["desired"], bool):
        raise SystemExit("config: desired must be true or false")
    return cfg


# ----------------------------------------------------------------- keeper

def read_flag(cfg) -> bool:
    sig = cfg["getter_signature"]
    data = "0x" + selector(sig).hex()
    if cfg["getter_arg"] == "wallet":
        data += enc_address(cfg["wallet_address"])
    return decode_bool_word(eth_call(cfg["rpc_url"],
                                     cfg["staking_contract"], data))


def read_staked(cfg):
    sig = cfg.get("staked_signature")
    if not sig:
        return None
    data = "0x" + selector(sig).hex() + enc_address(cfg["wallet_address"])
    try:
        return int(eth_call(cfg["rpc_url"], cfg["staking_contract"], data), 16)
    except Exception:  # noqa: BLE001 — reporting only, never fatal
        return None


def run(cfg, priv):
    url = cfg["rpc_url"]
    wallet = cfg["wallet_address"]
    desired = cfg["desired"]
    result = {"wallet": wallet, "contract": cfg["staking_contract"],
              "desired": desired}

    current = read_flag(cfg)
    result["current"] = current
    staked = read_staked(cfg)
    if staked is not None:
        result["staked_raw"] = staked
    if current == desired:
        result["action"] = "none — policy satisfied"
        print(json.dumps(result))
        return 0

    result["action"] = "drift detected"
    if cfg["dry_run"]:
        result["fix"] = "skipped (dry_run)"
        print(json.dumps(result))
        return 2
    if priv is None:
        result["fix"] = "skipped (KEEPER_PRIVATE_KEY not set — read-only)"
        print(json.dumps(result))
        return 2
    if privkey_to_address(priv).lower() != wallet.lower():
        result["fix"] = "aborted (key does not control wallet_address)"
        print(json.dumps(result))
        return 1

    # --- gas guard
    balance = int(rpc(url, "eth_getBalance", [wallet, "latest"]), 16)
    result["wallet_balance_wei"] = balance
    if balance < int(cfg["min_wallet_balance_wei"]):
        result["fix"] = "blocked by gas guard (balance below minimum)"
        print(json.dumps(result))
        return 2
    data = "0x" + selector(cfg["setter_signature"]).hex() + enc_bool(desired)
    try:
        gas = int(rpc(url, "eth_estimateGas",
                      [{"from": wallet, "to": cfg["staking_contract"],
                        "data": data}]), 16)
        gas = int(gas * 1.2) + 2000  # headroom over the estimate
    except RpcError:
        gas = int(cfg["gas_limit"])
    gas_price = int(rpc(url, "eth_gasPrice", []), 16)
    cost = gas * gas_price
    result["estimated_gas"] = gas
    result["estimated_cost_wei"] = cost
    cap = int(cfg["max_gas_cost_wei"])
    if cap and cost > cap:
        result["fix"] = "blocked by gas guard (estimated cost above cap)"
        print(json.dumps(result))
        return 2
    if cost > balance:
        result["fix"] = "blocked by gas guard (estimated cost above balance)"
        print(json.dumps(result))
        return 2

    # --- send the fix
    nonce = int(rpc(url, "eth_getTransactionCount", [wallet, "pending"]), 16)
    raw = sign_legacy_tx(priv, nonce=nonce, gas_price=gas_price,
                         gas_limit=gas, to=cfg["staking_contract"], value=0,
                         data=bytes.fromhex(data[2:]),
                         chain_id=int(cfg["chain_id"]))
    tx_hash = rpc(url, "eth_sendRawTransaction", ["0x" + raw.hex()])
    result["tx"] = tx_hash

    # --- confirm landing, then re-read (broadcast is not proof)
    deadline = time.time() + int(cfg["receipt_timeout_s"])
    receipt = None
    while time.time() < deadline:
        receipt = rpc(url, "eth_getTransactionReceipt", [tx_hash])
        if receipt:
            break
        time.sleep(5)
    if not receipt:
        result["fix"] = "sent but no receipt before timeout — check the tx"
        print(json.dumps(result))
        return 1
    if int(receipt["status"], 16) != 1:
        result["fix"] = "transaction reverted on-chain"
        print(json.dumps(result))
        return 1
    after = read_flag(cfg)
    result["after"] = after
    if after != desired:
        result["fix"] = "tx landed but the flag did not change"
        print(json.dumps(result))
        return 1
    result["fix"] = "done (verified by re-read)"
    print(json.dumps(result))
    return 3


def main(argv):
    args = list(argv)
    config_path = None
    if "--config" in args:
        i = args.index("--config")
        config_path = args[i + 1]
        del args[i:i + 2]
    if "--dry-run" in args:
        args.remove("--dry-run")
        dry = True
    else:
        dry = False
    if config_path is None:
        config_path = os.environ.get("KEEPER_CONFIG")
    if config_path is None:
        here = Path(__file__).resolve().parent
        config_path = here / "config.json"
        if not config_path.exists():
            print("no config: pass --config, set KEEPER_CONFIG, or copy "
                  "config.example.json to config.json and edit it",
                  file=sys.stderr)
            return 1
    cfg = load_config(config_path)
    if dry:
        cfg["dry_run"] = True
    key_hex = os.environ.get("KEEPER_PRIVATE_KEY", "").strip()
    priv = None
    if key_hex:
        if key_hex.startswith("0x"):
            key_hex = key_hex[2:]
        try:
            priv = bytes.fromhex(key_hex)
        except ValueError:
            print("KEEPER_PRIVATE_KEY is not valid hex", file=sys.stderr)
            return 1
        if len(priv) != 32:
            print("KEEPER_PRIVATE_KEY must be 32 bytes", file=sys.stderr)
            return 1
    try:
        return run(cfg, priv)
    except RpcError as e:
        print(json.dumps({"error": str(e)}))
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
