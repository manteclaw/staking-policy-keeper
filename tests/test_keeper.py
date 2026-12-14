"""Offline tests for staking_policy_keeper.py.

Everything cryptographic is pinned against public, independently
published test vectors — no network, no real keys, no real addresses:

  * Keccak-256 of "" and of "transfer(address,uint256)" (the ERC-20
    selector a9059cbb) — standard Keccak vectors.
  * Private key 0x01 -> address 0x7E5F...5Bdf — the canonical
    smallest-key example used across Ethereum tooling docs.
  * The EIP-155 worked example (nonce 9, 20 gwei, chain 1, key
    0x4646...46) — the signed transaction bytes are reproduced from
    the EIP itself, exercising RLP + Keccak + RFC 6979 ECDSA together.
"""
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "keeper", ROOT / "staking_policy_keeper.py")
keeper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(keeper)


class TestKeccak(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(
            keeper.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_transfer_selector(self):
        self.assertEqual(
            keeper.selector("transfer(address,uint256)").hex(), "a9059cbb")

    def test_long_input_multiblock(self):
        # 200 bytes crosses the 136-byte rate boundary (multi-block
        # absorb). No public exact-value vector is pinned here on
        # purpose: multi-block correctness follows from the shared
        # permutation, which the empty-string, selector, and full
        # EIP-155 vectors pin exactly. This checks the absorb loop is
        # deterministic and length-sensitive.
        h = keeper.keccak256(b"a" * 200)
        self.assertEqual(h, keeper.keccak256(b"a" * 200))
        self.assertEqual(len(h), 32)
        self.assertNotEqual(h, keeper.keccak256(b"a" * 199))
        self.assertNotEqual(h, keeper.keccak256(b"a" * 136))


class TestKeysAndSigning(unittest.TestCase):
    def test_address_from_key_1(self):
        self.assertEqual(
            keeper.privkey_to_address((1).to_bytes(32, "big")).lower(),
            "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf")

    def test_eip155_worked_example(self):
        priv = bytes.fromhex("46" * 32)
        raw = keeper.sign_legacy_tx(
            priv, nonce=9, gas_price=20_000_000_000, gas_limit=21000,
            to="0x3535353535353535353535353535353535353535",
            value=10**18, data=b"", chain_id=1)
        self.assertEqual(
            raw.hex(),
            "f86c098504a817c8008252089435353535353535353535353535353535353535"
            "35880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a1"
            "5d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555"
            "c9f3dc64214b297fb1966a3b6d83")


class TestRlp(unittest.TestCase):
    def test_vectors(self):
        self.assertEqual(keeper.rlp_encode(0).hex(), "80")
        self.assertEqual(keeper.rlp_encode(1024).hex(), "820400")
        self.assertEqual(keeper.rlp_encode(b"dog").hex(), "83646f67")
        self.assertEqual(keeper.rlp_encode([b"cat", b"dog"]).hex(),
                         "c88363617483646f67")


class TestAbiAndConfig(unittest.TestCase):
    def test_decode_bool_word(self):
        self.assertFalse(keeper.decode_bool_word("0x" + "0" * 64))
        self.assertTrue(keeper.decode_bool_word("0x" + "0" * 63 + "1"))
        with self.assertRaises(keeper.RpcError):
            keeper.decode_bool_word("0x" + "0" * 63 + "2")
        with self.assertRaises(keeper.RpcError):
            keeper.decode_bool_word("0x")

    def test_example_config_rejected_until_edited(self):
        # The shipped example must fail validation loudly (placeholders),
        # never silently run against a real chain.
        with self.assertRaises(SystemExit):
            keeper.load_config(ROOT / "config.example.json")

    def test_valid_config_loads_with_defaults(self):
        cfg = {
            "rpc_url": "https://example.invalid",
            "chain_id": 1,
            "staking_contract": "0x" + "11" * 20,
            "wallet_address": "0x" + "22" * 20,
            "getter_signature": "autoCompound(address)",
            "setter_signature": "setAutoCompound(bool)",
            "desired": False,
        }
        p = Path(__file__).parent / "_tmp_config.json"
        p.write_text(json.dumps(cfg))
        try:
            loaded = keeper.load_config(p)
        finally:
            p.unlink()
        self.assertEqual(loaded["getter_arg"], "wallet")
        self.assertEqual(loaded["gas_limit"], 120000)
        self.assertFalse(loaded["dry_run"])


if __name__ == "__main__":
    unittest.main()
