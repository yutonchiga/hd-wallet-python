"""Unit tests for BIP32, BIP44 multi-account derivation, watch-only xpub and CLI."""

from __future__ import annotations

import json
import unittest

from hdwallet import ExtendedKey, HDWallet
from hdwallet.runner import run_cli

SAMPLE_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


class TestHDWalletPython(unittest.TestCase):
    def test_bip32_roundtrip_and_watch_only_parity(self) -> None:
        seed = bytes(range(16))
        master = ExtendedKey.from_seed(seed)
        self.assertEqual(master.depth, 0)
        self.assertTrue(master.to_xprv().startswith("xprv"))
        self.assertTrue(master.to_xpub().startswith("xpub"))

        restored_master = ExtendedKey.from_extended(master.to_xprv())
        self.assertEqual(restored_master.public_bytes(), master.public_bytes())

        acct = master.derive_path("m/0'/1/2'")
        acct_watch = ExtendedKey.from_extended(acct.to_xpub())
        prv_leaf = acct.derive_path("2/1000000000")
        pub_leaf = acct_watch.derive_path("2/1000000000")

        self.assertEqual(prv_leaf.public_bytes(), pub_leaf.public_bytes())
        self.assertEqual(prv_leaf.to_p2pkh_address(), pub_leaf.to_p2pkh_address())
        self.assertEqual(prv_leaf.to_xpub(), pub_leaf.to_xpub())

        with self.assertRaises(ValueError):
            acct_watch.derive_path("0'")

