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

    def test_bip44_multi_account_and_cli_commands(self) -> None:
        wallet = HDWallet.from_mnemonic(SAMPLE_MNEMONIC)
        acct0_xpub = wallet.account_xpub(0)
        acct1_xpub = wallet.account_xpub(1)
        self.assertNotEqual(acct0_xpub, acct1_xpub)

        recv = wallet.derive_receive(account=0, count=3)
        chg = wallet.derive_change(account=0, count=2)
        watch_recv = HDWallet.watch_only_chain(acct0_xpub, change=0, count=3)
        watch_chg = HDWallet.watch_only_chain(acct0_xpub, change=1, count=2)

        self.assertEqual([s.address for s in recv], [s.address for s in watch_recv])
        self.assertEqual([s.public_hex for s in chg], [s.public_hex for s in watch_chg])
        self.assertNotEqual(recv[0].address, chg[0].address)

        code_d, out_d = run_cli(["derive", SAMPLE_MNEMONIC, "0", "2"])
        self.assertEqual(code_d, 0)
        parsed_d = json.loads(out_d)
        self.assertEqual(parsed_d["account_xpub"], acct0_xpub)
        self.assertEqual(len(parsed_d["receive"]), 2)

        code_w, out_w = run_cli(["watch", acct0_xpub, "0", "2"])
        self.assertEqual(code_w, 0)
        parsed_w = json.loads(out_w)
        self.assertEqual(parsed_w["slots"][1]["address"], recv[1].address)

        code_i, out_i = run_cli(["inspect", acct0_xpub, "0/0"])
        self.assertEqual(code_i, 0)
        parsed_i = json.loads(out_i)
        self.assertEqual(parsed_i["address"], recv[0].address)


if __name__ == "__main__":
    unittest.main()
