"""Unit tests for BIP32, BIP44 multi-account derivation, watch-only xpub and CLI."""

from __future__ import annotations

import json
import unittest

from hdwallet import ExtendedKey, HDWallet
from hdwallet.runner import run_cli

SAMPLE_MNEMONIC = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"


class TestHDWalletPython(unittest.TestCase):
