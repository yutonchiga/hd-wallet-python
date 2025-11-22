"""Deterministic BIP32 and BIP44 wallet derivation primitives."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import struct

SECP_P = (1 << 256) - (1 << 32) - 977
SECP_N = 115792089237316195423570985008687907852837564279074904382605163141518161494337
SECP_GX = 55066263022277343669578718895168534326250603453777594175500187360389116729240
