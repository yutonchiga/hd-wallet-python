"""Deterministic BIP32 and BIP44 wallet derivation primitives."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import struct

SECP_P = (1 << 256) - (1 << 32) - 977
SECP_N = 115792089237316195423570985008687907852837564279074904382605163141518161494337
