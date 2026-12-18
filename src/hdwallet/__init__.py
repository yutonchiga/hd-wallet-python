"""Deterministic BIP32 and BIP44 wallet derivation primitives."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import struct

SECP_P = (1 << 256) - (1 << 32) - 977
SECP_N = 115792089237316195423570985008687907852837564279074904382605163141518161494337
SECP_GX = 55066263022277343669578718895168534326250603453777594175500187360389116729240
SECP_GY = 32670510020758816978083085130507043184471273380659243275938904335757337482424
HARDENED_OFFSET = 1 << 31
XPRV_VERSION = bytes((4, 136, 173, 228))
XPUB_VERSION = bytes((4, 136, 178, 30))
BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

_RL = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)
_RR = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)
_SL = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)
_SR = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)
_KL = (0, 1518500249, 1859775393, 2400959708, 2840853838)
_KR = (1352829926, 1548603684, 1836072691, 2053994217, 0)
_MASK32 = (1 << 32) - 1


def _rol32(val: int, bits: int) -> int:
    return ((val << bits) | (val >> (32 - bits))) & _MASK32


def _rmd_f(rnd: int, x: int, y: int, z: int) -> int:
    if rnd < 16:
        return x ^ y ^ z
    if rnd < 32:
        return (x & y) | ((~x & _MASK32) & z)
    if rnd < 48:
        return (x | (~y & _MASK32)) ^ z
    if rnd < 64:
        return (x & z) | (y & (~z & _MASK32))
    return x ^ (y | (~z & _MASK32))


def ripemd160(data: bytes) -> bytes:
    bit_len = len(data) * 8
    padded = bytearray(data) + b"\x80"
    while (len(padded) % 64) != 56:
        padded.append(0)
    padded += struct.pack("<Q", bit_len)
    h0, h1, h2, h3, h4 = 1732584193, 4023233417, 2562383102, 271733878, 3285377520
    for offset in range(0, len(padded), 64):
        words = struct.unpack("<16I", padded[offset:offset + 64])
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            tl = (_rol32((al + _rmd_f(j, bl, cl, dl) + words[_RL[j]] + _KL[j // 16]) & _MASK32, _SL[j]) + el) & _MASK32
            al, bl, cl, dl, el = el, tl, bl, _rol32(cl, 10), dl
            tr = (_rol32((ar + _rmd_f(79 - j, br, cr, dr) + words[_RR[j]] + _KR[j // 16]) & _MASK32, _SR[j]) + er) & _MASK32
            ar, br, cr, dr, er = er, tr, br, _rol32(cr, 10), dr
        t = (h1 + cl + dr) & _MASK32
        h1 = (h2 + dl + er) & _MASK32
        h2 = (h3 + el + ar) & _MASK32
        h3 = (h4 + al + br) & _MASK32
        h4 = (h0 + bl + cr) & _MASK32
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


def hash160(data: bytes) -> bytes:
    return ripemd160(hashlib.sha256(data).digest())


def _double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def base58check_encode(payload: bytes) -> str:
    raw = payload + _double_sha256(payload)[:4]
    leading_zeros = len(raw) - len(raw.lstrip(b"\x00"))
    num = int.from_bytes(raw, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(BASE58_ALPHABET[rem])
    return ("1" * leading_zeros) + "".join(reversed(chars))


def base58check_decode(encoded: str) -> bytes:
    if not encoded:
        raise ValueError("Empty Base58Check string")
    leading_ones = len(encoded) - len(encoded.lstrip("1"))
    num = 0
    for ch in encoded:
        idx = BASE58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError(f"Invalid Base58 character: {ch}")
        num = num * 58 + idx
    body = num.to_bytes((num.bit_length() + 7) // 8, "big") if num > 0 else b""
    raw = (b"\x00" * leading_ones) + body
    if len(raw) < 5:
        raise ValueError("Truncated Base58Check payload")
    payload, checksum = raw[:-4], raw[-4:]
    if _double_sha256(payload)[:4] != checksum:
        raise ValueError("Base58Check checksum mismatch")
    return payload


def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and (y1 + y2) % SECP_P == 0:
        return None
    if x1 == x2 and y1 == y2:
        slope = (3 * x1 * x1 * pow(2 * y1, -1, SECP_P)) % SECP_P
    else:
        slope = ((y2 - y1) * pow(x2 - x1, -1, SECP_P)) % SECP_P
    x3 = (slope * slope - x1 - x2) % SECP_P
    y3 = (slope * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def _scalar_mul(scalar: int, point: tuple[int, int] = (SECP_GX, SECP_GY)) -> tuple[int, int]:
    k = scalar % SECP_N
    if k == 0:
        raise ValueError("Zero scalar is out of curve range")
    acc: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k > 0:
        if k & 1:
            acc = _point_add(acc, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    if acc is None:
        raise ValueError("Resulting curve point at infinity")
    return acc


def compress_point(point: tuple[int, int]) -> bytes:
    x, y = point
    prefix = 3 if (y & 1) else 2
    return bytes((prefix,)) + x.to_bytes(32, "big")


def decompress_pubkey(pub_bytes: bytes) -> tuple[int, int]:
    if len(pub_bytes) != 33 or pub_bytes[0] not in (2, 3):
        raise ValueError("Invalid compressed secp256k1 public key")
    x = int.from_bytes(pub_bytes[1:], "big")
    if x >= SECP_P:
        raise ValueError("Public key x coordinate exceeds field prime")
    y_sq = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(y_sq, (SECP_P + 1) // 4, SECP_P)
    if (y * y) % SECP_P != y_sq:
        raise ValueError("Point does not lie on secp256k1")
    if (y & 1) != (pub_bytes[0] & 1):
        y = SECP_P - y
    return (x, y)


def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    clean_words = " ".join(mnemonic.strip().split())
    if not clean_words:
        raise ValueError("Mnemonic phrase cannot be empty")
    salt = ("mnemonic" + passphrase).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", clean_words.encode("utf-8"), salt, 2048, dklen=64)


def parse_derivation_path(path: str) -> list[int]:
    cleaned = path.strip()
    if not cleaned:
        return []
    parts = cleaned.split("/")
    if parts[0] == "m":
        parts = parts[1:]
    indices: list[int] = []
    for part in parts:
        if not part:
            continue
        hardened = part.endswith("'") or part.endswith("h") or part.endswith("H")
        digits = part[:-1] if hardened else part
        idx = int(digits)
        if idx < 0 or idx >= HARDENED_OFFSET:
            raise ValueError(f"Derivation index out of range: {part}")
        indices.append(idx + HARDENED_OFFSET if hardened else idx)
    return indices


@dataclass(frozen=True)
class ExtendedKey:
    depth: int
    parent_fingerprint: bytes
    child_index: int
    chain_code: bytes
    key_material: bytes
    is_prv: bool

    @classmethod
    def from_seed(cls, seed: bytes) -> ExtendedKey:
        if len(seed) < 16 or len(seed) > 64:
            raise ValueError("BIP32 seed length must be between 16 and 64 bytes")
        digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
        il, ir = digest[:32], digest[32:]
        scalar = int.from_bytes(il, "big")
        if scalar == 0 or scalar >= SECP_N:
            raise ValueError("Derived master scalar outside curve order")
        return cls(0, b"\x00\x00\x00\x00", 0, ir, il, True)

    @classmethod
    def from_mnemonic(cls, mnemonic: str, passphrase: str = "") -> ExtendedKey:
        return cls.from_seed(mnemonic_to_seed(mnemonic, passphrase))

    @classmethod
    def from_extended(cls, encoded: str) -> ExtendedKey:
        raw = base58check_decode(encoded.strip())
        if len(raw) != 78:
            raise ValueError("Extended key payload must be 78 bytes")
        version = raw[:4]
        depth = raw[4]
        parent_fp = raw[5:9]
        child_idx = int.from_bytes(raw[9:13], "big")
        chain_code = raw[13:45]
        body = raw[45:]
        if version == XPRV_VERSION:
            if body[0] != 0:
                raise ValueError("Invalid private extended key prefix byte")
            scalar = int.from_bytes(body[1:], "big")
            if scalar == 0 or scalar >= SECP_N:
                raise ValueError("Invalid scalar in extended key")
            return cls(depth, parent_fp, child_idx, chain_code, body[1:], True)
        if version == XPUB_VERSION:
            decompress_pubkey(body)
            return cls(depth, parent_fp, child_idx, chain_code, body, False)
        raise ValueError("Unsupported extended key version")

    def public_bytes(self) -> bytes:
        if not self.is_prv:
            return self.key_material
        scalar = int.from_bytes(self.key_material, "big")
        return compress_point(_scalar_mul(scalar))

    def fingerprint(self) -> bytes:
        return hash160(self.public_bytes())[:4]

    def neutered(self) -> ExtendedKey:
        if not self.is_prv:
            return self
        return ExtendedKey(
            depth=self.depth,
            parent_fingerprint=self.parent_fingerprint,
            child_index=self.child_index,
            chain_code=self.chain_code,
            key_material=self.public_bytes(),
            is_prv=False,
        )

    def derive_child(self, index: int) -> ExtendedKey:
        if index < 0 or index >= (1 << 32):
            raise ValueError("Child index must fit in 32-bit unsigned integer")
        hardened = index >= HARDENED_OFFSET
        if hardened and not self.is_prv:
            raise ValueError("Cannot derive hardened child from watch-only public key")
        idx_bytes = index.to_bytes(4, "big")
        data = (b"\x00" + self.key_material + idx_bytes) if hardened else (self.public_bytes() + idx_bytes)
        digest = hmac.new(self.chain_code, data, hashlib.sha512).digest()
        il, ir = digest[:32], digest[32:]
        tweak = int.from_bytes(il, "big")
        if tweak >= SECP_N:
            raise ValueError("Child tweak exceeds curve order")
        fp = self.fingerprint()
        if self.is_prv:
            parent_scalar = int.from_bytes(self.key_material, "big")
            child_scalar = (tweak + parent_scalar) % SECP_N
            if child_scalar == 0:
                raise ValueError("Derived zero child scalar")
            return ExtendedKey(self.depth + 1, fp, index, ir, child_scalar.to_bytes(32, "big"), True)
        parent_pt = decompress_pubkey(self.key_material)
        child_pt = _point_add(_scalar_mul(tweak), parent_pt)
        if child_pt is None:
            raise ValueError("Derived point at infinity")
        return ExtendedKey(self.depth + 1, fp, index, ir, compress_point(child_pt), False)

    def derive_path(self, path: str) -> ExtendedKey:
        node = self
        for idx in parse_derivation_path(path):
            node = node.derive_child(idx)
        return node

    def to_xprv(self) -> str:
        if not self.is_prv:
            raise ValueError("Watch-only node cannot export xprv")
        payload = (
            XPRV_VERSION
            + bytes((self.depth,))
            + self.parent_fingerprint
            + self.child_index.to_bytes(4, "big")
            + self.chain_code
            + b"\x00"
            + self.key_material
        )
        return base58check_encode(payload)

    def to_xpub(self) -> str:
        pub = self.public_bytes()
        payload = (
            XPUB_VERSION
            + bytes((self.depth,))
            + self.parent_fingerprint
            + self.child_index.to_bytes(4, "big")
            + self.chain_code
            + pub
        )
        return base58check_encode(payload)

    def to_p2pkh_address(self, net_prefix: int = 0) -> str:
        return base58check_encode(bytes((net_prefix,)) + hash160(self.public_bytes()))


@dataclass(frozen=True)
class DerivedSlot:
    chain: int
    index: int
    path: str
    public_hex: str
    address: str


@dataclass
class HDWallet:
    master: ExtendedKey
    coin_type: int = 0

    @classmethod
    def from_mnemonic(cls, mnemonic: str, passphrase: str = "", coin_type: int = 0) -> HDWallet:
        return cls(ExtendedKey.from_mnemonic(mnemonic, passphrase), coin_type=coin_type)

    @classmethod
    def from_xprv(cls, encoded_xprv: str, coin_type: int = 0) -> HDWallet:
        node = ExtendedKey.from_extended(encoded_xprv)
        if not node.is_prv:
            raise ValueError("HDWallet.from_xprv requires a private extended key")
        return cls(node, coin_type=coin_type)

    def account_node(self, account: int = 0) -> ExtendedKey:
        if account < 0:
            raise ValueError("Account index must be non-negative")
        return self.master.derive_path(f"m/44'/{self.coin_type}'/{account}'")

    def account_xpub(self, account: int = 0) -> str:
        return self.account_node(account).neutered().to_xpub()

    def derive_chain(self, account: int = 0, change: int = 0, count: int = 5, start: int = 0) -> list[DerivedSlot]:
        if change not in (0, 1):
            raise ValueError("BIP44 change chain must be 0 (receive) or 1 (change)")
        chain_node = self.account_node(account).derive_child(change)
        slots: list[DerivedSlot] = []
        for idx in range(start, start + count):
            leaf = chain_node.derive_child(idx)
            slots.append(
                DerivedSlot(
                    chain=change,
                    index=idx,
                    path=f"m/44'/{self.coin_type}'/{account}'/{change}/{idx}",
                    public_hex=leaf.public_bytes().hex(),
                    address=leaf.to_p2pkh_address(),
                )
            )
        return slots

    def derive_receive(self, account: int = 0, count: int = 5, start: int = 0) -> list[DerivedSlot]:
        return self.derive_chain(account=account, change=0, count=count, start=start)

    def derive_change(self, account: int = 0, count: int = 5, start: int = 0) -> list[DerivedSlot]:
        return self.derive_chain(account=account, change=1, count=count, start=start)

    @staticmethod
    def watch_only_chain(encoded_xpub: str, change: int = 0, count: int = 5, start: int = 0) -> list[DerivedSlot]:
        if change not in (0, 1):
            raise ValueError("BIP44 change chain must be 0 (receive) or 1 (change)")
        acct_pub = ExtendedKey.from_extended(encoded_xpub).neutered()
        chain_node = acct_pub.derive_child(change)
        slots: list[DerivedSlot] = []
        for idx in range(start, start + count):
            leaf = chain_node.derive_child(idx)
            slots.append(
                DerivedSlot(
                    chain=change,
                    index=idx,
                    path=f"{change}/{idx}",
                    public_hex=leaf.public_bytes().hex(),
                    address=leaf.to_p2pkh_address(),
                )
            )
        return slots
