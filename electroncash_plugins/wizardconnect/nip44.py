# NIP-44 v2 encryption for Nostr.
# Pure Python implementation using only stdlib + ecdsa (bundled with EC).

import base64
import hashlib
import hmac
import math
import os
import struct

import ecdsa
from electroncash.bitcoin import ser_to_point

ORDER = ecdsa.SECP256k1.generator.order()

_MAX_PLAINTEXT_SIZE = 65_535
# Version, nonce, 16-bit length, padded plaintext, and MAC.
_MIN_PAYLOAD_SIZE = 1 + 32 + 2 + 32 + 32
_MAX_PAYLOAD_SIZE = 1 + 32 + 2 + 65_536 + 32
_MIN_ENCODED_SIZE = 4 * ((_MIN_PAYLOAD_SIZE + 2) // 3)
_MAX_ENCODED_SIZE = 4 * ((_MAX_PAYLOAD_SIZE + 2) // 3)

# ---------------------------------------------------------------------------
# HKDF (RFC 5869) using HMAC-SHA256
# ---------------------------------------------------------------------------


def _hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    """HKDF-Extract: PRK = HMAC-Hash(salt, IKM)."""
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """HKDF-Expand: OKM = T(1) || T(2) || ... truncated to length."""
    hash_len = 32  # SHA-256
    n = math.ceil(length / hash_len)
    okm = b""
    t = b""
    for i in range(1, n + 1):
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
    return okm[:length]


# ---------------------------------------------------------------------------
# ChaCha20 (RFC 8439) — pure Python
# ---------------------------------------------------------------------------


def _rotl32(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _quarter_round(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 16)

    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 12)

    state[a] = (state[a] + state[b]) & 0xFFFFFFFF
    state[d] ^= state[a]
    state[d] = _rotl32(state[d], 8)

    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] ^= state[c]
    state[b] = _rotl32(state[b], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """Generate a single 64-byte ChaCha20 keystream block."""
    if len(key) != 32:
        raise ValueError(f"ChaCha20 key must be 32 bytes, got {len(key)}")
    if len(nonce) != 12:
        raise ValueError(f"ChaCha20 nonce must be 12 bytes, got {len(nonce)}")

    # Initial state: constants + key + counter + nonce
    state = [
        0x61707865,
        0x3320646E,
        0x79622D32,
        0x6B206574,  # "expand 32-byte k"
    ]
    state += list(struct.unpack("<8I", key))
    state.append(counter & 0xFFFFFFFF)
    state += list(struct.unpack("<3I", nonce))

    working = list(state)

    # 20 rounds (10 double rounds)
    for _ in range(10):
        # Column rounds
        _quarter_round(working, 0, 4, 8, 12)
        _quarter_round(working, 1, 5, 9, 13)
        _quarter_round(working, 2, 6, 10, 14)
        _quarter_round(working, 3, 7, 11, 15)
        # Diagonal rounds
        _quarter_round(working, 0, 5, 10, 15)
        _quarter_round(working, 1, 6, 11, 12)
        _quarter_round(working, 2, 7, 8, 13)
        _quarter_round(working, 3, 4, 9, 14)

    # Add original state
    out = []
    for i in range(16):
        out.append((working[i] + state[i]) & 0xFFFFFFFF)

    return struct.pack("<16I", *out)


def _chacha20_encrypt(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    """Encrypt/decrypt using ChaCha20 (counter starts at 0)."""
    result = bytearray()
    num_blocks = math.ceil(len(plaintext) / 64) if plaintext else 0
    for i in range(num_blocks):
        block = _chacha20_block(key, i, nonce)
        chunk = plaintext[i * 64 : (i + 1) * 64]
        result.extend(a ^ b for a, b in zip(chunk, block))
    return bytes(result)


# ---------------------------------------------------------------------------
# NIP-44 padding
# ---------------------------------------------------------------------------


def _calc_padded_len(unpadded_len: int) -> int:
    """Calculate padded length per NIP-44 spec."""
    if unpadded_len < 1:
        raise ValueError("plaintext must be at least 1 byte")
    if unpadded_len > _MAX_PLAINTEXT_SIZE:
        raise ValueError("plaintext must be at most 65535 bytes")
    if unpadded_len <= 32:
        return 32
    next_power = 1 << (math.floor(math.log2(unpadded_len - 1)) + 1)
    chunk = 32 if next_power <= 256 else next_power // 8
    return chunk * (math.floor((unpadded_len - 1) / chunk) + 1)


def _pad(plaintext: bytes) -> bytes:
    """Pad plaintext per NIP-44: [u16be length][plaintext][zero padding]."""
    padded_len = _calc_padded_len(len(plaintext))
    prefix = struct.pack(">H", len(plaintext))
    padding = b"\x00" * (padded_len - len(plaintext))
    return prefix + plaintext + padding


def _unpad(padded: bytes) -> bytes:
    """Unpad per NIP-44."""
    if len(padded) < 2:
        raise ValueError("padded data too short")
    length = struct.unpack(">H", padded[:2])[0]
    if length < 1:
        raise ValueError(f"invalid plaintext length: {length}")
    if 2 + length > len(padded):
        raise ValueError("padded data shorter than declared length")
    # Verify remaining bytes are zero
    expected_padded_len = _calc_padded_len(length)
    if len(padded) != 2 + expected_padded_len:
        raise ValueError("invalid padding length")
    if padded[2 + length :] != b"\x00" * (expected_padded_len - length):
        raise ValueError("non-zero padding bytes")
    return padded[2 : 2 + length]


# ---------------------------------------------------------------------------
# NIP-44 conversation key (ECDH + HKDF)
# ---------------------------------------------------------------------------


def get_conversation_key(our_privkey: bytes, their_pubkey_x: bytes) -> bytes:
    """Derive NIP-44 conversation key from our private key and their x-only pubkey.

    our_privkey: 32-byte secret key
    their_pubkey_x: 32-byte x-only public key
    Returns: 32-byte conversation key
    """
    if len(our_privkey) != 32:
        raise ValueError(f"private key must be 32 bytes, got {len(our_privkey)}")
    if len(their_pubkey_x) != 32:
        raise ValueError(
            f"x-only public key must be 32 bytes, got {len(their_pubkey_x)}"
        )

    # Lift x-only pubkey to compressed point (assume even y)
    compressed = b"\x02" + their_pubkey_x
    their_point = ser_to_point(compressed)

    secexp = int.from_bytes(our_privkey, "big")
    if not 0 < secexp < ORDER:
        raise ValueError("private key out of range")

    # ECDH: shared point
    shared_point = secexp * their_point
    shared_x = int(shared_point.x()).to_bytes(32, "big")

    # HKDF-Extract with salt "nip44-v2"
    return _hkdf_extract(b"nip44-v2", shared_x)


# ---------------------------------------------------------------------------
# NIP-44 encrypt / decrypt
# ---------------------------------------------------------------------------


def encrypt(conversation_key: bytes, plaintext: str, nonce: bytes = None) -> str:
    """Encrypt a message using NIP-44 v2.

    conversation_key: 32-byte key from get_conversation_key()
    plaintext: UTF-8 string to encrypt
    nonce: 32-byte nonce (random if None)
    Returns: base64-encoded payload
    """
    if len(conversation_key) != 32:
        raise ValueError(
            f"conversation key must be 32 bytes, got {len(conversation_key)}"
        )
    plaintext_bytes = plaintext.encode("utf-8")
    if not 1 <= len(plaintext_bytes) <= _MAX_PLAINTEXT_SIZE:
        raise ValueError("plaintext length out of range")

    if nonce is None:
        nonce = os.urandom(32)
    if len(nonce) != 32:
        raise ValueError(f"nonce must be 32 bytes, got {len(nonce)}")

    # Derive message keys via HKDF-Expand
    keys = _hkdf_expand(conversation_key, nonce, 76)
    chacha_key = keys[0:32]
    chacha_nonce = keys[32:44]
    hmac_key = keys[44:76]

    # Pad and encrypt
    padded = _pad(plaintext_bytes)
    ciphertext = _chacha20_encrypt(chacha_key, chacha_nonce, padded)

    # HMAC over nonce || ciphertext
    mac = hmac.new(hmac_key, nonce + ciphertext, hashlib.sha256).digest()

    # Assemble: version(0x02) || nonce || ciphertext || mac
    payload = b"\x02" + nonce + ciphertext + mac
    return base64.b64encode(payload).decode("ascii")


def validate_payload_length(payload_b64: str):
    """Check the Base64 envelope size without decoding or verifying it."""
    if not isinstance(payload_b64, str):
        raise ValueError("NIP-44 payload must be a Base64 string")
    if not _MIN_ENCODED_SIZE <= len(payload_b64) <= _MAX_ENCODED_SIZE:
        raise ValueError("NIP-44 encoded payload length out of range")


def decrypt(conversation_key: bytes, payload_b64: str) -> str:
    """Decrypt a NIP-44 v2 message.

    conversation_key: 32-byte key from get_conversation_key()
    payload_b64: base64-encoded payload
    Returns: decrypted UTF-8 string
    """
    if len(conversation_key) != 32:
        raise ValueError(
            f"conversation key must be 32 bytes, got {len(conversation_key)}"
        )
    validate_payload_length(payload_b64)
    payload = base64.b64decode(payload_b64, validate=True)
    if not _MIN_PAYLOAD_SIZE <= len(payload) <= _MAX_PAYLOAD_SIZE:
        raise ValueError("NIP-44 decoded payload length out of range")

    version = payload[0]
    if version != 2:
        raise ValueError(f"unsupported NIP-44 version: {version}")

    nonce = payload[1:33]
    mac = payload[-32:]
    ciphertext = payload[33:-32]

    # Derive message keys
    keys = _hkdf_expand(conversation_key, nonce, 76)
    chacha_key = keys[0:32]
    chacha_nonce = keys[32:44]
    hmac_key = keys[44:76]

    # Verify MAC
    expected_mac = hmac.new(hmac_key, nonce + ciphertext, hashlib.sha256).digest()
    if not hmac.compare_digest(mac, expected_mac):
        raise ValueError("MAC verification failed")

    # Decrypt and unpad
    padded = _chacha20_encrypt(chacha_key, chacha_nonce, ciphertext)
    plaintext_bytes = _unpad(padded)
    return plaintext_bytes.decode("utf-8")
