# BIP-340 Schnorr signatures for Nostr events.
# Uses the ecdsa library bundled with Electron Cash for point arithmetic.
# This is NOT the same as BCH Schnorr (electroncash/schnorr.py).

import hashlib
import os

import ecdsa
from electroncash.bitcoin import ser_to_point

G = ecdsa.SECP256k1.generator
ORDER = G.order()
P = ecdsa.SECP256k1.curve.p()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    """BIP-340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || msg)."""
    tag_hash = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def get_xonly_pubkey(privkey: bytes) -> bytes:
    """Derive the 32-byte x-only public key from a 32-byte private key."""
    if len(privkey) != 32:
        raise ValueError(f"private key must be 32 bytes, got {len(privkey)}")
    secexp = int.from_bytes(privkey, "big")
    if not 0 < secexp < ORDER:
        raise ValueError("private key out of range")
    pubpoint = secexp * G
    return int(pubpoint.x()).to_bytes(32, "big")


def _has_even_y(point) -> bool:
    return point.y() % 2 == 0


def schnorr_sign(privkey: bytes, msg: bytes, aux_rand: bytes = None) -> bytes:
    """Create a 64-byte BIP-340 Schnorr signature.

    privkey: 32-byte secret key
    msg: 32-byte message hash (typically event id)
    aux_rand: 32-byte auxiliary randomness (random if None)
    """
    if len(privkey) != 32:
        raise ValueError(f"private key must be 32 bytes, got {len(privkey)}")
    if len(msg) != 32:
        raise ValueError(f"message must be 32 bytes, got {len(msg)}")

    if aux_rand is None:
        aux_rand = os.urandom(32)
    if len(aux_rand) != 32:
        raise ValueError(f"auxiliary randomness must be 32 bytes, got {len(aux_rand)}")

    secexp = int.from_bytes(privkey, "big")
    if not 0 < secexp < ORDER:
        raise ValueError("private key out of range")

    pubpoint = secexp * G
    # Negate secret key if public key has odd y
    if not _has_even_y(pubpoint):
        secexp = ORDER - secexp

    pubkey_x = int(pubpoint.x()).to_bytes(32, "big")

    # BIP-340 nonce derivation
    t = secexp ^ int.from_bytes(tagged_hash("BIP0340/aux", aux_rand), "big")
    t_bytes = t.to_bytes(32, "big")
    rand = tagged_hash("BIP0340/nonce", t_bytes + pubkey_x + msg)
    k = int.from_bytes(rand, "big") % ORDER
    if k == 0:
        raise ValueError("nonce is zero")

    R = k * G
    if not _has_even_y(R):
        k = ORDER - k

    R_x = int(R.x()).to_bytes(32, "big")
    e = (
        int.from_bytes(tagged_hash("BIP0340/challenge", R_x + pubkey_x + msg), "big")
        % ORDER
    )
    s = (k + e * secexp) % ORDER

    sig = R_x + s.to_bytes(32, "big")

    # Verify before returning (catch implementation bugs)
    if not schnorr_verify(pubkey_x, msg, sig):
        raise RuntimeError("signature verification failed (internal error)")

    return sig


def schnorr_verify(pubkey_x: bytes, msg: bytes, sig: bytes) -> bool:
    """Verify a BIP-340 Schnorr signature.

    pubkey_x: 32-byte x-only public key
    msg: 32-byte message
    sig: 64-byte signature
    """
    if len(pubkey_x) != 32:
        raise ValueError(f"public key must be 32 bytes, got {len(pubkey_x)}")
    if len(msg) != 32:
        raise ValueError(f"message must be 32 bytes, got {len(msg)}")
    if len(sig) != 64:
        raise ValueError(f"signature must be 64 bytes, got {len(sig)}")

    px = int.from_bytes(pubkey_x, "big")
    if px >= P:
        return False

    R_x_bytes = sig[:32]
    s = int.from_bytes(sig[32:], "big")
    if s >= ORDER:
        return False

    # Lift x to a point (even y)
    try:
        # Construct compressed pubkey with 02 prefix (even y)
        compressed = b"\x02" + pubkey_x
        pubpoint = ser_to_point(compressed)
    except Exception:
        return False

    e = (
        int.from_bytes(
            tagged_hash("BIP0340/challenge", R_x_bytes + pubkey_x + msg), "big"
        )
        % ORDER
    )

    # R = s*G - e*P
    R = s * G + (ORDER - e) * pubpoint

    if R == ecdsa.ellipticcurve.INFINITY:
        return False

    if not _has_even_y(R):
        return False

    return int(R.x()).to_bytes(32, "big") == R_x_bytes
