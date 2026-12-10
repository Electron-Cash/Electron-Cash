# Nostr event creation, signing, and NIP-17 gift wrap/unwrap.

import hashlib
import json
import os
import random
import time

from . import bip340
from . import nip44


class NostrEvent:
    """A Nostr event (NIP-01)."""

    def __init__(
        self,
        pubkey: str,
        kind: int,
        tags: list,
        content: str,
        created_at: int = None,
        event_id: str = None,
        sig: str = None,
    ):
        self.pubkey = pubkey  # hex, 32 bytes (x-only)
        self.kind = kind
        self.tags = tags
        self.content = content
        self.created_at = created_at or int(time.time())
        self.event_id = event_id
        self.sig = sig

    def compute_id(self) -> bytes:
        """Compute event id: SHA256 of canonical serialization."""
        serialized = json.dumps(
            [0, self.pubkey, self.created_at, self.kind, self.tags, self.content],
            separators=(",", ":"),
            ensure_ascii=False,
        )
        return hashlib.sha256(serialized.encode("utf-8")).digest()

    def sign(self, privkey: bytes):
        """Sign this event with a BIP-340 private key."""
        event_id = self.compute_id()
        self.event_id = event_id.hex()
        self.sig = bip340.schnorr_sign(privkey, event_id).hex()

    def to_dict(self) -> dict:
        return {
            "id": self.event_id,
            "pubkey": self.pubkey,
            "created_at": self.created_at,
            "kind": self.kind,
            "tags": self.tags,
            "content": self.content,
            "sig": self.sig,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "NostrEvent":
        return cls(
            pubkey=d["pubkey"],
            kind=d["kind"],
            tags=d.get("tags", []),
            content=d.get("content", ""),
            created_at=d.get("created_at"),
            event_id=d.get("id"),
            sig=d.get("sig"),
        )

    def verify(self) -> bool:
        """Verify event id and signature."""
        expected_id = self.compute_id()
        if expected_id.hex() != self.event_id:
            return False
        if not self.sig:
            return False
        pubkey_bytes = bytes.fromhex(self.pubkey)
        sig_bytes = bytes.fromhex(self.sig)
        return bip340.schnorr_verify(pubkey_bytes, expected_id, sig_bytes)


def gift_wrap(
    content: str, sender_privkey: bytes, recipient_pubkey: bytes
) -> NostrEvent:
    """Create a NIP-17 gift-wrapped message.

    content: JSON string to encrypt and wrap
    sender_privkey: 32-byte sender's Nostr private key
    recipient_pubkey: 32-byte recipient's x-only public key
    Returns: kind 1059 gift wrap event (ready to publish)
    """
    sender_pubkey = bip340.get_xonly_pubkey(sender_privkey)
    sender_pubkey_hex = sender_pubkey.hex()
    recipient_pubkey_hex = recipient_pubkey.hex()

    # Layer 1: Kind 14 rumor (unsigned direct message)
    rumor = NostrEvent(
        pubkey=sender_pubkey_hex,
        kind=14,
        tags=[["p", recipient_pubkey_hex]],
        content=content,
    )
    rumor_id = rumor.compute_id()
    rumor.event_id = rumor_id.hex()
    # Rumor is NOT signed (per NIP-17 spec)

    # Layer 2: Kind 13 seal — encrypt rumor with sender-recipient conversation key
    conversation_key = nip44.get_conversation_key(sender_privkey, recipient_pubkey)
    rumor_json = json.dumps(rumor.to_dict(), separators=(",", ":"), ensure_ascii=False)
    encrypted_rumor = nip44.encrypt(conversation_key, rumor_json)

    seal = NostrEvent(
        pubkey=sender_pubkey_hex,
        kind=13,
        tags=[],  # No tags on seal (unlinkable)
        content=encrypted_rumor,
    )
    seal.sign(sender_privkey)

    # Layer 3: Kind 1059 gift wrap — encrypt seal with ephemeral key
    ephemeral_privkey = os.urandom(32)
    # Ensure valid key
    while (
        int.from_bytes(ephemeral_privkey, "big") == 0
        or int.from_bytes(ephemeral_privkey, "big") >= bip340.ORDER
    ):
        ephemeral_privkey = os.urandom(32)

    ephemeral_pubkey = bip340.get_xonly_pubkey(ephemeral_privkey)
    ephemeral_conversation_key = nip44.get_conversation_key(
        ephemeral_privkey, recipient_pubkey
    )
    seal_json = json.dumps(seal.to_dict(), separators=(",", ":"), ensure_ascii=False)
    encrypted_seal = nip44.encrypt(ephemeral_conversation_key, seal_json)

    # Randomize created_at for privacy. NIP-17 suggests ±48h but some relays
    # enforce tighter windows, so use ±20 minutes to stay within typical limits.
    randomized_time = int(time.time()) + random.randint(-1200, 1200)

    wrap = NostrEvent(
        pubkey=ephemeral_pubkey.hex(),
        kind=1059,
        tags=[["p", recipient_pubkey_hex]],
        content=encrypted_seal,
        created_at=randomized_time,
    )
    wrap.sign(ephemeral_privkey)

    return wrap


def _has_p_tag(tags, pubkey_hex: str) -> bool:
    """Return True if tags contains a p tag for pubkey_hex."""
    if not isinstance(tags, list):
        return False
    return any(
        isinstance(tag, list)
        and len(tag) >= 2
        and tag[0] == "p"
        and tag[1] == pubkey_hex
        for tag in tags
    )


def _parse_event(payload: str, label: str) -> NostrEvent:
    """Parse a JSON event payload, raising ValueError if malformed."""
    try:
        event_dict = json.loads(payload)
        return NostrEvent.from_dict(event_dict)
    except (TypeError, KeyError, ValueError) as e:
        raise ValueError(f"malformed {label}: {e}") from e


def gift_unwrap(event_dict: dict, recipient_privkey: bytes) -> tuple:
    """Unwrap a NIP-17 gift-wrapped event.

    event_dict: kind 1059 event as dict
    recipient_privkey: 32-byte recipient's Nostr private key
    Returns: (sender_pubkey_hex, content_string)
    Raises ValueError unless the wrap is signed and addressed to the
    recipient, the seal is signed, and the rumor author matches the seal.
    """
    try:
        event = NostrEvent.from_dict(event_dict)
    except (TypeError, KeyError) as e:
        raise ValueError(f"malformed gift wrap: {e}") from e

    if event.kind != 1059:
        raise ValueError(f"expected kind 1059, got {event.kind}")
    nip44.validate_payload_length(event.content)
    if not event.verify():
        raise ValueError("invalid gift wrap signature")
    recipient_pubkey_hex = bip340.get_xonly_pubkey(recipient_privkey).hex()
    if not _has_p_tag(event.tags, recipient_pubkey_hex):
        raise ValueError("gift wrap is not addressed to this recipient")

    # Layer 1: Decrypt gift wrap → seal
    ephemeral_pubkey = bytes.fromhex(event.pubkey)
    conversation_key = nip44.get_conversation_key(recipient_privkey, ephemeral_pubkey)
    seal = _parse_event(nip44.decrypt(conversation_key, event.content), "seal")

    if seal.kind != 13:
        raise ValueError(f"expected kind 13 seal, got {seal.kind}")
    nip44.validate_payload_length(seal.content)
    if not seal.verify():
        raise ValueError("invalid seal signature")

    # Layer 2: Decrypt seal → rumor
    sender_pubkey = bytes.fromhex(seal.pubkey)
    sender_conversation_key = nip44.get_conversation_key(
        recipient_privkey, sender_pubkey
    )
    rumor = _parse_event(nip44.decrypt(sender_conversation_key, seal.content), "rumor")

    if rumor.kind != 14:
        raise ValueError(f"expected kind 14 rumor, got {rumor.kind}")
    if rumor.pubkey.lower() != seal.pubkey.lower():
        raise ValueError("rumor author does not match seal author")

    return seal.pubkey, rumor.content
