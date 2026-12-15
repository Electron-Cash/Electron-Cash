# Tests for Nostr event creation and NIP-17 gift wrap.

import json
import unittest
import os


from electroncash_plugins.wizardconnect import nip44
from electroncash_plugins.wizardconnect.bip340 import get_xonly_pubkey
from electroncash_plugins.wizardconnect.nostr import NostrEvent, gift_wrap, gift_unwrap


def _build_wrap(
    recipient_pubkey,
    seal_privkey,
    rumor_pubkey_hex,
    content,
    p_tag_hex=None,
):
    """Build a gift wrap whose rumor author may differ from the seal signer."""
    rumor = NostrEvent(
        pubkey=rumor_pubkey_hex,
        kind=14,
        tags=[["p", recipient_pubkey.hex()]],
        content=content,
    )
    rumor.event_id = rumor.compute_id().hex()
    seal_key = nip44.get_conversation_key(seal_privkey, recipient_pubkey)
    seal = NostrEvent(
        pubkey=get_xonly_pubkey(seal_privkey).hex(),
        kind=13,
        tags=[],
        content=nip44.encrypt(seal_key, json.dumps(rumor.to_dict())),
    )
    seal.sign(seal_privkey)

    ephemeral_privkey = bytes.fromhex("05" * 32)
    wrap_key = nip44.get_conversation_key(ephemeral_privkey, recipient_pubkey)
    wrap = NostrEvent(
        pubkey=get_xonly_pubkey(ephemeral_privkey).hex(),
        kind=1059,
        tags=[["p", p_tag_hex or recipient_pubkey.hex()]],
        content=nip44.encrypt(wrap_key, json.dumps(seal.to_dict())),
    )
    wrap.sign(ephemeral_privkey)
    return wrap


class TestNostrEvent(unittest.TestCase):
    def test_compute_id(self):
        """Event ID should be deterministic."""
        privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000002"
        )
        pubkey_hex = get_xonly_pubkey(privkey).hex()

        event = NostrEvent(
            pubkey=pubkey_hex,
            kind=1,
            tags=[],
            content="hello",
            created_at=1234567890,
        )
        id1 = event.compute_id()
        id2 = event.compute_id()
        self.assertEqual(id1, id2)
        self.assertEqual(len(id1), 32)

    def test_sign_verify(self):
        privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000002"
        )
        pubkey_hex = get_xonly_pubkey(privkey).hex()

        event = NostrEvent(
            pubkey=pubkey_hex,
            kind=1,
            tags=[],
            content="test message",
            created_at=1234567890,
        )
        event.sign(privkey)

        self.assertIsNotNone(event.event_id)
        self.assertIsNotNone(event.sig)
        self.assertEqual(len(event.event_id), 64)  # hex string
        self.assertEqual(len(event.sig), 128)  # hex string
        self.assertTrue(event.verify())

    def test_to_from_dict(self):
        privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000002"
        )
        pubkey_hex = get_xonly_pubkey(privkey).hex()

        event = NostrEvent(
            pubkey=pubkey_hex,
            kind=1,
            tags=[["p", "abc"]],
            content="test",
            created_at=1234567890,
        )
        event.sign(privkey)

        d = event.to_dict()
        restored = NostrEvent.from_dict(d)
        self.assertEqual(restored.pubkey, event.pubkey)
        self.assertEqual(restored.kind, event.kind)
        self.assertEqual(restored.tags, event.tags)
        self.assertEqual(restored.content, event.content)
        self.assertEqual(restored.event_id, event.event_id)
        self.assertEqual(restored.sig, event.sig)
        self.assertTrue(restored.verify())


class TestGiftWrap(unittest.TestCase):
    def test_wrap_unwrap_roundtrip(self):
        """Gift wrap and unwrap should round-trip the content."""
        sender_privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000002"
        )
        recipient_privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000003"
        )
        recipient_pubkey = get_xonly_pubkey(recipient_privkey)

        content = json.dumps({"action": "wallet_ready", "time": 1234567890})
        wrapped = gift_wrap(content, sender_privkey, recipient_pubkey)

        # Verify the wrapped event
        self.assertEqual(wrapped.kind, 1059)
        self.assertIsNotNone(wrapped.event_id)
        self.assertIsNotNone(wrapped.sig)

        # Unwrap
        sender_pubkey_hex, decrypted_content = gift_unwrap(
            wrapped.to_dict(), recipient_privkey
        )
        self.assertEqual(sender_pubkey_hex, get_xonly_pubkey(sender_privkey).hex())
        self.assertEqual(json.loads(decrypted_content), json.loads(content))

    def test_wrong_recipient_fails(self):
        """Unwrapping with wrong key should fail."""
        sender_privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000002"
        )
        recipient_privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000003"
        )
        wrong_privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000004"
        )
        recipient_pubkey = get_xonly_pubkey(recipient_privkey)

        content = '{"test": true}'
        wrapped = gift_wrap(content, sender_privkey, recipient_pubkey)

        with self.assertRaises(Exception):
            gift_unwrap(wrapped.to_dict(), wrong_privkey)

    def test_wrapped_has_p_tag(self):
        """Gift wrap should tag the recipient for relay routing."""
        sender_privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000002"
        )
        recipient_privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000003"
        )
        recipient_pubkey = get_xonly_pubkey(recipient_privkey)

        wrapped = gift_wrap('{"test": true}', sender_privkey, recipient_pubkey)
        p_tags = [t for t in wrapped.tags if t[0] == "p"]
        self.assertEqual(len(p_tags), 1)
        self.assertEqual(p_tags[0][1], recipient_pubkey.hex())

    def test_ephemeral_key_is_different(self):
        """Each gift wrap should use a different ephemeral key."""
        sender_privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000002"
        )
        recipient_privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000003"
        )
        recipient_pubkey = get_xonly_pubkey(recipient_privkey)

        w1 = gift_wrap('{"a": 1}', sender_privkey, recipient_pubkey)
        w2 = gift_wrap('{"a": 1}', sender_privkey, recipient_pubkey)
        self.assertNotEqual(w1.pubkey, w2.pubkey)  # different ephemeral keys


class TestGiftUnwrapValidation(unittest.TestCase):
    """A wrap must be signed, addressed to us, and carry a matching seal/rumor."""

    def setUp(self):
        self.sender_privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000002"
        )
        self.recipient_privkey = bytes.fromhex(
            "0000000000000000000000000000000000000000000000000000000000000003"
        )
        self.recipient_pubkey = get_xonly_pubkey(self.recipient_privkey)
        self.content = json.dumps({"action": "dapp_ready", "time": 1234567890})

    def test_wrap_content_above_supported_length_is_rejected(self):
        wrap = NostrEvent(
            pubkey=get_xonly_pubkey(self.sender_privkey).hex(),
            kind=1059,
            tags=[["p", self.recipient_pubkey.hex()]],
            content="A" * 87_476,
        )
        with self.assertRaisesRegex(ValueError, "encoded payload length"):
            gift_unwrap(wrap.to_dict(), self.recipient_privkey)

    def test_unsigned_wrap_rejected(self):
        wrapped = gift_wrap(self.content, self.sender_privkey, self.recipient_pubkey)
        event_dict = wrapped.to_dict()
        event_dict["sig"] = None

        with self.assertRaises(ValueError):
            gift_unwrap(event_dict, self.recipient_privkey)

    def test_tampered_wrap_rejected(self):
        wrapped = gift_wrap(self.content, self.sender_privkey, self.recipient_pubkey)
        event_dict = wrapped.to_dict()
        event_dict["created_at"] += 1  # id no longer matches the signed fields

        with self.assertRaises(ValueError):
            gift_unwrap(event_dict, self.recipient_privkey)

    def test_wrap_signed_by_wrong_key_rejected(self):
        wrapped = gift_wrap(self.content, self.sender_privkey, self.recipient_pubkey)
        bad_wrap = NostrEvent(
            pubkey=wrapped.pubkey,
            kind=1059,
            tags=wrapped.tags,
            content=wrapped.content,
            created_at=wrapped.created_at,
        )
        bad_wrap.sign(self.recipient_privkey)  # not the ephemeral key

        with self.assertRaises(ValueError):
            gift_unwrap(bad_wrap.to_dict(), self.recipient_privkey)

    def test_wrap_addressed_to_another_pubkey_rejected(self):
        other_pubkey = get_xonly_pubkey(bytes.fromhex("04" * 32))
        wrapped = _build_wrap(
            self.recipient_pubkey,
            self.sender_privkey,
            get_xonly_pubkey(self.sender_privkey).hex(),
            self.content,
            p_tag_hex=other_pubkey.hex(),
        )

        with self.assertRaises(ValueError):
            gift_unwrap(wrapped.to_dict(), self.recipient_privkey)

    def test_rumor_author_must_match_seal(self):
        seal_pubkey_hex = get_xonly_pubkey(self.sender_privkey).hex()
        other_pubkey_hex = get_xonly_pubkey(bytes.fromhex("04" * 32)).hex()

        # Control: matching authors unwrap.
        good = _build_wrap(
            self.recipient_pubkey,
            self.sender_privkey,
            seal_pubkey_hex,
            self.content,
        )
        sender_pubkey_hex, content = gift_unwrap(good.to_dict(), self.recipient_privkey)
        self.assertEqual(sender_pubkey_hex, seal_pubkey_hex)
        self.assertEqual(json.loads(content), json.loads(self.content))

        # A signed seal whose rumor claims another author is rejected.
        bad = _build_wrap(
            self.recipient_pubkey,
            self.sender_privkey,
            other_pubkey_hex,
            self.content,
        )
        with self.assertRaises(ValueError):
            gift_unwrap(bad.to_dict(), self.recipient_privkey)


if __name__ == "__main__":
    unittest.main()
