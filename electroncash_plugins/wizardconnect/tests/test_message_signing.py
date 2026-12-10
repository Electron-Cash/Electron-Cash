# Tests for the sign_message extension: validation, signing and replies.

import base64
import contextlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from electroncash_plugins.wizardconnect import message_signing, protocol, session_storage
from electroncash_plugins.wizardconnect.bech32 import bech32_padded_encode
from electroncash_plugins.wizardconnect.protocol import WizardConnectSession, build_wallet_ready

from electroncash import bitcoin
from electroncash.address import Address
from electroncash.keystore import Hardware_KeyStore, from_seed, from_xpub
from electroncash.storage import WalletStorage

SEED = "disagree rug easy reason fly vow novel hurry kid decline wall flavor"


class _Wallet:
    def __init__(self, keystore):
        self.keystore = keystore

    def get_keystores(self):
        return [self.keystore]


class _RecordingRelay:
    def __init__(self):
        self.sent = []
        self.stopped = False

    def send_message(self, msg):
        self.sent.append(msg)

    def stop(self):
        self.stopped = True


def _make_uri():
    p = bech32_padded_encode(bytes(range(32)))
    s = bech32_padded_encode(bytes(range(8)))
    return f"wiz://?p={p}&s={s}"


def _make_session(wallet, on_sign_message_request, **kwargs):
    session = WizardConnectSession(
        uri=_make_uri(),
        wallet=wallet,
        on_message=lambda sess, msg: None,
        on_status=lambda sess, st: None,
        on_sign_request=lambda sess, req: None,
        on_sign_message_request=on_sign_message_request,
        on_sign_cancel=lambda sess, seq: None,
        on_disconnect=lambda sess: None,
        **kwargs,
    )
    relay = _RecordingRelay()
    session.relay_threads = [relay]
    return session, relay


class _MessageTestCase(unittest.TestCase):
    def setUp(self):
        self.keystore = from_seed(SEED, "", seed_type="bip39")
        self.wallet = _Wallet(self.keystore)


class TestAdvertisement(_MessageTestCase):
    def test_wallet_ready_advertises_sign_message(self):
        msg = build_wallet_ready(self.wallet, "aa" * 32, "bb" * 16, False)
        hdwalletv1 = msg["session"]["hdwalletv1"]
        self.assertEqual(hdwalletv1["extensions"], {"sign_message": {}})

    def test_watch_only_wallet_does_not_advertise(self):
        watch_only = _Wallet(from_xpub(self.keystore.xpub))
        self.assertFalse(message_signing.wallet_can_sign(watch_only))

        msg = build_wallet_ready(watch_only, "aa" * 32, "bb" * 16, False)
        self.assertNotIn("extensions", msg["session"]["hdwalletv1"])

    def test_wallet_without_keystore_does_not_advertise(self):
        self.assertFalse(message_signing.wallet_can_sign(None))

    def test_keystore_without_signer_is_not_advertised_and_cannot_prompt(self):
        class PublicDerivationOnly:
            xpub = self.keystore.xpub

            def is_watching_only(self):
                return False

        wallet = _Wallet(PublicDerivationOnly())
        ready = build_wallet_ready(wallet, "aa" * 32, "bb" * 16, False)
        self.assertNotIn("extensions", ready["session"]["hdwalletv1"])
        requests = []
        session, relay = _make_session(wallet, lambda s, r: requests.append(r))
        session._process_message(
            {"action": "sign_message_request", "sequence": 1, "message": "hi"}
        )
        self.assertEqual(requests, [])
        self.assertEqual(relay.sent[0]["action"], "sign_message_response")
        self.assertIn("cannot sign", relay.sent[0]["error"])

    def test_hardware_signer_is_neither_advertised_nor_prompted(self):
        class HardwareSigner(Hardware_KeyStore):
            def sign_message(self, sequence, message, password):
                raise AssertionError("Hardware signing must not be called")

        wallet = _Wallet(HardwareSigner({"xpub": self.keystore.xpub}))
        ready = build_wallet_ready(wallet, "aa" * 32, "bb" * 16, False)
        self.assertNotIn("extensions", ready["session"]["hdwalletv1"])
        requests = []
        session, relay = _make_session(wallet, lambda s, r: requests.append(r))
        session._process_message(
            {"action": "sign_message_request", "sequence": 1, "message": "hi"}
        )
        self.assertEqual(requests, [])
        self.assertIn("cannot sign", relay.sent[0]["error"])


class TestMessageWarnings(unittest.TestCase):
    def test_plain_unicode_is_not_flagged(self):
        self.assertEqual(message_signing.message_warnings("Hello 世界\né"), [])

    def test_flags_misleading_characters_and_long_messages(self):
        for char in "\u202e\u2067\u2069":
            with self.subTest(char=char):
                self.assertIn(
                    "bidirectional", message_signing.message_warnings(char)[0]
                )
        for char in "\r\t\u200b\u200d\x00\x7f\x85\ufe00\ufe0f\U000e0100\U000e01ef":
            with self.subTest(char=char):
                self.assertIn("invisible", message_signing.message_warnings(char)[0])
        warnings = message_signing.message_warnings("a" * 2048 + "\u202e\x00")
        self.assertEqual(len(warnings), 3)
        self.assertIn("long", warnings[-1])

    def test_flags_other_default_ignorable_characters(self):
        for char in "\u115f\u17b4\u180f\u2065\u3164\uffa0\ufff8\U000e0fff":
            with self.subTest(char=char):
                self.assertIn("invisible", message_signing.message_warnings(char)[0])


class TestRequestValidation(unittest.TestCase):
    def _request(self, **overrides):
        msg = {"action": "sign_message_request", "sequence": 1, "message": "hi"}
        msg.update(overrides)
        return msg

    def test_minimal_request_is_valid(self):
        self.assertEqual(message_signing.request_error(self._request()), "")

    def test_path_and_index_together_are_valid(self):
        msg = self._request(path="change", addressIndex=4)
        self.assertEqual(message_signing.request_error(msg), "")

    def test_non_string_message(self):
        for message in (b"hi", 1, None):
            msg = self._request(message=message)
            self.assertIn("message", message_signing.request_error(msg))

    def test_lone_surrogate_message_rejected(self):
        msg = self._request(message="bad \ud800 surrogate")
        self.assertIn("UTF-8", message_signing.request_error(msg))

    def test_half_key_selection_rejected(self):
        self.assertIn(
            "together", message_signing.request_error(self._request(path="receive"))
        )
        self.assertIn(
            "together", message_signing.request_error(self._request(addressIndex=0))
        )

    def test_invalid_path_or_index(self):
        for path, index in (
            (None, 0),
            ("receive", -1),
            ("receive", 1.5),
            ("receive", "0"),
            ("receive", True),
            ("receive", 1 << 31),
        ):
            msg = self._request(path=path, addressIndex=index)
            self.assertIn("path or addressIndex", message_signing.request_error(msg))

    def test_invalid_user_prompt(self):
        msg = self._request(userPrompt=5)
        self.assertIn("userPrompt", message_signing.request_error(msg))

    def test_unsupported_scheme(self):
        msg = self._request(scheme="ethereum_personal")
        self.assertIn("Unsupported", message_signing.request_error(msg))

    def test_non_string_scheme(self):
        msg = self._request(scheme=5)
        self.assertIn("Unsupported", message_signing.request_error(msg))


class TestSigning(_MessageTestCase):
    def test_signature_verifies_as_bitcoin_signed_message(self):
        message = "Sign in to poi\nnonce: abc123"
        result = message_signing.sign_message(self.wallet, message, None)

        raw = base64.b64decode(result["signature"])
        self.assertEqual(len(raw), 65)
        self.assertTrue(27 <= raw[0] <= 34)
        self.assertEqual(result["path"], "receive")
        self.assertEqual(result["addressIndex"], 0)

        address = Address.from_string(result["address"])
        self.assertTrue(bitcoin.verify_message(address, raw, message.encode("utf-8")))

        digest = bitcoin.Hash(bitcoin.msg_magic(message.encode("utf-8")))
        pubkey, compressed = bitcoin.pubkey_from_signature(raw, digest)
        self.assertTrue(compressed)
        self.assertEqual(
            bitcoin.point_to_ser(pubkey.pubkey.point, compressed).hex(),
            result["publicKey"],
        )
        self.assertEqual(
            Address.from_pubkey(bytes.fromhex(result["publicKey"])), address
        )

    def test_address_is_prefixed_cashaddr(self):
        result = message_signing.sign_message(self.wallet, "hi", None)
        self.assertTrue(result["address"].startswith("bitcoincash:q"))

    def test_explicit_path_and_index(self):
        result = message_signing.sign_message(
            self.wallet, "hi", None, path="change", address_index=7
        )
        self.assertEqual(result["path"], "change")
        self.assertEqual(result["addressIndex"], 7)

        expected = bitcoin.bip32_public_derivation(self.keystore.xpub, "", "/1/7")
        _, _, _, _, _, pubkey = bitcoin.deserialize_xpub(expected)
        self.assertEqual(result["publicKey"], pubkey.hex())

    def test_unknown_path_rejected(self):
        with self.assertRaises(ValueError):
            message_signing.signing_key(self.wallet, "nonsense", 0)

    def test_watch_only_wallet_cannot_sign(self):
        with self.assertRaises(ValueError):
            message_signing.signing_key(
                _Wallet(from_xpub(self.keystore.xpub)), None, None
            )

    def test_response_fields(self):
        result = message_signing.sign_message(self.wallet, "hi", None)
        response = message_signing.build_response(9, result)

        self.assertEqual(response["action"], "sign_message_response")
        self.assertEqual(response["sequence"], 9)
        self.assertEqual(response["scheme"], "bitcoin_signed_message")
        self.assertEqual(response["signature"], result["signature"])
        self.assertEqual(response["publicKey"], result["publicKey"])
        self.assertEqual(response["address"], result["address"])
        self.assertEqual(response["path"], "receive")
        self.assertEqual(response["addressIndex"], 0)
        self.assertIn("time", response)
        self.assertNotIn("error", response)

    def test_error_fields(self):
        error = message_signing.build_error(9, "nope")
        self.assertEqual(error["action"], "sign_message_response")
        self.assertEqual(error["sequence"], 9)
        self.assertEqual(error["error"], "nope")
        self.assertNotIn("signature", error)
        self.assertIn("time", error)


class TestSessionDispatch(_MessageTestCase):
    def _deliver(self, session, msg):
        session._on_relay_message(session.dapp_pubkey_hex, msg)

    def test_valid_request_goes_to_ui(self):
        requests = []
        session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        self._deliver(
            session,
            {
                "action": "sign_message_request",
                "sequence": 1,
                "message": "hi",
                "time": 1000,
            },
        )
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["message"], "hi")
        self.assertEqual(relay.sent, [])

    def test_invalid_sequences_are_dropped_before_dedup(self):
        requests = []
        session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        request = {"action": "sign_message_request", "message": "hi"}
        for sequence in ({}, [], True, 1.0, 1):
            with self.subTest(sequence=sequence):
                self._deliver(session, dict(request, sequence=sequence))
        self.assertEqual(requests, [dict(request, sequence=1)])
        self.assertEqual(relay.sent, [])

    def test_invalid_transactions_and_cancels_cannot_alias_an_integer_key(self):
        requests = []
        session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        request = {"action": "sign_message_request", "sequence": 1, "message": "hi"}
        self._deliver(session, request)
        for action in ("sign_transaction_request", "sign_cancel"):
            for fields in ({}, *({"sequence": v} for v in (True, 1.0, "1", [], {}))):
                with self.subTest(action=action, fields=fields):
                    self._deliver(session, {"action": action, **fields})
        reply = message_signing.build_error(1, "User rejected")
        session.send_sign_reply(1, reply)
        self.assertEqual(requests, [request])
        self.assertEqual(relay.sent, [reply])

    def test_bad_requests_do_not_reserve_sequences_or_echo_peer_content(self):
        requests = []
        session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        request = {"action": "sign_message_request", "sequence": 1, "message": "hi"}
        supplied = "peer content" * 5000
        self._deliver(session, dict(request, scheme=supplied))
        self._deliver(session, dict(request, time=1, path=supplied, addressIndex=0))
        self.assertEqual(
            [reply["error"] for reply in relay.sent],
            ["Unsupported signature scheme", "Unsupported signing path"],
        )
        self._deliver(session, dict(request, time=2))
        self.assertEqual(requests, [dict(request, time=2)])

    def test_cancel_or_disconnect_before_commit_discards_the_reply(self):
        request = {"action": "sign_message_request", "sequence": 6, "message": "hi"}
        for action in ("sign_cancel", "disconnect"):
            with self.subTest(action=action):
                session, relay = _make_session(self.wallet, lambda s, r: None)
                self._deliver(session, request)
                self._deliver(session, {"action": action, "sequence": 6})
                self.assertFalse(
                    session.send_sign_reply(6, message_signing.build_error(6, "late"))
                )
                self._deliver(session, dict(request, time=1))
                self.assertEqual(relay.sent, [])
                self.assertFalse(session._sign_replies)

    def test_reply_commit_precedes_cancel_at_queue_boundary(self):
        request = {"action": "sign_message_request", "sequence": 6, "message": "hi"}
        session, relay = _make_session(self.wallet, lambda s, r: None)
        self._deliver(session, request)
        reply = message_signing.build_error(6, "User rejected")
        original = relay.send_message

        def queue(message):
            self.assertTrue(session._sign_state_lock.locked())
            original(message)

        with patch.object(relay, "send_message", queue):
            self.assertTrue(session.send_sign_reply(6, reply))
        self._deliver(session, {"action": "sign_cancel", "sequence": 6})
        self._deliver(session, dict(request, time=1))
        self.assertEqual(relay.sent, [reply])

    def test_duplicate_while_pending_is_dropped(self):
        requests = []
        session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        request = {"action": "sign_message_request", "sequence": 1, "message": "hi"}
        self._deliver(session, dict(request, time=1000))
        self._deliver(session, dict(request, time=2000))
        self.assertEqual(len(requests), 1)
        self.assertEqual(relay.sent, [])

    def test_busy_replies_match_request_kind_and_cancel_still_prevents_replay(self):
        for kind, payload in (
            ("sign_transaction", {"transaction": {}}),
            ("sign_message", {"message": "hi"}),
        ):
            with self.subTest(kind=kind), patch.object(
                protocol, "_PENDING_SIGN_LIMIT", 1
            ):
                requests = []
                session, relay = _make_session(
                    self.wallet, lambda s, r: requests.append(r)
                )
                session.on_sign_request_cb = session.on_sign_message_request_cb
                first = {
                    "action": "sign_message_request",
                    "sequence": 1,
                    "message": "first",
                }
                retry = {
                    "action": kind + "_request",
                    "sequence": 2,
                    "time": 1001,
                    **payload,
                }
                self._deliver(session, first)
                self._deliver(session, retry)

                self.assertEqual(requests, [first])
                self.assertEqual(len(relay.sent), 1)
                reply = relay.sent[0]
                self.assertEqual(reply["action"], kind + "_response")
                self.assertEqual(reply["sequence"], 2)
                self.assertEqual(reply["error"], "wallet busy")
                self.assertNotIn("errorCode", reply)

                self._deliver(session, {"action": "sign_cancel", "sequence": 2})
                self._deliver(session, {"action": "sign_cancel", "sequence": 1})
                self._deliver(session, dict(retry, time=1002))
                self.assertEqual(requests, [first])
                self.assertEqual(relay.sent, [reply])
                new = dict(retry, sequence=3, time=1002)
                self._deliver(session, new)
                self.assertEqual(requests, [first, new])

    def test_busy_reply_budget_defers_unanswered_requests_and_resets_on_reconnect(self):
        requests = []
        session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        request = {"action": "sign_message_request", "message": "hi"}
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(protocol, "_PENDING_SIGN_LIMIT", 1))
            stack.enter_context(patch.object(protocol, "_BUSY_REPLY_LIMIT", 2, create=True))
            session._process_message(dict(request, sequence=1))
            for sequence in range(2, 7):
                session._process_message(dict(request, sequence=sequence))
            self.assertEqual([msg["error"] for msg in relay.sent], ["wallet busy"] * 2)
            session._process_message({"action": "sign_cancel", "sequence": 1})
            session._process_message({"action": "sign_cancel", "sequence": 2})
            session._process_message(dict(request, sequence=2, time=1))
            session._process_message(dict(request, sequence=4))
            self.assertEqual([msg["sequence"] for msg in requests], [1, 4])
            self.assertEqual(len(relay.sent), 2)

            session._on_relay_status("connected")
            relay.sent.clear()
            session._process_message(dict(request, sequence=5))
            self.assertEqual([msg["error"] for msg in relay.sent], ["wallet busy"])
            self.assertEqual(relay.sent[0]["sequence"], 5)

    def test_busy_requests_can_replay_and_do_not_wedge_admission(self):
        requests = []
        session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        request = {"action": "sign_message_request", "message": "hi"}
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(protocol, "_PENDING_SIGN_LIMIT", 1))
            stack.enter_context(patch.object(protocol, "_BUSY_REPLY_LIMIT", 4097))
            for sequence in range(1, 4099):
                session._process_message(dict(request, sequence=sequence))
            self.assertEqual(len(relay.sent), 4097)

            session._process_message({"action": "sign_cancel", "sequence": 1})
            session._process_message(dict(request, sequence=4098))
            self.assertEqual([msg["sequence"] for msg in requests], [1, 4098])
            self.assertEqual(len(relay.sent), 4097)

    def test_reconnecting_one_relay_does_not_refill_another_relays_busy_budget(self):
        session, healthy = _make_session(self.wallet, lambda s, r: None)
        down = _RecordingRelay()
        session.relay_threads.append(down)
        request = {"action": "sign_message_request", "message": "hi"}
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(protocol, "_PENDING_SIGN_LIMIT", 1))
            stack.enter_context(patch.object(protocol, "_BUSY_REPLY_LIMIT", 1))
            session._process_message(dict(request, sequence=1))
            session._process_message(dict(request, sequence=2))
            session._on_relay_status("connected")
            session._process_message(dict(request, sequence=3))
        self.assertEqual(
            [msg["sequence"] for msg in healthy.sent if msg.get("error")], [2, 3]
        )
        self.assertEqual(
            [msg["sequence"] for msg in down.sent if msg.get("error")], [2]
        )

    def test_reconnect_after_key_change_retires_without_readvertising(self):
        for keystore in (from_seed(SEED, "rotated", seed_type="bip39"), object()):
            with self.subTest(keystore=type(keystore).__name__):
                self._assert_pairing_retires_after_change(keystore)
                self.wallet.keystore = self.keystore

    def _assert_pairing_retires_after_change(self, keystore):
        requests = []
        session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        session._on_relay_status("connected")
        self.assertEqual(relay.sent.pop()["action"], "wallet_ready")
        request = {"action": "sign_message_request", "sequence": 1, "message": "hi"}
        session._process_message(request)

        self.wallet.keystore = keystore
        session._on_relay_status("reconnecting")
        session._on_relay_status("connected")
        session._process_message(dict(request, time=1))
        session._process_message(dict(request, sequence=2, time=2))

        self.assertEqual(requests, [request])
        self.assertEqual(
            [msg["action"] for msg in relay.sent],
            ["sign_message_response", "disconnect"],
        )
        self.assertEqual(relay.sent[0]["error"], "wallet keys changed")
        self.assertNotIn("signature", relay.sent[0])
        self.assertEqual(relay.sent[1]["message"], "wallet keys changed")
        self.assertTrue(session.retired)
        self.assertTrue(relay.stopped)

    def test_legacy_pairing_persists_keys_before_reannouncing(self):
        try:
            from electroncash_plugins.wizardconnect.qt import WizardConnectTab
        except ImportError:
            self.skipTest("PyQt5 is not available")
        old_session, _ = _make_session(self.wallet, lambda s, r: None)
        with TemporaryDirectory() as directory:
            path = str(Path(directory) / "wallet")
            storage = WalletStorage(path)
            storage.put(
                session_storage.STORAGE_KEY,
                [{"uri": old_session.uri, "key": old_session.our_privkey.hex()}],
            )
            storage.write()
            advertised = protocol.get_wallet_xpubs(self.wallet)

            def restore():
                restored = []
                logs = []

                def connect(_uri, **kwargs):
                    stored = WalletStorage(path).get(session_storage.STORAGE_KEY)[0]
                    self.assertEqual(stored.get("advertised_xpubs"), advertised)
                    session, relay = _make_session(
                        self.wallet, lambda s, r: None, **kwargs
                    )
                    session._on_relay_status("connected")
                    restored.extend(relay.sent)
                    return True

                tab = SimpleNamespace(
                    wallet=SimpleNamespace(
                        storage=WalletStorage(path),
                        get_keystores=self.wallet.get_keystores,
                    ),
                    _connect_uri=connect,
                    print_error=logs.append,
                )
                WizardConnectTab._restore_sessions(tab)
                self.assertTrue(restored, logs)
                return restored

            self.assertEqual([msg["action"] for msg in restore()], ["wallet_ready"])
            self.wallet.keystore = from_seed(SEED, "rotated", seed_type="bip39")
            (reply,) = restore()
            self.assertEqual(reply["action"], "disconnect")
            self.assertEqual(reply["message"], "wallet keys changed")

    def test_legacy_root_write_failure_retries_before_starting_any_connection(self):
        old_session, _ = _make_session(self.wallet, lambda s, r: None)
        key = session_storage.STORAGE_KEY
        legacy = [{"uri": old_session.uri, "key": old_session.our_privkey.hex()}]
        with TemporaryDirectory() as directory:
            path = str(Path(directory) / "wallet")
            storage = WalletStorage(path)
            storage.put(key, legacy)
            storage.write()
            sent = []
            logs = []

            def connect(_uri, **kwargs):
                saved = WalletStorage(path).get(key)[0]
                self.assertEqual(
                    saved.get("advertised_xpubs"),
                    protocol.get_wallet_xpubs(self.wallet),
                )
                session, relay = _make_session(self.wallet, lambda s, r: None, **kwargs)
                session._on_relay_status("connected")
                sent.extend(relay.sent)
                return True

            with patch.object(storage, "write", side_effect=OSError("disk full")):
                session_storage.restore_sessions(
                    storage, self.wallet, connect, logs.append
                )
            self.assertEqual(sent, [])
            self.assertEqual(storage.get(key), legacy)

            session_storage.restore_sessions(storage, self.wallet, connect, logs.append)
            self.assertEqual([msg["action"] for msg in sent], ["wallet_ready"], logs)

    def test_busy_reply_does_not_prevent_admission_after_restore(self):
        session, relay = _make_session(self.wallet, lambda s, r: None)
        request = {"action": "sign_message_request", "message": "hi"}
        with patch.object(protocol, "_PENDING_SIGN_LIMIT", 1):
            session._process_message(dict(request, sequence=1))
            session._process_message(dict(request, sequence=2))
        self.assertEqual([msg["error"] for msg in relay.sent], ["wallet busy"])

        requests = []
        restored, relay = _make_session(
            self.wallet,
            lambda s, r: requests.append(r),
            sign_outcomes=session.sign_outcomes(),
        )
        replay = dict(request, sequence=2, time=1)
        restored._process_message(replay)
        self.assertEqual(requests, [replay])
        self.assertEqual(relay.sent, [])

    def test_replay_after_response_resends_reply(self):
        requests = []
        session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        self._deliver(
            session,
            {
                "action": "sign_message_request",
                "sequence": 2,
                "message": "hi",
                "time": 1000,
            },
        )
        result = message_signing.sign_message(self.wallet, "hi", None)
        reply = message_signing.build_response(2, result)
        session.send_sign_reply(2, reply)

        self._deliver(
            session,
            {
                "action": "sign_message_request",
                "sequence": 2,
                "message": "hi",
                "time": 2000,
            },
        )
        self.assertEqual(len(requests), 1)
        self.assertEqual(len(relay.sent), 2)
        self.assertEqual(relay.sent[1]["action"], "sign_message_response")
        self.assertEqual(relay.sent[1]["signature"], result["signature"])
        self.assertGreaterEqual(relay.sent[1]["time"], relay.sent[0]["time"])

    def test_answered_message_is_not_prompted_after_restore(self):
        requests = []
        session, _relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        request = {"action": "sign_message_request", "sequence": 2, "message": "hi"}
        self._deliver(session, request)
        result = message_signing.sign_message(self.wallet, "hi")
        session.send_sign_reply(2, message_signing.build_response(2, result))
        restored, relay = _make_session(
            self.wallet,
            lambda s, r: requests.append(r),
            sign_outcomes=session.sign_outcomes(),
        )

        self._deliver(restored, dict(request, time=2000))

        self.assertEqual(requests, [request])
        self.assertEqual(len(relay.sent), 1)
        self.assertEqual(relay.sent[0]["action"], "sign_message_response")
        self.assertEqual(relay.sent[0]["errorCode"], "already_answered")
        self.assertNotIn("signature", relay.sent[0])

    def test_malformed_request_is_refused_without_prompt(self):
        for sequence, msg in (
            (
                1,
                {
                    "action": "sign_message_request",
                    "sequence": 1,
                    "message": "hi",
                    "path": "receive",
                },
            ),
            (
                2,
                {
                    "action": "sign_message_request",
                    "sequence": 2,
                    "message": "hi",
                    "scheme": "ethereum_personal",
                },
            ),
            (
                3,
                {
                    "action": "sign_message_request",
                    "sequence": 3,
                    "message": "bad \ud800",
                },
            ),
        ):
            requests = []
            session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
            self._deliver(session, msg)
            self.assertEqual(requests, [])
            self.assertEqual(len(relay.sent), 1)
            self.assertEqual(relay.sent[0]["action"], "sign_message_response")
            self.assertEqual(relay.sent[0]["sequence"], sequence)
            self.assertIn("error", relay.sent[0])

    def test_request_without_sequence_is_dropped(self):
        for sequence in (None, "1", 1.5, True):
            requests = []
            session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
            self._deliver(
                session,
                {
                    "action": "sign_message_request",
                    "sequence": sequence,
                    "message": "hi",
                },
            )
            self.assertEqual(requests, [])
            self.assertEqual(relay.sent, [])

    def test_watch_only_wallet_refuses_request(self):
        requests = []
        watch_only = _Wallet(from_xpub(self.keystore.xpub))
        session, relay = _make_session(watch_only, lambda s, r: requests.append(r))
        self._deliver(
            session,
            {"action": "sign_message_request", "sequence": 4, "message": "hi"},
        )
        self.assertEqual(requests, [])
        self.assertEqual(len(relay.sent), 1)
        self.assertIn("cannot sign", relay.sent[0]["error"])

    def test_cancel_before_request_blocks_prompt(self):
        requests = []
        session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        self._deliver(session, {"action": "sign_cancel", "sequence": 5, "time": 1000})
        self._deliver(
            session,
            {
                "action": "sign_message_request",
                "sequence": 5,
                "message": "hi",
                "time": 1100,
            },
        )
        self.assertEqual(requests, [])
        self.assertEqual(relay.sent, [])

    def test_cancel_drops_stored_reply(self):
        requests = []
        session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        self._deliver(
            session, {"action": "sign_message_request", "sequence": 6, "message": "hi"}
        )
        result = message_signing.sign_message(self.wallet, "hi", None)
        session.send_sign_reply(6, message_signing.build_response(6, result))
        self._deliver(session, {"action": "sign_cancel", "sequence": 6, "time": 2000})
        self._deliver(
            session,
            {"action": "sign_message_request", "sequence": 6, "message": "hi"},
        )
        self.assertEqual(len(requests), 1)
        self.assertEqual(len(relay.sent), 1)

    def test_stop_rejects_pending_message_in_kind(self):
        requests = []
        session, relay = _make_session(self.wallet, lambda s, r: requests.append(r))
        self._deliver(
            session, {"action": "sign_message_request", "sequence": 7, "message": "hi"}
        )

        session.stop(reject_pending=True)

        self.assertEqual(relay.sent[0]["action"], "sign_message_response")
        self.assertEqual(relay.sent[0]["sequence"], 7)
        self.assertEqual(relay.sent[0]["error"], "User rejected")
        self.assertEqual(relay.sent[1]["action"], "disconnect")
        self.assertTrue(relay.stopped)


class TestUiCancelBeforeApprove(unittest.TestCase):
    """A dapp sign_cancel closes the message dialog before it is answered."""

    def test_cancel_rejects_open_dialog(self):
        try:
            from electroncash_plugins.wizardconnect.qt import WizardConnectTab
        except ImportError:
            self.skipTest("PyQt5 is not available")

        class _Dialog:
            def __init__(self):
                self.rejected = False

            def reject(self):
                self.rejected = True

        class _Label:
            def setText(self, _text):  # pylint: disable=invalid-name
                pass

        class _Tab:
            _on_sign_cancelled = WizardConnectTab._on_sign_cancelled

            def __init__(self, dialog):
                self._open_dialogs = {("wc_1", 3): dialog}
                self.status_label = _Label()

        dialog = _Dialog()
        tab = _Tab(dialog)
        tab._on_sign_cancelled("wc_1", 3)

        # The unregistered dialog is the flag a late approval checks before
        # sending anything.
        self.assertTrue(dialog.rejected)
        self.assertEqual(tab._open_dialogs, {})


if __name__ == "__main__":
    unittest.main()
