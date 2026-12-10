# Tests for protocol module: URI parsing and message construction.

import contextlib
import json
import os
import time
import unittest
from unittest.mock import patch

from electroncash_plugins.wizardconnect.bech32 import bech32_padded_encode
from electroncash_plugins.wizardconnect import protocol
from electroncash_plugins.wizardconnect import relay as relay_module
from electroncash_plugins.wizardconnect.nostr import gift_wrap
from electroncash_plugins.wizardconnect.relay import NostrRelayThread
from electroncash_plugins.wizardconnect.protocol import (
    parse_wiz_uri,
    build_sign_response,
    build_sign_error,
    build_disconnect,
    WizardConnectSession,
)

from .test_relay import OTHER_PRIVKEY, PEER_PRIVKEY, PEER_PUBKEY_HEX, _event_text


class TestParseWizUri(unittest.TestCase):
    def _make_uri(self, pubkey=None, secret=None, host=None, port=None, pr=None):
        """Helper to construct a wiz:// URI."""
        if pubkey is None:
            pubkey = bytes(range(32))
        if secret is None:
            secret = bytes(range(8))
        p = bech32_padded_encode(pubkey)
        s = bech32_padded_encode(secret)
        if host:
            uri = f"wiz://{host}"
            if port:
                uri += f":{port}"
            uri += f"?p={p}&s={s}"
            if pr:
                uri += f"&pr={pr}"
        else:
            uri = f"wiz://?p={p}&s={s}"
        return uri

    def test_default_relay(self):
        pubkey = bytes(range(32))
        secret = bytes(range(8))
        uri = self._make_uri(pubkey=pubkey, secret=secret)
        pk, sec, relays = parse_wiz_uri(uri)
        self.assertEqual(pk, pubkey)
        self.assertEqual(sec, secret)
        self.assertEqual(
            relays,
            ["wss://relay.riften.net:443", "wss://relay.cauldron.quest:443"],
        )

    def test_custom_relay(self):
        pubkey = bytes(range(32))
        secret = bytes(range(8))
        uri = self._make_uri(
            pubkey=pubkey, secret=secret, host="myrelay.com", port=8443
        )
        pk, sec, relays = parse_wiz_uri(uri)
        self.assertEqual(pk, pubkey)
        self.assertEqual(sec, secret)
        self.assertEqual(relays, ["wss://myrelay.com:8443"])

    def test_ws_protocol_rejected(self):
        """Unencrypted ws:// connections should be rejected."""
        pubkey = bytes(range(32))
        secret = bytes(range(8))
        uri = self._make_uri(
            pubkey=pubkey, secret=secret, host="localhost", port=8080, pr="ws"
        )
        with self.assertRaises(ValueError):
            parse_wiz_uri(uri)

    def test_qr_format(self):
        """QR-alphanumeric format with percent-encoded separators."""
        pubkey = bytes(range(32))
        secret = bytes(range(8))
        p = bech32_padded_encode(pubkey).upper()
        s = bech32_padded_encode(secret).upper()
        uri = f"WIZ://%3FP%3D{p}%26S%3D{s}"
        pk, sec, relays = parse_wiz_uri(uri)
        self.assertEqual(pk, pubkey)
        self.assertEqual(sec, secret)

    def test_invalid_scheme(self):
        with self.assertRaises(ValueError):
            parse_wiz_uri("http://example.com?p=abc&s=def")

    def test_missing_params(self):
        with self.assertRaises(ValueError):
            parse_wiz_uri("wiz://?p=qqqqqq")

    def test_invalid_pubkey_length(self):
        p = bech32_padded_encode(bytes(16))  # 16 bytes, not 32
        s = bech32_padded_encode(bytes(8))
        uri = f"wiz://?p={p}&s={s}"
        with self.assertRaises(ValueError):
            parse_wiz_uri(uri)


class TestMessageConstruction(unittest.TestCase):
    def test_sign_response(self):
        msg = build_sign_response(42, "deadbeef")
        self.assertEqual(msg["action"], "sign_transaction_response")
        self.assertEqual(msg["sequence"], 42)
        self.assertEqual(msg["signedTransaction"], "deadbeef")
        self.assertNotIn("error", msg)
        self.assertIn("time", msg)

    def test_sign_error(self):
        msg = build_sign_error(42, "something went wrong")
        self.assertEqual(msg["action"], "sign_transaction_response")
        self.assertEqual(msg["sequence"], 42)
        self.assertEqual(msg["signedTransaction"], "")
        self.assertEqual(msg["error"], "something went wrong")

    def test_disconnect(self):
        msg = build_disconnect()
        self.assertEqual(msg["action"], "disconnect")
        self.assertEqual(msg["reason"], "user_disconnect")

    def test_disconnect_with_message(self):
        msg = build_disconnect(message="bye")
        self.assertEqual(msg["message"], "bye")


class TestSessionDedup(unittest.TestCase):
    """Test that duplicate messages from multiple relays are dropped."""

    def _make_session(self, *, pubkey=bytes(range(32)), **kwargs):
        secret = bytes(range(8))
        p = bech32_padded_encode(pubkey)
        s = bech32_padded_encode(secret)
        uri = f"wiz://?p={p}&s={s}"

        self.messages = []  # on_message calls (fires for every action)
        self.requests = []  # on_sign_request calls
        session = WizardConnectSession(
            uri=uri,
            wallet=None,
            on_message=lambda sess, msg: self.messages.append(msg),
            on_status=lambda sess, st: None,
            on_sign_request=lambda sess, req: self.requests.append(req),
            on_sign_cancel=lambda sess, seq: None,
            on_disconnect=lambda sess: None,
            **kwargs,
        )
        return session

    def test_same_second_dapp_ready_completes_handshake_without_duplicates(self):
        proactive = {
            "action": "dapp_ready",
            "time": 1000,
            "wallet_discovered": False,
            "supported_protocols": ["hdwalletv1"],
        }
        reactive = dict(
            proactive, wallet_discovered=True, selected_protocol="hdwalletv1"
        )

        for first, second in ((proactive, reactive), (reactive, proactive)):
            with self.subTest(reactive_first=first is reactive):
                session = self._make_session()
                session.wallet = _FakeWallet()
                relay = _RecordingRelay()
                session.relay_threads = [relay]
                session._on_relay_status("connected")

                session._on_relay_message(session.dapp_pubkey_hex, first)
                expected_state = (
                    session.ACTIVE if first is reactive else session.WAITING_DAPP
                )
                self.assertEqual(session.state, expected_state)
                session._on_relay_message(session.dapp_pubkey_hex, second)
                self.assertEqual(session.state, session.ACTIVE)

                # Copies on the other relay must not restart the handshake.
                session._on_relay_message(
                    session.dapp_pubkey_hex, dict(reversed(proactive.items()))
                )
                session._on_relay_message(session.dapp_pubkey_hex, dict(reactive))
                self.assertEqual(session.state, session.ACTIVE)
                self.assertEqual(self.messages, [first, second])
                self.assertEqual(
                    [msg["dapp_discovered"] for msg in relay.sent],
                    [False, first is reactive],
                )

    def test_duplicate_sign_request_dropped(self):
        session = self._make_session()
        msg = {"action": "sign_transaction_request", "time": 2000, "sequence": 1}
        session._on_relay_message(session.dapp_pubkey_hex, msg)
        session._on_relay_message(session.dapp_pubkey_hex, msg)
        self.assertEqual(len(self.messages), 1)

    def test_same_second_cancels_retire_both_sequences_once(self):
        session = self._make_session()
        first = {"action": "sign_cancel", "time": 1000, "sequence": 1}
        second = dict(first, sequence=2)

        for cancel in (first, second, dict(first)):
            session._on_relay_message(session.dapp_pubkey_hex, cancel)
        for sequence in (1, 2):
            session._on_relay_message(
                session.dapp_pubkey_hex,
                {
                    "action": "sign_transaction_request",
                    "time": 1000,
                    "sequence": sequence,
                },
            )

        self.assertEqual(self.messages, [first, second])
        self.assertEqual(self.requests, [])

    def _start_authenticated_session(self):
        session = self._make_session(pubkey=bytes.fromhex(PEER_PUBKEY_HEX))
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(NostrRelayThread, "start"))
            clock = stack.enter_context(patch.object(relay_module, "time", wraps=time))
            clock.time.return_value = 1000
            session.start()
        self.addCleanup(session.shutdown_silently)
        relay = session.relay_threads[0]

        def deliver(message, privkey=PEER_PRIVKEY):
            relay._handle_relay_message(
                _event_text(gift_wrap(json.dumps(message), privkey, session.our_pubkey))
            )

        return session, relay, deliver

    def test_pending_cancel_survives_later_message_or_reconnect(self):
        request = {"action": "sign_transaction_request", "sequence": 1, "time": 1000}
        cancel = {"action": "sign_cancel", "sequence": 1, "time": 1001}
        for reconnect in (False, True):
            with self.subTest(reconnect=reconnect):
                session, relay, deliver = self._start_authenticated_session()
                cancellations = []
                session.on_sign_cancel_cb = lambda _, sequence: cancellations.append(
                    sequence
                )
                deliver(request)
                pending_before_cancel = False

                def cancel_at_new_cutoff():
                    nonlocal pending_before_cancel
                    deliver(dict(request, time=1001, sequence=2))
                    deliver(cancel, OTHER_PRIVKEY)
                    deliver(dict(cancel, sequence=True))
                    pending_before_cancel = session.has_pending_sign_request(1)
                    deliver(cancel)
                    deliver(cancel)  # Same cancel in a fresh gift wrap.
                    deliver(dict(request, time=1001, sequence=3))

                if reconnect:
                    attempts = iter((False, True))

                    def connect_and_receive():
                        if not next(attempts):
                            raise ConnectionError()
                        try:
                            cancel_at_new_cutoff()
                        finally:
                            relay.stop()

                    with contextlib.ExitStack() as stack:
                        stack.enter_context(patch.object(relay, "_connect_and_run", connect_and_receive))
                        stack.enter_context(patch.object(relay, "_reconnect_interval", 0))
                        clock = stack.enter_context(patch.object(relay_module, "time", wraps=time))
                        clock.time.return_value = 1002
                        relay.run()
                else:
                    deliver(
                        {
                            "action": "dapp_ready",
                            "time": 1002,
                            "wallet_discovered": True,
                        }
                    )
                    cancel_at_new_cutoff()

                self.assertTrue(pending_before_cancel)
                self.assertEqual(self.requests, [request])
                self.assertEqual(self.messages.count(cancel), 1)
                self.assertEqual(cancellations, [1])
                self.assertFalse(session.has_pending_sign_request(1))
                self.assertFalse(
                    session.send_sign_reply(1, build_sign_response(1, "deadbeef"))
                )

    def test_stale_cancel_does_not_retire_unknown_or_answered_requests(self):
        session, _, deliver = self._start_authenticated_session()
        request = {"action": "sign_transaction_request", "sequence": 1, "time": 1000}
        deliver(request)
        self.assertTrue(session.send_sign_reply(1, build_sign_response(1, "deadbeef")))
        deliver({"action": "dapp_ready", "time": 1003, "wallet_discovered": True})

        for sequence in (1, 2):
            deliver({"action": "sign_cancel", "sequence": sequence, "time": 1001})
        next_request = dict(request, sequence=2, time=1004)
        deliver(next_request)

        self.assertEqual(self.requests, [request, next_request])
        self.assertEqual(
            [outcome[:2] for outcome in session.sign_outcomes()], [(1, "answered")]
        )

        fresh_cancel = {"action": "sign_cancel", "sequence": 2, "time": 1005}
        deliver(fresh_cancel)
        self.assertFalse(session.has_pending_sign_request(2))
        self.assertIn(fresh_cancel, self.messages)

    def test_first_disconnect_retires_session_even_with_same_second_copies(self):
        session = self._make_session()
        first = {"action": "disconnect", "time": 1000, "message": "closing"}

        for msg in (first, dict(first), dict(first, message="closed")):
            session._on_relay_message(session.dapp_pubkey_hex, msg)

        self.assertEqual(session.state, session.DISCONNECTED)
        self.assertEqual(self.messages, [first])

    def test_different_messages_not_dropped(self):
        session = self._make_session()
        msg1 = {"action": "sign_transaction_request", "time": 2000, "sequence": 1}
        msg2 = {"action": "sign_transaction_request", "time": 2001, "sequence": 2}
        session._on_relay_message(session.dapp_pubkey_hex, msg1)
        session._on_relay_message(session.dapp_pubkey_hex, msg2)
        self.assertEqual(len(self.messages), 2)

    def test_same_sequence_different_time_dropped(self):
        """A re-delivered request has a new time but must not prompt twice."""
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        first = {"action": "sign_transaction_request", "time": 2000, "sequence": 7}
        resent = {"action": "sign_transaction_request", "time": 2600, "sequence": 7}
        session._on_relay_message(session.dapp_pubkey_hex, first)
        session._on_relay_message(session.dapp_pubkey_hex, resent)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.requests[0]["time"], 2000)
        self.assertEqual(relay.sent, [])

    def test_replay_after_response_resends_reply(self):
        """A reply lost to a reconnect is re-sent when the request is re-delivered."""
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads.append(relay)
        request = {"action": "sign_transaction_request", "time": 2000, "sequence": 3}
        session._on_relay_message(session.dapp_pubkey_hex, request)
        self.assertEqual(len(self.requests), 1)

        reply = build_sign_response(3, "deadbeef")
        reply["time"] = 0  # stale: re-delivery must refresh it
        session.send_sign_reply(3, reply)
        self.assertEqual(relay.sent, [reply])

        replay = {"action": "sign_transaction_request", "time": 3000, "sequence": 3}
        session._on_relay_message(session.dapp_pubkey_hex, replay)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(len(relay.sent), 2)
        resent = relay.sent[1]
        self.assertEqual(resent["action"], "sign_transaction_response")
        self.assertEqual(resent["sequence"], 3)
        self.assertEqual(resent["signedTransaction"], "deadbeef")
        self.assertGreater(resent["time"], 0)

    def test_stored_reply_replays_are_capped_until_reconnect(self):
        session = self._make_session()
        session.wallet = _FakeWallet()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        request = {"action": "sign_transaction_request", "time": 1, "sequence": 3}
        session._process_message(request)
        session.send_sign_reply(3, build_sign_response(3, "deadbeef"))

        for offset in (0, 10):
            if offset:
                session._on_relay_status("connected")
            relay.sent.clear()
            for stamp in range(offset + 2, offset + 7):
                session._process_message(dict(request, time=stamp))
            self.assertEqual(
                [msg["signedTransaction"] for msg in relay.sent],
                ["deadbeef", "deadbeef"],
            )
        self.assertEqual(self.requests, [request])

    def test_reply_replay_at_dedup_capacity_still_drops_second_relay_copy(self):
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        request = {"action": "sign_transaction_request", "time": 2000, "sequence": 3}
        session._on_relay_message(session.dapp_pubkey_hex, request)
        session.send_sign_reply(3, build_sign_response(3, "deadbeef"))
        for stamp in range(2001, 2200):
            session._on_relay_message(
                session.dapp_pubkey_hex, {"action": "ping", "time": stamp}
            )
        relay.sent.clear()

        replay = dict(request, time=2200)
        session._on_relay_message(session.dapp_pubkey_hex, replay)
        session._on_relay_message(session.dapp_pubkey_hex, dict(replay))
        self.assertEqual([msg["signedTransaction"] for msg in relay.sent], ["deadbeef"])

        # The oldest entry was evicted, but belongs to the same answered request.
        session._on_relay_message(session.dapp_pubkey_hex, dict(request))
        self.assertEqual(
            [msg["signedTransaction"] for msg in relay.sent], ["deadbeef", "deadbeef"]
        )
        self.assertEqual(self.requests, [request])

    def test_reply_stays_answered_and_retryable_after_queue_failure(self):
        session = self._make_session()
        request = {"action": "sign_transaction_request", "time": 2000, "sequence": 4}
        session._on_relay_message(session.dapp_pubkey_hex, request)

        def fail(_msg):
            raise ValueError("failed to queue")

        with patch.object(session, "send_message", fail):
            with self.assertRaises(ValueError):
                session.send_sign_reply(4, build_sign_response(4, "deadbeef"))

        relay = _RecordingRelay()
        session.relay_threads = [relay]
        session._on_relay_message(session.dapp_pubkey_hex, dict(request, time=3000))
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(relay.sent[0]["signedTransaction"], "deadbeef")

    def test_unsupported_initial_chunk_reply_remains_a_terminal_error(self):
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        request = {"action": "sign_transaction_request", "sequence": 4, "time": 1000}
        session._process_message(request)
        with self.assertRaises(protocol.PeerDoesNotSupportChunking):
            session.send_sign_reply(4, build_sign_response(4, "aa" * 40000))
        self.assertEqual(len(relay.sent), 1)
        self.assertIn("chunk", relay.sent[0]["error"])
        session.peer_supports_chunk = True

        session._process_message(dict(request, time=2000))

        self.assertEqual(len(self.requests), 1)
        self.assertEqual(len(relay.sent), 2)
        self.assertEqual(relay.sent[1]["error"], relay.sent[0]["error"])
        self.assertEqual(relay.sent[1]["signedTransaction"], "")

    def test_cached_chunk_reply_is_not_replaced_if_peer_loses_chunk_support(self):
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        request = {"action": "sign_transaction_request", "sequence": 4}
        session._process_message(request)
        session.peer_supports_chunk = True
        session.send_sign_reply(4, build_sign_response(4, "aa" * 40000))
        self.assertTrue(relay.sent)
        relay.sent.clear()

        session.peer_supports_chunk = False
        session._process_message(dict(request, time=1))
        self.assertEqual(relay.sent, [])

        session.peer_supports_chunk = True
        session._process_message(dict(request, time=2))
        self.assertTrue(relay.sent)
        self.assertTrue(all(msg["action"] == "chunk" for msg in relay.sent))

    def test_conflicting_kind_or_payload_cannot_replay_or_replace_answer(self):
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        request = {
            "action": "sign_transaction_request",
            "sequence": 4,
            "transaction": {"a": 1, "b": 2},
        }
        session._process_message(request)
        session.send_sign_reply(4, build_sign_response(4, "deadbeef"))
        relay.sent.clear()

        session._process_message(dict(request, time=1, transaction={"a": 2, "b": 1}))
        session._process_message(
            {"action": "sign_message_request", "sequence": 4, "time": 2, "message": "x"}
        )
        self.assertEqual(relay.sent, [])
        self.assertFalse(session.send_sign_reply(4, build_sign_error(4, "too late")))
        session._process_message(dict(request, time=3, transaction={"b": 2, "a": 1}))
        self.assertEqual([msg["signedTransaction"] for msg in relay.sent], ["deadbeef"])

    def test_fallback_retries_one_failed_queue_in_the_same_cycle(self):
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        request = {"action": "sign_transaction_request", "sequence": 4}
        session._process_message(request)
        with patch.object(protocol, "_REPLY_BYTES_LIMIT", 1):
            session.send_sign_reply(4, build_sign_response(4, "deadbeef"))
        relay.sent.clear()

        with patch.object(relay, "send_message", side_effect=OSError("queue closed")):
            session._process_message(dict(request, time=1))
        session._process_message(dict(request, time=1))
        session._process_message(dict(request, time=3))
        self.assertEqual([msg["errorCode"] for msg in relay.sent], ["already_answered"])

        session._on_relay_status("connected")
        with patch.object(
            relay, "send_message", side_effect=OSError("queue closed")
        ) as enqueue:
            for stamp in (4, 5, 6):
                session._process_message(dict(request, time=stamp))
        self.assertEqual(enqueue.call_count, 2)

    def test_fallback_commit_and_cancel_are_ordered(self):
        for cancel_first in (True, False):
            with self.subTest(cancel_first=cancel_first):
                session = self._make_session()
                relay = _RecordingRelay()
                session.relay_threads = [relay]
                request = {"action": "sign_transaction_request", "sequence": 4}
                cancel = {"action": "sign_cancel", "sequence": 4}
                session._process_message(request)
                with patch.object(protocol, "_REPLY_BYTES_LIMIT", 1):
                    session.send_sign_reply(4, build_sign_response(4, "deadbeef"))
                relay.sent.clear()
                original = relay.send_message

                def queue(message):
                    self.assertTrue(session._sign_state_lock.locked())
                    original(message)

                with patch.object(relay, "send_message", queue):
                    if cancel_first:
                        session._process_message(cancel)
                    session._process_message(dict(request, time=1))
                    if not cancel_first:
                        session._process_message(cancel)
                    session._process_message(dict(request, time=2))

                self.assertEqual(
                    [msg["errorCode"] for msg in relay.sent],
                    [] if cancel_first else ["already_answered"],
                )

    def test_evicted_reply_gets_one_error_per_cycle_in_original_kind(self):
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        for sequence in range(17):
            session._process_message(
                {"action": "sign_transaction_request", "sequence": sequence}
            )
            session.send_sign_reply(sequence, build_sign_response(sequence, "deadbeef"))
        relay.sent.clear()

        duplicate = {"action": "sign_transaction_request", "sequence": 0}
        session._process_message(dict(duplicate, time=1))
        session._process_message(dict(duplicate, time=2))
        self.assertEqual(len(relay.sent), 1)
        self.assertEqual(relay.sent[0]["action"], "sign_transaction_response")
        self.assertEqual(relay.sent[0]["errorCode"], "already_answered")

        session._on_relay_status("connected")
        relay.sent.clear()
        session._process_message(dict(duplicate, time=3))
        self.assertEqual(len(relay.sent), 1)
        self.assertEqual(relay.sent[0]["errorCode"], "already_answered")
        self.assertEqual(len(self.requests), 17)

    def test_reply_byte_limit_evicts_oldest_and_keeps_newer_reply(self):
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        with patch.object(protocol, "_REPLY_BYTES_LIMIT", 2000):
            for sequence in (1, 2):
                session._process_message(
                    {"action": "sign_transaction_request", "sequence": sequence}
                )
                session.send_sign_reply(
                    sequence, build_sign_response(sequence, "aa" * 600)
                )
        relay.sent.clear()
        for sequence in (1, 2):
            session._process_message(
                {"action": "sign_transaction_request", "sequence": sequence, "time": 1}
            )
        self.assertEqual(relay.sent[0]["errorCode"], "already_answered")
        self.assertEqual(relay.sent[1]["signedTransaction"], "aa" * 600)

    def test_cancel_flood_cannot_displace_answers_from_snapshot(self):
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        request = {"action": "sign_transaction_request", "sequence": 1 << 45}
        session._process_message(request)
        session.send_sign_reply(
            request["sequence"], build_sign_response(request["sequence"], "ab")
        )
        for sequence in (1000, *range(256)):
            session._process_message({"action": "sign_cancel", "sequence": sequence})
        outcomes = session.sign_outcomes()
        cancelled = [entry[0] for entry in outcomes if entry[1] == "cancelled"]
        self.assertEqual(cancelled, list(range(256)))

        restored = self._make_session(sign_outcomes=outcomes)
        restored.relay_threads = [relay]
        relay.sent.clear()
        restored._process_message(dict(request, message="different"))
        self.assertEqual(relay.sent, [])
        restored._process_message(dict(request, time=1))
        self.assertEqual(self.requests, [])
        self.assertEqual(relay.sent[0]["sequence"], request["sequence"])
        self.assertEqual(relay.sent[0]["errorCode"], "already_answered")

    def test_cancel_after_an_answer_does_not_evict_other_saved_answers(self):
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        request = {"action": "sign_transaction_request"}
        for sequence in (1, 2):
            session._process_message(dict(request, sequence=sequence))
            session.send_sign_reply(sequence, build_sign_response(sequence, "ab"))
        session._process_message({"action": "sign_cancel", "sequence": 2})
        relay.sent.clear()

        with patch.object(protocol, "_SAVED_OUTCOME_LIMIT", 1):
            restored = self._make_session(sign_outcomes=session.sign_outcomes())
        restored.relay_threads = [relay]
        restored._process_message(dict(request, sequence=1))
        restored._process_message(dict(request, sequence=2))
        self.assertEqual(self.requests, [])
        self.assertEqual(
            [(reply["sequence"], reply["errorCode"]) for reply in relay.sent],
            [(1, "already_answered")],
        )

    def test_live_capacity_never_reopens_answered_or_cancelled_requests(self):
        changes = []
        session = self._make_session(
            on_sign_outcomes_changed=lambda s: changes.append(s)
        )
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        request = {"action": "sign_transaction_request"}
        with patch.object(protocol, "_LIVE_OUTCOME_LIMIT", 2, create=True):
            session._process_message(dict(request, sequence=1))
            session.send_sign_reply(1, build_sign_response(1, "abcd"))
            session._process_message(dict(request, sequence=2))
            for sequence in (3, 4, 5):
                session._process_message(
                    {"action": "sign_cancel", "sequence": sequence}
                )
            session._process_message({"action": "sign_cancel", "sequence": 2})
            self.assertFalse(session.send_sign_reply(2, build_sign_response(2, "ef")))
            session._process_message(dict(request, sequence=2, time=1))
            session._process_message(dict(request, sequence=1, time=1))
            session._process_message(dict(request, sequence=6, time=1))

        self.assertEqual([req["sequence"] for req in self.requests], [1, 2])
        self.assertEqual(len(changes), 3)
        self.assertEqual([reply["sequence"] for reply in relay.sent], [1, 1, 6])
        self.assertEqual(relay.sent[-1]["error"], "wallet busy")

    def test_cancel_overflow_cannot_reopen_after_pending_slot_is_released(self):
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        request = {"action": "sign_transaction_request"}
        with patch.object(protocol, "_LIVE_OUTCOME_LIMIT", 2, create=True):
            session._process_message({"action": "sign_cancel", "sequence": 1})
            session._process_message(dict(request, sequence=2))
            session._process_message({"action": "sign_cancel", "sequence": 3})
            session.send_sign_reply(2, build_sign_response(2, "ab"))
            session._process_message(dict(request, sequence=3))

        self.assertEqual([req["sequence"] for req in self.requests], [2])
        self.assertEqual([reply["sequence"] for reply in relay.sent], [2, 3])
        self.assertEqual(relay.sent[-1]["error"], "wallet busy")

    def test_hard_capacity_reply_leaves_replay_eligible_for_admission(self):
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        request = {"action": "sign_transaction_request"}
        with patch.object(protocol, "_LIVE_OUTCOME_LIMIT", 2):
            for sequence in (1, 2, 3):
                session._process_message(dict(request, sequence=sequence))
            self.assertEqual([req["sequence"] for req in self.requests], [1, 2])
            self.assertEqual([reply["error"] for reply in relay.sent], ["wallet busy"])

            session._process_message({"action": "sign_cancel", "sequence": 1})
            session.send_sign_reply(2, build_sign_response(2, "ab"))
            session._process_message(dict(request, sequence=3))
        self.assertEqual([req["sequence"] for req in self.requests], [1, 2, 3])
        self.assertEqual([reply["sequence"] for reply in relay.sent], [3, 2])

    def test_late_replay_after_cancel_dropped(self):
        """A cancelled sequence stays guarded against a late replay."""
        session = self._make_session()
        request = {"action": "sign_transaction_request", "time": 2000, "sequence": 5}
        session._on_relay_message(session.dapp_pubkey_hex, request)
        cancel = {"action": "sign_cancel", "time": 2100, "sequence": 5}
        session._on_relay_message(session.dapp_pubkey_hex, cancel)
        relay = _RecordingRelay()
        session.relay_threads = [relay]
        session.send_sign_reply(5, build_sign_response(5, "deadbeef"))
        replay = {"action": "sign_transaction_request", "time": 2200, "sequence": 5}
        session._on_relay_message(session.dapp_pubkey_hex, replay)
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(relay.sent, [])

    def test_cancel_before_request_dropped(self):
        """A request arriving after its cancel must not open a dialog."""
        session = self._make_session()
        cancel = {"action": "sign_cancel", "time": 2000, "sequence": 6}
        session._on_relay_message(session.dapp_pubkey_hex, cancel)
        request = {"action": "sign_transaction_request", "time": 2100, "sequence": 6}
        session._on_relay_message(session.dapp_pubkey_hex, request)
        self.assertEqual(len(self.requests), 0)

    def test_cancel_drops_stored_reply(self):
        """A replay after the dapp cancelled must not be answered."""
        session = self._make_session()
        relay = _RecordingRelay()
        session.relay_threads.append(relay)
        request = {"action": "sign_transaction_request", "time": 2000, "sequence": 8}
        session._on_relay_message(session.dapp_pubkey_hex, request)
        session.send_sign_reply(8, build_sign_error(8, "User rejected"))
        cancel = {"action": "sign_cancel", "time": 2100, "sequence": 8}
        session._on_relay_message(session.dapp_pubkey_hex, cancel)
        replay = {"action": "sign_transaction_request", "time": 2200, "sequence": 8}
        session._on_relay_message(session.dapp_pubkey_hex, replay)
        self.assertEqual(len(relay.sent), 1)
        self.assertEqual(len(self.requests), 1)


class _RecordingRelay:
    def __init__(self):
        self.sent = []

    def send_message(self, msg):
        self.sent.append(msg)


class TestKeepalive(unittest.TestCase):
    def test_ping_answered_with_pong_on_every_relay(self):
        session = TestSessionDedup()._make_session()
        relays = [_RecordingRelay(), _RecordingRelay()]
        session.relay_threads = relays
        before = int(time.time())
        session._on_relay_message(
            session.dapp_pubkey_hex, {"action": "ping", "time": 1000}
        )
        after = int(time.time())
        for relay in relays:
            self.assertEqual([m["action"] for m in relay.sent], ["pong"])
            # The dapp drops messages older than its replay cutoff, so the
            # pong must carry the current time, not the ping's.
            pong_time = relay.sent[0]["time"]
            self.assertIsInstance(pong_time, int)
            self.assertGreaterEqual(pong_time, before)
            self.assertLessEqual(pong_time, after)


# BIP32 test vector 1, master xpub.
_TEST_XPUB = (
    "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu"
    "1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8"
)


class _FakeKeystore:
    xpub = _TEST_XPUB


class _FakeWallet:
    def get_keystores(self):
        return [_FakeKeystore()]


class _RecordingRelay:
    def __init__(self):
        self.sent = []

    def send_message(self, msg):
        self.sent.append(msg)


class TestReconnectDiscovery(unittest.TestCase):
    def test_reconnect_announces_dapp_not_discovered(self):
        session = TestSessionDedup()._make_session()
        session.wallet = _FakeWallet()
        relay = _RecordingRelay()
        session.relay_threads = [relay]

        session._on_relay_message(
            session.dapp_pubkey_hex,
            {"action": "dapp_ready", "wallet_discovered": True, "time": 1000},
        )
        self.assertTrue(session.dapp_discovered)

        session._on_relay_status("connected")

        ready = [m for m in relay.sent if m["action"] == "wallet_ready"]
        self.assertEqual(len(ready), 1)
        self.assertFalse(ready[0]["dapp_discovered"])

    def test_dapp_refresh_gets_wallet_ready_without_waiting_for_another_ack(self):
        for relay_reconnecting in (False, True):
            with self.subTest(relay_reconnecting=relay_reconnecting):
                session = TestSessionDedup()._make_session()
                session.wallet = _FakeWallet()
                relay = _RecordingRelay()
                session.relay_threads = [relay, _RecordingRelay()]
                session._on_relay_status("connected")
                session._on_relay_message(
                    session.dapp_pubkey_hex,
                    {"action": "dapp_ready", "wallet_discovered": True, "time": 1000},
                )
                self.assertEqual(session.state, session.ACTIVE)
                if relay_reconnecting:
                    session._on_relay_status("reconnecting", relay_index=1)
                    self.assertEqual(session.state, session.CONNECTING)

                session._on_relay_message(
                    session.dapp_pubkey_hex,
                    {"action": "dapp_ready", "wallet_discovered": False, "time": 1001},
                )

                self.assertEqual(session.state, session.ACTIVE)
                self.assertEqual(
                    [msg["dapp_discovered"] for msg in relay.sent], [False, True]
                )


class TestSessionStop(unittest.TestCase):
    """stop() must queue the disconnect before any relay thread is told to stop."""

    def _make_session(self):
        pubkey = bytes(range(32))
        secret = bytes(range(8))
        uri = (
            f"wiz://?p={bech32_padded_encode(pubkey)}&s={bech32_padded_encode(secret)}"
        )
        return WizardConnectSession(
            uri=uri,
            wallet=None,
            on_message=lambda sess, msg: None,
            on_status=lambda sess, st: None,
            on_sign_request=lambda sess, req: None,
            on_sign_cancel=lambda sess, seq: None,
            on_disconnect=lambda sess: None,
        )

    def test_stop_queues_disconnect_before_stopping_relays(self):
        session = self._make_session()
        calls = []

        class _FakeRelay:
            def __init__(self, idx):
                self.idx = idx

            def send_message(self, msg):
                calls.append((self.idx, "send", msg["action"]))

            def stop(self):
                calls.append((self.idx, "stop", None))

        session.relay_threads = [_FakeRelay(0), _FakeRelay(1)]
        session.stop()

        self.assertEqual(
            calls,
            [
                (0, "send", "disconnect"),
                (1, "send", "disconnect"),
                (0, "stop", None),
                (1, "stop", None),
            ],
        )
        self.assertEqual(session.state, session.DISCONNECTED)
        self.assertEqual(session.relay_threads, [])


class TestRejectPendingRequests(unittest.TestCase):
    """A local stop must answer unanswered requests before saying goodbye."""

    def _make_session(self):
        pubkey = bytes(range(32))
        secret = bytes(range(8))
        uri = (
            f"wiz://?p={bech32_padded_encode(pubkey)}&s={bech32_padded_encode(secret)}"
        )
        calls = []

        class _FakeRelay:
            def send_message(self, msg):
                calls.append(("send", msg))

            def stop(self):
                calls.append(("stop", None))

        session = WizardConnectSession(
            uri=uri,
            wallet=None,
            on_message=lambda sess, msg: None,
            on_status=lambda sess, st: None,
            on_sign_request=lambda sess, req: None,
            on_sign_cancel=lambda sess, seq: None,
            on_disconnect=lambda sess: None,
        )
        session.relay_threads = [_FakeRelay()]
        return session, calls

    def _deliver(self, session, msg):
        session._on_relay_message(session.dapp_pubkey_hex, msg)

    def test_local_stop_rejects_before_disconnect(self):
        session, calls = self._make_session()
        self._deliver(
            session, {"action": "sign_transaction_request", "time": 2000, "sequence": 1}
        )

        session.stop(reject_pending=True)

        self.assertEqual([kind for kind, _ in calls], ["send", "send", "stop"], calls)
        reply = calls[0][1]
        self.assertEqual(reply["action"], "sign_transaction_response")
        self.assertEqual(reply["sequence"], 1)
        self.assertEqual(reply["signedTransaction"], "")
        self.assertEqual(reply["error"], "User rejected")
        self.assertEqual(calls[1][1]["action"], "disconnect")
        self.assertEqual(session.state, session.DISCONNECTED)
        self.assertEqual(session.relay_threads, [])

    def test_stop_rejects_only_admitted_integer_sequences(self):
        session, calls = self._make_session()
        for time, sequence in ((2000, None), (2001, "a"), (2002, 1)):
            self._deliver(
                session,
                {
                    "action": "sign_transaction_request",
                    "time": time,
                    "sequence": sequence,
                },
            )

        session.stop(reject_pending=True)

        replies = [msg for kind, msg in calls if kind == "send"]
        self.assertEqual(
            [msg["action"] for msg in replies],
            ["sign_transaction_response", "disconnect"],
        )
        self.assertEqual(replies[0]["sequence"], 1)
        self.assertEqual(calls[-1], ("stop", None))
        self.assertEqual(session.relay_threads, [])

    def test_answered_request_gets_no_second_reply(self):
        session, calls = self._make_session()
        self._deliver(
            session, {"action": "sign_transaction_request", "time": 2000, "sequence": 2}
        )
        session.send_sign_reply(2, build_sign_response(2, "deadbeef"))
        calls.clear()

        session.stop(reject_pending=True)

        self.assertEqual([kind for kind, _ in calls], ["send", "stop"])
        self.assertEqual(calls[0][1]["action"], "disconnect")

    def test_cancelled_request_is_not_rejected(self):
        session, calls = self._make_session()
        self._deliver(
            session, {"action": "sign_transaction_request", "time": 2000, "sequence": 3}
        )
        self._deliver(session, {"action": "sign_cancel", "time": 2100, "sequence": 3})
        calls.clear()

        session.stop(reject_pending=True)

        sent = [msg for kind, msg in calls if kind == "send"]
        self.assertEqual([msg["action"] for msg in sent], ["disconnect"])

    def test_remote_disconnect_sends_nothing(self):
        session, calls = self._make_session()
        self._deliver(
            session, {"action": "sign_transaction_request", "time": 2000, "sequence": 4}
        )
        calls.clear()

        self._deliver(session, {"action": "disconnect", "time": 2200})

        self.assertEqual(calls, [("stop", None)])


if __name__ == "__main__":
    unittest.main()
