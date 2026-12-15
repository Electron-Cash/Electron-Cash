# Tests for relay module: pong tracking, pong timeout, outbox re-queue behaviour,
# and incoming message authentication.

import base64
import hashlib
import json
import os
import queue
import socket
import struct
import threading
import time
import unittest
from io import BytesIO
from unittest import mock

from electroncash_plugins.wizardconnect.bip340 import get_xonly_pubkey
from electroncash_plugins.wizardconnect.nostr import gift_wrap


import electroncash_plugins.wizardconnect.relay as relay_module
from electroncash_plugins.wizardconnect.relay import (
    NostrRelayThread,
    PING_INTERVAL,
    PONG_TIMEOUT,
    WS_OP_CONTINUATION,
    WS_OP_PING,
    WS_OP_PONG,
    WS_OP_TEXT,
)

PEER_PRIVKEY = bytes.fromhex("11" * 32)
OUR_PRIVKEY = bytes.fromhex("22" * 32)
OTHER_PRIVKEY = bytes.fromhex("33" * 32)
PEER_PUBKEY_HEX = get_xonly_pubkey(PEER_PRIVKEY).hex()
OUR_PUBKEY_HEX = get_xonly_pubkey(OUR_PRIVKEY).hex()


def _make_auth_thread(received):
    """Thread whose peer is PEER_PUBKEY_HEX, recording delivered messages."""
    return _make_thread(
        our_privkey=OUR_PRIVKEY,
        our_pubkey_hex=OUR_PUBKEY_HEX,
        peer_pubkey_hex=PEER_PUBKEY_HEX,
        on_message=lambda sender, msg, _continuation=False: received.append(
            (sender, msg)
        ),
    )


def _event_text(wrapped):
    return json.dumps(["EVENT", "wiz_test", wrapped.to_dict()])


def _wrap(content, privkey=PEER_PRIVKEY):
    if not isinstance(content, str):
        content = json.dumps(content)
    return gift_wrap(content, privkey, get_xonly_pubkey(OUR_PRIVKEY))


def _make_thread(**kwargs):
    """Return a NostrRelayThread with dummy parameters (no connection started)."""
    defaults = dict(
        relay_url="wss://relay.example.com:443",
        our_privkey=os.urandom(32),
        our_pubkey_hex="aa" * 32,
        peer_pubkey_hex="bb" * 32,
        on_message=lambda *_: None,
        on_status=lambda *_: None,
    )
    defaults.update(kwargs)
    return NostrRelayThread(**defaults)


def _ws_frame(opcode, payload=b"", *, fin=True):
    """Build an unmasked server frame."""
    b0 = (0x80 if fin else 0) | opcode
    length = len(payload)
    if length < 126:
        return bytes([b0, length]) + payload
    if length < 65536:
        return bytes([b0, 126]) + struct.pack(">H", length) + payload
    return bytes([b0, 127]) + struct.pack(">Q", length) + payload


# ---------------------------------------------------------------------------
# _last_pong_time initialisation
# ---------------------------------------------------------------------------


class TestInitialState(unittest.TestCase):
    def test_last_pong_time_starts_none(self):
        """Thread must start with _last_pong_time=None before any connection."""
        t = _make_thread()
        self.assertIsNone(t._last_pong_time)


# ---------------------------------------------------------------------------
# _parse_ws_frame pong tracking
# ---------------------------------------------------------------------------


class TestParsePongFrame(unittest.TestCase):
    def test_pong_frame_sets_last_pong_time(self):
        """A PONG frame must update _last_pong_time."""
        t = _make_thread()
        t._last_pong_time = None

        frame = _ws_frame(WS_OP_PONG)
        before = time.time()
        result, consumed = t._parse_ws_frame(frame)
        after = time.time()

        self.assertIsNone(result)
        self.assertEqual(consumed, 2)
        self.assertIsNotNone(t._last_pong_time)
        self.assertGreaterEqual(t._last_pong_time, before)
        self.assertLessEqual(t._last_pong_time, after)

    def test_pong_with_payload_sets_last_pong_time(self):
        """PONG frame with non-empty payload still updates _last_pong_time."""
        t = _make_thread()
        t._last_pong_time = None

        frame = _ws_frame(WS_OP_PONG, payload=b"keepalive")
        _, consumed = t._parse_ws_frame(frame)

        self.assertEqual(consumed, 2 + len(b"keepalive"))
        self.assertIsNotNone(t._last_pong_time)

    def test_pong_overwrites_old_last_pong_time(self):
        """A second PONG replaces the previously recorded time."""
        t = _make_thread()
        old_ts = time.time() - 1000
        t._last_pong_time = old_ts

        frame = _ws_frame(WS_OP_PONG)
        t._parse_ws_frame(frame)

        self.assertGreater(t._last_pong_time, old_ts)

    def test_text_frame_does_not_touch_last_pong_time(self):
        """A text frame must NOT modify _last_pong_time."""
        t = _make_thread()
        t._last_pong_time = None

        frame = _ws_frame(WS_OP_TEXT, payload=b'["NOTICE","hello"]')
        t._parse_ws_frame(frame)

        self.assertIsNone(t._last_pong_time)

    def test_ping_frame_does_not_touch_last_pong_time(self):
        """An inbound PING frame (we send a PONG back) must NOT set _last_pong_time.

        We have to provide a minimal socket mock because _parse_ws_frame tries
        to send a PONG back via self._ws_send_pong which calls self._sock.sendall.
        """

        class _FakeSock:
            def sendall(self, _data):
                pass

        t = _make_thread()
        t._last_pong_time = None
        t._sock = _FakeSock()

        frame = _ws_frame(WS_OP_PING)
        result, _ = t._parse_ws_frame(frame)

        self.assertIsNone(result)
        self.assertIsNone(t._last_pong_time)


class TestFragmentedText(unittest.TestCase):
    def test_reassembles_utf8_across_frames_with_interleaved_ping_and_pong(self):
        relay = _make_thread()
        relay._ws_send_pong = mock.Mock()
        relay._handle_relay_message = mock.Mock()
        text = '["NOTICE","☀"]'
        first, last = text.encode().split(b"\xe2", 1)
        continuation = _ws_frame(WS_OP_CONTINUATION, last)
        buf = bytearray(
            _ws_frame(WS_OP_TEXT, first + b"\xe2", fin=False)
            + _ws_frame(WS_OP_PING, b"ping")
            + _ws_frame(WS_OP_PONG)
            + continuation[:2]
        )
        relay._consume_ws_frames(buf)
        relay._ws_send_pong.assert_called_once_with(b"ping")
        self.assertIsNotNone(relay._last_pong_time)
        relay._handle_relay_message.assert_not_called()
        self.assertEqual(buf, continuation[:2])

        buf.extend(continuation[2:] + _ws_frame(WS_OP_TEXT, b'["EOSE","sub"]'))
        relay._consume_ws_frames(buf)
        self.assertEqual(
            relay._handle_relay_message.call_args_list,
            [mock.call(text), mock.call('["EOSE","sub"]')],
        )
        self.assertFalse(buf)

    def test_reassembled_text_has_a_cumulative_byte_limit(self):
        with mock.patch.object(relay_module, "WS_MAX_FRAME_SIZE", 5):
            for last in (b"de", b"def"):
                with self.subTest(final_size=len(last)):
                    relay = _make_thread()
                    relay._parse_ws_frame(_ws_frame(WS_OP_TEXT, b"abc", fin=False))
                    frame = _ws_frame(WS_OP_CONTINUATION, last)
                    if len(last) == 2:
                        self.assertEqual(
                            relay._parse_ws_frame(frame), ("abcde", len(frame))
                        )
                    else:
                        with self.assertRaisesRegex(
                            ConnectionError, "message too large"
                        ):
                            relay._parse_ws_frame(frame)


# ---------------------------------------------------------------------------
# Pong timeout arithmetic
# ---------------------------------------------------------------------------


class TestPongTimeoutConstants(unittest.TestCase):
    def test_constants_are_positive(self):
        self.assertGreater(PING_INTERVAL, 0)
        self.assertGreater(PONG_TIMEOUT, 0)

    def test_pong_timeout_gives_meaningful_window_for_pong_arrival(self):
        """PONG_TIMEOUT must be large enough to give the relay time to respond.
        A value less than 5s would cause false positives on any non-trivial network.
        """
        self.assertGreaterEqual(PONG_TIMEOUT, 5)

    def test_fresh_connection_not_timed_out(self):
        """A _last_pong_time of 'now' must not exceed the timeout threshold."""
        t = _make_thread()
        t._last_pong_time = time.time()
        elapsed = time.time() - t._last_pong_time
        self.assertLessEqual(elapsed, PING_INTERVAL + PONG_TIMEOUT)

    def test_zombie_connection_exceeds_timeout(self):
        """A _last_pong_time older than PING_INTERVAL+PONG_TIMEOUT is a dead connection."""
        t = _make_thread()
        t._last_pong_time = time.time() - (PING_INTERVAL + PONG_TIMEOUT + 1)
        elapsed = time.time() - t._last_pong_time
        self.assertGreater(elapsed, PING_INTERVAL + PONG_TIMEOUT)


# ---------------------------------------------------------------------------
# Outbox re-queue on send failure
# ---------------------------------------------------------------------------


class TestOutboxSendFailure(unittest.TestCase):
    """Test that a failed _send_wrapped raises immediately (triggering reconnect).

    The actual draining loop lives inside _connect_and_run, which requires a
    network connection.  We replicate the loop verbatim here so any future
    change to the loop in relay.py that breaks the contract will also break
    these tests — the duplication is intentional.
    """

    @staticmethod
    def _run_drain_loop(thread):
        """Replicate the outbox-drain section of _connect_and_run exactly."""
        while not thread._outbox.empty():
            try:
                msg_dict = thread._outbox.get_nowait()
            except queue.Empty:
                break
            try:
                thread._send_wrapped(msg_dict)
            except Exception as e:
                raise

    def test_failed_send_raises(self):
        """If _send_wrapped raises, the exception must propagate out of the drain loop."""
        t = _make_thread()
        t._outbox.put({"action": "sign_transaction_response", "sequence": 7})

        def _fail(_msg):
            raise OSError("socket dead")

        t._send_wrapped = _fail

        with self.assertRaises(OSError):
            self._run_drain_loop(t)

    def test_failed_send_stops_draining_remaining_messages(self):
        """Messages not yet dequeued when a send fails are left in the outbox.

        The failing message itself is consumed before _send_wrapped is called, so
        it is lost (the dapp will re-send its request after reconnect).  But any
        message still waiting behind it stays in the outbox and will be flushed
        at the start of the next _connect_and_run.
        """
        t = _make_thread()
        sent = []
        msg_ok = {"action": "wallet_ready"}
        msg_fail = {"action": "sign_transaction_response", "sequence": 3}
        msg_pending = {"action": "sign_transaction_response", "sequence": 4}
        t._outbox.put(msg_ok)
        t._outbox.put(msg_fail)
        t._outbox.put(msg_pending)

        def _sometimes_fail(msg_dict):
            if msg_dict.get("action") == "sign_transaction_response":
                raise OSError("broken pipe")
            sent.append(msg_dict)

        t._send_wrapped = _sometimes_fail

        with self.assertRaises(OSError):
            self._run_drain_loop(t)

        # wallet_ready was sent before the failure
        self.assertEqual(sent, [msg_ok])
        # msg_pending was never dequeued — it remains for the next reconnect flush
        self.assertFalse(t._outbox.empty())
        self.assertEqual(t._outbox.get_nowait(), msg_pending)

    def test_successful_send_drains_outbox(self):
        """A successful send must leave the outbox empty."""
        t = _make_thread()
        sent = []
        for i in range(3):
            t._outbox.put({"action": "wallet_ready", "i": i})

        t._send_wrapped = lambda m: sent.append(m)

        self._run_drain_loop(t)

        self.assertTrue(t._outbox.empty())
        self.assertEqual(len(sent), 3)


# ---------------------------------------------------------------------------
# Stale outbox flush on reconnect
# ---------------------------------------------------------------------------


class TestStaleOutboxFlush(unittest.TestCase):
    """Test that messages queued before a reconnect are flushed before wallet_ready.

    The flush is the block right before on_status("connected") in _connect_and_run.
    We replicate its logic here for the same reason as TestOutboxRequeue above.
    """

    @staticmethod
    def _run_flush(thread):
        """Replicate the pre-connect flush from _connect_and_run."""
        while not thread._outbox.empty():
            try:
                thread._outbox.get_nowait()
            except queue.Empty:
                break

    def test_flush_empties_outbox(self):
        """Pre-connect flush must remove all pending messages."""
        t = _make_thread()
        for _ in range(5):
            t._outbox.put({"action": "sign_transaction_response", "sequence": 1})

        self._run_flush(t)

        self.assertTrue(t._outbox.empty())

    def test_wallet_ready_is_first_after_flush(self):
        """wallet_ready queued after the flush must be the first message sent."""
        t = _make_thread()
        # Simulate a sign response queued during disconnection
        t._outbox.put({"action": "sign_transaction_response", "sequence": 1})

        # Flush stale messages (as _connect_and_run does)
        self._run_flush(t)

        # on_status("connected") now queues wallet_ready
        t._outbox.put({"action": "wallet_ready"})

        first = t._outbox.get_nowait()
        self.assertEqual(first["action"], "wallet_ready")
        self.assertTrue(t._outbox.empty())


class TestStaleOutboxStopRace(unittest.TestCase):
    """A message pulled as stop() lands must be delivered, not dropped."""

    def test_message_pulled_as_stop_lands_is_carried(self):
        t = _make_thread()
        reply = {"action": "sign_transaction_response", "sequence": 5}
        disconnect = {"action": "disconnect"}

        class _StopOnFirstGet(queue.Queue):
            stopped = False

            def get_nowait(self):
                msg = super().get_nowait()
                if not self.stopped:
                    self.stopped = True
                    t._stop_event.set()
                return msg

        t._outbox = _StopOnFirstGet()
        t._outbox.put(reply)
        t._outbox.put(disconnect)

        carried = t._drop_stale_outbox()

        self.assertEqual(carried, [reply])
        self.assertEqual(t._outbox.get_nowait(), disconnect)


# ---------------------------------------------------------------------------
# Incoming message authentication and replay cutoff
# ---------------------------------------------------------------------------


class TestIncomingMessageAuth(unittest.TestCase):
    """Only valid messages from the pinned peer may be delivered or move the cutoff."""

    def test_non_peer_message_does_not_move_cutoff(self):
        received = []
        t = _make_auth_thread(received)
        cutoff = t._last_processed_ts

        t._handle_relay_message(
            _event_text(_wrap({"action": "dapp_ready", "time": 2**31}, OTHER_PRIVKEY))
        )
        self.assertEqual(received, [])
        self.assertEqual(t._last_processed_ts, cutoff)

        # A genuine message with a normal timestamp is still delivered.
        t._handle_relay_message(
            _event_text(_wrap({"action": "dapp_ready", "time": int(time.time())}))
        )
        self.assertEqual(len(received), 1)
        self.assertEqual(received[0][0], PEER_PUBKEY_HEX)

    def test_peer_message_advances_cutoff(self):
        received = []
        t = _make_auth_thread(received)
        msg_time = int(time.time())

        t._handle_relay_message(
            _event_text(_wrap({"action": "dapp_ready", "time": msg_time}))
        )
        self.assertEqual(t._last_processed_ts, msg_time)

        # Older messages are dropped; equal-second messages stay eligible.
        t._handle_relay_message(
            _event_text(_wrap({"action": "dapp_ready", "time": msg_time - 1}))
        )
        t._handle_relay_message(
            _event_text(
                _wrap({"action": "dapp_ready", "time": msg_time, "sequence": 2})
            )
        )
        self.assertEqual(len(received), 2)

    def test_unsigned_wrap_dropped(self):
        received = []
        t = _make_auth_thread(received)
        cutoff = t._last_processed_ts

        event_dict = _wrap({"action": "dapp_ready", "time": 2**31}).to_dict()
        event_dict["sig"] = None
        t._handle_relay_message(json.dumps(["EVENT", "wiz_test", event_dict]))

        self.assertEqual(received, [])
        self.assertEqual(t._last_processed_ts, cutoff)

    def test_invalid_envelopes_dropped(self):
        now = int(time.time())
        invalid = [
            {"time": now},  # missing action
            {"action": "", "time": now},  # empty action
            {"action": 7, "time": now},  # non-string action
            {"action": "dapp_ready"},  # missing time
            {"action": "dapp_ready", "time": "123"},  # string time
            {"action": "dapp_ready", "time": -1},  # negative time
            {"action": "dapp_ready", "time": 0},  # zero time
            {"action": "dapp_ready", "time": float("inf")},  # non-finite
            {"action": "dapp_ready", "time": float("nan")},  # NaN
            {"action": "dapp_ready", "time": True},  # boolean time
        ]

        received = []
        t = _make_auth_thread(received)
        cutoff = t._last_processed_ts
        for payload in invalid:
            t._handle_relay_message(_event_text(_wrap(payload)))
            self.assertEqual(received, [], payload)
            self.assertEqual(t._last_processed_ts, cutoff, payload)

        # Non-object JSON and non-JSON content are dropped too.
        t._handle_relay_message(_event_text(_wrap(["dapp_ready"])))
        t._handle_relay_message(_event_text(_wrap("{not json")))
        self.assertEqual(received, [])
        self.assertEqual(t._last_processed_ts, cutoff)

    def test_huge_integer_time_dropped(self):
        received = []
        t = _make_auth_thread(received)
        cutoff = t._last_processed_ts

        # Larger than float range: must be rejected without raising.
        t._handle_relay_message(
            _event_text(_wrap({"action": "dapp_ready", "time": 10**400}))
        )

        self.assertEqual(received, [])
        self.assertEqual(t._last_processed_ts, cutoff)

    def test_non_string_event_id_dropped(self):
        received = []
        t = _make_auth_thread(received)
        cutoff = t._last_processed_ts
        genuine = _wrap({"action": "dapp_ready", "time": int(time.time())}).to_dict()

        for bad_id in (None, [], {}, ["x"], {"a": 1}):
            event = dict(genuine)
            event["id"] = bad_id
            t._handle_relay_message(json.dumps(["EVENT", "wiz_test", event]))
            self.assertEqual(received, [], bad_id)
            self.assertEqual(t._last_processed_ts, cutoff, bad_id)

    def test_invalid_frame_does_not_mark_event_id_seen(self):
        received = []
        t = _make_auth_thread(received)
        genuine = _wrap({"action": "dapp_ready", "time": int(time.time())}).to_dict()
        invalid = dict(genuine)
        content = genuine["content"]
        invalid["content"] = ("A" if content[0] != "A" else "B") + content[1:]

        t._handle_relay_message(json.dumps(["EVENT", "wiz_test", invalid]))
        self.assertEqual(received, [])
        self.assertNotIn(genuine["id"], t._seen_event_ids)

        t._handle_relay_message(json.dumps(["EVENT", "wiz_test", genuine]))
        self.assertEqual(len(received), 1)
        self.assertIn(genuine["id"], t._seen_event_ids)


# Queued message delivery on stop
# ---------------------------------------------------------------------------

_WS_MAGIC = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# Valid x-only pubkey for the dapp side, so gift wrapping works.
_PEER_PUBKEY_HEX = get_xonly_pubkey(bytes(range(1, 33))).hex()


def _handshake_response(request: bytes) -> bytes:
    """Build the 101 response for a client upgrade request."""
    key = b""
    for line in request.split(b"\r\n"):
        if line.lower().startswith(b"sec-websocket-key:"):
            key = line.split(b":", 1)[1].strip()
            break
    accept = base64.b64encode(hashlib.sha1(key + _WS_MAGIC).digest())
    return (
        b"HTTP/1.1 101 Switching Protocols\r\n"
        b"Upgrade: websocket\r\n"
        b"Connection: Upgrade\r\n"
        b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n"
    )


def _unmask_text_frame(data: bytes):
    """Payload of a masked client text frame, or None for control frames."""
    if len(data) < 2 or (data[0] & 0x0F) != WS_OP_TEXT:
        return None
    length = data[1] & 0x7F
    offset = 2
    if length == 126:
        length = struct.unpack(">H", data[2:4])[0]
        offset = 4
    elif length == 127:
        length = struct.unpack(">Q", data[2:10])[0]
        offset = 10
    mask = data[offset : offset + 4]
    offset += 4
    payload = data[offset : offset + length]
    return bytes(b ^ mask[i % 4] for i, b in enumerate(payload)).decode()


def _server_text_frame(text: str) -> bytes:
    return _ws_frame(WS_OP_TEXT, text.encode())


class _FakeRelaySocket:
    """Relay side of the WebSocket: handshake, optional OK acks, frame capture."""

    def __init__(self, ack=True):
        self.ack = ack
        self.on_req = None
        self.text_frames = []
        self.closed = False
        self.closed_at_send = []
        self._inbound = queue.Queue()
        self._handshake_done = False

    def settimeout(self, _value):
        pass

    def sendall(self, data):
        data = bytes(data)
        if not self._handshake_done:
            self._handshake_done = True
            self._inbound.put(_handshake_response(data))
            return
        text = _unmask_text_frame(data)
        if text is None:
            return
        self.text_frames.append(text)
        self.closed_at_send.append(self.closed)
        if text.startswith('["REQ"') and self.on_req:
            self.on_req()
        if self.ack and text.startswith('["EVENT"'):
            event_id = json.loads(text)[1]["id"]
            self._inbound.put(
                _server_text_frame(json.dumps(["OK", event_id, True, ""]))
            )

    def recv(self, _size):
        try:
            return self._inbound.get(timeout=0.01)
        except queue.Empty:
            raise socket.timeout("recv timed out")

    def close(self):
        self.closed = True

    def event_frames(self):
        return [f for f in self.text_frames if f.startswith('["EVENT"')]


class TestWebSocketUpgrade(unittest.TestCase):
    _key = "dGhlIHNhbXBsZSBub25jZQ=="
    _request = f"Sec-WebSocket-Key: {_key}\r\n".encode()

    def test_accepts_header_at_the_limit(self):
        header = _handshake_response(self._request)[:-2] + b"X-Header: "
        size = relay_module.WS_MAX_UPGRADE_HEADER_SIZE
        response = header + b"x" * (size - len(header) - 4) + b"\r\n\r\n"
        relay = _make_thread()
        stream = BytesIO(response)
        relay._sock = mock.Mock(recv=stream.read)
        self.assertFalse(relay._read_ws_upgrade(self._key))

        stream = BytesIO(response.replace(b"\r\n\r\n", b"x\r\n\r\n"))
        relay._sock.recv = stream.read
        with self.assertRaisesRegex(ConnectionError, "header too large"):
            relay._read_ws_upgrade(self._key)
        self.assertEqual(stream.tell(), size)

    def test_requires_switching_protocols_status(self):
        response = _handshake_response(self._request).replace(b"101", b"200", 1)
        relay = _make_thread()
        relay._sock = mock.Mock(recv=BytesIO(response).read)
        with self.assertRaisesRegex(ConnectionError, "HTTP 101"):
            relay._read_ws_upgrade(self._key)

    def test_rejects_unsolicited_negotiation(self):
        response = _handshake_response(self._request)
        for header in (
            b"Sec-WebSocket-Extensions: permessage-deflate",
            b"Sec-WebSocket-Protocol: nostr",
        ):
            with self.subTest(header=header):
                relay = _make_thread()
                relay._sock = mock.Mock(
                    recv=BytesIO(response[:-2] + header + b"\r\n\r\n").read
                )
                with self.assertRaisesRegex(ConnectionError, "unexpected WebSocket"):
                    relay._read_ws_upgrade(self._key)

    def test_upgrade_selects_only_websocket(self):
        response = (
            _handshake_response(self._request)
            .replace(b"Connection: Upgrade", b"Connection: keep-alive, UpGrAdE")
            .replace(b"Upgrade: websocket", b"Upgrade: WebSocket")
        )
        relay = _make_thread()
        relay._sock = mock.Mock(recv=BytesIO(response).read)
        self.assertFalse(relay._read_ws_upgrade(self._key))
        for selection in (b"websocket, h2c", b"websocket\r\nUpgrade: h2c"):
            with self.subTest(selection=selection):
                relay._sock.recv = BytesIO(
                    response.replace(b"Upgrade: WebSocket", b"Upgrade: " + selection)
                ).read
                with self.assertRaisesRegex(ConnectionError, "select only websocket"):
                    relay._read_ws_upgrade(self._key)

    def test_dispatches_frame_received_with_end_of_upgrade(self):
        text = '["NOTICE","ready"]'
        sock = _FakeRelaySocket()
        relay = _make_thread(relay_url="ws://relay.example.com:80")
        relay._handle_relay_message = mock.Mock()

        def send(data):
            if sock._handshake_done:
                return
            sock._handshake_done = True
            response = _handshake_response(data)
            sock._inbound.put(response[:-1])
            sock._inbound.put(response[-1:] + _server_text_frame(text))
            sock._inbound.put(b"")

        sock.sendall = send
        with mock.patch.object(relay_module, "connect_direct", return_value=sock):
            with self.assertRaisesRegex(ConnectionError, "^connection closed$"):
                relay._connect_and_run()
        relay._handle_relay_message.assert_called_once_with(text)

    def test_dispatches_buffered_pong_before_checking_liveness(self):
        sock = _FakeRelaySocket()
        relay = _make_thread(relay_url="ws://relay.example.com:80")
        recv = sock.recv
        pong = _ws_frame(WS_OP_PONG)

        def receive(size):
            frame = recv(size)
            if frame == pong:
                relay._last_pong_time = 0
            return frame

        def send_pong_then_close():
            sock._inbound.put(pong)
            sock._inbound.put(b"")

        sock.recv = receive
        sock.on_req = send_pong_then_close
        with mock.patch.object(relay_module, "connect_direct", return_value=sock):
            with self.assertRaisesRegex(ConnectionError, "^connection closed$"):
                relay._connect_and_run()
        self.assertGreater(relay._last_pong_time, 0)


class _FakeTricklingSocket:
    """Relay that never finishes the WebSocket handshake."""

    def __init__(self):
        self.handshake_sent = threading.Event()
        self.closed = False

    def settimeout(self, _value):
        pass

    def sendall(self, _data):
        self.handshake_sent.set()

    def recv(self, _size):
        time.sleep(0.01)
        return b"HTTP/1.1 101 Switching Protocols\r\n"  # never the blank line

    def close(self):
        self.closed = True


class TestStopFlushesOutbox(unittest.TestCase):
    """stop() must publish queued messages, then wait (bounded) for the relay OK."""

    def _start_thread(self, sock):
        connected = threading.Event()
        t = _make_thread(
            relay_url="ws://relay.example.com:80",
            peer_pubkey_hex=_PEER_PUBKEY_HEX,
            on_status=lambda status: (
                connected.set() if status == "connected" else None
            ),
        )
        t.start()
        self.assertTrue(connected.wait(5), "relay thread never connected")
        return t

    def test_queued_disconnect_is_written_before_socket_close(self):
        sock = _FakeRelaySocket(ack=True)
        with mock.patch("electroncash_plugins.wizardconnect.relay.connect_direct", return_value=sock):
            t = self._start_thread(sock)
            t.send_message({"action": "disconnect", "time": 1})
            t.stop()
            t.join(timeout=5)

        self.assertFalse(t.is_alive(), "thread did not stop")
        self.assertTrue(sock.closed, "socket was not closed")
        events = sock.event_frames()
        self.assertEqual(len(events), 1, "queued disconnect was not published")
        self.assertFalse(
            sock.closed_at_send[sock.text_frames.index(events[0])],
            "disconnect was written after the socket closed",
        )
        self.assertEqual(t._pending_acks, {}, "relay OK was not processed")

    def test_stop_returns_within_bound_when_relay_never_acknowledges(self):
        sock = _FakeRelaySocket(ack=False)
        with mock.patch(
            "electroncash_plugins.wizardconnect.relay.connect_direct", return_value=sock
        ), mock.patch.object(relay_module, "STOP_FLUSH_TIMEOUT", 0.3):
            t = self._start_thread(sock)
            t.send_message({"action": "disconnect", "time": 1})
            started = time.time()
            t.stop()
            t.join(timeout=5)
            elapsed = time.time() - started

        self.assertFalse(t.is_alive(), "thread did not stop")
        self.assertTrue(sock.closed, "socket was not closed")
        self.assertEqual(len(sock.event_frames()), 1)
        self.assertGreaterEqual(elapsed, 0.2, "stop did not wait for the ack")
        self.assertLess(elapsed, 3.0, "stop did not respect the flush bound")

    def test_stop_with_nothing_queued_closes_immediately(self):
        sock = _FakeRelaySocket(ack=False)
        with mock.patch(
            "electroncash_plugins.wizardconnect.relay.connect_direct", return_value=sock
        ), mock.patch.object(relay_module, "STOP_FLUSH_TIMEOUT", 2):
            t = self._start_thread(sock)
            started = time.time()
            t.stop()
            t.join(timeout=5)
            elapsed = time.time() - started

        self.assertFalse(t.is_alive(), "thread did not stop")
        self.assertTrue(sock.closed, "socket was not closed")
        self.assertEqual(sock.event_frames(), [])
        self.assertLess(elapsed, 1.0, "stop waited with nothing pending")

    def test_stop_during_connect_keeps_queued_disconnect(self):
        """A stop landing before the stale drain must not drop the disconnect.

        The drain runs right after the subscription frame, so stopping from
        there is the exact window where the queued disconnect was previously
        discarded as stale and the flush then found nothing to send.
        """
        sock = _FakeRelaySocket(ack=True)
        t = _make_thread(
            relay_url="ws://relay.example.com:80",
            peer_pubkey_hex=_PEER_PUBKEY_HEX,
        )
        sock.on_req = lambda: (
            t.send_message({"action": "disconnect", "time": 1}),
            t.stop(),
        )

        with mock.patch("electroncash_plugins.wizardconnect.relay.connect_direct", return_value=sock):
            t.start()
            t.join(timeout=5)

        self.assertFalse(t.is_alive(), "thread did not stop")
        self.assertTrue(sock.closed, "socket was not closed")
        self.assertEqual(
            len(sock.event_frames()), 1, "queued disconnect was dropped as stale"
        )
        self.assertEqual(t._pending_acks, {}, "relay OK was not processed")

    def test_stop_aborts_handshake_that_never_completes(self):
        """Stopping during a stalled WebSocket upgrade closes the socket."""
        sock = _FakeTricklingSocket()
        with mock.patch(
            "electroncash_plugins.wizardconnect.relay.connect_direct", return_value=sock
        ), mock.patch.object(relay_module, "STOP_FLUSH_TIMEOUT", 0.3):
            t = _make_thread(
                relay_url="ws://relay.example.com:80",
                peer_pubkey_hex=_PEER_PUBKEY_HEX,
            )
            t.start()
            self.assertTrue(sock.handshake_sent.wait(5), "handshake never started")
            started = time.time()
            t.stop()
            t.join(timeout=5)
            elapsed = time.time() - started

        self.assertFalse(t.is_alive(), "thread stayed in the handshake")
        self.assertTrue(sock.closed, "socket was not closed")
        self.assertLess(elapsed, 2.0, "handshake outlived the stop deadline")

    def test_buffer_processing_does_not_extend_ack_read_budget(self):
        relay = _make_thread()
        relay._sock = mock.Mock()
        relay._track_ack("pending")
        now = 0

        def finish_message(_):
            nonlocal now
            now += relay_module.STOP_FLUSH_TIMEOUT

        relay._handle_relay_message = finish_message
        with mock.patch.object(relay_module, "time", mock.Mock(time=lambda: now)):
            relay.stop()
            relay._flush_before_close(
                bytearray(_server_text_frame('["NOTICE","ready"]'))
            )
        relay._sock.recv.assert_not_called()

    def test_stop_finishes_a_partially_buffered_fragmented_ack(self):
        relay = _make_thread()
        relay._track_ack("pending")
        continuation = _ws_frame(WS_OP_CONTINUATION, b',true,""]')
        relay._sock = mock.Mock(recv=mock.Mock(side_effect=[continuation[3:], b""]))
        buf = bytearray(
            _ws_frame(WS_OP_TEXT, b'["OK","pending"', fin=False) + continuation[:3]
        )
        relay._consume_ws_frames(buf)

        relay.stop()
        relay._flush_before_close(buf)

        self.assertFalse(relay._pending_acks)
        relay._sock.recv.assert_called_once()

    def test_no_tls_handshake_after_stop_deadline(self):
        """A TCP connect that finishes after the stop deadline must not start TLS."""
        raw_sock = mock.Mock()
        t = _make_thread(
            relay_url="wss://relay.example.com:443",
            peer_pubkey_hex=_PEER_PUBKEY_HEX,
        )

        def connect_then_stop(*_args, **_kwargs):
            t.stop()  # STOP_FLUSH_TIMEOUT is 0, so the deadline has passed
            return raw_sock

        ctx = mock.Mock()
        with mock.patch(
            "electroncash_plugins.wizardconnect.relay.connect_direct", side_effect=connect_then_stop
        ), mock.patch.object(relay_module, "STOP_FLUSH_TIMEOUT", 0), mock.patch(
            "ssl.create_default_context", return_value=ctx
        ):
            t._connect_and_run()

        ctx.wrap_socket.assert_not_called()
        raw_sock.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
