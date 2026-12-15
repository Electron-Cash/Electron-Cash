# Nostr relay WebSocket client thread.

import base64
import hashlib
import json
import math
import os
import queue
import socket
import ssl
import struct
import threading
import time

from electroncash.interface import ca_path
from electroncash.util import PrintError

from . import nostr
from .proxy import connect_direct, connect_via_proxy

# WebSocket opcodes
WS_OP_CONTINUATION = 0x0
WS_OP_TEXT = 0x1
WS_OP_CLOSE = 0x8
WS_OP_PING = 0x9
WS_OP_PONG = 0xA

# Maximum inbound payload bytes in a frame or reassembled text message (1 MiB).
WS_MAX_FRAME_SIZE = 1_048_576

# How often to send a WebSocket ping (seconds)
PING_INTERVAL = 30
# How long to wait for a pong before treating the connection as dead (seconds)
PONG_TIMEOUT = 35

# How long a stopping thread spends flushing queued messages and waiting for the
# relay to acknowledge them before closing the socket (seconds).
STOP_FLUSH_TIMEOUT = 5

# Overall deadline for the WebSocket handshake read (seconds), so a server that
# trickles bytes cannot hold the thread in the connect phase forever.
HANDSHAKE_TIMEOUT = 30
WS_MAX_UPGRADE_HEADER_SIZE = 16 * 1024


def is_acceptable_message(msg_dict) -> bool:
    """Require a nonempty action and a positive, finite Unix time."""
    if not isinstance(msg_dict, dict):
        return False
    action = msg_dict.get("action")
    msg_time = msg_dict.get("time")
    if not isinstance(action, str) or not action:
        return False
    if not isinstance(msg_time, (int, float)) or isinstance(msg_time, bool):
        return False
    try:
        return math.isfinite(msg_time) and msg_time > 0
    except OverflowError:
        # Integers too large to convert to float are not a usable time.
        return False


class NostrRelayThread(threading.Thread, PrintError):
    """Background thread that maintains a WebSocket connection to a Nostr relay.

    Handles NIP-17 gift wrap encryption/decryption transparently.
    Communicates with the UI thread via callbacks (must be thread-safe, e.g. pyqtSignal).
    """

    def __init__(
        self,
        relay_url: str,
        our_privkey: bytes,
        our_pubkey_hex: str,
        peer_pubkey_hex: str,
        on_message,
        on_status,
        is_chunk_continuation=None,
        get_proxy=None,
        on_stale_sign_cancel=None,
    ):
        """
        relay_url: e.g. "wss://relay.cauldron.quest:443"
        our_privkey: 32-byte Nostr private key
        our_pubkey_hex: hex string of our x-only pubkey
        peer_pubkey_hex: hex string of the dapp's x-only pubkey
        on_message: callback(sender_pubkey_hex: str, msg_dict: dict,
            continuation: bool) — called from this thread
        on_status: callback(status: str) — "connected", "disconnected", "reconnecting"
        is_chunk_continuation: callback(msg_dict: dict) -> bool — true when the
            message continues an already-open chunk reassembly; such messages
            are exempt from the replay cutoff.
        on_stale_sign_cancel: callback(msg_dict: dict) -> bool — applies an older
            cancellation only to a pending or queued request, without moving the cutoff.
        """
        threading.Thread.__init__(self)
        PrintError.__init__(self)
        self.daemon = True

        self.relay_url = relay_url
        self.our_privkey = our_privkey
        self.our_pubkey_hex = our_pubkey_hex
        self.peer_pubkey_hex = peer_pubkey_hex
        self.on_message = on_message
        self.on_status = on_status
        self.is_chunk_continuation = is_chunk_continuation
        self._get_proxy = get_proxy
        self.on_stale_sign_cancel = on_stale_sign_cancel

        self._outbox = queue.Queue()
        self._stop_event = threading.Event()
        self._sock = None
        self._ws_text_fragments = None
        self._sub_id = "wiz_" + os.urandom(4).hex()
        self._last_processed_ts = int(time.time()) - 2
        self._seen_event_ids = set()

        self._reconnect_interval = 5.0
        self._last_pong_time = None
        self._pending_acks = {}  # event_id -> send time, until the relay says OK
        self._stop_deadline = None

    def stop(self):
        """Request shutdown.

        The thread keeps the connection open long enough to deliver messages
        already in the outbox and see the relay acknowledge them, bounded by
        STOP_FLUSH_TIMEOUT from this call. Nothing new is accepted afterwards.
        """
        self._stop_deadline = time.time() + STOP_FLUSH_TIMEOUT
        self._stop_event.set()

    def _stop_deadline_passed(self) -> bool:
        """True once the shutdown window opened by stop() has elapsed."""
        return self._stop_deadline is not None and time.time() >= self._stop_deadline

    def send_message(self, msg_dict: dict):
        """Enqueue a message for sending (thread-safe)."""
        self._outbox.put(msg_dict)

    def run(self):
        self.print_error("relay thread started")
        while not self._stop_event.is_set():
            try:
                self._connect_and_run()
            except Exception as e:
                self.print_error(f"relay error: {e}")
            finally:
                self._close_socket()
                if not self._stop_event.is_set():
                    self.on_status("reconnecting")
                    self._last_processed_ts = int(time.time())
                    self._stop_event.wait(self._reconnect_interval)
        self.on_status("disconnected")
        self.print_error("relay thread stopped")

    def _connect_and_run(self):
        """Connect to relay and run the message loop."""
        # Parse URL
        url = self.relay_url
        if url.startswith("wss://"):
            host_port = url[6:]
            use_ssl = True
        elif url.startswith("ws://"):
            host_port = url[5:]
            use_ssl = False
        else:
            raise ValueError(f"unsupported relay URL: {url}")

        host_port = host_port.rstrip("/")
        if ":" in host_port:
            host, port_str = host_port.rsplit(":", 1)
            port = int(port_str)
        else:
            host = host_port
            port = 443 if use_ssl else 80

        # TCP + SSL connect
        proxy = self._get_proxy() if self._get_proxy is not None else None
        if proxy is None:
            raw_sock = connect_direct((host, port), timeout=10)
        else:
            raw_sock = connect_via_proxy((host, port), 10, proxy)
        if use_ssl:
            # Don't start TLS once the shutdown window has closed, and keep the
            # TLS handshake within whatever is left of it.
            if self._stop_event.is_set():
                if self._stop_deadline_passed():
                    raw_sock.close()
                    return
                raw_sock.settimeout(max(0.1, self._stop_deadline - time.time()))
            # Use the CA bundle Electron Cash ships; the macOS app has no
            # system trust store that Python can read.
            ctx = ssl.create_default_context(cafile=ca_path)
            self._sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            self._sock = raw_sock
        self._sock.settimeout(0.5)

        # Abandon a connection attempt whose shutdown window already closed.
        if self._stop_event.is_set() and self._stop_deadline_passed():
            return

        # WebSocket handshake
        ws_key = base64.b64encode(os.urandom(16)).decode()
        handshake = (
            f"GET / HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"\r\n"
        )
        self._sock.sendall(handshake.encode())

        recv_buf = self._read_ws_upgrade(ws_key)

        self.print_error(f"connected to {host}:{port}")

        # Acks for events published on a previous socket can never arrive.
        self._pending_acks.clear()

        # If stop arrived during connection setup, try sending the queued
        # messages within the remaining window instead of announcing the session.
        if self._stop_event.is_set():
            self._flush_before_close(recv_buf)
            return

        # Subscribe to kind 1059 events for our pubkey
        sub_msg = json.dumps(
            ["REQ", self._sub_id, {"kinds": [1059], "#p": [self.our_pubkey_hex]}]
        )
        self._ws_send_text(sub_msg)

        # Drop messages left in the outbox from the previous connection: they
        # are stale, and wallet_ready (queued just below) must go first.
        carried = self._drop_stale_outbox()

        # Notify session we're connected — this queues wallet_ready in _outbox.
        # We do this AFTER sending REQ so the subscription is active before
        # the wallet_ready event is published.
        self._last_pong_time = time.time()  # treat connect itself as a liveness signal
        if self._stop_event.is_set():
            self._flush_before_close(recv_buf, carried=carried)
            return
        self.on_status("connected")
        # A carried disconnect is not stale, but it must go after wallet_ready.
        for msg_dict in carried:
            self._outbox.put(msg_dict)

        # Main loop
        last_ping_time = time.time()
        last_heartbeat = time.time()
        while True:
            if self._stop_event.is_set():
                self._flush_before_close(recv_buf)
                break

            self._consume_ws_frames(recv_buf)
            if self._stop_event.is_set():
                continue

            # Heartbeat log every 60s to confirm loop is running
            now = time.time()
            if now - last_heartbeat > 60:
                self.print_error("relay loop heartbeat")
                last_heartbeat = now

            # Send WebSocket ping every PING_INTERVAL seconds to keep connection alive
            if now - last_ping_time > PING_INTERVAL:
                try:
                    self._ws_send_ping()
                    last_ping_time = now
                except Exception as exc:
                    raise ConnectionError("ping failed") from exc

            # Reconnect if a ping interval plus its timeout has elapsed
            # since the last pong (or since connecting before the first pong).
            if (
                self._last_pong_time is not None
                and now - self._last_pong_time > PING_INTERVAL + PONG_TIMEOUT
            ):
                raise ConnectionError(
                    f"pong timeout ({PING_INTERVAL + PONG_TIMEOUT}s) — connection appears dead"
                )

            # A failed send drops the dequeued message and triggers reconnect.
            # On request retry, the session can replay a sign reply still in
            # memory, or try already_answered if only the outcome remains.
            # The fallback is best effort, once per connection cycle.
            while not self._outbox.empty():
                try:
                    msg_dict = self._outbox.get_nowait()
                except queue.Empty:
                    break
                try:
                    self._send_wrapped(msg_dict)
                except Exception as e:
                    self.print_error(f"send error: {e}")
                    raise

            try:
                data = self._sock.recv(65536)
                if not data:
                    raise ConnectionError("connection closed")
                recv_buf.extend(data)
            except socket.timeout:
                continue
            except ssl.SSLWantReadError:
                continue

    def _read_ws_upgrade(self, ws_key: str) -> bytearray:
        """Read and validate the upgrade, keeping any bytes after the headers."""
        deadline = time.monotonic() + HANDSHAKE_TIMEOUT
        response = bytearray()
        while len(response) < WS_MAX_UPGRADE_HEADER_SIZE:
            stop_deadline = self._stop_deadline
            if stop_deadline is not None:
                stop_remaining = stop_deadline - time.time()
                if stop_remaining <= 0:
                    raise ConnectionError("stop deadline passed during handshake")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ConnectionError("WebSocket handshake timed out")
            if stop_deadline is not None:
                remaining = min(remaining, stop_remaining)
            self._sock.settimeout(min(0.5, remaining))
            search_from = max(0, len(response) - 3)
            try:
                chunk = self._sock.recv(
                    min(4096, WS_MAX_UPGRADE_HEADER_SIZE - len(response))
                )
            except (socket.timeout, ssl.SSLWantReadError):
                continue
            if not chunk:
                raise ConnectionError("connection closed during handshake")
            response.extend(chunk)
            header_end = response.find(b"\r\n\r\n", search_from)
            if header_end != -1:
                break
        else:
            raise ConnectionError("WebSocket upgrade header too large")

        status, *fields = bytes(response[:header_end]).split(b"\r\n")
        if status.split(b" ", 2)[:2] != [b"HTTP/1.1", b"101"]:
            raise ConnectionError("WebSocket upgrade did not return HTTP 101")
        headers = {}
        for field in fields:
            name, separator, value = field.partition(b":")
            if not separator:
                raise ConnectionError("malformed WebSocket upgrade header")
            headers.setdefault(name.lower(), []).append(value.strip())
        if (
            b"sec-websocket-extensions" in headers
            or b"sec-websocket-protocol" in headers
        ):
            raise ConnectionError("unexpected WebSocket extension or subprotocol")
        upgrade = headers.get(b"upgrade", ())
        if len(upgrade) != 1 or upgrade[0].lower() != b"websocket":
            raise ConnectionError("WebSocket upgrade must select only websocket")
        if not any(
            token.strip().lower() == b"upgrade"
            for value in headers.get(b"connection", ())
            for token in value.split(b",")
        ):
            raise ConnectionError("missing WebSocket Connection upgrade token")
        expected_accept = base64.b64encode(
            hashlib.sha1(
                (ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()
            ).digest()
        )
        if headers.get(b"sec-websocket-accept") != [expected_accept]:
            raise ConnectionError("WebSocket handshake Sec-WebSocket-Accept mismatch")
        del response[: header_end + 4]
        self._sock.settimeout(0.5)
        return response

    def _consume_ws_frames(self, buf: bytearray):
        """Dispatch complete messages and retain an incomplete frame in buf."""
        pos = 0
        while len(buf) - pos >= 2:
            if self._stop_deadline_passed():
                break
            text, consumed = self._parse_ws_frame(buf, pos)
            if not consumed:
                break
            pos += consumed
            if text is not None:
                try:
                    self._handle_relay_message(text)
                except Exception as e:
                    self.print_error(f"message handling error: {e}")
        del buf[:pos]

    def _drop_stale_outbox(self) -> list:
        """Discard messages queued for a previous connection.

        A queued disconnect is never stale — it is the last thing the peer
        needs — so it is returned instead. Draining also stops as soon as
        stop() is requested, leaving the rest for _flush_before_close. A
        message pulled just as stop() lands is carried rather than dropped;
        it was queued for the final flush that the disconnect belongs to.
        Returned messages keep their original order and must be delivered
        first.
        """
        carried = []
        while not self._outbox.empty():
            if self._stop_event.is_set():
                break  # leave the rest for the flush
            try:
                msg_dict = self._outbox.get_nowait()
            except queue.Empty:
                break
            if self._stop_event.is_set():
                carried.append(msg_dict)
                continue
            if msg_dict.get("action") == "disconnect":
                carried.append(msg_dict)
                continue
            self.print_error(
                f"dropping stale outbox message: {msg_dict.get('action', '?')}"
            )
        return carried

    def _flush_before_close(self, recv_buf=None, carried=()):
        """Deliver queued outbound messages and await relay acknowledgement.

        Called from the relay loop once stop() is requested, while the socket is
        still open. Sends messages pulled out of the stale drain, then everything
        left in the outbox, then reads frames until every event the relay has not
        yet acknowledged is answered with OK (accepted or rejected) or the
        stop() deadline expires, so an unreachable relay cannot hold the socket
        open. Nothing new is queued by this method.
        """
        deadline = self._stop_deadline
        if deadline is None:
            deadline = time.time() + STOP_FLUSH_TIMEOUT
        if time.time() >= deadline:
            self.print_error("stop deadline passed; closing without flushing")
            return
        for msg_dict in carried:
            try:
                self._send_wrapped(msg_dict)
            except Exception as e:
                self.print_error(f"send error while stopping: {e}")
                return
        while not self._outbox.empty():
            try:
                msg_dict = self._outbox.get_nowait()
            except queue.Empty:
                break
            try:
                self._send_wrapped(msg_dict)
            except Exception as e:
                self.print_error(f"send error while stopping: {e}")
                return

        if not self._pending_acks:
            return
        if recv_buf is None:
            recv_buf = bytearray()
        self.print_error(f"waiting for {len(self._pending_acks)} relay ack(s)")
        while self._pending_acks:
            self._consume_ws_frames(recv_buf)
            if not self._pending_acks:
                break
            remaining = deadline - time.time()
            if remaining <= 0:
                self.print_error(
                    f"gave up waiting for {len(self._pending_acks)} relay ack(s)"
                )
                return
            try:
                self._sock.settimeout(min(0.5, remaining))
                data = self._sock.recv(65536)
                if not data:
                    raise ConnectionError("connection closed")
            except socket.timeout:
                continue
            except ssl.SSLWantReadError:
                continue
            recv_buf.extend(data)
        self.print_error("queued messages acknowledged")

    def _send_wrapped(self, msg_dict: dict):
        """Gift-wrap and send a message to the peer. Returns the event id."""
        action = msg_dict.get("action", "?")
        self.print_error(f"sending {action}")
        content_json = json.dumps(msg_dict, separators=(",", ":"), ensure_ascii=False)
        peer_pubkey = bytes.fromhex(self.peer_pubkey_hex)
        wrapped = nostr.gift_wrap(content_json, self.our_privkey, peer_pubkey)
        event_json = json.dumps(["EVENT", wrapped.to_dict()], separators=(",", ":"))
        self._ws_send_text(event_json)
        self.print_error(f"sent {action} (event {wrapped.event_id[:16]}...)")
        self._track_ack(wrapped.event_id)
        return wrapped.event_id

    def _track_ack(self, event_id: str):
        """Remember an event the relay has not acknowledged yet."""
        now = time.time()
        self._pending_acks[event_id] = now
        if len(self._pending_acks) > 256:
            self._pending_acks = {
                eid: ts for eid, ts in self._pending_acks.items() if now - ts < 60
            }

    def _handle_relay_message(self, text: str):
        """Handle a text message from the relay."""
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            return

        if not isinstance(parsed, list) or len(parsed) < 2:
            return

        msg_type = parsed[0]

        if msg_type == "EVENT" and len(parsed) >= 3:
            event_dict = parsed[2] if len(parsed) > 2 else parsed[1]
            if not isinstance(event_dict, dict):
                return
            if event_dict.get("kind") != 1059:
                return
            # Dedup: skip already-processed event IDs. Only verified events
            # from the peer are recorded below.
            event_id = event_dict.get("id")
            if not isinstance(event_id, str) or not event_id:
                self.print_error("dropping event without a valid id")
                return
            if event_id in self._seen_event_ids:
                return
            try:
                sender_pubkey_hex, content = nostr.gift_unwrap(
                    event_dict, self.our_privkey
                )
                msg_dict = json.loads(content)
            except Exception as e:
                self.print_error(f"dropping unreadable message: {e}")
                return

            # Validate the envelope and authenticate the sender before the
            # replay cutoff is touched: only the pinned peer may advance it.
            if not is_acceptable_message(msg_dict):
                self.print_error("dropping message with invalid envelope")
                return
            if sender_pubkey_hex.lower() != self.peer_pubkey_hex.lower():
                self.print_error("dropping message from unknown sender")
                return

            # Replay protection. A chunk continuing an open msgId is accepted
            # past the cutoff, so a later-stamped message cannot strand a
            # chunked message mid-transfer. Old-time chunks never lower it.
            msg_time = msg_dict["time"]
            continuation = (
                self.is_chunk_continuation is not None
                and self.is_chunk_continuation(msg_dict)
            )
            stale = msg_time < self._last_processed_ts and not continuation
            if stale and not (
                msg_dict["action"] == "sign_cancel"
                and self.on_stale_sign_cancel is not None
                and self.on_stale_sign_cancel(msg_dict)
            ):
                self.print_error(
                    f"dropping stale message (time={msg_time}, "
                    f"cutoff={self._last_processed_ts})"
                )
                return

            if len(self._seen_event_ids) >= 1000:
                self._seen_event_ids.clear()
            self._seen_event_ids.add(event_id)
            if not stale:
                self.on_message(sender_pubkey_hex, msg_dict, continuation)
                self._last_processed_ts = max(self._last_processed_ts, msg_time)

        elif msg_type == "OK":
            # Relay acknowledgement: ["OK", event_id, success, message]
            if len(parsed) >= 4:
                self._pending_acks.pop(parsed[1], None)
                ok_success = parsed[2]
                ok_msg = parsed[3]
                if not ok_success:
                    self.print_error(f"relay rejected event: {ok_msg}")
                else:
                    self.print_error(f"relay accepted event {parsed[1][:16]}...")

        elif msg_type == "NOTICE":
            if len(parsed) > 1:
                self.print_error(f"relay notice: {parsed[1]}")

        elif msg_type == "EOSE":
            pass  # end of stored events

    def _ws_send_text(self, text: str):
        """Send a WebSocket text frame (masked, per RFC 6455)."""
        payload = text.encode("utf-8")
        mask = os.urandom(4)

        # Build frame header
        header = bytearray()
        header.append(0x80 | WS_OP_TEXT)  # FIN + text opcode

        length = len(payload)
        if length < 126:
            header.append(0x80 | length)  # MASK bit + length
        elif length < 65536:
            header.append(0x80 | 126)
            header += struct.pack(">H", length)
        else:
            header.append(0x80 | 127)
            header += struct.pack(">Q", length)

        header += mask

        # Mask payload
        masked = bytearray(b ^ mask[i % 4] for i, b in enumerate(payload))

        self._sock.sendall(bytes(header) + bytes(masked))

    def _ws_send_ping(self):
        """Send a WebSocket ping frame to keep the connection alive."""
        mask = os.urandom(4)
        header = bytearray()
        header.append(0x80 | WS_OP_PING)
        header.append(0x80 | 0)  # MASK bit + 0 length
        header += mask
        self._sock.sendall(bytes(header))

    def _ws_send_pong(self, data: bytes):
        """Send a WebSocket pong frame."""
        mask = os.urandom(4)
        header = bytearray()
        header.append(0x80 | WS_OP_PONG)
        header.append(0x80 | len(data))
        header += mask
        masked = bytearray(b ^ mask[i % 4] for i, b in enumerate(data))
        self._sock.sendall(bytes(header) + bytes(masked))

    def _parse_ws_frame(self, buf, start=0):
        """Parse a WebSocket frame from buffer.

        Returns (text, consumed) when a message finishes, or (None, consumed)
        for a control frame or nonfinal fragment. An incomplete wire frame
        returns (None, 0).
        """
        if len(buf) - start < 2:
            return None, 0

        b0, b1 = buf[start], buf[start + 1]
        fin = bool(b0 & 0x80)
        opcode = b0 & 0x0F
        payload_len = b1 & 0x7F
        control = opcode in (WS_OP_CLOSE, WS_OP_PING, WS_OP_PONG)
        if b0 & 0x70 or b1 & 0x80:
            raise ConnectionError("invalid WebSocket server frame flags")
        if control and (not fin or payload_len > 125):
            raise ConnectionError("invalid WebSocket control frame")

        fragments = self._ws_text_fragments
        if opcode == WS_OP_TEXT:
            if fragments is not None:
                raise ConnectionError("new WebSocket message before final continuation")
        elif opcode == WS_OP_CONTINUATION:
            if fragments is None:
                raise ConnectionError("unexpected WebSocket continuation")
        elif not control:
            raise ConnectionError("unsupported WebSocket frame opcode")

        offset = start + 2
        if payload_len == 126:
            if len(buf) - offset < 2:
                return None, 0
            payload_len = struct.unpack_from(">H", buf, offset)[0]
            offset += 2
            if payload_len < 126:
                raise ConnectionError("invalid WebSocket frame length")
        elif payload_len == 127:
            if len(buf) - offset < 8:
                return None, 0
            payload_len = struct.unpack_from(">Q", buf, offset)[0]
            offset += 8
            if payload_len < 65536:
                raise ConnectionError("invalid WebSocket frame length")

        message_len = payload_len
        if opcode == WS_OP_CONTINUATION:
            message_len += len(fragments)
        if message_len > WS_MAX_FRAME_SIZE:
            raise ConnectionError("WebSocket message too large")

        end = offset + payload_len
        if len(buf) < end:
            return None, 0

        payload = buf[offset:end]
        consumed = end - start

        # Handle control frames
        if opcode == WS_OP_PING:
            if self._stop_deadline is not None:
                remaining = self._stop_deadline - time.time()
                if remaining <= 0:
                    raise TimeoutError("stop deadline passed before WebSocket pong")
                self._sock.settimeout(min(0.5, remaining))
            self._ws_send_pong(payload)
            return None, consumed
        if opcode == WS_OP_CLOSE:
            raise ConnectionError("WebSocket close frame received")
        if opcode == WS_OP_PONG:
            self._last_pong_time = time.time()
            return None, consumed
        if opcode == WS_OP_TEXT:
            if fin:
                return payload.decode("utf-8"), consumed
            self._ws_text_fragments = (
                payload if isinstance(payload, bytearray) else bytearray(payload)
            )
        else:
            fragments.extend(payload)
            if fin:
                self._ws_text_fragments = None
                return fragments.decode("utf-8"), consumed
        return None, consumed

    def _close_socket(self):
        self._ws_text_fragments = None
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
