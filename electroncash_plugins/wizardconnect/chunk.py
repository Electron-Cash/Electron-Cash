# Transport-level chunking for messages that exceed NIP-44's plaintext limit.
#
# NIP-44 encodes the plaintext length as a U16BE prefix, so a single
# gift-wrapped message cannot carry more than 65,535 plaintext bytes. Oversized
# protocol messages are split into `action: "chunk"` messages that are
# reassembled by the peer. See docs/transport.md in the WizardConnect spec.

import base64
import json
import math
import os
import threading
import time

from electroncash.util import PrintError

# Extension key advertised in the base-level `extensions` field of
# dapp_ready / wallet_ready.
CHUNK_EXTENSION_NAME = "chunk"
CHUNK_EXTENSION_VERSION = 1

# NIP-44 plaintext hard limit.
NIP44_MAX_PLAINTEXT = 65535

# Raw bytes of the original serialized message packed into one chunk before
# base64 expansion. Sized so the two-layer NIP-17 gift wrap of a chunk stays
# well under the NIP-44 plaintext ceiling.
CHUNK_RAW_BYTES = 30000

# Base64 characters per chunk. A multiple of 4, so each non-final slice is
# independently valid base64 and concatenation decodes cleanly.
CHUNK_DATA_CHARS = math.ceil((CHUNK_RAW_BYTES * 4) / 3)

# Largest `data` string accepted in one chunk. Base64 is ASCII, so this also
# bounds the buffer's byte usage; the small margin tolerates peers that slice
# at slightly different boundaries.
MAX_CHUNK_DATA_CHARS = CHUNK_DATA_CHARS + 16

# Serialized messages above this many UTF-8 bytes must be chunked. Derived
# from the same gift-wrap size analysis, with headroom.
CHUNK_REQUIRED_BYTES = 40000

# How long an incomplete reassembly buffer, and a completed msgId, are kept.
REASSEMBLY_TTL = 120.0

# How often the background sweeper evicts expired entries.
SWEEP_INTERVAL = 10.0

# Longest msgId accepted. The reference generates random short ids; bounding
# this stops a peer from parking arbitrary keys in the completed set.
MAX_MSG_ID_CHARS = 128

# Reassembly memory bounds. A consensus-max transaction response is ~70
# chunks, so a handful of concurrent transfers is ample.
MAX_INFLIGHT_BUFFERS = 8
MAX_BUFFERED_CHARS = 8 * 1024 * 1024
MAX_COMPLETED = 256

# A message can never have more full slices than the budget can hold. This
# bounds the projection's per-slice arithmetic regardless of arrival order.
MAX_CHUNKS_PER_MESSAGE = MAX_BUFFERED_CHARS // CHUNK_DATA_CHARS


def chunk_extension_advertisement() -> dict:
    """Value advertised under the base-level `extensions` key."""
    return {"version": CHUNK_EXTENSION_VERSION}


def peer_supports_chunk(extensions) -> bool:
    """True iff the peer's `extensions` object advertises chunking."""
    return isinstance(extensions, dict) and CHUNK_EXTENSION_NAME in extensions


def utf8_byte_length(text: str) -> int:
    return len(text.encode("utf-8"))


def needs_chunking(serialized: str) -> bool:
    """True iff a serialized message is too large for a single gift wrap."""
    return utf8_byte_length(serialized) > CHUNK_REQUIRED_BYTES


def _is_safe_integer(value) -> bool:
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and abs(value) <= 2**53 - 1
    )


def is_chunk_message(msg) -> bool:
    """Validate a chunk envelope (mirrors the reference isChunkMessage)."""
    if not isinstance(msg, dict):
        return False
    if msg.get("action") != "chunk":
        return False
    if not isinstance(msg.get("msgId"), str):
        return False
    if len(msg["msgId"]) > MAX_MSG_ID_CHARS:
        return False
    if not isinstance(msg.get("data"), str):
        return False
    data = msg["data"]
    # Base64 is ASCII, so rejecting non-ASCII keeps len() equal to the UTF-8
    # byte count used for the reassembly memory budget.
    if not data.isascii() or len(data) > MAX_CHUNK_DATA_CHARS:
        return False
    index = msg.get("index")
    total = msg.get("total")
    if not _is_safe_integer(index) or not _is_safe_integer(total):
        return False
    if total < 1 or total > 0xFFFFFFFF:
        return False
    return 0 <= index < total


def is_protocol_message(msg) -> bool:
    """True iff msg is an object with a string action and numeric time."""
    if not isinstance(msg, dict):
        return False
    if not isinstance(msg.get("action"), str):
        return False
    msg_time = msg.get("time")
    return isinstance(msg_time, (int, float)) and not isinstance(msg_time, bool)


def split_into_chunks(serialized: str, msg_id: str = None, msg_time: int = None):
    """Split a serialized protocol message into chunk messages.

    All chunks share one msgId and one `time` so reassembly is deterministic
    and the receiver's replay filter sees a coherent timestamp.
    """
    if msg_id is None:
        msg_id = os.urandom(16).hex()
    if msg_time is None:
        msg_time = int(time.time())

    encoded = base64.b64encode(serialized.encode("utf-8")).decode("ascii")
    total = max(1, math.ceil(len(encoded) / CHUNK_DATA_CHARS))

    return [
        {
            "action": "chunk",
            "time": msg_time,
            "msgId": msg_id,
            "index": index,
            "total": total,
            "data": encoded[index * CHUNK_DATA_CHARS : (index + 1) * CHUNK_DATA_CHARS],
        }
        for index in range(total)
    ]


class ChunkReassembler(PrintError):
    """Receiver-side buffer that reassembles chunk messages by msgId.

    Chunks may arrive in any order and from any relay; duplicates are
    idempotent. Completed msgIds are remembered for one TTL so late duplicates
    do not trigger a second delivery. State is guarded by a lock because relay
    threads ingest concurrently. start() runs a periodic sweeper; stop() drops
    all state.
    """

    def __init__(
        self,
        on_complete,
        now=None,
        ttl=REASSEMBLY_TTL,
        sweep_interval=SWEEP_INTERVAL,
    ):
        PrintError.__init__(self)
        self._on_complete = on_complete
        self._now = now if now is not None else time.monotonic
        self._ttl = ttl
        self._sweep_interval = sweep_interval
        self._lock = threading.Lock()
        self._buffers = {}  # msgId -> entry dict
        self._completed = {}  # msgId -> expires_at
        self._buffered_chars = 0
        self._sweeper = None
        self._sweeper_stop = None
        # Set by stop(); a stopped reassembler ignores chunks still in flight.
        self._stopped = False

    def start(self):
        """Start the periodic TTL sweeper (idempotent)."""
        with self._lock:
            self._stopped = False
            if self._sweeper is not None:
                return
            self._sweeper_stop = threading.Event()
            sweeper = threading.Thread(
                target=self._sweep_loop,
                args=(self._sweeper_stop,),
                name="wc-chunk-sweep",
                daemon=True,
            )
            sweeper.start()
            self._sweeper = sweeper

    def stop(self):
        """Stop the sweeper and drop all reassembly state."""
        with self._lock:
            stop_event = self._sweeper_stop
            thread = self._sweeper
            self._sweeper_stop = None
            self._sweeper = None
            self._clear_locked()
            self._stopped = True
        if stop_event is not None:
            stop_event.set()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=1.0)

    def _sweep_loop(self, stop_event):
        while not stop_event.wait(self._sweep_interval):
            self.sweep()

    @property
    def buffer_count(self) -> int:
        with self._lock:
            return len(self._buffers)

    @property
    def completed_count(self) -> int:
        with self._lock:
            return len(self._completed)

    @property
    def sweeper_running(self) -> bool:
        with self._lock:
            return self._sweeper is not None and self._sweeper.is_alive()

    def has_open_buffer(self, msg_id: str) -> bool:
        """True iff a live, incomplete reassembly buffer exists for msg_id."""
        now = self._now()
        with self._lock:
            entry = self._buffers.get(msg_id)
            return entry is not None and entry["expires_at"] > now

    def ingest(self, chunk, continuation_only=False):
        """Add one chunk; call on_complete once the message is whole.

        continuation_only marks a chunk that skipped the replay cutoff because
        its msgId had an open buffer. Such a chunk must not open a new buffer
        if that one expired or was evicted in the meantime.
        """
        if not is_chunk_message(chunk):
            self.print_error("dropping invalid chunk message")
            return
        if chunk["total"] > MAX_CHUNKS_PER_MESSAGE:
            self.print_error(
                f"dropping chunk message {chunk['msgId']}: declares "
                f"{chunk['total']} chunks (max {MAX_CHUNKS_PER_MESSAGE})"
            )
            return
        if chunk["total"] > 1 and not chunk["data"]:
            self.print_error("dropping empty chunk data for a multi-chunk message")
            return

        now = self._now()
        msg_id = chunk["msgId"]
        total = chunk["total"]
        index = chunk["index"]
        data = chunk["data"]

        with self._lock:
            if self._stopped:
                return
            self._sweep_locked(now)
            if msg_id in self._completed:
                return
            entry = self._buffers.get(msg_id)
            if entry is None:
                if continuation_only:
                    return
                # Project from what this first chunk reveals: non-final slices
                # are CHUNK_DATA_CHARS unless observed, and the final slice is
                # CHUNK_DATA_CHARS until it arrives.
                if index == total - 1:
                    max_full, final_len = 0, len(data)
                else:
                    max_full, final_len = len(data), None
                if (
                    self._projected_size(total, max_full, final_len)
                    > MAX_BUFFERED_CHARS
                ):
                    self.print_error(
                        f"chunk message {msg_id} exceeds the reassembly budget"
                    )
                    return
                if len(self._buffers) >= MAX_INFLIGHT_BUFFERS:
                    self._evict_least_recent_locked()
                entry = {
                    "total": total,
                    "chunks": {},
                    "received": 0,
                    "chars": 0,
                    "max_full": max_full,
                    "final_len": final_len,
                    "expires_at": now + self._ttl,
                    "last_activity": now,
                }
                self._buffers[msg_id] = entry
            elif entry["total"] != total:
                self.print_error(
                    f"chunk total mismatch for {msg_id}: "
                    f"{total} vs expected {entry['total']}"
                )
                return

            if index in entry["chunks"]:
                return
            if index == total - 1:
                entry["final_len"] = len(data)
            else:
                entry["max_full"] = max(entry["max_full"], len(data))
            if (
                self._projected_size(total, entry["max_full"], entry["final_len"])
                > MAX_BUFFERED_CHARS
            ):
                self.print_error(
                    f"chunk message {msg_id} exceeds the reassembly budget"
                )
                self._drop_locked(msg_id)
                return
            if self._buffered_chars + len(data) > MAX_BUFFERED_CHARS:
                self._evict_for_space_locked(msg_id, len(data))
                if self._buffered_chars + len(data) > MAX_BUFFERED_CHARS:
                    self.print_error(f"chunk reassembly memory limit hit for {msg_id}")
                    self._drop_locked(msg_id)
                    return

            entry["chunks"][index] = data
            entry["received"] += 1
            entry["chars"] += len(data)
            entry["last_activity"] = now
            self._buffered_chars += len(data)

            if entry["received"] != total:
                return

            del self._buffers[msg_id]
            self._buffered_chars -= entry["chars"]
            encoded = "".join(entry["chunks"][i] for i in range(total))
            message = self._decode(encoded)
            if message is None:
                # Do not remember a msgId we could not deliver, so a corrected
                # retry with the same msgId is still accepted.
                return
            self._completed[msg_id] = now + self._ttl
            self._cap_completed_locked()

        self._on_complete(message)

    def sweep(self):
        """Drop expired partial and completed entries."""
        with self._lock:
            self._sweep_locked(self._now())

    def _clear_locked(self):
        self._buffers.clear()
        self._completed.clear()
        self._buffered_chars = 0

    def _sweep_locked(self, now):
        for msg_id, entry in list(self._buffers.items()):
            if entry["expires_at"] <= now:
                self._drop_locked(msg_id)
                self.print_error(
                    f"chunk reassembly timeout: {msg_id} "
                    f"({entry['received']}/{entry['total']} received)"
                )
        for msg_id, expires_at in list(self._completed.items()):
            if expires_at <= now:
                del self._completed[msg_id]

    def _cap_completed_locked(self):
        while len(self._completed) > MAX_COMPLETED:
            msg_id = min(self._completed, key=self._completed.get)
            del self._completed[msg_id]

    def _drop_locked(self, msg_id):
        entry = self._buffers.pop(msg_id, None)
        if entry is not None:
            self._buffered_chars -= entry["chars"]

    @staticmethod
    def _projected_size(total, max_full, final_len):
        """Upper-bound reassembled size from the chunks seen so far."""
        full = max_full if max_full else CHUNK_DATA_CHARS
        final = final_len if final_len is not None else CHUNK_DATA_CHARS
        return (total - 1) * full + final

    def _evict_least_recent_locked(self, exclude=None):
        # Evict the buffer that has gone longest without progress: a real
        # transfer receiving chunks outlives idle junk msgIds.
        candidates = [key for key in self._buffers if key != exclude]
        if not candidates:
            return False
        msg_id = min(
            candidates,
            key=lambda key: (
                self._buffers[key]["last_activity"],
                self._buffers[key]["expires_at"],
            ),
        )
        self.print_error(f"chunk reassembly buffer limit hit, evicting {msg_id}")
        self._drop_locked(msg_id)
        return True

    def _evict_for_space_locked(self, msg_id, needed):
        # Protect the buffer receiving data: make room by evicting other
        # least-recently-active buffers. The caller drops msg_id only if it
        # alone still exceeds the budget.
        while self._buffered_chars + needed > MAX_BUFFERED_CHARS:
            if not self._evict_least_recent_locked(exclude=msg_id):
                return

    def _decode(self, encoded):
        try:
            raw = base64.b64decode(encoded, validate=True)
            message = json.loads(raw.decode("utf-8"))
        except Exception as e:
            self.print_error(f"chunk reassembly failed: {e}")
            return None
        if not is_protocol_message(message):
            self.print_error("reassembled chunk payload is not a protocol message")
            return None
        return message
