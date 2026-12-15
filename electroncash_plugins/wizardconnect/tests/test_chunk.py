# Tests for the chunk transport extension: split/reassemble oversized messages.

import base64
import hashlib
import json
import os
import threading
import time
import unittest
from unittest import mock

from electroncash_plugins.wizardconnect import chunk as chunk_module
from electroncash_plugins.wizardconnect import protocol
from electroncash_plugins.wizardconnect import relay as relay_module
from electroncash_plugins.wizardconnect.bech32 import bech32_padded_encode
from electroncash_plugins.wizardconnect.chunk import (
    CHUNK_DATA_CHARS,
    CHUNK_REQUIRED_BYTES,
    MAX_COMPLETED,
    MAX_CHUNK_DATA_CHARS,
    MAX_INFLIGHT_BUFFERS,
    MAX_MSG_ID_CHARS,
    NIP44_MAX_PLAINTEXT,
    REASSEMBLY_TTL,
    ChunkReassembler,
    is_chunk_message,
    needs_chunking,
    peer_supports_chunk,
    split_into_chunks,
)
from electroncash_plugins.wizardconnect.protocol import WizardConnectSession, build_wallet_ready


def _serialize(msg):
    return json.dumps(msg, separators=(",", ":"), ensure_ascii=False)


class _FakeRelay:
    """Stands in for NostrRelayThread, recording queued messages."""

    def __init__(self):
        self.sent = []

    def send_message(self, msg):
        self.sent.append(msg)

    def stop(self):
        pass


def _make_session():
    pubkey = bytes(range(32))
    secret = bytes(range(8))
    p = bech32_padded_encode(pubkey)
    s = bech32_padded_encode(secret)
    uri = f"wiz://?p={p}&s={s}"

    received = []
    sign_requests = []
    session = WizardConnectSession(
        uri=uri,
        wallet=None,
        on_message=lambda sess, msg: received.append(msg),
        on_status=lambda sess, st: None,
        on_sign_request=lambda sess, req: sign_requests.append(req),
        on_sign_cancel=lambda sess, seq: None,
        on_disconnect=lambda sess: None,
    )
    return session, received, sign_requests


def _reassemble(chunks):
    received = []
    reassembler = ChunkReassembler(received.append)
    for chunk in chunks:
        reassembler.ingest(chunk)
    return received


class TestPureHelpers(unittest.TestCase):
    def test_peer_supports_chunk_requires_key(self):
        self.assertFalse(peer_supports_chunk(None))
        self.assertFalse(peer_supports_chunk({}))
        self.assertFalse(peer_supports_chunk({"compress": {}}))
        self.assertTrue(peer_supports_chunk({"chunk": {"version": 1}}))
        self.assertTrue(peer_supports_chunk({"chunk": {}}))

    def test_needs_chunking_threshold(self):
        self.assertFalse(needs_chunking("a" * 40000))
        self.assertTrue(needs_chunking("a" * 40001))
        # Multibyte characters count as their UTF-8 byte length.
        self.assertTrue(needs_chunking("🦀" * 10001))

    def test_is_chunk_message_validation(self):
        good = {
            "action": "chunk",
            "time": 1,
            "msgId": "m",
            "index": 0,
            "total": 1,
            "data": "AAAA",
        }
        self.assertTrue(is_chunk_message(good))
        self.assertFalse(is_chunk_message(None))
        self.assertFalse(is_chunk_message({**good, "action": "other"}))
        self.assertFalse(is_chunk_message({**good, "msgId": 1}))
        self.assertFalse(is_chunk_message({**good, "data": None}))
        self.assertFalse(is_chunk_message({**good, "index": 1}))
        self.assertFalse(is_chunk_message({**good, "total": 0}))
        self.assertFalse(is_chunk_message({**good, "total": 0x100000000}))
        self.assertFalse(is_chunk_message({**good, "index": 0.5}))
        self.assertFalse(is_chunk_message({**good, "index": True}))
        self.assertFalse(is_chunk_message({**good, "index": 2**53}))
        self.assertFalse(
            is_chunk_message({**good, "msgId": "m" * (MAX_MSG_ID_CHARS + 1)})
        )
        self.assertTrue(is_chunk_message({**good, "msgId": "m" * MAX_MSG_ID_CHARS}))

    def test_chunk_data_bounded_to_ascii_limit(self):
        good = {
            "action": "chunk",
            "time": 1,
            "msgId": "m",
            "index": 0,
            "total": 1,
            "data": "A" * MAX_CHUNK_DATA_CHARS,
        }
        self.assertTrue(is_chunk_message(good))
        self.assertFalse(
            is_chunk_message({**good, "data": "A" * (MAX_CHUNK_DATA_CHARS + 1)})
        )
        # Non-ASCII data would make the memory budget count characters, not
        # bytes, so it is rejected outright.
        self.assertFalse(is_chunk_message({**good, "data": "é" * 4}))


class TestEncodingMatchesReference(unittest.TestCase):
    """Vectors generated with the reference splitIntoChunks algorithm."""

    def test_small_vector_utf8_and_base64(self):
        serialized = '{"action":"a","time":1,"s":"héllo🦀"}'
        chunks = split_into_chunks(serialized, msg_id="m", msg_time=7)
        self.assertEqual(
            chunks,
            [
                {
                    "action": "chunk",
                    "time": 7,
                    "msgId": "m",
                    "index": 0,
                    "total": 1,
                    "data": "eyJhY3Rpb24iOiJhIiwidGltZSI6MSwicyI6ImjDqWxsb/CfpoAifQ==",
                }
            ],
        )

    def test_split_boundaries_match_reference(self):
        original = {
            "action": "custom_action",
            "time": 1,
            "crab": "🦀" * 20000,
            "x": "y" * 100000,
        }
        serialized = _serialize(original)
        self.assertEqual(len(serialized.encode("utf-8")), 180052)

        chunks = split_into_chunks(serialized, msg_id="fixed-msg-id", msg_time=12345)
        self.assertEqual(len(chunks), 7)
        self.assertEqual([len(c["data"]) for c in chunks], [40000] * 6 + [72])
        self.assertEqual(chunks[0]["data"][:16], "eyJhY3Rpb24iOiJj")
        joined = "".join(c["data"] for c in chunks)
        self.assertEqual(
            hashlib.sha256(joined.encode()).hexdigest(),
            "c374663465a5f4174e3d1d5be8854d85aa9cb4c8701796e7b5c49b11d014f5df",
        )


class TestSplitAndReassemble(unittest.TestCase):
    def test_round_trip_above_nip44_limit(self):
        original = {
            "action": "sign_transaction_request",
            "time": 1700000000,
            "sequence": 9,
            "payload": "x" * 100000,
        }
        serialized = _serialize(original)
        self.assertGreater(len(serialized.encode("utf-8")), NIP44_MAX_PLAINTEXT)

        chunks = split_into_chunks(serialized)
        self.assertGreater(len(chunks), 1)
        self.assertEqual({c["msgId"] for c in chunks}, {chunks[0]["msgId"]})
        self.assertEqual({c["time"] for c in chunks}, {chunks[0]["time"]})
        for chunk in chunks[:-1]:
            self.assertEqual(len(chunk["data"]), CHUNK_DATA_CHARS)
        self.assertLessEqual(len(chunks[-1]["data"]), CHUNK_DATA_CHARS)

        self.assertEqual(_reassemble(chunks), [original])

    def test_reverse_order_and_duplicates(self):
        original = {
            "action": "sign_transaction_request",
            "time": 1,
            "payload": "x" * (CHUNK_REQUIRED_BYTES * 3),
        }
        chunks = split_into_chunks(_serialize(original))
        self.assertGreater(len(chunks), 1)

        received = []
        reassembler = ChunkReassembler(received.append)
        for chunk in reversed(chunks):
            reassembler.ingest(chunk)
            reassembler.ingest(chunk)
        self.assertEqual(received, [original])
        self.assertEqual(reassembler.buffer_count, 0)

        # Late duplicates after delivery must not deliver again.
        for chunk in chunks:
            reassembler.ingest(chunk)
        self.assertEqual(received, [original])

    def test_missing_chunk_does_not_deliver(self):
        original = {"action": "a", "time": 1, "x": "y" * (CHUNK_REQUIRED_BYTES * 3)}
        chunks = split_into_chunks(_serialize(original))
        received = []
        reassembler = ChunkReassembler(received.append)
        for chunk in chunks[:-1]:
            reassembler.ingest(chunk)
        self.assertEqual(received, [])
        self.assertEqual(reassembler.buffer_count, 1)

    def test_ttl_expiry(self):
        clock = [100.0]
        original = {"action": "a", "time": 1, "x": "y" * (CHUNK_REQUIRED_BYTES * 3)}
        chunks = split_into_chunks(_serialize(original))

        received = []
        reassembler = ChunkReassembler(
            received.append, now=lambda: clock[0], sweep_interval=0.01
        )
        reassembler.ingest(chunks[0])
        self.assertEqual(reassembler.buffer_count, 1)

        clock[0] += REASSEMBLY_TTL + 1
        # The scheduled sweeper must evict without an explicit sweep() call.
        reassembler.start()
        try:
            deadline = time.monotonic() + 2.0
            while reassembler.buffer_count and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertEqual(reassembler.buffer_count, 0)
        finally:
            reassembler.stop()

        # Remaining chunks start a fresh, incomplete buffer.
        for chunk in chunks[1:]:
            reassembler.ingest(chunk)
        self.assertEqual(received, [])

    def test_total_mismatch_dropped(self):
        chunk = {
            "action": "chunk",
            "time": 1,
            "msgId": "m",
            "index": 0,
            "total": 3,
            "data": "AAAA",
        }
        received = []
        reassembler = ChunkReassembler(received.append)
        reassembler.ingest(chunk)
        reassembler.ingest({**chunk, "index": 1, "total": 99})
        self.assertEqual(reassembler.buffer_count, 1)
        self.assertEqual(received, [])

    def test_invalid_payload_dropped(self):
        received = []
        reassembler = ChunkReassembler(received.append)

        reassembler.ingest(
            {
                "action": "chunk",
                "time": 1,
                "msgId": "bad-b64",
                "index": 0,
                "total": 1,
                "data": "!!!not-base64!!!",
            }
        )
        self.assertEqual(received, [])

        junk = _serialize({"not": "a protocol message"})
        reassembler.ingest(
            {
                "action": "chunk",
                "time": 1,
                "msgId": "junk",
                "index": 0,
                "total": 1,
                "data": base64.b64encode(junk.encode()).decode(),
            }
        )
        self.assertEqual(received, [])

    def test_failed_decode_does_not_mark_completed(self):
        received = []
        reassembler = ChunkReassembler(received.append)
        junk = base64.b64encode(b"not json").decode()
        reassembler.ingest(
            {
                "action": "chunk",
                "time": 1,
                "msgId": "retry",
                "index": 0,
                "total": 1,
                "data": junk,
            }
        )
        self.assertEqual(received, [])
        self.assertEqual(reassembler.completed_count, 0)

        # A corrected retry with the same msgId must still be accepted.
        good = base64.b64encode(
            _serialize({"action": "a", "time": 1}).encode()
        ).decode()
        reassembler.ingest(
            {
                "action": "chunk",
                "time": 1,
                "msgId": "retry",
                "index": 0,
                "total": 1,
                "data": good,
            }
        )
        self.assertEqual(received, [{"action": "a", "time": 1}])

    def test_completed_set_is_capped(self):
        received = []
        reassembler = ChunkReassembler(received.append)
        for i in range(MAX_COMPLETED + 5):
            data = base64.b64encode(
                _serialize({"action": "a", "time": i}).encode()
            ).decode()
            reassembler.ingest(
                {
                    "action": "chunk",
                    "time": i,
                    "msgId": f"m{i}",
                    "index": 0,
                    "total": 1,
                    "data": data,
                }
            )
        self.assertEqual(len(received), MAX_COMPLETED + 5)
        self.assertEqual(reassembler.completed_count, MAX_COMPLETED)

    def test_eviction_keeps_active_transfer(self):
        clock = [0.0]
        received = []
        reassembler = ChunkReassembler(received.append, now=lambda: clock[0])

        original = {
            "action": "sign_transaction_request",
            "time": 1,
            "payload": "x" * (CHUNK_REQUIRED_BYTES * 3),
        }
        chunks = split_into_chunks(_serialize(original))
        self.assertGreaterEqual(len(chunks), 3)

        def junk(msg_id, at):
            clock[0] = at
            reassembler.ingest(
                {
                    "action": "chunk",
                    "time": 1,
                    "msgId": msg_id,
                    "index": 0,
                    "total": 2,
                    "data": "AAAA",
                }
            )

        clock[0] = 0.0
        reassembler.ingest(chunks[0])
        for i in range(7):
            junk(f"junk{i}", float(i + 1))

        # The live transfer's first chunk arrived first (t=0), so the junk
        # buffers are newer. Refreshing it keeps it safe from eviction.
        clock[0] = 8.0
        reassembler.ingest(chunks[1])
        self.assertEqual(reassembler.buffer_count, 8)

        # A new msgId at capacity evicts the least-recently-active buffer
        # (junk0), not the real transfer.
        junk("junk7", 9.0)
        self.assertEqual(reassembler.buffer_count, 8)

        for chunk in chunks[2:]:
            clock[0] += 1
            reassembler.ingest(chunk)

        self.assertEqual(received, [original])

    def test_memory_limit_evicts_other_buffers_first(self):
        clock = [0.0]
        received = []
        original = {"action": "a", "time": 1, "x": "y" * 61000}
        live_chunks = split_into_chunks(_serialize(original))
        self.assertEqual(len(live_chunks), 3)

        with mock.patch.object(chunk_module, "MAX_BUFFERED_CHARS", 90000):
            reassembler = ChunkReassembler(received.append, now=lambda: clock[0])

            def chunk(msg_id, index, total, data):
                clock[0] += 1
                reassembler.ingest(
                    {
                        "action": "chunk",
                        "time": 1,
                        "msgId": msg_id,
                        "index": index,
                        "total": total,
                        "data": data,
                    }
                )

            chunk("junk0", 0, 2, "A" * 40000)
            chunk("junk1", 0, 2, "A" * 40000)
            # Final slice first: projected at 2 full slices + this one.
            chunk("live", 2, 3, live_chunks[2]["data"])
            chunk("live", 0, 3, live_chunks[0]["data"])
            self.assertTrue(reassembler.has_open_buffer("live"))
            self.assertFalse(reassembler.has_open_buffer("junk0"))
            self.assertTrue(reassembler.has_open_buffer("junk1"))

            # The live transfer survives and completes.
            chunk("live", 1, 3, live_chunks[1]["data"])
            self.assertEqual(received, [original])

    def test_oversized_msg_id_refused_without_evicting_others(self):
        clock = [0.0]
        received = []
        original = {"action": "a", "time": 1, "x": "y" * 31000}
        chunks = split_into_chunks(_serialize(original))
        self.assertEqual(len(chunks), 2)

        with mock.patch.object(chunk_module, "MAX_BUFFERED_CHARS", 81000):
            reassembler = ChunkReassembler(received.append, now=lambda: clock[0])

            def ingest(msg_id, index, total, data):
                clock[0] += 1
                reassembler.ingest(
                    {
                        "action": "chunk",
                        "time": 1,
                        "msgId": msg_id,
                        "index": index,
                        "total": total,
                        "data": data,
                    }
                )

            ingest("live", 0, 2, chunks[0]["data"])
            ingest("live", 1, 2, chunks[1]["data"])
            self.assertEqual(received, [original])

            # Junk holds 41000 chars, so adding the 40016-char incoming chunk
            # would exceed the budget and evict it if admission were skipped.
            ingest("junk", 2, 3, "A" * 1000)
            ingest("junk", 0, 3, "A" * 40000)
            self.assertTrue(reassembler.has_open_buffer("junk"))

            ingest("huge", 0, 3, "A" * 40016)
            self.assertFalse(reassembler.has_open_buffer("huge"))
            self.assertTrue(reassembler.has_open_buffer("junk"))

    def test_final_slice_first_projects_full_slices(self):
        chunk = {
            "action": "chunk",
            "time": 1,
            "msgId": "m",
            "index": 2,
            "total": 3,
            "data": "A" * 1000,
        }
        with mock.patch.object(chunk_module, "MAX_BUFFERED_CHARS", 80000):
            reassembler = ChunkReassembler(lambda msg: None)
            reassembler.ingest(chunk)
            self.assertFalse(reassembler.has_open_buffer("m"))

        with mock.patch.object(chunk_module, "MAX_BUFFERED_CHARS", 81000):
            reassembler = ChunkReassembler(lambda msg: None)
            reassembler.ingest(chunk)
            self.assertTrue(reassembler.has_open_buffer("m"))

    def test_empty_chunk_data_rejected_for_multi_chunk(self):
        reassembler = ChunkReassembler(lambda msg: None)
        reassembler.ingest(
            {
                "action": "chunk",
                "time": 1,
                "msgId": "m",
                "index": 0,
                "total": 2,
                "data": "",
            }
        )
        self.assertFalse(reassembler.has_open_buffer("m"))

    def test_projection_boundary_admits_exact_fit(self):
        original = {"action": "a", "time": 1, "x": "y" * 31000}
        chunks = split_into_chunks(_serialize(original))
        self.assertEqual(len(chunks), 2)
        projected = len(chunks[0]["data"]) + len(chunks[1]["data"])

        # Final slice first, then the exact budget must admit and complete.
        with mock.patch.object(chunk_module, "MAX_BUFFERED_CHARS", projected):
            received = []
            reassembler = ChunkReassembler(received.append)
            reassembler.ingest({**chunks[1], "msgId": "fit"})
            reassembler.ingest({**chunks[0], "msgId": "fit"})
            self.assertEqual(received, [original])

        # One byte less refuses the same message.
        with mock.patch.object(chunk_module, "MAX_BUFFERED_CHARS", projected - 1):
            reassembler = ChunkReassembler(lambda msg: None)
            reassembler.ingest({**chunks[1], "msgId": "fit"})
            self.assertFalse(reassembler.has_open_buffer("fit"))

    def test_admission_refusal_precedes_slot_eviction(self):
        clock = [0.0]
        received = []
        original = {"action": "a", "time": 1, "x": "y" * 31000}
        chunks = split_into_chunks(_serialize(original))
        self.assertEqual(len(chunks), 2)
        live_id = chunks[0]["msgId"]

        with mock.patch.object(chunk_module, "MAX_BUFFERED_CHARS", 80000):
            reassembler = ChunkReassembler(received.append, now=lambda: clock[0])

            def ingest(msg_id, index, total, data):
                clock[0] += 1
                reassembler.ingest(
                    {
                        "action": "chunk",
                        "time": 1,
                        "msgId": msg_id,
                        "index": index,
                        "total": total,
                        "data": data,
                    }
                )

            # Open the live transfer first (final chunk missing), then fill the
            # remaining slots with newer buffers so it is least recently active.
            ingest(live_id, 0, 2, chunks[0]["data"])
            for i in range(7):
                ingest(f"filler{i}", 0, 2, "A" * 100)
            self.assertEqual(reassembler.buffer_count, 8)

            # A final slice projecting past the budget is refused. If the
            # projection check were skipped, opening it would evict the live
            # transfer as the least-recently-active buffer.
            ingest("big", 1, 2, "A" * 40001)
            self.assertTrue(reassembler.has_open_buffer(live_id))
            self.assertFalse(reassembler.has_open_buffer("big"))
            self.assertEqual(reassembler.buffer_count, 8)

            # The live transfer still completes, exactly once.
            ingest(live_id, 1, 2, chunks[1]["data"])
            reassembler.ingest({**chunks[1], "msgId": live_id})
            self.assertEqual(received, [original])

    def test_total_chunk_cap_refuses_210_chunks(self):
        clock = [0.0]
        reassembler = ChunkReassembler(lambda msg: None, now=lambda: clock[0])

        # Live buffer first, then newer fillers so it is least recently active.
        reassembler.ingest(
            {
                "action": "chunk",
                "time": 1,
                "msgId": "live",
                "index": 0,
                "total": 2,
                "data": "A" * 100,
            }
        )
        for i in range(7):
            clock[0] = float(i + 1)
            reassembler.ingest(
                {
                    "action": "chunk",
                    "time": 1,
                    "msgId": f"filler{i}",
                    "index": 0,
                    "total": 2,
                    "data": "A" * 100,
                }
            )
        self.assertEqual(reassembler.buffer_count, 8)

        # A 210-chunk msgId exceeds the cap regardless of arrival order, so a
        # short final slice must not open it or evict the live buffer.
        clock[0] = 100.0
        reassembler.ingest(
            {
                "action": "chunk",
                "time": 1,
                "msgId": "big",
                "index": 209,
                "total": 210,
                "data": "A" * 100,
            }
        )
        self.assertTrue(reassembler.has_open_buffer("live"))
        self.assertFalse(reassembler.has_open_buffer("big"))
        self.assertEqual(reassembler.buffer_count, 8)

    def test_continuation_only_does_not_open_buffer(self):
        clock = [0.0]
        received = []
        reassembler = ChunkReassembler(received.append, now=lambda: clock[0])

        def chunk(msg_id, index=0):
            return {
                "action": "chunk",
                "time": 1,
                "msgId": msg_id,
                "index": index,
                "total": 2,
                "data": "AAAA",
            }

        # Expired buffer: a chunk that skipped the cutoff must not reopen it.
        reassembler.ingest(chunk("expired"))
        clock[0] += REASSEMBLY_TTL + 1
        self.assertFalse(reassembler.has_open_buffer("expired"))
        reassembler.ingest(chunk("expired", index=1), continuation_only=True)
        self.assertFalse(reassembler.has_open_buffer("expired"))

        # Evicted buffer: same rule.
        clock[0] += 1
        reassembler.ingest(chunk("evicted"))
        for i in range(MAX_INFLIGHT_BUFFERS):
            reassembler.ingest(chunk(f"filler{i}"))
        self.assertFalse(reassembler.has_open_buffer("evicted"))
        reassembler.ingest(chunk("evicted", index=1), continuation_only=True)
        self.assertFalse(reassembler.has_open_buffer("evicted"))
        self.assertEqual(received, [])


class TestReassemblerLifecycle(unittest.TestCase):
    def _partial_chunks(self):
        original = {"action": "a", "time": 1, "x": "y" * (CHUNK_REQUIRED_BYTES * 3)}
        return split_into_chunks(_serialize(original))

    def test_start_is_idempotent_and_stop_clears_state(self):
        received = []
        reassembler = ChunkReassembler(received.append, sweep_interval=0.01)
        chunks = self._partial_chunks()
        reassembler.ingest(chunks[0])
        reassembler.ingest(
            {
                "action": "chunk",
                "time": 1,
                "msgId": "done",
                "index": 0,
                "total": 1,
                "data": base64.b64encode(
                    _serialize({"action": "a", "time": 1}).encode()
                ).decode(),
            }
        )
        self.assertEqual(reassembler.buffer_count, 1)
        self.assertEqual(reassembler.completed_count, 1)

        def sweepers():
            return [t for t in threading.enumerate() if t.name == "wc-chunk-sweep"]

        before = len(sweepers())
        reassembler.start()
        reassembler.start()
        self.assertTrue(reassembler.sweeper_running)
        self.assertEqual(len(sweepers()), before + 1)
        reassembler.stop()
        reassembler.stop()
        self.assertFalse(reassembler.sweeper_running)
        self.assertEqual(len(sweepers()), before)

        self.assertEqual(reassembler.buffer_count, 0)
        self.assertEqual(reassembler.completed_count, 0)

    def test_stopped_reassembler_ignores_late_chunks(self):
        received = []
        reassembler = ChunkReassembler(received.append)
        reassembler.start()
        reassembler.stop()
        chunks = self._partial_chunks()
        reassembler.ingest(chunks[0])
        self.assertEqual(reassembler.buffer_count, 0)
        self.assertFalse(reassembler.sweeper_running)

    def test_session_stop_clears_reassembler(self):
        session, _, _ = _make_session()
        chunks = self._partial_chunks()
        session._on_relay_message(session.dapp_pubkey_hex, chunks[0])
        self.assertEqual(session._chunk_reassembler.buffer_count, 1)

        session.stop()

        self.assertEqual(session._chunk_reassembler.buffer_count, 0)

    def test_shutdown_silently_stops_sweeper_without_disconnect(self):
        session, _, _ = _make_session()
        relay = _FakeRelay()
        session.relay_threads = [relay]
        session._chunk_reassembler.start()
        session._on_relay_message(session.dapp_pubkey_hex, self._partial_chunks()[0])
        self.assertTrue(session._chunk_reassembler.sweeper_running)

        session.shutdown_silently()

        self.assertFalse(session._chunk_reassembler.sweeper_running)
        self.assertEqual(session._chunk_reassembler.buffer_count, 0)
        self.assertEqual(relay.sent, [])

    def test_session_start_starts_sweeper(self):
        session, _, _ = _make_session()
        created = []

        class FakeRelayThread:
            def __init__(self, **kwargs):
                self.kwargs = kwargs
                self.sent = []
                created.append(self)

            def start(self):
                pass

            def stop(self):
                pass

            def send_message(self, msg):
                self.sent.append(msg)

        with mock.patch.object(protocol, "NostrRelayThread", FakeRelayThread):
            session.start()
        try:
            self.assertTrue(session._chunk_reassembler.sweeper_running)
            self.assertEqual(len(session.relay_threads), len(session.relay_urls))
            self.assertEqual(len(created), len(session.relay_urls))
            for relay in created:
                self.assertEqual(
                    relay.kwargs["is_chunk_continuation"],
                    session.is_chunk_continuation,
                )
        finally:
            session.stop()
        self.assertFalse(session._chunk_reassembler.sweeper_running)


class TestSessionIntegration(unittest.TestCase):
    def test_wallet_ready_advertises_chunk_extension(self):
        with mock.patch.object(protocol, "get_wallet_xpubs", return_value={}):
            msg = build_wallet_ready(None, "aa" * 32, "bb" * 8, False)
        self.assertEqual(msg["extensions"], {"chunk": {"version": 1}})
        # Base-level, not inside the hdwalletv1 session object.
        self.assertNotIn("extensions", msg["session"][protocol.PROTOCOL_NAME])

    def test_dapp_ready_updates_peer_chunk_support(self):
        session, _, _ = _make_session()
        msg = {
            "action": "dapp_ready",
            "time": 1000,
            "wallet_discovered": True,
            "extensions": {"chunk": {"version": 1}},
        }
        session._on_relay_message(session.dapp_pubkey_hex, msg)
        self.assertTrue(session.peer_supports_chunk)

        # Re-applied on every dapp_ready, so a peer that stops advertising
        # chunking disables it again.
        session._on_relay_message(
            session.dapp_pubkey_hex,
            {"action": "dapp_ready", "time": 1001, "wallet_discovered": True},
        )
        self.assertFalse(session.peer_supports_chunk)

    def test_oversized_send_without_peer_support_raises(self):
        session, _, _ = _make_session()
        relay = _FakeRelay()
        session.relay_threads = [relay]
        msg = {
            "action": "sign_transaction_response",
            "time": 1,
            "sequence": 1,
            "signedTransaction": "ab" * 100000,
        }
        with self.assertRaises(ValueError):
            session.send_message(msg)
        self.assertEqual(relay.sent, [])

    def test_oversized_send_chunks_when_peer_supports(self):
        session, _, _ = _make_session()
        session.peer_supports_chunk = True
        relays = [_FakeRelay(), _FakeRelay()]
        session.relay_threads = relays
        msg = {
            "action": "sign_transaction_response",
            "time": 1,
            "sequence": 1,
            "signedTransaction": "ab" * 100000,
        }

        session.send_message(msg)

        chunks = relays[0].sent
        self.assertGreater(len(chunks), 1)
        self.assertTrue(all(c["action"] == "chunk" for c in chunks))
        self.assertEqual(len({c["msgId"] for c in chunks}), 1)
        self.assertEqual(len({c["time"] for c in chunks}), 1)
        self.assertEqual(relays[1].sent, chunks)
        self.assertEqual(_reassemble(chunks), [msg])

    def test_session_reassembles_chunked_sign_request(self):
        session, received, sign_requests = _make_session()
        request = {
            "action": "sign_transaction_request",
            "time": 2000,
            "sequence": 5,
            "payload": "x" * 100000,
        }
        chunks = split_into_chunks(_serialize(request), msg_time=2000)

        for chunk in reversed(chunks):
            session._on_relay_message(session.dapp_pubkey_hex, chunk)

        self.assertEqual(sign_requests, [request])
        self.assertEqual([m["action"] for m in received], ["sign_transaction_request"])

        # The same chunks replayed via the second relay are dropped.
        for chunk in chunks:
            session._on_relay_message(session.dapp_pubkey_hex, chunk)
        self.assertEqual(len(sign_requests), 1)
        self.assertEqual(len(received), 1)

    def test_same_second_chunked_messages_each_dispatch_once(self):
        session, received, _ = _make_session()
        first = {
            "action": "dapp_ready",
            "time": 2000,
            "wallet_discovered": True,
            "dapp_icon": "x" * CHUNK_REQUIRED_BYTES,
        }
        second = dict(first, extensions={"chunk": {"version": 1}})
        first_chunks = split_into_chunks(_serialize(first), "first", msg_time=2000)
        second_chunks = split_into_chunks(_serialize(second), "second", msg_time=2000)

        for first_part, second_part in zip(first_chunks, second_chunks):
            for chunk in (first_part, dict(first_part), second_part, dict(second_part)):
                session._on_relay_message(session.dapp_pubkey_hex, chunk)

        self.assertEqual(
            [msg.get("extensions") for msg in received], [None, second["extensions"]]
        )
        self.assertTrue(session.peer_supports_chunk)

    def test_session_drops_reassembled_message_with_invalid_envelope(self):
        session, received, sign_requests = _make_session()
        request = {
            "action": "sign_transaction_request",
            "sequence": 5,
            "time": 2000,
            "payload": "x" * CHUNK_REQUIRED_BYTES,
        }
        for invalid in (
            {"time": 0},
            {"time": -1},
            {"time": float("inf")},
            {"time": float("nan")},
            {"action": ""},
        ):
            with self.subTest(invalid=invalid):
                for chunk in split_into_chunks(
                    _serialize({**request, **invalid}), msg_time=2000
                ):
                    session._on_relay_message(session.dapp_pubkey_hex, chunk)
                self.assertEqual(received, [])
                self.assertEqual(sign_requests, [])

    def test_session_ignores_messages_during_and_after_teardown(self):
        for teardown in ("stop", "shutdown_silently", "disconnect"):
            with self.subTest(teardown=teardown):
                session, received, sign_requests = _make_session()
                relay = _FakeRelay()
                session.relay_threads = [relay]
                request = {
                    "action": "sign_transaction_request",
                    "sequence": 5,
                    "time": 2000,
                }
                opening_chunk = {
                    "action": "chunk",
                    "time": 2000,
                    "msgId": "late",
                    "index": 0,
                    "total": 2,
                    "data": "AAAA",
                }

                ping = {"action": "ping", "time": 2000}

                def deliver_late_messages():
                    for msg in (request, opening_chunk, ping):
                        session._on_relay_message(session.dapp_pubkey_hex, msg)

                relay.stop = deliver_late_messages
                with mock.patch.object(
                    session, "send_message", wraps=session.send_message
                ) as send:
                    if teardown == "disconnect":
                        session._on_relay_message(
                            session.dapp_pubkey_hex,
                            {"action": "disconnect", "time": 1999},
                        )
                    else:
                        getattr(session, teardown)()

                    session._on_relay_status("reconnecting")
                    deliver_late_messages()

                self.assertEqual(session.state, session.DISCONNECTED)
                expected = ["disconnect"] if teardown == "disconnect" else []
                self.assertEqual([m["action"] for m in received], expected)
                self.assertEqual(sign_requests, [])
                self.assertEqual(session._chunk_reassembler.buffer_count, 0)
                expected = ["disconnect"] if teardown == "stop" else []
                self.assertEqual(
                    [c.args[0]["action"] for c in send.call_args_list], expected
                )

    def test_dropped_chunk_can_be_retransmitted(self):
        session, received, sign_requests = _make_session()
        request = {
            "action": "sign_transaction_request",
            "time": 3000,
            "sequence": 7,
            "payload": "x" * (CHUNK_REQUIRED_BYTES * 3),
        }
        chunks = split_into_chunks(_serialize(request), msg_time=3000)
        self.assertGreaterEqual(len(chunks), 3)

        session._on_relay_message(session.dapp_pubkey_hex, chunks[0])
        # Total mismatch: the reassembler drops this chunk.
        session._on_relay_message(session.dapp_pubkey_hex, {**chunks[1], "total": 99})
        # The corrected retransmission of the same index must be accepted.
        session._on_relay_message(session.dapp_pubkey_hex, chunks[1])
        for chunk in chunks[2:]:
            session._on_relay_message(session.dapp_pubkey_hex, chunk)

        self.assertEqual(sign_requests, [request])
        self.assertEqual([m["action"] for m in received], ["sign_transaction_request"])


class TestRelayCutoff(unittest.TestCase):
    def test_continuation_flag_dropped_through_session(self):
        session, _, _ = _make_session()
        chunk = {
            "action": "chunk",
            "time": 1,
            "msgId": "gone",
            "index": 1,
            "total": 2,
            "data": "AAAA",
        }
        # The relay marked this chunk as a continuation (cutoff bypass), but
        # no buffer exists by the time it is dispatched.
        session._on_relay_message(session.dapp_pubkey_hex, chunk, True)
        self.assertFalse(session._chunk_reassembler.has_open_buffer("gone"))

    def test_stale_continuation_does_not_reopen_expired_buffer(self):
        session, _, _ = _make_session()
        clock = [0.0]
        session._chunk_reassembler = ChunkReassembler(
            session._on_chunk_complete, now=lambda: clock[0]
        )
        msg_id = "expired"
        session._chunk_reassembler.ingest(
            {
                "action": "chunk",
                "time": 1,
                "msgId": msg_id,
                "index": 0,
                "total": 2,
                "data": "AAAA",
            }
        )
        self.assertTrue(session._chunk_reassembler.has_open_buffer(msg_id))
        clock[0] += REASSEMBLY_TTL + 1
        self.assertFalse(session._chunk_reassembler.has_open_buffer(msg_id))

        thread = relay_module.NostrRelayThread(
            relay_url="wss://relay.example.com:443",
            our_privkey=os.urandom(32),
            our_pubkey_hex="cc" * 32,
            peer_pubkey_hex=session.dapp_pubkey_hex,
            on_message=session._on_relay_message,
            on_status=lambda status: None,
            is_chunk_continuation=session.is_chunk_continuation,
        )
        thread._last_processed_ts = 1000
        stale = {
            "action": "chunk",
            "time": 1,
            "msgId": msg_id,
            "index": 1,
            "total": 2,
            "data": "AAAA",
        }

        # Simulate the relay's continuation check having run just before the
        # buffer expired, so this stale chunk bypasses the cutoff.
        with mock.patch.object(
            session._chunk_reassembler, "has_open_buffer", return_value=True
        ):
            with mock.patch.object(
                relay_module.nostr,
                "gift_unwrap",
                side_effect=lambda event, privkey: (
                    session.dapp_pubkey_hex,
                    json.dumps(stale),
                ),
            ):
                event = {"kind": 1059, "id": "ev-expired"}
                thread._handle_relay_message(json.dumps(["EVENT", "sub", event]))

        self.assertFalse(session._chunk_reassembler.has_open_buffer(msg_id))

    def test_chunk_continuation_survives_later_message(self):
        session, _, sign_requests = _make_session()
        request = {
            "action": "sign_transaction_request",
            "time": 5000,
            "sequence": 11,
            "payload": "x" * (CHUNK_REQUIRED_BYTES * 3),
        }
        chunks = split_into_chunks(_serialize(request), msg_time=5000)
        self.assertGreaterEqual(len(chunks), 3)

        thread = relay_module.NostrRelayThread(
            relay_url="wss://relay.example.com:443",
            our_privkey=os.urandom(32),
            our_pubkey_hex="cc" * 32,
            peer_pubkey_hex=session.dapp_pubkey_hex,
            on_message=session._on_relay_message,
            on_status=lambda status: None,
            is_chunk_continuation=session.is_chunk_continuation,
        )
        thread._last_processed_ts = 0

        pending = [None]
        event_ids = iter(range(1000))

        def fake_unwrap(event, privkey):
            return session.dapp_pubkey_hex, json.dumps(pending[0])

        with mock.patch.object(
            relay_module.nostr, "gift_unwrap", side_effect=fake_unwrap
        ):

            def feed(msg):
                pending[0] = msg
                event = {"kind": 1059, "id": f"ev{next(event_ids)}"}
                thread._handle_relay_message(json.dumps(["EVENT", "sub", event]))

            feed(chunks[0])
            # A later-stamped message advances the relay cutoff past the
            # time shared by the rest of the transfer.
            feed({"action": "dapp_ready", "time": 5010, "wallet_discovered": True})
            for chunk in chunks[1:]:
                feed(chunk)

            self.assertEqual(sign_requests, [request])

            # A stale chunk that would open a new msgId is still dropped.
            feed(
                split_into_chunks(
                    _serialize({"action": "a", "time": 1}),
                    msg_id="fresh",
                    msg_time=4000,
                )[0]
            )
            self.assertFalse(session._chunk_reassembler.has_open_buffer("fresh"))


if __name__ == "__main__":
    unittest.main()
