# WizardConnect protocol state machine and message construction.
# Implements the wallet side of the WizardConnect handshake and session management.

import hashlib
import json
import os
import sys
import threading
import time
import urllib.parse
from collections import OrderedDict
from functools import partial

from electroncash.bitcoin import bip32_public_derivation
from electroncash.util import PrintError

from .bech32 import bech32_padded_decode
from .chunk import (
    CHUNK_RAW_BYTES,
    CHUNK_REQUIRED_BYTES,
    MAX_CHUNKS_PER_MESSAGE,
    ChunkReassembler,
    chunk_extension_advertisement,
    is_chunk_message,
    peer_supports_chunk,
    split_into_chunks,
    utf8_byte_length,
)
from . import bip340
from . import message_signing
from .pairing import PairingOwner
from .relay import NostrRelayThread, is_acceptable_message
from .sign_outcomes import CANCELLED, decode_sign_outcomes, encode_sign_outcomes

# Protocol constants
PROTOCOL_NAME = "hdwalletv1"
DEFAULT_RELAY_HOSTS = ["relay.riften.net", "relay.cauldron.quest"]
DEFAULT_RELAY_PORT = 443
DEFAULT_RELAY_PROTOCOL = "wss"

_PENDING_SIGN_LIMIT = 16
_BUSY_REPLY_LIMIT = 16
_LIVE_OUTCOME_LIMIT = 4096
_REPLY_COUNT_LIMIT = 16
_REPLY_BYTES_LIMIT = 8 * 1024 * 1024
_REPLAY_ATTEMPT_LIMIT = 2
_SAVED_OUTCOME_LIMIT = 256
# Per pairing. Refuse new broadcasts rather than evict prior broadcast outcomes.
_BROADCAST_APPROVAL_LIMIT = 4096
_BROADCAST_LIMIT_ERROR = "Broadcast approval limit reached for this pairing"

# Path name → BIP44 child index
PATH_CHILD_INDEX = {
    "receive": 0,
    "change": 1,
    "defi": 7,
}


def parse_wiz_uri(uri: str) -> tuple:
    """Parse a wiz:// URI into (pubkey_bytes, secret_bytes, relay_urls).

    relay_urls is a list of relay URL strings.  When the URI specifies a
    host explicitly only that relay is returned; when no host is given all
    DEFAULT_RELAY_HOSTS are returned (for redundancy).

    Handles both standard format (wiz://?p=...&s=...) and
    QR-alphanumeric format (WIZ://%3FP%3D...%26S%3D...).
    """
    lower = uri.lower()

    # Detect QR-encoded format: has %3f but no ?
    is_qr = "%3f" in lower and "?" not in lower
    if is_qr:
        lower = lower.replace("%3f", "?", 1).replace("%3d", "=").replace("%26", "&")

    # Parse as URL
    parsed = urllib.parse.urlparse(lower)
    if parsed.scheme != "wiz":
        raise ValueError(f"invalid URI scheme: {parsed.scheme}, expected wiz")

    params = urllib.parse.parse_qs(parsed.query)

    p_values = params.get("p")
    s_values = params.get("s")
    if not p_values or not s_values:
        raise ValueError("missing required p (pubkey) or s (secret) parameter")

    pubkey = bech32_padded_decode(p_values[0])
    secret = bech32_padded_decode(s_values[0])

    if len(pubkey) != 32:
        raise ValueError(f"invalid pubkey length: {len(pubkey)}, expected 32")
    if len(secret) != 8:
        raise ValueError(f"invalid secret length: {len(secret)}, expected 8")

    pr_values = params.get("pr")
    protocol = pr_values[0] if pr_values else DEFAULT_RELAY_PROTOCOL
    if protocol != "wss":
        raise ValueError("unencrypted relay connections (ws://) are not allowed")

    if parsed.port:
        port = parsed.port
    elif protocol == "ws":
        port = 80
    else:
        port = DEFAULT_RELAY_PORT

    # Build relay URL list — use defaults when URI omits the host
    if parsed.hostname:
        relay_urls = [f"{protocol}://{parsed.hostname}:{port}"]
    else:
        relay_urls = [f"{protocol}://{h}:{port}" for h in DEFAULT_RELAY_HOSTS]

    return pubkey, secret, relay_urls


def get_wallet_xpubs(wallet) -> dict:
    """Extract xpubs from an EC wallet for the hdwalletv1 session.

    Returns dict mapping path name to xpub string.
    """
    keystores = wallet.get_keystores()
    if not keystores:
        raise ValueError("wallet has no keystores")

    ks = keystores[0]
    if not hasattr(ks, "xpub") or not ks.xpub:
        raise ValueError("wallet keystore has no xpub (not a BIP32 wallet?)")

    account_xpub = ks.xpub  # typically m/44'/145'/0'

    return {
        "receive": bip32_public_derivation(account_xpub, "", "/0"),
        "change": bip32_public_derivation(account_xpub, "", "/1"),
        "defi": bip32_public_derivation(account_xpub, "", "/7"),
    }


# --- Message construction ---


def build_wallet_ready(
    wallet, our_pubkey_hex: str, secret_hex: str, dapp_discovered: bool, *, xpubs=None
) -> dict:
    """Build a wallet_ready message."""
    if xpubs is None:
        xpubs = get_wallet_xpubs(wallet)

    paths = []
    for name in ("receive", "change", "defi"):
        if name in xpubs:
            paths.append({"name": name, "xpub": xpubs[name]})

    hdwalletv1 = {"paths": paths}
    if message_signing.wallet_can_sign(wallet):
        hdwalletv1["extensions"] = {"sign_message": {}}
    session = {PROTOCOL_NAME: hdwalletv1}

    return {
        "action": "wallet_ready",
        "supported_protocols": [PROTOCOL_NAME],
        "wallet_name": "Electron Cash",
        "wallet_icon": "",
        "dapp_discovered": dapp_discovered,
        "session": session,
        "public_key": our_pubkey_hex,
        "secret": secret_hex,
        # Transport-level extension: lets the dapp send sign requests that
        # exceed NIP-44's plaintext ceiling.
        "extensions": {"chunk": chunk_extension_advertisement()},
        "time": int(time.time()),
    }


def build_sign_response(sequence: int, signed_tx_hex: str) -> dict:
    return {
        "action": "sign_transaction_response",
        "sequence": sequence,
        "signedTransaction": signed_tx_hex,
        "time": int(time.time()),
    }


def build_sign_error(sequence: int, error_msg: str, error_code=None) -> dict:
    response = {
        "action": "sign_transaction_response",
        "sequence": sequence,
        "signedTransaction": "",
        "error": error_msg,
        "time": int(time.time()),
    }
    if error_code is not None:
        response["errorCode"] = error_code
    return response


def build_user_rejected(sequence: int) -> dict:
    """Sign error for a request the user abandoned."""
    return build_sign_error(sequence, "User rejected")


def build_disconnect(reason: str = "user_disconnect", message: str = None) -> dict:
    msg = {
        "action": "disconnect",
        "reason": reason,
        "time": int(time.time()),
    }
    if message:
        msg["message"] = message
    return msg


def build_pong() -> dict:
    return {"action": "pong", "time": int(time.time())}


# --- Session state machine ---


class RelayMessageTooLarge(ValueError):
    """The message cannot be delivered within the transport limits."""


class PeerDoesNotSupportChunking(RelayMessageTooLarge):
    """The response cannot fit in one gift wrap."""


class BroadcastApprovalLimit(ValueError):
    """The pairing cannot persist another broadcast approval."""


_SIGN_ERROR_BUILDERS = {
    "sign_transaction_request": build_sign_error,
    "sign_message_request": message_signing.build_error,
}


class WizardConnectSession(PrintError):
    """Manages a single WizardConnect connection to a dapp."""

    # States
    INIT = "init"
    CONNECTING = "connecting"
    WAITING_DAPP = "waiting_dapp"
    ACTIVE = "active"
    DISCONNECTED = "disconnected"

    def __init__(
        self,
        uri: str,
        wallet,
        on_message,
        on_status,
        on_sign_request,
        on_sign_cancel=None,
        on_disconnect=None,
        on_sign_message_request=None,
        relay_privkey=None,
        advertised_xpubs=None,
        sign_outcomes=None,
        on_sign_outcomes_changed=None,
        get_proxy=None,
    ):
        """
        uri: wiz:// URI from QR scan
        wallet: EC wallet object
        on_message: callback(session, msg_dict) for protocol messages
        on_status: callback(session, status_str) for connection status changes
        on_sign_request: callback(session, request_dict) for sign requests
        on_sign_message_request: callback(session, request_dict) for message
            signing requests
        """
        PrintError.__init__(self)
        self.uri = uri
        self.wallet = wallet
        self.on_message_cb = on_message
        self.on_status_cb = on_status
        self.on_sign_request_cb = on_sign_request
        self.on_sign_cancel_cb = on_sign_cancel
        self.on_disconnect_cb = on_disconnect
        self.on_sign_message_request_cb = on_sign_message_request
        self._get_proxy = get_proxy
        self.on_sign_outcomes_changed_cb = on_sign_outcomes_changed

        self.state = self.INIT
        self._retired = False
        self.dapp_pubkey, self.shared_secret, self.relay_urls = parse_wiz_uri(uri)
        self.shared_secret_hex = self.shared_secret.hex()

        # Generate random relay identity keypair, or restore from provided key.
        # The key is stored alongside the URI in wallet storage for session
        # persistence — the dapp filters by paired pubkey, so we need the same
        # key across restarts.
        self.our_privkey = relay_privkey if relay_privkey else os.urandom(32)
        while (
            int.from_bytes(self.our_privkey, "big") == 0
            or int.from_bytes(self.our_privkey, "big") >= bip340.ORDER
        ):
            self.our_privkey = os.urandom(32)
        self.our_pubkey = bip340.get_xonly_pubkey(self.our_privkey)
        self.our_pubkey_hex = self.our_pubkey.hex()

        self._pairing_owner = None
        self.dapp_pubkey_hex = self.dapp_pubkey.hex()
        self.dapp_name = None
        self.dapp_icon = None
        self.dapp_discovered = False
        self.wallet_ready_sent_this_cycle = False
        self.advertised_xpubs = advertised_xpubs
        self._advertised_signing_xpubs = {}
        # Transport-level capabilities learned from the peer's dapp_ready.
        self.peer_supports_chunk = False

        self.relay_threads = []
        self._seen_messages = OrderedDict()
        # Shared across this session's relay threads: the same chunks arrive
        # from every relay.
        self._chunk_reassembler = ChunkReassembler(self._on_chunk_complete)
        self._sign_pending = {}
        self._broadcast_queued = set()
        self._broadcast_submitting = set()
        self._sign_saturated = False
        self._busy_replies_sent = {}
        (
            self._sign_answered,
            self._sign_cancelled,
            self._broadcast_approvals,
        ) = decode_sign_outcomes(
            sign_outcomes,
            _SIGN_ERROR_BUILDERS,
            _SAVED_OUTCOME_LIMIT,
            _BROADCAST_APPROVAL_LIMIT,
        )
        self._sign_replies = {}  # sequence -> (reply, bytes), oldest first
        self._sign_reply_bytes = 0
        self._stored_reply_attempts = {}
        self._fallback_attempts = {}
        self._forgotten = False
        self._sign_state_lock = threading.Lock()
        self.connection_id = f"wc_{int(time.time())}_{os.urandom(3).hex()}"

    @property
    def retired(self) -> bool:
        """True once the session stopped or the dapp disconnected."""
        return self._retired

    def try_claim_pairing(self):
        """Reserve this relay identity before starting a stored pairing."""
        self._pairing_owner = PairingOwner.acquire(self.our_pubkey)
        return self._pairing_owner is not None

    def start(self):
        """Start relay connections (one thread per relay URL)."""
        with self._sign_state_lock:
            self.state = self.CONNECTING
            self._chunk_reassembler.start()

            for index, url in enumerate(self.relay_urls):
                relay = NostrRelayThread(
                    relay_url=url,
                    our_privkey=self.our_privkey,
                    our_pubkey_hex=self.our_pubkey_hex,
                    peer_pubkey_hex=self.dapp_pubkey_hex,
                    on_message=self._on_relay_message,
                    on_status=partial(self._on_relay_status, relay_index=index),
                    is_chunk_continuation=self.is_chunk_continuation,
                    get_proxy=self._get_proxy,
                    on_stale_sign_cancel=partial(
                        self._process_message, stale_cancel=True
                    ),
                )
                self.relay_threads.append(relay)
                relay.start()

    def stop(self, reject_pending: bool = False):
        """Stop the session and all relay threads.

        Queues a courtesy disconnect for the dapp; each relay thread delivers it
        and waits (bounded) for the relay to acknowledge it before closing its
        socket. Returns immediately — callers update UI state themselves.

        With reject_pending, requests that have no reply yet are answered with
        a rejection first, so the dapp learns their outcome instead of only
        seeing the disconnect.
        """
        with self._sign_state_lock:
            if self._retired:
                self._forgotten = True
                return
            retirement = self._stop_locked(reject_pending)
        self._stop_relays(*retirement)

    def _stop_locked(self, reject_pending, message=None):
        self._retired = True
        self._forgotten = True
        if self.relay_threads:
            try:
                if reject_pending:
                    self._reject_pending_requests_locked(message or "User rejected")
                self.send_message(build_disconnect(message=message))
            except Exception:
                pass
        return self._retire_locked()

    def shutdown_silently(self):
        """Stop relay threads and the chunk sweeper without notifying the dapp.

        Used when the plugin is closing and the session should be restorable.
        """
        with self._sign_state_lock:
            retirement = self._retire_locked()
        self._stop_relays(*retirement)

    def _retire_locked(self):
        self._retired = True
        self.state = self.DISCONNECTED
        self._sign_pending.clear()
        self._broadcast_queued.clear()
        self._broadcast_submitting.clear()
        relays, self.relay_threads = self.relay_threads, []
        owner, self._pairing_owner = self._pairing_owner, None
        return relays, owner

    def _stop_relays(self, relays, owner):
        for t in relays:
            t.stop()
        self._chunk_reassembler.stop()
        if owner is not None:
            owner.release_after(relays)

    def is_chunk_continuation(self, msg_dict: dict) -> bool:
        """True iff msg_dict continues an already-open chunk reassembly."""
        return (
            isinstance(msg_dict, dict)
            and msg_dict.get("action") == "chunk"
            and isinstance(msg_dict.get("msgId"), str)
            and self._chunk_reassembler.has_open_buffer(msg_dict["msgId"])
        )

    def _message_needs_chunks(self, action, size):
        if size <= CHUNK_REQUIRED_BYTES:
            return False
        if not self.peer_supports_chunk:
            raise PeerDoesNotSupportChunking(
                f"Cannot send {action}: this message requires chunking, "
                "but the dapp does not advertise the 'chunk' transport "
                "extension. Ask the user to update the connected dapp."
            )
        if size > MAX_CHUNKS_PER_MESSAGE * CHUNK_RAW_BYTES:
            raise RelayMessageTooLarge(f"Cannot send {action}: message is too large")
        return True

    def send_message(self, msg_dict: dict) -> bool:
        """Send a protocol message to the dapp via all connected relays.

        Messages too large for one gift wrap are split into chunk messages
        when the dapp advertised the chunk extension; otherwise this raises.
        Returns whether the message was queued to any relay.
        """
        serialized = json.dumps(msg_dict, separators=(",", ":"), ensure_ascii=False)
        action = msg_dict.get("action", "?")
        if self._message_needs_chunks(action, utf8_byte_length(serialized)):
            chunks = split_into_chunks(serialized)
            self.print_error(
                f"chunking {action} into {len(chunks)} chunks "
                f"({len(serialized)} chars)"
            )
            for chunk in chunks:
                for t in self.relay_threads:
                    t.send_message(chunk)
            return bool(self.relay_threads)

        for t in self.relay_threads:
            t.send_message(msg_dict)
        return bool(self.relay_threads)

    def has_pending_sign_request(self, sequence: int) -> bool:
        """Whether the admitted request still needs a decision."""
        with self._sign_state_lock:
            return sequence in self._sign_pending

    def begin_sign_broadcast(self, sequence: int) -> bool:
        """Record an approval before its transaction can leave the wallet."""
        with self._sign_state_lock:
            if sequence not in self._sign_pending:
                return False
            if len(self._broadcast_approvals) >= _BROADCAST_APPROVAL_LIMIT:
                raise BroadcastApprovalLimit(_BROADCAST_LIMIT_ERROR)
            self._broadcast_approvals[sequence] = self._sign_pending.pop(sequence)
            self._broadcast_queued.add(sequence)
            return True

    def start_sign_broadcast(self, sequence, reply):
        """Cross the cancellation boundary if the reply fits the transport."""
        # Signed transaction hex is ASCII and takes no JSON escaping.
        envelope = json.dumps(
            dict(reply, signedTransaction=""), separators=(",", ":"), ensure_ascii=False
        )
        size = utf8_byte_length(envelope) + len(reply["signedTransaction"])
        with self._sign_state_lock:
            if sequence not in self._broadcast_queued:
                return False
            self._message_needs_chunks(reply["action"], size)
            self._broadcast_queued.remove(sequence)
            self._broadcast_submitting.add(sequence)
            return True

    def sign_outcomes(self):
        """Return saved signing outcomes, or None for a forgotten pairing."""
        with self._sign_state_lock:
            if self._forgotten:
                return None
            return encode_sign_outcomes(
                self._sign_answered,
                self._sign_cancelled,
                self._broadcast_approvals,
                _SAVED_OUTCOME_LIMIT,
            )

    def _notify_sign_outcomes_changed(self):
        if self.on_sign_outcomes_changed_cb:
            self.on_sign_outcomes_changed_cb(self)

    def _drop_sign_reply_locked(self, sequence):
        stored = self._sign_replies.pop(sequence, None)
        if stored:
            self._sign_reply_bytes -= stored[1]
            self._stored_reply_attempts.pop(sequence, None)

    def _record_sign_reply_locked(self, sequence, msg_dict):
        if sequence in self._broadcast_queued:
            self._broadcast_queued.remove(sequence)
        elif sequence in self._broadcast_submitting:
            self._broadcast_submitting.remove(sequence)
        else:
            self._sign_answered[sequence] = self._sign_pending.pop(sequence)
        # Reply fields are flat. Count the retained dict and its values.
        size = sys.getsizeof(msg_dict) + sum(map(sys.getsizeof, msg_dict.values()))
        if size > _REPLY_BYTES_LIMIT:
            return
        while (
            len(self._sign_replies) >= _REPLY_COUNT_LIMIT
            or self._sign_reply_bytes + size > _REPLY_BYTES_LIMIT
        ):
            self._drop_sign_reply_locked(next(iter(self._sign_replies)))
        self._sign_replies[sequence] = (dict(msg_dict), size)
        self._sign_reply_bytes += size

    def send_sign_reply(self, sequence: int, msg_dict: dict) -> bool:
        """Commit one answer and queue it, ordered against cancel and retirement."""
        committed = False
        try:
            with self._sign_state_lock:
                identity = self._sign_pending.get(sequence)
                if (
                    sequence in self._broadcast_queued
                    or sequence in self._broadcast_submitting
                ):
                    identity = self._broadcast_approvals[sequence]
                if identity is None:
                    return False
                try:
                    if not self.send_message(msg_dict):
                        raise RuntimeError("No relay available to queue the reply")
                except RelayMessageTooLarge as e:
                    # A delivery failure cannot change a completed broadcast.
                    if sequence not in self._broadcast_submitting:
                        msg_dict = _SIGN_ERROR_BUILDERS[identity[0]](sequence, str(e))
                        self.send_message(msg_dict)
                    raise
                finally:
                    self._record_sign_reply_locked(sequence, msg_dict)
                    committed = True
            return True
        finally:
            if committed:
                self._notify_sign_outcomes_changed()

    def _reject_pending_requests_locked(self, error):
        for sequence, (kind, _) in list(self._sign_pending.items()):
            msg = _SIGN_ERROR_BUILDERS[kind](sequence, error)
            self._record_sign_reply_locked(sequence, msg)
            try:
                self.send_message(msg)
            except Exception as e:
                self.print_error(f"failed to reject sign request seq={sequence}: {e}")

    def _on_relay_status(self, status: str, relay_index: int = 0):
        """Called from relay thread on status changes."""
        if self._retired:
            return

        if status == "connected":
            # New connection cycle: announce ourselves with dapp_discovered=false
            # so the dapp answers with dapp_ready and the session is re-established.
            with self._sign_state_lock:
                self._busy_replies_sent.pop(relay_index, None)
                self._stored_reply_attempts.clear()
                self._fallback_attempts.clear()
                self.wallet_ready_sent_this_cycle = False
                self.dapp_discovered = False
            self._send_wallet_ready()
        elif status == "reconnecting":
            with self._sign_state_lock:
                if self.state != self.DISCONNECTED:
                    self.state = self.CONNECTING

        self.on_status_cb(self, status)

    def _on_relay_message(
        self, sender_pubkey_hex: str, msg_dict: dict, continuation: bool = False
    ):
        """Called from relay thread when a message is received.

        The relay thread has already authenticated the sender against the
        pinned peer pubkey.
        """
        self._process_message(msg_dict, continuation)

    def _on_chunk_complete(self, msg_dict: dict):
        """Called by the reassembler from a relay thread."""
        if not is_acceptable_message(msg_dict):
            self.print_error("dropping reassembled message with invalid envelope")
            return
        if msg_dict.get("action") == "chunk":
            self.print_error("dropping nested chunk message")
            return
        self._process_message(msg_dict)

    def _process_message(
        self, msg_dict: dict, continuation: bool = False, *, stale_cancel: bool = False
    ) -> bool:
        """Dispatch one logical message; report whether a cancel took effect."""
        if self._retired:
            return False

        action = msg_dict.get("action")

        # Chunks are deduped by the reassembler (per msgId/index, plus the
        # completed set), which only records progress it actually accepted, so
        # a dropped chunk can be retransmitted. No session-level dedup here.
        if action == "chunk":
            if not is_chunk_message(msg_dict):
                self.print_error("dropping invalid chunk message")
                return False
            self._chunk_reassembler.ingest(msg_dict, continuation_only=continuation)
            return False

        sequence = msg_dict.get("sequence")
        if action in _SIGN_ERROR_BUILDERS or action == "sign_cancel":
            if not isinstance(sequence, int) or isinstance(sequence, bool):
                self.print_error(f"dropping {action} with an invalid sequence")
                return False
            dedup_key = (action, msg_dict.get("time", 0), sequence)
        else:
            sequence = None
            # Different unsequenced messages can share a timestamp.
            dedup_key = hashlib.sha256(
                json.dumps(msg_dict, sort_keys=True, separators=(",", ":")).encode(
                    "ascii"
                )
            ).digest()

        with self._sign_state_lock:
            if self._retired or dedup_key in self._seen_messages:
                return False
            if stale_cancel and (
                sequence not in self._sign_pending
                and sequence not in self._broadcast_queued
            ):
                return False
            self._seen_messages[dedup_key] = None
            if len(self._seen_messages) > 200:
                self._seen_messages.popitem(last=False)
            cancelled = action == "sign_cancel" and self._cancel_sign_request_locked(
                sequence
            )

        if action == "dapp_ready":
            self._handle_dapp_ready(msg_dict)
        elif action == "sign_transaction_request":
            if not self._handle_sign_request(msg_dict):
                return False
        elif action == "sign_message_request":
            if not self._handle_sign_message_request(msg_dict):
                return False
        elif action == "sign_cancel":
            if cancelled:
                self._notify_sign_outcomes_changed()
                if self.on_sign_cancel_cb:
                    self.on_sign_cancel_cb(self, sequence)
        elif action == "disconnect":
            self._handle_disconnect(msg_dict)
        elif action == "ping":
            # The dapp treats a wallet that stops answering pings as gone.
            self.send_message(build_pong())
        else:
            self.print_error(f"unknown action: {action}")

        self.on_message_cb(self, msg_dict)
        return cancelled

    def _handle_dapp_ready(self, msg: dict):
        """Handle a dapp_ready message."""
        # Re-applied on every dapp_ready so reconnects pick up changes.
        with self._sign_state_lock:
            self.peer_supports_chunk = peer_supports_chunk(msg.get("extensions"))

        # Capture dapp metadata
        if msg.get("dapp_name") and not self.dapp_name:
            self.dapp_name = msg["dapp_name"]
            self.dapp_icon = msg.get("dapp_icon")

        if msg.get("selected_protocol"):
            self.print_error(f"dapp selected protocol: {msg['selected_protocol']}")

        if not msg.get("wallet_discovered", False):
            self._send_wallet_ready(force=True)
        else:
            with self._sign_state_lock:
                if self.state != self.DISCONNECTED:
                    self.dapp_discovered = True
                    self.state = self.ACTIVE

    def _begin_sign_request(self, msg, error=""):
        """Track a new request or replay its immutable answer."""
        sequence, kind = msg["sequence"], msg["action"]
        with self._sign_state_lock:
            if (
                self._retired
                or sequence in self._sign_pending
                or sequence in self._broadcast_queued
                or sequence in self._broadcast_submitting
                or sequence in self._sign_cancelled
            ):
                return False
            if sequence in self._broadcast_approvals:
                approval = self._broadcast_approvals[sequence]
                if approval is not None and approval == self._sign_identity(msg):
                    self._replay_sign_reply_locked(sequence, kind, msg.get("time", 0))
                return False
            if error:
                if sequence not in self._sign_answered:
                    self._queue_sign_message_locked(
                        _SIGN_ERROR_BUILDERS[kind](sequence, error)
                    )
                return False
            if sequence in self._sign_answered:
                original = self._sign_answered[sequence]
                if original is not None and original == self._sign_identity(msg):
                    self._replay_sign_reply_locked(sequence, kind, msg.get("time", 0))
                return False
            transaction = msg.get("transaction")
            if (
                kind == "sign_transaction_request"
                and isinstance(transaction, dict)
                and transaction.get("broadcast") is True
                and len(self._broadcast_approvals) >= _BROADCAST_APPROVAL_LIMIT
            ):
                self._queue_busy_reply_locked(sequence, kind, _BROADCAST_LIMIT_ERROR)
                return False

            if (
                len(self._sign_pending) >= _PENDING_SIGN_LIMIT
                or len(self._sign_answered) + len(self._sign_pending)
                >= _LIVE_OUTCOME_LIMIT
                or self._sign_saturated
                or self._cancel_capacity_reached()
            ):
                self._queue_busy_reply_locked(sequence, kind)
                # No decision was made; a resend may arrive when a slot is free.
                self._seen_messages.pop((kind, msg.get("time", 0), sequence), None)
                return False
            self._sign_pending[sequence] = self._sign_identity(msg)
            return True

    def _queue_busy_reply_locked(self, sequence, kind, error="wallet busy"):
        """Queue a capacity error on relays with budget."""
        reply = None
        for index, relay in enumerate(self.relay_threads):
            count = self._busy_replies_sent.get(index, 0)
            if count >= _BUSY_REPLY_LIMIT:
                continue
            if reply is None:
                reply = _SIGN_ERROR_BUILDERS[kind](sequence, error)
            try:
                relay.send_message(reply)
            except Exception as e:
                self.print_error(f"failed to queue busy reply seq={sequence}: {e}")
                continue
            self._busy_replies_sent[index] = count + 1

    @staticmethod
    def _sign_identity(msg):
        payload = {
            k: v for k, v in msg.items() if k not in ("action", "time", "sequence")
        }
        digest = hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("ascii")
        ).hexdigest()
        return msg["action"], digest

    def _queue_sign_message_locked(self, msg):
        try:
            return self.send_message(msg)
        except Exception as e:
            self.print_error(f"failed to queue sign reply seq={msg['sequence']}: {e}")
            return False

    def _replay_sign_reply_locked(self, sequence, kind, msg_time):
        stored = self._sign_replies.get(sequence)
        budget = self._stored_reply_attempts if stored else self._fallback_attempts
        attempts = budget.get(sequence, 0)
        if attempts >= _REPLAY_ATTEMPT_LIMIT:
            return
        if stored:
            reply = dict(stored[0], time=int(time.time()))
        else:
            reply = _SIGN_ERROR_BUILDERS[kind](
                sequence, "This request was already answered", "already_answered"
            )
        queued = self._queue_sign_message_locked(reply)
        budget[sequence] = (
            _REPLAY_ATTEMPT_LIMIT if not stored and queued else attempts + 1
        )
        if not stored and not queued and not attempts:
            self._seen_messages.pop((kind, msg_time, sequence), None)

    def _handle_sign_request(self, msg: dict) -> bool:
        if not self._begin_sign_request(msg):
            return False
        self.on_sign_request_cb(self, msg)
        return True

    def _handle_sign_message_request(self, msg: dict) -> bool:
        reason = message_signing.request_error(msg)
        if not reason and not (
            self.on_sign_message_request_cb
            and message_signing.wallet_can_sign(self.wallet)
        ):
            reason = "This wallet cannot sign messages"
        if not self._begin_sign_request(msg, reason):
            return False
        self.on_sign_message_request_cb(self, msg)
        return True

    def advertised_signing_key(self, path, address_index):
        """Derive the requested leaf from the paths sent to the dapp."""
        with self._sign_state_lock:
            xpubs = self._advertised_signing_xpubs
        return message_signing.signing_key(
            self.wallet, path, address_index, advertised_xpubs=xpubs
        )

    def _cancel_capacity_reached(self):
        # Reserve a cancellation slot for each admitted pending request.
        return (
            len(self._sign_cancelled) + len(self._sign_pending) >= _LIVE_OUTCOME_LIMIT
        )

    def _cancel_sign_request_locked(self, sequence: int) -> bool:
        """Retire the sequence even if its request has not arrived yet."""
        if sequence in self._sign_cancelled:
            return False
        if sequence in self._broadcast_queued:
            self._broadcast_queued.remove(sequence)
            self._broadcast_approvals[sequence] = None
            return True
        if sequence in self._broadcast_approvals:
            # No queued work to cancel; preserve the recorded outcome.
            return False
        if sequence in self._sign_answered:
            if self._sign_answered[sequence] is None:
                return False
            # Keep the terminal guard in the answered budget.
            del self._sign_answered[sequence]
            self._sign_answered[sequence] = None
            self._drop_sign_reply_locked(sequence)
            self._fallback_attempts.pop(sequence, None)
            return True
        if (
            self._sign_pending.pop(sequence, None) is None
            and self._cancel_capacity_reached()
        ):
            # Do not admit a request whose earlier cancel we could not store.
            self._sign_saturated = True
            return False
        self._sign_cancelled[sequence] = CANCELLED
        return True

    def _handle_disconnect(self, msg: dict):
        """Handle a disconnect message from the dapp."""
        reason = msg.get("reason", "unknown")
        self.print_error(f"dapp disconnected: {reason}")
        with self._sign_state_lock:
            if self.state == self.DISCONNECTED:
                return
            self._forgotten = True
            retirement = self._retire_locked()
            self._sign_answered.clear()
            self._broadcast_approvals.clear()
            self._sign_cancelled.clear()
            self._sign_replies.clear()
            self._sign_reply_bytes = 0
            self._stored_reply_attempts.clear()
            self._fallback_attempts.clear()
        self._stop_relays(*retirement)
        if self.on_disconnect_cb:
            self.on_disconnect_cb(self)

    def _send_wallet_ready(self, *, force=False):
        """Send wallet_ready once per cycle unless the dapp needs it again."""
        with self._sign_state_lock:
            if self.state == self.DISCONNECTED or (
                self.wallet_ready_sent_this_cycle and not force
            ):
                return
            self.wallet_ready_sent_this_cycle = True
            if not self.dapp_discovered:
                self.state = self.WAITING_DAPP

            try:
                try:
                    xpubs = get_wallet_xpubs(self.wallet)
                except Exception:
                    if self.advertised_xpubs is None:
                        raise
                    xpubs = None
                if self.advertised_xpubs is not None and xpubs != self.advertised_xpubs:
                    retirement = self._stop_locked(True, "wallet keys changed")
                else:
                    msg = build_wallet_ready(
                        self.wallet,
                        self.our_pubkey_hex,
                        self.shared_secret_hex,
                        self.dapp_discovered,
                        xpubs=xpubs,
                    )
                    if self.send_message(msg) and self.dapp_discovered:
                        # A dapp that gets dapp_discovered=true won't send another ready.
                        self.state = self.ACTIVE
                    if self.relay_threads:
                        if self.advertised_xpubs is None:
                            self.advertised_xpubs = xpubs
                        session = msg["session"][PROTOCOL_NAME]
                        self._advertised_signing_xpubs = (
                            xpubs
                            if "sign_message" in session.get("extensions", {})
                            else {}
                        )
                    return
            except Exception as e:
                self.print_error(f"failed to send wallet_ready: {e}")
                self.wallet_ready_sent_this_cycle = False
                return
        self._stop_relays(*retirement)
        if self.on_disconnect_cb:
            self.on_disconnect_cb(self)
