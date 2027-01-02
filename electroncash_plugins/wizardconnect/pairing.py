import threading
from weakref import ref


class PairingOwner:
    """Reserve a wallet's relay identity across all wallet windows."""

    _keys = set()
    _draining = {}
    _lock = threading.Lock()

    def __init__(self, pubkey):
        self._pubkey = pubkey

    @classmethod
    def acquire(cls, pubkey):
        with cls._lock:
            # Relay threads can finish without a dedicated release worker.
            cls._draining = {
                key: relays
                for key, relays in cls._draining.items()
                if any(
                    (thread := relay()) is not None and thread.is_alive()
                    for relay in relays
                )
            }
            if pubkey in cls._keys or pubkey in cls._draining:
                return None
            cls._keys.add(pubkey)
        return cls(pubkey)

    def release_after(self, relays):
        # A retiring relay can still flush outbound messages. Do not let a
        # copied wallet start using this identity until it exits.
        closing = tuple(ref(relay) for relay in relays if relay.is_alive())
        with self._lock:
            self._keys.remove(self._pubkey)
            if closing:
                self._draining[self._pubkey] = closing
