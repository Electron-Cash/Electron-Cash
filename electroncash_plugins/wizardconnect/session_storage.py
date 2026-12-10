from pathlib import Path

from .bip340 import ORDER
from .protocol import get_wallet_xpubs

STORAGE_KEY = "wizardconnect_uris"


def _stored_uri(entry):
    uri = entry.get("uri") if isinstance(entry, dict) else None
    return uri.lower() if isinstance(uri, str) else None


def _write_sessions(storage, previous, entries):
    if previous == entries:
        return
    previous_file = storage.raw
    storage.put(STORAGE_KEY, entries)
    try:
        storage.write()
        # WalletStorage can return without writing (e.g. an in-memory wallet).
        if storage.modified:
            raise OSError("Wallet file was not written")
    except Exception:
        storage.put(STORAGE_KEY, previous)
        try:
            _undo_replaced_wallet_file(storage, previous_file)
        except Exception as rollback_error:
            raise OSError(
                "Could not confirm which changes were saved to the wallet file: "
                f"{rollback_error}"
            ) from rollback_error
        raise


def _undo_replaced_wallet_file(storage, previous_file):
    # Electron Cash can raise after replacing the file (e.g. during chmod).
    if storage.path:
        try:
            current_file = Path(storage.path).read_text(encoding="utf-8")
        except FileNotFoundError:
            return
        if current_file != previous_file:
            storage.write()
            if storage.modified:
                raise OSError("Wallet file rollback did not write")


class PairingAlreadySaved(ValueError):
    """A saved pairing must be restored, not replaced with a new key."""


def _session_entry(session, outcomes):
    return {
        "uri": session.uri,
        "key": session.our_privkey.hex(),
        "advertised_xpubs": session.advertised_xpubs,
        "sign_outcomes": outcomes,
    }


def save_new_session(storage, session):
    entry = _session_entry(session, session.sign_outcomes())
    with storage.lock:
        previous = storage.get(STORAGE_KEY)
        if any(_stored_uri(other) == session.uri.lower() for other in previous or ()):
            raise PairingAlreadySaved
        _write_sessions(storage, previous, [*(previous or ()), entry])


def save_sessions(storage, sessions, *, forget_uri=None):
    touched = {forget_uri.lower()} if forget_uri is not None else set()
    entries = []
    for session in sessions:
        touched.add(session.uri.lower())
        outcomes = session.sign_outcomes()
        if outcomes is not None:
            entries.append(_session_entry(session, outcomes))
    with storage.lock:
        previous = storage.get(STORAGE_KEY)
        # A session that did not start is not a removal.
        entries.extend(
            entry for entry in previous or () if _stored_uri(entry) not in touched
        )
        _write_sessions(storage, previous, entries)


def _needs_xpubs(entry):
    return (
        isinstance(entry, dict)
        and entry.get("uri")
        and entry.get("key")
        and entry.get("advertised_xpubs") is None
    )


def restore_sessions(storage, wallet, connect, log):
    migration_error = None
    with storage.lock:
        entries = storage.get(STORAGE_KEY, [])
        log(f"restoring {len(entries)} session(s)")
        if any(map(_needs_xpubs, entries)):
            try:
                xpubs = get_wallet_xpubs(wallet)
                migrated = [
                    (
                        dict(entry, advertised_xpubs=xpubs)
                        if _needs_xpubs(entry)
                        else entry
                    )
                    for entry in entries
                ]
                # Persist the binding before startup can send wallet_ready.
                _write_sessions(storage, entries, migrated)
                entries = migrated
            except Exception as e:
                migration_error = e
                log(f"could not pin legacy pairing keys: {type(e).__name__}")

    for entry in entries:
        try:
            if not isinstance(entry, dict):
                continue
            uri = entry.get("uri")
            key = entry.get("key")
            xpubs = entry.get("advertised_xpubs")
            if not uri or not key or xpubs is None:
                continue
            privkey = bytes.fromhex(key)
            if len(privkey) != 32 or not 0 < int.from_bytes(privkey, "big") < ORDER:
                continue
            ok = connect(
                uri,
                relay_privkey=privkey,
                advertised_xpubs=xpubs,
                sign_outcomes=entry.get("sign_outcomes"),
            )
            log("pairing restored" if ok else "pairing not restored")
        except Exception as e:
            log(f"restore failed: {type(e).__name__}")
    return migration_error
