import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock

from electroncash.storage import WalletStorage

from electroncash_plugins.wizardconnect.session_storage import STORAGE_KEY, restore_sessions


class TestRestoreSessions(unittest.TestCase):
    def test_restore_failure_does_not_log_private_values_from_exception(self):
        uri = "wiz://?p=example&s=private-marker"
        entry = {
            "uri": uri,
            "key": (1).to_bytes(32, "big").hex(),
            "advertised_xpubs": {},
        }
        connect = Mock(side_effect=ValueError(f"invalid input: {uri}"))
        log = Mock()

        with TemporaryDirectory() as directory:
            storage = WalletStorage(str(Path(directory) / "wallet"))
            storage.put(STORAGE_KEY, [entry])
            restore_sessions(storage, None, connect, log)

        connect.assert_called_once()
        self.assertNotIn("private-marker", repr(log.call_args_list))

