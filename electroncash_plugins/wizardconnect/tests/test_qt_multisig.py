import contextlib
import os
import sys
import unittest

from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ._compat import EnterContextMixin

try:
    import PyQt5.QtWidgets  # noqa: F401
except ImportError:
    raise unittest.SkipTest("PyQt5 is not available")

from PyQt5.QtGui import QPixmap
from PyQt5.QtWidgets import (
    QApplication,
    QLabel,
    QLineEdit,
    QPushButton,
    QTabWidget,
    QWidget,
)

from electroncash_plugins.wizardconnect import protocol, session_storage
from electroncash_plugins.wizardconnect.qt import Plugin

from electroncash.keystore import from_seed, from_xpub
from electroncash.storage import WalletStorage
from electroncash.wallet import Wallet

from .test_message_signing import SEED, _make_uri

class TestQtMultisig(EnterContextMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.directory = self.enterContext(TemporaryDirectory())
        self.keystore = from_seed(SEED, "", seed_type="bip39")
        self.relay = self.enterContext(patch.object(protocol, "NostrRelayThread"))
        self.relay.return_value.is_alive.return_value = False

    def wallet_storage(self, wallet_type, wallet_name):
        storage = WalletStorage(str(Path(self.directory) / wallet_name))
        storage.put("wallet_type", wallet_type)
        return storage

    def open_tab(self, wallet):
        pixmap = QPixmap(32, 32)
        pixmap.fill()
        window = QWidget()
        window.wallet = wallet
        window.tabs = QTabWidget(window)
        window.show_error = Mock()
        window.question = Mock(return_value=True)
        window.top_level_window = window.window
        plugin = SimpleNamespace(windows={}, wc_pixmap=pixmap, config={})
        Plugin.on_new_window(plugin, window)
        self.addCleanup(Plugin.on_close_window, plugin, window)
        self.addCleanup(window.close)
        window.resize(350, 200)
        window.tabs.resize(window.size())
        window.show()
        self.app.processEvents()
        return window.tabs.currentWidget()

    def test_multisig_tab_blocks_pairing_and_preserves_saved_data(self):
        storage = self.wallet_storage("2of2", "multisig")
        cosigner = from_seed(SEED, "cosigner", seed_type="bip39")
        storage.put("x1/", self.keystore.dump())
        storage.put("x2/", from_xpub(cosigner.xpub).dump())
        wallet = Wallet(storage)
        uri = _make_uri()
        legacy = {"uri": uri, "key": "01" * 32}
        pinned = {
            "uri": uri.replace("wiz://", "wiz://relay.example"),
            "key": "02" * 32,
            "advertised_xpubs": protocol.get_wallet_xpubs(wallet),
        }
        entries = [legacy, pinned]
        storage.put(session_storage.STORAGE_KEY, entries)
        storage.write()

        camera = Mock()
        qrreader = SimpleNamespace(QrReaderCameraDialog=camera)
        with contextlib.ExitStack() as stack:
            derive = stack.enter_context(patch.object(protocol, "get_wallet_xpubs"))
            migrate = stack.enter_context(patch.object(session_storage, "get_wallet_xpubs"))
            stack.enter_context(patch.dict(sys.modules, {"electroncash_gui.qt.qrreader": qrreader}))
            tab = self.open_tab(wallet)
            self.assertTrue(
                any(
                    label.isVisible() and "does not support multisig" in label.text()
                    for label in tab.findChildren(QLabel)
                )
            )
            self.assertFalse(tab.findChildren(QLineEdit))
            self.assertFalse(tab.findChildren(QPushButton))
            tab._on_scan_qr()
            tab._on_connect()
            self.assertFalse(tab._connect_uri(uri))
            self.assertFalse(
                tab._connect_uri(
                    pinned["uri"],
                    relay_privkey=bytes.fromhex(pinned["key"]),
                    advertised_xpubs=pinned["advertised_xpubs"],
                )
            )
            camera.assert_not_called()
            derive.assert_not_called()
            migrate.assert_not_called()
            self.relay.assert_not_called()
            tab.window.show_error.assert_not_called()
            self.assertEqual(storage.get(session_storage.STORAGE_KEY), entries)
            self.assertEqual(
                WalletStorage(storage.path).get(session_storage.STORAGE_KEY), entries
            )

    def test_standard_and_watch_only_wallets_can_pair_from_tab(self):
        for watch_only in (False, True):
            with self.subTest(watch_only=watch_only):
                self.relay.reset_mock()
                storage = self.wallet_storage("standard", f"standard-{watch_only}")
                keystore = (
                    from_xpub(self.keystore.xpub) if watch_only else self.keystore
                )
                storage.put("keystore", keystore.dump())
                wallet = Wallet(storage)
                tab = self.open_tab(wallet)
                uri = _make_uri()
                self.assertTrue(tab.uri_input.isVisible())
                self.assertTrue(tab.scan_btn.isEnabled())
                tab.uri_input.setText(uri)
                tab.connect_btn.click()
                self.relay.return_value.start.assert_called()
                tab.window.question.assert_called_once()
                tab.window.show_error.assert_not_called()
                saved = storage.get(session_storage.STORAGE_KEY)
                self.assertEqual([entry["uri"] for entry in saved], [uri])
                self.assertEqual(
                    saved[0]["advertised_xpubs"], protocol.get_wallet_xpubs(wallet)
                )
