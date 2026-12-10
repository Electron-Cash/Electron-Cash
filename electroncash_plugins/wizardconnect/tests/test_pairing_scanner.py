import os
import unittest

from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from ._compat import EnterContextMixin

try:
    import PyQt5.QtWidgets  # noqa: F401
except ImportError:
    raise unittest.SkipTest("PyQt5 is not available")

from PyQt5 import sip
from PyQt5.QtCore import QEvent
from PyQt5.QtGui import QPixmap
from PyQt5.QtMultimedia import QCamera
from PyQt5.QtWidgets import QApplication, QTabWidget, QWidget

import electroncash_plugins.wizardconnect  # Sets up the Electron Cash import path for tests.

from electroncash.simple_config import SimpleConfig
from electroncash.storage import WalletStorage
from electroncash.util import PrintError
from electroncash_gui.qt.qrreader import NoCamerasFound, camera_dialog

from electroncash_plugins.wizardconnect.pairing_scanner import PairingScanner
from electroncash_plugins.wizardconnect.qt import Plugin, WizardConnectTab

class TestPairingScanner(EnterContextMixin, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.window = QWidget()
        self.addCleanup(sip.delete, self.window)
        self.window.show_error = Mock()
        directory = self.enterContext(TemporaryDirectory())
        self.window.wallet = SimpleNamespace(
            storage=WalletStorage(os.path.join(directory, "wallet"))
        )
        self.config = Mock(get={"video_device": "selected-camera"}.get)
        self.config.get_video_device = SimpleConfig.get_video_device.__get__(
            self.config
        )
        self.reader = self.enterContext(patch.object(camera_dialog, "get_qr_reader"))
        self.reader.side_effect = lambda _name: PrintError()
        self.enterContext(
            patch.object(camera_dialog, "get_config", return_value=self.config)
        )
        self.start = self.enterContext(
            patch.object(camera_dialog.QrReaderCameraDialog, "start_scan")
        )
        self.tab = WizardConnectTab(
            self.window, SimpleNamespace(wc_pixmap=QPixmap(32, 32), config=self.config)
        )
        self.addCleanup(lambda: not sip.isdeleted(self.tab) and sip.delete(self.tab))
        self.tab._connect_uri = Mock(return_value=True)
        self.tab._save_uris = Mock()

    def settle(self):
        self.app.processEvents()
        self.app.sendPostedEvents(None, QEvent.DeferredDelete)

    def test_scan_uses_selected_camera_without_logging_result(self):
        self.tab._on_scan_qr()
        self.tab._on_scan_qr()
        self.start.assert_called_once_with("selected-camera")
        dialog = self.window.findChild(PairingScanner)
        uri = "WIZ://?P=example&S=placeholder"
        dialog.validator_res = SimpleNamespace(accepted=True, simple_result=uri)
        with patch("electroncash.util.print_error") as log:
            dialog.qrreader.print_error("Got", uri.encode())
            dialog.accept()
            self.settle()
        self.tab._connect_uri.assert_called_once_with(uri)
        self.assertNotIn(uri, repr(log.call_args_list))
        self.assertEqual(self.tab.uri_input.text(), "")
        self.assertTrue(sip.isdeleted(dialog))

    def test_startup_failures_release_the_dialog(self):
        self.reader.side_effect = None
        self.reader.return_value = None
        self.tab._on_scan_qr()
        self.settle()
        self.window.show_error.assert_called_once()
        self.assertIsNone(self.window.findChild(PairingScanner))

        self.reader.return_value = PrintError()
        self.start.side_effect = NoCamerasFound("No camera available")
        self.tab._on_scan_qr()
        self.settle()
        self.window.show_error.assert_called_with("No camera available")
        self.assertIsNone(self.window.findChild(PairingScanner))

    def test_camera_error_unloads_camera_and_allows_retry(self):
        self.tab._on_scan_qr()
        dialog = self.window.findChild(PairingScanner)
        camera = Mock(errorString=Mock(return_value="Camera disconnected"))
        dialog.camera = camera
        dialog._on_camera_error(QCamera.CameraError)
        self.settle()
        camera.unload.assert_called_once()
        self.window.show_error.assert_called_once_with("Camera disconnected")
        self.assertTrue(sip.isdeleted(dialog))
        self.tab._on_scan_qr()
        self.assertEqual(self.start.call_count, 2)
        self.tab.close_all()
        self.settle()

    def test_startup_timeout_releases_camera_and_does_not_limit_visible_scans(self):
        with patch("electroncash_plugins.wizardconnect.pairing_scanner._CAMERA_START_TIMEOUT_MS", 0):
            self.tab._on_scan_qr()
            dialog = self.window.findChild(PairingScanner)
            camera = dialog.camera = Mock()
            self.settle()
            self.settle()  # Process the queued camera cleanup and completion.
            camera.unload.assert_called_once()
            self.window.show_error.assert_called_once()
            self.assertTrue(sip.isdeleted(dialog))

            self.tab._on_scan_qr()
            active = self.window.findChild(PairingScanner)
            active._on_camera_status_changed(QCamera.ActiveStatus)
            self.settle()
            self.assertTrue(active.isVisible())
            self.window.show_error.assert_called_once()
            self.tab.close_all()
            self.settle()

    def test_transaction_window_override_does_not_block_or_own_the_scanner(self):
        transaction_window = QWidget(self.window)
        self.window.top_level_window = Mock(return_value=transaction_window)
        self.tab._on_scan_qr()
        self.start.assert_called_once_with("selected-camera")
        scanner = self.window.findChild(PairingScanner)
        self.assertIs(scanner.parentWidget(), self.window)
        sip.delete(transaction_window)
        self.assertFalse(sip.isdeleted(scanner))

    def test_tab_close_unloads_camera_and_ignores_queued_result(self):
        self.tab._on_scan_qr()
        dialog = self.window.findChild(PairingScanner)
        camera = dialog.camera = Mock()
        dialog.validator_res = SimpleNamespace(
            accepted=True, simple_result="wiz://?p=example&s=placeholder"
        )
        dialog.accept()
        self.tab.close_all()
        self.settle()
        camera.unload.assert_called_once()
        self.tab._connect_uri.assert_not_called()
        self.window.show_error.assert_not_called()
        self.assertTrue(sip.isdeleted(dialog))

    def test_wallet_close_disposes_active_scan_before_host_reparents_children(self):
        self.window.tabs = QTabWidget(self.window)
        self.window.tabs.addTab(self.tab, "WizardConnect")
        plugin = SimpleNamespace(windows={self.window: self.tab})
        self.tab._on_scan_qr()
        dialog = self.window.findChild(PairingScanner)
        camera = dialog.camera = Mock()
        dialog.open()

        Plugin.on_close_window(plugin, self.window)
        camera.unload.assert_called_once()
        dialog.disconnect()
        dialog.setParent(None)
        self.settle()

        self.assertTrue(sip.isdeleted(dialog))
        self.window.show_error.assert_not_called()
