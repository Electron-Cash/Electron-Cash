from PyQt5.QtCore import QTimer

from electroncash.i18n import _
from electroncash.util import PrintError
from electroncash_gui.qt.qrreader import MissingQrDetectionLib, QrReaderCameraDialog

_CAMERA_START_TIMEOUT_MS = 10_000


class PairingScanner(QrReaderCameraDialog):
    def __init__(self, parent):
        try:
            super().__init__(parent)
        except MissingQrDetectionLib:
            self.deleteLater()
            raise
        self.setWindowTitle(_("Scan WizardConnect QR Code"))
        # Some backends (e.g. macOS QR) log decoded data before the dialog
        # accepts it. Silence diagnostics only on this scan's reader instance.
        if isinstance(self.qrreader, PrintError):
            self.qrreader.print_error = lambda *_msg: None
        self._startup_timer = QTimer(self)
        self._startup_timer.setSingleShot(True)
        self._startup_timer.timeout.connect(self._on_startup_timeout)
        self.finished.connect(self._startup_timer.stop)

    def start_scan(self, device=""):
        self._startup_timer.start(_CAMERA_START_TIMEOUT_MS)
        super().start_scan(device)

    def stop_scan(self):
        self.reject()
        # The wallet disconnects and reparents children as it closes; do not
        # depend on the host's queued finished handlers during that teardown.
        self._close_camera()
        self.deleteLater()

    def showEvent(self, event):
        # Electron Cash opens the scanner once the camera becomes active.
        self._startup_timer.stop()
        super().showEvent(event)

    def _on_startup_timeout(self):
        self._error_message = _("Cannot start QR scanner, camera did not become ready.")
        self.reject()

    def print_error(self, *msg):
        super().print_error(*(msg[:1] if msg and msg[0] == "closed" else msg))

    def _on_camera_error(self, errorCode):
        if self._ok_done:
            return
        super()._on_camera_error(errorCode)
        self._error_message = self.camera.errorString() or _("Camera error")
        self.reject()
