import base64
from contextlib import closing, suppress
from http.client import HTTPException, HTTPSConnection
import socket
from threading import BoundedSemaphore, Thread, Timer
from time import monotonic
from urllib.parse import unquote, urljoin, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from PyQt5.QtCore import QBuffer, QIODevice, QObject, pyqtSignal
from PyQt5.QtGui import QImageReader, QPixmap

from .proxy import connect_direct, connect_via_proxy

_MAX_BYTES = 256 * 1024
_MAX_PIXELS = 1024 * 1024
_FETCH_TIMEOUT = 10
_MAX_REDIRECTS = 3
_FETCH_SLOTS = BoundedSemaphore(4)


def _image_format(raw):
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return b"png"
    if raw.startswith(b"\xff\xd8\xff"):
        return b"jpeg"
    return None


def decode_data_uri(uri):
    # Check the prefix and size before slicing the encoded image.
    offset = uri.find(",", 0, len("data:image/jpeg;base64,"))
    if offset == -1:
        return None
    prefix = uri[:offset].lower()
    if prefix not in ("data:image/png;base64", "data:image/jpeg;base64"):
        return None
    offset += 1
    if len(uri) - offset > ((_MAX_BYTES + 2) // 3) * 4:
        return None
    try:
        raw = base64.b64decode(uri[offset:], validate=True)
    except ValueError:
        return None
    image_format = _image_format(raw)
    if (
        len(raw) <= _MAX_BYTES
        and image_format
        and prefix == f"data:image/{image_format.decode()};base64"
    ):
        return raw
    return None


def decode_pixmap(raw):
    image_format = _image_format(raw) if raw and len(raw) <= _MAX_BYTES else None
    if not image_format:
        return QPixmap()
    buffer = QBuffer()
    buffer.setData(raw)
    buffer.open(QIODevice.ReadOnly)
    reader = QImageReader(buffer, image_format)
    reader.setAutoDetectImageFormat(False)
    size = reader.size()
    if size.isEmpty() or size.width() * size.height() > _MAX_PIXELS:
        return QPixmap()
    return QPixmap.fromImage(reader.read())


class _IconRedirectHandler(HTTPRedirectHandler):
    # Return redirect responses without downloading their bodies. The caller
    # validates each target and opens it with the remaining timeout.
    def http_error_302(self, req, fp, code, msg, headers):
        return fp

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _remaining(deadline):
    seconds = deadline - monotonic()
    if seconds <= 0:
        raise TimeoutError("Icon fetch deadline expired")
    return seconds


class _DeadlineHTTPSHandler(HTTPSHandler):
    def __init__(self, deadline, proxy):
        super().__init__()
        self._deadline = deadline
        self._proxy = proxy
        self._watch = self._timer = None

    def https_open(self, req):
        self.close()
        return self.do_open(self._connection, req, context=self._context)

    def _connection(self, *args, **kwargs):
        connection = HTTPSConnection(*args, **kwargs)
        connection._create_connection = self._connect
        return connection

    def _connect(self, address, _timeout, source_address):
        if self._proxy is None:
            sock = connect_direct(address, _remaining(self._deadline), source_address)
        else:
            sock = connect_via_proxy(address, _remaining(self._deadline), self._proxy)
        try:
            # Keep a handle across TLS wrapping and urllib's close after headers.
            self._watch = sock.dup()
            remaining = _remaining(self._deadline)
            sock.settimeout(remaining)
            timer = Timer(remaining, self._shutdown, (self._watch,))
            timer.daemon = True
            timer.start()
            self._timer = timer
        except (OSError, ValueError, RuntimeError):
            sock.close()
            raise
        return sock

    @staticmethod
    def _shutdown(sock):
        with suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)

    def close(self):
        if self._timer is not None:
            self._timer.cancel()
            self._timer.join()
            self._timer = None
        if self._watch is not None:
            self._watch.close()
            self._watch = None


def _read_icon(response, deadline):
    if any(
        value.strip().lower() != "identity"
        for value in response.headers.get_all("Content-Encoding", [])
    ):
        return None
    data = bytearray()
    while response.fp is not None:
        _remaining(deadline)
        chunk = response.read1(min(16 * 1024, _MAX_BYTES + 1 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
        if len(data) > _MAX_BYTES:
            return None
    _remaining(deadline)
    return bytes(data)


def _fetch_icon(url, get_proxy=None):
    deadline = monotonic() + _FETCH_TIMEOUT
    try:
        proxy = get_proxy() if get_proxy is not None else None
    except OSError:
        return None
    with closing(_DeadlineHTTPSHandler(deadline, proxy)) as https:
        opener = build_opener(ProxyHandler({}), _IconRedirectHandler(), https)
        try:
            for hop in range(_MAX_REDIRECTS + 1):
                parts = urlsplit(url)
                if (
                    parts.scheme != "https"
                    or not parts.hostname
                    or "@" in unquote(parts.netloc)
                ):
                    return None
                request = Request(url, headers={"Accept-Encoding": "identity"})
                with opener.open(request, timeout=_remaining(deadline)) as response:
                    _remaining(deadline)
                    if response.status not in (301, 302, 303, 307, 308):
                        return _read_icon(response, deadline)
                    target = response.headers.get("Location")
                    if not target or hop == _MAX_REDIRECTS:
                        return None
                    url = urljoin(url, target)
        except (OSError, ValueError, HTTPException):
            return None
    return None


class IconFetcher(QObject):
    fetched = pyqtSignal(object, object)

    def __init__(self, get_proxy):
        super().__init__()
        self._get_proxy = get_proxy

    def fetch(self, session_ref, url):
        # An icon is optional. Don't queue work when every process-wide slot
        # is busy; a later announcement can try again.
        # The worker, not the caller, releases the slot.
        # pylint: disable-next=consider-using-with
        if not _FETCH_SLOTS.acquire(blocking=False):
            return False
        try:
            Thread(target=self._fetch, args=(session_ref, url), daemon=True).start()
        except RuntimeError:
            _FETCH_SLOTS.release()
            return False
        return True

    def _fetch(self, session_ref, url):
        try:
            raw = _fetch_icon(url, self._get_proxy)
            if raw:
                self.fetched.emit(session_ref, raw)
        finally:
            _FETCH_SLOTS.release()
