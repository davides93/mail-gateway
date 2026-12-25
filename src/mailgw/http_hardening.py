"""Hardened loopback HTTP server primitives (worker cap, cumulative deadline, header limits)."""

import http.client
import io
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_HTTP_WORKERS = 8
MAX_REQUEST_LINE = 8192
MAX_HEADER_LINE = 8192
MAX_HEADERS = 50


class _DeadlineReader(io.RawIOBase):
    """Wraps a socket with a strict monotonic deadline across all recv calls."""

    def __init__(self, sock, deadline: float):
        self._sock = sock
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, b):
        remaining = self._deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("request deadline exceeded")
        self._sock.settimeout(remaining)
        return self._sock.recv_into(b)


class _HeaderLimitFile:
    """Bounds header line length and header count during HTTP header parsing."""

    def __init__(self, rfile, max_line: int, max_headers: int):
        self._rfile = rfile
        self._max_line = max_line
        self._max_headers = max_headers
        self._count = 0

    def readline(self, size=-1):
        limit = self._max_line + 1 if size < 0 else min(size, self._max_line + 1)
        line = self._rfile.readline(limit)
        if len(line) > self._max_line:
            raise http.client.LineTooLong("header line")
        if line not in (b"\r\n", b"\n", b""):
            self._count += 1
            if self._count > self._max_headers:
                raise http.client.HTTPException(
                    f"got more than {self._max_headers} headers"
                )
        return line


class HardenedRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    max_request_line = MAX_REQUEST_LINE
    max_header_line = MAX_HEADER_LINE
    max_headers = MAX_HEADERS

    def setup(self):
        super().setup()
        self.rfile.close()
        deadline_seconds = self.timeout if self.timeout is not None else 10
        self._deadline = time.monotonic() + deadline_seconds
        self.rfile = io.BufferedReader(_DeadlineReader(self.connection, self._deadline))

    def parse_request(self):
        rfile = self.rfile
        self.rfile = _HeaderLimitFile(rfile, self.max_header_line, self.max_headers)
        try:
            return super().parse_request()
        finally:
            self.rfile = rfile

    def handle_one_request(self):
        try:
            self.raw_requestline = self.rfile.readline(self.max_request_line + 1)
            if len(self.raw_requestline) > self.max_request_line:
                self.requestline = ""
                self.request_version = ""
                self.command = ""
                self.close_connection = True
                self.send_error(HTTPStatus.REQUEST_URI_TOO_LONG)
                return
            if not self.raw_requestline:
                self.close_connection = True
                return
            if not self.parse_request():
                self.close_connection = True
                return
            mname = "do_" + self.command
            if not hasattr(self, mname):
                self.close_connection = True
                self.send_error(HTTPStatus.NOT_IMPLEMENTED, "Unsupported method")
                return
            getattr(self, mname)()
            self.wfile.flush()
        except TimeoutError:
            self.close_connection = True
            return
        finally:
            self.close_connection = True


class BoundedThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    block_on_close = False
    max_workers = MAX_HTTP_WORKERS

    def __init__(self, server_address, RequestHandlerClass, bind_and_activate=True):
        self._workers = threading.BoundedSemaphore(self.max_workers)
        super().__init__(
            server_address, RequestHandlerClass, bind_and_activate=bind_and_activate
        )

    def process_request(self, request, client_address):
        if not self._workers.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._workers.release()
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._workers.release()
