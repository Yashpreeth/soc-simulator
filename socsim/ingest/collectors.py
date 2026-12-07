"""Live collectors: file tailer (follows rotation) and UDP syslog listener."""
from __future__ import annotations

import logging
import os
import socket
import threading
import time
from pathlib import Path
from typing import Callable

log = logging.getLogger(__name__)


class FileTailer(threading.Thread):
    """`tail -F` for one file. Survives truncation and log rotation."""

    def __init__(self, path: str, parser: str, sink: Callable[[str, str, str], None], from_start=False):
        super().__init__(daemon=True, name=f"tail:{path}")
        self.path, self.parser, self.sink, self.from_start = Path(path), parser, sink, from_start
        self._stop = threading.Event()

    def stop(self):
        self._stop.set()

    def run(self):
        fh, inode = None, None
        while not self._stop.is_set():
            try:
                if fh is None:
                    if not self.path.exists():
                        self.from_start = True   # file appears later -> read it from the beginning (tail -F)
                        time.sleep(1); continue
                    fh = open(self.path, "r", errors="replace")
                    inode = os.fstat(fh.fileno()).st_ino
                    if not self.from_start:
                        fh.seek(0, os.SEEK_END)
                    self.from_start = True  # after rotation always read new file from start
                line = fh.readline()
                if line:
                    if not line.endswith("\n"):
                        # partial write: wait for the rest
                        time.sleep(0.1); line += fh.readline()
                    self.sink(line, self.parser, str(self.path))
                    continue
                # EOF: detect rotation / truncation
                try:
                    st = os.stat(self.path)
                    if st.st_ino != inode or st.st_size < fh.tell():
                        fh.close(); fh = None; continue
                except FileNotFoundError:
                    fh.close(); fh = None; continue
                time.sleep(0.25)
            except Exception:
                log.exception("tailer error on %s", self.path)
                time.sleep(2)


class SyslogUDPServer(threading.Thread):
    """Receives RFC3164/5424 syslog datagrams (point rsyslog/network gear at it)."""

    def __init__(self, port: int, sink: Callable[[str, str, str], None], host="0.0.0.0"):
        super().__init__(daemon=True, name=f"syslog:{port}")
        self.port, self.host, self.sink = port, host, sink

    def run(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.host, self.port))
        except OSError as e:
            log.warning("syslog listener disabled (%s:%s): %s", self.host, self.port, e)
            return
        log.info("syslog UDP listening on %s:%s", self.host, self.port)
        while True:
            data, addr = sock.recvfrom(65535)
            for line in data.decode(errors="replace").splitlines():
                self.sink(line, "auto", f"syslog://{addr[0]}")
