"""Bounded NDJSON capture using Desktop's iPerf3 process and shutdown safeguards."""

import os
import subprocess
import threading

from network import flow_engine
from .safety import require_live


class Managed:
    def __init__(self, args, on_line, *, limit):
        self.args, self.callback, self.limit = args, on_line, limit
        self.child = self._close_job = None
        self.readers = []
        self._failed = threading.Event()

    @property
    def error(self):
        return self._failed.is_set()

    @property
    def pid(self):
        return self.child.pid

    def start(self):
        require_live()
        flow_engine.require_live()
        options = (dict(creationflags=subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW)
                   if os.name == "nt" else dict(start_new_session=True))
        self.child = subprocess.Popen(self.args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                      stderr=subprocess.PIPE, **options)
        # Supervisor.measure always calls stop, even when isolation or reader startup fails.
        if os.name == "nt":
            self._close_job = flow_engine._windows_job(self.child)
        for pipe, cap, callback in ((self.child.stdout, self.limit, self.callback),
                                    (self.child.stderr, 65536, None)):
            reader = threading.Thread(target=flow_engine._read, daemon=True,
                                      args=(pipe, bytearray(), cap, self._failed, callback))
            reader.start()
            self.readers.append(reader)

    def poll(self):
        return self.child.poll()

    def _drain(self):
        for reader in self.readers:
            reader.join(timeout=0.5)
            if reader.is_alive():
                self._failed.set()

    def wait(self):
        code = self.child.wait(timeout=1)
        self._drain()
        return code

    def stop(self):
        if self.child is not None:
            try:
                flow_engine._shutdown(self.child, self._close_job)
            finally:
                self._drain()
                for pipe in (self.child.stdout, self.child.stderr)[len(self.readers):]:
                    pipe.close()
