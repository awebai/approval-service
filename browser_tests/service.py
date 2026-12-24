"""An ASGI app served on a local port for the browser tests, with startup reported, not waited for."""

import socket
import threading
from contextlib import contextmanager

import uvicorn


class _Server(uvicorn.Server):
    """Uvicorn that says when its startup has ended, whether it serves or not."""

    def __init__(self, config):
        super().__init__(config)
        self.ready = threading.Event()

    async def startup(self, sockets=None):
        try:
            await super().startup(sockets=sockets)
        finally:
            self.ready.set()


@contextmanager
def serving(app):
    """The app's URL once it serves; a startup that fails or exits fails here, its socket closed."""
    # Bound and listening before the server runs, so the port is never released and taken by another.
    listener = socket.create_server(("127.0.0.1", 0))
    server = _Server(uvicorn.Config(app, log_level="warning"))

    def run():
        try:
            server.run(sockets=[listener])
        except SystemExit:
            # Uvicorn exits on a failed startup; the failure is told by server.started.
            pass
        finally:
            server.ready.set()

    thread = threading.Thread(target=run, daemon=True)
    try:
        thread.start()
        assert server.ready.wait(10) and server.started, "the service did not start"
        yield f"http://127.0.0.1:{listener.getsockname()[1]}"
    finally:
        server.should_exit = True
        thread.join(10)
        listener.close()
