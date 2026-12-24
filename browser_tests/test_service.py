"""The browser tests' service fails at once, its socket closed, when its startup fails."""

import socket
import time

import pytest
import service
from service import serving


async def refuses_to_start(scope, receive, send):
    assert scope["type"] == "lifespan"
    await receive()
    await send({"type": "lifespan.startup.failed", "message": "no"})


def test_a_failed_startup_fails_before_any_test_and_closes_its_socket(monkeypatch):
    listeners = []
    create_server = socket.create_server

    def listen(*args, **kwargs):
        listeners.append(create_server(*args, **kwargs))
        return listeners[-1]

    monkeypatch.setattr(service.socket, "create_server", listen)
    began = time.monotonic()
    with (
        pytest.raises(AssertionError, match="the service did not start"),
        serving(refuses_to_start) as url,
    ):
        pytest.fail(f"served {url}")
    assert time.monotonic() - began < 5
    assert [s.fileno() for s in listeners] == [-1]
