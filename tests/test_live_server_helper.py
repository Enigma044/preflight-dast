"""The live-target fixtures must fail, never hang, when their server cannot start. Two suites on one
machine could pick the same free port; the loser's server exited and its fixture waited for ever."""

import socket
import time

import pytest
from fastapi import FastAPI

from tests.conftest import free_port, start_server


def test_a_server_whose_port_is_taken_fails_at_once_with_the_reason():
    port = free_port()
    with socket.socket() as taken:
        taken.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        taken.bind(("127.0.0.1", port))
        taken.listen()
        t0 = time.monotonic()
        with pytest.raises(RuntimeError, match=f"port {port} stopped before it started"):
            start_server(FastAPI(), port)
        assert time.monotonic() - t0 < 10


def test_a_server_that_starts_is_returned_ready():
    port = free_port()
    server, thread = start_server(FastAPI(), port)
    try:
        assert server.started and thread.is_alive()
    finally:
        server.should_exit = True
        thread.join(timeout=5)
