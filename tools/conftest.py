"""Block outbound network access in tests and give moto dummy credentials, so a test can never reach AWS."""

import socket

import pytest

# Addresses a test may connect to, not a bind.
_LOCAL = {"127.0.0.1", "::1", "localhost", "0.0.0.0"}  # nosec B104


def _guard(original):
    def connect(self, address, *args, **kwargs):
        host = address[0] if isinstance(address, tuple) else address
        if str(host) not in _LOCAL:
            raise AssertionError(f"network access blocked in tests: {host}")
        return original(self, address, *args, **kwargs)

    return connect


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    monkeypatch.setattr(socket.socket, "connect", _guard(socket.socket.connect))
    monkeypatch.setattr(socket.socket, "connect_ex", _guard(socket.socket.connect_ex))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(name, "testing")
