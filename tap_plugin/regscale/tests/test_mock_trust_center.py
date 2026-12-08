"""The mock-up launcher: the fake over TLS on loopback, reached the way the emitter reaches a Trust Center."""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import threading

import pytest
from tap_plugin.regscale.delivery import TrustCenterClient
from tap_plugin.regscale.management.commands.regscale_mock_trust_center import LOOPBACK, build_app, build_server

x509 = pytest.importorskip("cryptography.x509")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402


def _self_signed(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mock-trust-center")])
    now = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(LOOPBACK))]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "mock.pem", tmp_path / "mock-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path


def _client(envelope):
    return TrustCenterClient(envelope, dt.datetime.now(dt.UTC) + dt.timedelta(seconds=30))


@pytest.fixture
def mock(tmp_path):
    cert, key = _self_signed(tmp_path)
    state = tmp_path / "state.json"
    app = build_app(api_key="mock-key-1", systems=[1], source="tap-rampart")
    httpd = build_server(app, port=0, cert=cert, key=key, state_file=state)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    envelope = {"base_url": f"https://{LOOPBACK}:{httpd.server_port}", "api_key": "mock-key-1", "ca_bundle": cert.read_text()}
    try:
        yield envelope, state
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join()


def test_the_emitter_client_reaches_the_mock_over_tls(mock):  # req-regscale-fake-6
    """The envelope a configuration would carry (https base_url, the mock's cert as ca_bundle) authenticates."""
    envelope, state = mock
    profile = _client(envelope).request("GET", "/api/auth/profile/")
    assert profile.status == 200, profile.body
    assert json.loads(state.read_text())["request_log"] == [["GET", "/api/auth/profile/"]]


def test_the_mock_binds_loopback_only(tmp_path):  # req-regscale-fake-6
    cert, key = _self_signed(tmp_path)
    httpd = build_server(build_app(api_key="k", systems=[1], source=None), port=0, cert=cert, key=key, state_file=None)
    try:
        assert httpd.server_address[0] == LOOPBACK
    finally:
        httpd.server_close()


def test_a_wrong_key_is_refused(mock):  # req-regscale-fake-6
    envelope, _ = mock
    assert _client({**envelope, "api_key": "not-the-key"}).request("GET", "/api/auth/profile/").status == 401


def test_the_state_file_is_owner_only(mock):  # req-regscale-fake-6: it holds every finding received
    import os
    import stat

    envelope, state = mock
    old = os.umask(0o022)
    try:
        _client(envelope).request("GET", "/api/auth/profile/")
    finally:
        os.umask(old)
    assert stat.S_IMODE(state.stat().st_mode) == 0o600


def test_a_planted_symlink_is_never_followed(tmp_path):  # req-regscale-fake-6
    from tap_plugin.regscale.management.commands.regscale_mock_trust_center import _write_private

    victim = tmp_path / "victim"
    victim.write_text("keep me")
    state = tmp_path / "state.json"
    (tmp_path / ".state.json.tmp").symlink_to(victim)  # the old fixed staging path
    _write_private(state, "{}")
    assert victim.read_text() == "keep me"
    assert state.read_text() == "{}" and not state.is_symlink()
    assert sorted(p.name for p in tmp_path.iterdir()) == [".state.json.tmp", "state.json", "victim"]


def test_the_ca_bundle_is_never_written_to_disk(tmp_path, monkeypatch):  # req-regscale-credential-6, regscale-tap#20
    """The bundle is held in memory: no temporary file is made, and the temp directory is unchanged by a request."""
    import tempfile

    cert, key = _self_signed(tmp_path)
    # No state file: the mock's own private write would otherwise use tempfile in this process.
    httpd = build_server(build_app(api_key="mock-key-1", systems=[1], source=None), port=0, cert=cert, key=key, state_file=None)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    envelope = {"base_url": f"https://{LOOPBACK}:{httpd.server_port}", "api_key": "mock-key-1", "ca_bundle": cert.read_text()}
    temp_dir = tmp_path / "tmp"
    temp_dir.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp_dir))

    def no_temp_files(*args, **kwargs):
        raise AssertionError("the client made a temporary file")

    for name in ("NamedTemporaryFile", "TemporaryFile", "mkstemp", "mkdtemp", "SpooledTemporaryFile"):
        monkeypatch.setattr(tempfile, name, no_temp_files)
    try:
        client = _client(envelope)
        try:
            assert client.request("GET", "/api/auth/profile/").status == 200
        finally:
            client.close()
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join()
    assert list(temp_dir.iterdir()) == []


def test_the_ca_bundle_is_the_only_trust_store(mock):  # req-regscale-credential-6
    """requests' default bundle (certifi) is never loaded beside the envelope's, even after a request."""
    envelope, _ = mock
    client = _client(envelope)
    try:
        assert client.request("GET", "/api/auth/profile/").status == 200
        adapter = client._session.get_adapter(envelope["base_url"])
        assert len(adapter.ssl_context.get_ca_certs()) == 1
    finally:
        client.close()


def test_a_server_the_bundle_does_not_hold_is_refused(mock, tmp_path):  # req-regscale-credential-6
    envelope, state = mock
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    other, _ = _self_signed(other_dir)
    client = _client({**envelope, "ca_bundle": other.read_text()})
    try:
        response = client.request("GET", "/api/auth/profile/")
    finally:
        client.close()
    assert response.status is None and response.timed_out  # the handshake fails; nothing reaches the mock
    assert not state.exists() or json.loads(state.read_text())["request_log"] == []


def test_a_bundle_with_no_certificate_is_refused_when_built():  # req-regscale-credential-6
    with pytest.raises(ValueError, match="no usable PEM certificate"):
        _client({"base_url": "https://trust.example", "api_key": "k", "ca_bundle": "not a certificate"})
