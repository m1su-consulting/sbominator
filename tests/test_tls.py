"""Outgoing TLS: internal CAs from SBOMINATOR_CA_BUNDLE, and certificates without an Authority Key Identifier
(Samba's, some AD CS templates), which Python 3.13's strict checks reject."""

import datetime as dt
import socket
import ssl
import threading
from types import SimpleNamespace

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from sbominator import tls
from sbominator.config import get_settings


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    """A CA and a server certificate for localhost, neither with an Authority Key Identifier."""
    d = tmp_path_factory.mktemp("pki")
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = (x509.CertificateBuilder().subject_name(_name("Test Internal CA")).issuer_name(_name("Test Internal CA"))
          .public_key(ca_key.public_key()).serial_number(1).not_valid_before(now - dt.timedelta(minutes=1))
          .not_valid_after(now + dt.timedelta(days=1))
          .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
          .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                       data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                       crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
          .sign(ca_key, hashes.SHA256()))
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (x509.CertificateBuilder().subject_name(_name("localhost")).issuer_name(ca.subject)
            .public_key(key.public_key()).serial_number(2).not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(ca_key, hashes.SHA256()))
    (d / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    (d / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (d / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                  serialization.NoEncryption()))
    return d


@pytest.fixture
def server(pki):
    """A TLS server on localhost that completes handshakes."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(pki / "cert.pem", pki / "key.pem")
    lsock = socket.create_server(("127.0.0.1", 0))
    stop = threading.Event()

    def serve():
        lsock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = lsock.accept()
            except TimeoutError:
                continue
            try:
                with ctx.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield lsock.getsockname()[1]
    stop.set()
    t.join()
    lsock.close()


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    tls._context.cache_clear()
    yield
    tls._context.cache_clear()
    get_settings.cache_clear()


def _handshake(ctx, port, host="localhost"):
    with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
        with ctx.wrap_socket(raw, server_hostname=host):
            return True


def test_ca_bundle_is_trusted_for_every_connection(pki, server, monkeypatch):
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(tls.context(), server)
    monkeypatch.setenv("SBOMINATOR_CA_BUNDLE", str(pki / "ca.pem"))
    get_settings.cache_clear()
    assert _handshake(tls.context(), server)


def test_certificate_without_authority_key_identifier_is_accepted(pki, server):
    if getattr(ssl, "VERIFY_X509_STRICT", 0):
        strict = ssl.create_default_context(cafile=pki / "ca.pem")
        strict.minimum_version = ssl.TLSVersion.TLSv1_2
        if strict.verify_flags & ssl.VERIFY_X509_STRICT:  # Python 3.13+
            with pytest.raises(ssl.SSLCertVerificationError):
                _handshake(strict, server)
    assert _handshake(tls.context(str(pki / "ca.pem")), server)


def test_host_name_is_still_checked(pki, server):
    with pytest.raises(ssl.SSLCertVerificationError):
        _handshake(tls.context(str(pki / "ca.pem")), server, host="dc1.corp.example")


def test_ldap_uses_the_same_context(pki, server):
    from sbominator.services import groupsync

    t = groupsync._Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=str(pki / "ca.pem"))
    conn = SimpleNamespace(socket=socket.create_connection(("127.0.0.1", server), timeout=5),
                           server=SimpleNamespace(host="localhost"))
    t.wrap_socket(conn, do_handshake=True)
    assert conn.socket.version()
    conn.socket.close()

    wrong = SimpleNamespace(socket=socket.create_connection(("127.0.0.1", server), timeout=5),
                            server=SimpleNamespace(host="dc1"))
    with pytest.raises(ssl.SSLCertVerificationError):
        t.wrap_socket(wrong, do_handshake=True)
    wrong.socket.close()
