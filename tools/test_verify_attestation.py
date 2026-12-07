#!/usr/bin/env python3
from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.parse
from pathlib import Path


REAL_CRYPTOGRAPHY = True
REAL_OPENSSL = True


def cryptography_works() -> bool:
    try:
        import cryptography.x509  # noqa: F401
    except Exception:
        return False
    return True


def install_cryptography_stub() -> None:
    cryptography = types.ModuleType("cryptography")
    x509 = types.ModuleType("cryptography.x509")
    hazmat = types.ModuleType("cryptography.hazmat")
    primitives = types.ModuleType("cryptography.hazmat.primitives")
    hashes = types.ModuleType("cryptography.hazmat.primitives.hashes")
    asymmetric = types.ModuleType("cryptography.hazmat.primitives.asymmetric")
    ec = types.ModuleType("cryptography.hazmat.primitives.asymmetric.ec")
    padding = types.ModuleType("cryptography.hazmat.primitives.asymmetric.padding")
    rsa = types.ModuleType("cryptography.hazmat.primitives.asymmetric.rsa")
    utils = types.ModuleType("cryptography.hazmat.primitives.asymmetric.utils")
    serialization = types.ModuleType("cryptography.hazmat.primitives.serialization")

    class ExtensionNotFound(Exception):
        pass

    class EllipticCurvePublicKey:
        pass

    class RSAPublicKey:
        pass

    def unavailable(*_args, **_kwargs):
        raise RuntimeError("cryptography backend is unavailable in this unit-test environment")

    x509.ExtensionNotFound = ExtensionNotFound
    x509.SubjectAlternativeName = object
    x509.DNSName = object
    x509.IPAddress = object
    x509.load_der_x509_certificate = unavailable
    x509.load_pem_x509_certificate = unavailable
    hashes.SHA256 = object
    hashes.SHA384 = object
    ec.EllipticCurvePublicKey = EllipticCurvePublicKey
    ec.ECDSA = unavailable
    padding.PKCS1v15 = unavailable
    rsa.RSAPublicKey = RSAPublicKey
    rsa.RSAPublicNumbers = unavailable
    utils.encode_dss_signature = unavailable
    serialization.Encoding = types.SimpleNamespace(DER="DER")
    serialization.PublicFormat = types.SimpleNamespace(SubjectPublicKeyInfo="SubjectPublicKeyInfo")

    cryptography.x509 = x509
    cryptography.hazmat = hazmat
    hazmat.primitives = primitives
    primitives.hashes = hashes
    primitives.asymmetric = asymmetric
    primitives.serialization = serialization
    asymmetric.ec = ec
    asymmetric.padding = padding
    asymmetric.rsa = rsa
    asymmetric.utils = utils

    sys.modules["cryptography"] = cryptography
    sys.modules["cryptography.x509"] = x509
    sys.modules["cryptography.hazmat"] = hazmat
    sys.modules["cryptography.hazmat.primitives"] = primitives
    sys.modules["cryptography.hazmat.primitives.hashes"] = hashes
    sys.modules["cryptography.hazmat.primitives.asymmetric"] = asymmetric
    sys.modules["cryptography.hazmat.primitives.asymmetric.ec"] = ec
    sys.modules["cryptography.hazmat.primitives.asymmetric.padding"] = padding
    sys.modules["cryptography.hazmat.primitives.asymmetric.rsa"] = rsa
    sys.modules["cryptography.hazmat.primitives.asymmetric.utils"] = utils
    sys.modules["cryptography.hazmat.primitives.serialization"] = serialization


def install_optional_import_stubs() -> None:
    global REAL_CRYPTOGRAPHY, REAL_OPENSSL
    if importlib.util.find_spec("cbor2") is None:
        cbor2 = types.ModuleType("cbor2")

        def missing_cbor2(*_args, **_kwargs):
            raise RuntimeError("cbor2 is unavailable in this unit-test environment")

        cbor2.loads = missing_cbor2
        cbor2.dumps = missing_cbor2
        sys.modules["cbor2"] = cbor2

    if importlib.util.find_spec("OpenSSL") is None:
        REAL_OPENSSL = False
        openssl = types.ModuleType("OpenSSL")
        openssl.SSL = types.SimpleNamespace()
        openssl.crypto = types.SimpleNamespace()
        sys.modules["OpenSSL"] = openssl

    REAL_CRYPTOGRAPHY = cryptography_works()
    if not REAL_CRYPTOGRAPHY:
        install_cryptography_stub()


def load_verifier():
    install_optional_import_stubs()
    path = Path(__file__).with_name("verify-attestation.py")
    spec = importlib.util.spec_from_file_location("verify_attestation", path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


try:
    VERIFIER = load_verifier()
    LOAD_ERROR = None
except ModuleNotFoundError as exc:
    VERIFIER = None
    LOAD_ERROR = exc


def make_cert_der(dns_names: list[str], ip_addresses: list[str]) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "unused.example")])
    san_values = [x509.DNSName(name) for name in dns_names]
    san_values.extend(x509.IPAddress(ipaddress.ip_address(value)) for value in ip_addresses)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(san_values), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def make_cert_pem_pair(dns_names: list[str], ip_addresses: list[str]) -> tuple[bytes, bytes]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "unused.example")])
    san_values = [x509.DNSName(name) for name in dns_names]
    san_values.extend(x509.IPAddress(ipaddress.ip_address(value)) for value in ip_addresses)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName(san_values), critical=False)
        .sign(key, hashes.SHA256())
    )
    return (
        cert.public_bytes(serialization.Encoding.PEM),
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ),
    )


class VerifierTestCase(unittest.TestCase):
    def setUp(self) -> None:
        if VERIFIER is None:
            self.skipTest(f"verifier dependencies unavailable: {LOAD_ERROR}")

    def require_crypto_feature(self, available: bool, reason: str) -> None:
        if available:
            return
        if os.environ.get("TR_REQUIRE_CRYPTO") == "1":
            self.fail(f"TR_REQUIRE_CRYPTO=1 but {reason}")
        self.skipTest(reason)


class HostnameVerificationTests(VerifierTestCase):
    def setUp(self) -> None:
        super().setUp()
        if not REAL_CRYPTOGRAPHY:
            if os.environ.get("TR_REQUIRE_CRYPTO") == "1":
                self.fail("TR_REQUIRE_CRYPTO=1 but cryptography backend is unavailable")
            self.skipTest("cryptography backend unavailable for certificate-generation test")

    def test_subject_alt_name_matches_dns_wildcard_and_ip(self) -> None:
        cert_der = make_cert_der(["api.example.com", "*.example.net"], ["127.0.0.1"])

        VERIFIER.assert_cert_matches_hostname(cert_der, "api.example.com")
        VERIFIER.assert_cert_matches_hostname(cert_der, "blue.example.net")
        VERIFIER.assert_cert_matches_hostname(cert_der, "127.0.0.1")

    def test_subject_alt_name_rejects_non_matching_host(self) -> None:
        cert_der = make_cert_der(["api.example.com", "*.example.net"], ["127.0.0.1"])

        with self.assertRaises(SystemExit) as raised:
            VERIFIER.assert_cert_matches_hostname(cert_der, "deep.blue.example.net")
        self.assertIn("hostname mismatch", str(raised.exception))

    def test_subject_alt_name_invalid_idna_patterns_are_clean_mismatches(self) -> None:
        for dns_name in [".example.com", f"{'a' * 64}.example.com"]:
            with self.subTest(dns_name=dns_name):
                cert_der = make_cert_der([dns_name], [])

                with self.assertRaises(SystemExit) as raised:
                    VERIFIER.assert_cert_matches_hostname(cert_der, "api.example.com")
                self.assertIn("[FAIL] TLS certificate hostname mismatch", str(raised.exception))


class GCPNonceBindingTests(VerifierTestCase):
    def test_relay_laundered_exporter_without_fresh_nonce_is_rejected(self) -> None:
        client_exporter = "11" * 32
        proxy_exporter = "22" * 32
        verifier_nonce = "33" * 32
        decoded_payload = {"eat_nonce": [proxy_exporter, client_exporter]}
        nonces = VERIFIER.gcp_nonce_values(decoded_payload)

        with self.assertRaises(ValueError) as raised:
            VERIFIER.require_gcp_fresh_exporter_binding(
                nonces,
                exporter_hex=client_exporter,
                nonce_hex=verifier_nonce,
            )
        self.assertIn("fresh caller nonce not present", str(raised.exception))

    def test_exporter_and_distinct_fresh_nonce_are_accepted(self) -> None:
        exporter = "aa" * 32
        verifier_nonce = "bb" * 32
        decoded_payload = {"eat_nonce": [exporter, verifier_nonce]}
        nonces = VERIFIER.gcp_nonce_values(decoded_payload)

        VERIFIER.require_gcp_fresh_exporter_binding(
            nonces,
            exporter_hex=exporter,
            nonce_hex=verifier_nonce,
        )

    def test_extra_receipt_key_commitment_is_tolerated_by_membership_checks(self) -> None:
        exporter = "aa" * 32
        verifier_nonce = "bb" * 32
        receipt_key_commitment = "cc" * 32
        nonces = VERIFIER.gcp_nonce_values(
            {"eat_nonce": ["dd" * 32, exporter, verifier_nonce, receipt_key_commitment]}
        )

        VERIFIER.require_gcp_fresh_exporter_binding(
            nonces,
            exporter_hex=exporter,
            nonce_hex=verifier_nonce,
        )

    def test_extra_labelled_receipt_key_entry_is_tolerated_by_live_checks(self) -> None:
        exporter = "aa" * 32
        verifier_nonce = "bb" * 32
        receipt_key_commitment = "cc" * 32
        labelled = f"rkv1{receipt_key_commitment}"
        nonces = VERIFIER.gcp_nonce_values(
            {
                "eat_nonce": [
                    "dd" * 32,
                    "ee" * 32,
                    exporter,
                    verifier_nonce,
                    labelled,
                ]
            }
        )

        VERIFIER.require_gcp_fresh_exporter_binding(
            nonces,
            exporter_hex=exporter,
            nonce_hex=verifier_nonce,
        )


class AzureRuntimeDataCompatibilityTests(VerifierTestCase):
    def test_legacy_runtime_data_reconstruction_is_byte_identical(self) -> None:
        fields = {
            "leaf_fp": "aa",
            "device_hash": "bb",
            "channel_binding": "cc",
            "nonce": "dd",
        }

        self.assertEqual(
            VERIFIER.canonical_runtime_data_json(fields),
            b'{"channel_binding":"cc","device_hash":"bb","leaf_fp":"aa","nonce":"dd"}',
        )

    def test_receipt_key_fingerprint_sorts_after_nonce_and_is_omitempty(self) -> None:
        fields = {
            "leaf_fp": "aa",
            "device_hash": "bb",
            "channel_binding": "cc",
            "nonce": "dd",
            "receipt_key_fp": "ee",
        }

        self.assertEqual(
            VERIFIER.canonical_runtime_data_json(fields),
            b'{"channel_binding":"cc","device_hash":"bb","leaf_fp":"aa",'
            b'"nonce":"dd","receipt_key_fp":"ee"}',
        )
        fields["receipt_key_fp"] = ""
        self.assertEqual(
            VERIFIER.canonical_runtime_data_json(fields),
            b'{"channel_binding":"cc","device_hash":"bb","leaf_fp":"aa","nonce":"dd"}',
        )


class AWSUserDataCompatibilityTests(VerifierTestCase):
    EXPORTER = bytes.fromhex("aa" * 32)
    NONCE_HEX = "bb" * 32
    RECEIPT_KEY_COMMITMENT = bytes.fromhex("cc" * 32)

    def check_user_data(self, user_data: bytes, *, require_exporter: bool) -> None:
        original_parse = VERIFIER.parse_cose_payload
        try:
            VERIFIER.parse_cose_payload = lambda _blob: (
                {"user_data": user_data, "nonce": bytes.fromhex(self.NONCE_HEX)},
                b"payload",
            )
            VERIFIER._require_attestation_body_binds_exporter(
                b"\x84cose",
                self.EXPORTER,
                self.NONCE_HEX,
                "test",
                require_exporter=require_exporter,
            )
        finally:
            VERIFIER.parse_cose_payload = original_parse

    def test_64_96_and_128_byte_shapes_are_accepted(self) -> None:
        prefix = bytes(64)
        self.check_user_data(prefix, require_exporter=False)
        self.check_user_data(prefix + self.EXPORTER, require_exporter=True)
        self.check_user_data(
            prefix + self.EXPORTER + self.RECEIPT_KEY_COMMITMENT,
            require_exporter=True,
        )
        self.check_user_data(
            prefix + bytes(32) + self.RECEIPT_KEY_COMMITMENT,
            require_exporter=False,
        )

    def test_absent_user_data_still_passes_liveness_mode(self) -> None:
        """--no-require-exporter-binding is the DNS reconciler's rollout
        liveness probe. Absent user_data passed there before the length
        schema existed, and a receipts-driven shape change must not add a
        failure to the deploy path."""
        self.check_user_data(b"", require_exporter=False)
        # Required-exporter mode still fails on empty user_data; the message
        # is now the schema one rather than the missing-exporter one.
        with self.assertRaisesRegex(SystemExit, "invalid length"):
            self.check_user_data(b"", require_exporter=True)

    def test_non_schema_lengths_are_rejected(self) -> None:
        for length in (95, 127, 129):
            with self.subTest(length=length), self.assertRaisesRegex(
                SystemExit, "invalid length"
            ):
                self.check_user_data(bytes(length), require_exporter=False)

    def test_128_byte_shape_reads_exporter_from_64_through_96(self) -> None:
        with self.assertRaisesRegex(SystemExit, "exporter mismatch"):
            self.check_user_data(
                bytes(64) + self.RECEIPT_KEY_COMMITMENT + self.EXPORTER,
                require_exporter=True,
            )

    def test_128_byte_boot_time_zero_exporter_is_not_a_valid_match(self) -> None:
        original_exporter = self.EXPORTER
        try:
            self.EXPORTER = bytes(32)
            with self.assertRaisesRegex(SystemExit, "no TLS exporter"):
                self.check_user_data(
                    bytes(96) + self.RECEIPT_KEY_COMMITMENT,
                    require_exporter=True,
                )
        finally:
            self.EXPORTER = original_exporter


def jwt_for_payload(payload: dict) -> bytes:
    def b64url_json(value: dict) -> str:
        raw = json.dumps(value, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

    return f"{b64url_json({'alg': 'RS256', 'kid': 'offline-test'})}.{b64url_json(payload)}.sig".encode("ascii")


# What a real Confidential Space token for this gateway carries, written out
# here and not read from the tool: a fixture that took these from the tool's
# constants would follow a wrong constant without failing.
GOOGLE_ATTESTATION_ISSUER = "https://confidentialcomputing.googleapis.com"
GATEWAY_TOKEN_AUDIENCE = "quill-cloud"

# Run as "python -c <this> TOOL [options]": the tool as the main program of a
# process that cannot use the network. Every connection and name lookup is
# refused before the tool's first line runs.
NO_NETWORK_RUNNER = """
import io, json, os, runpy, socket, sys, urllib.request

def refuse(*_args, **_kwargs):
    raise OSError("network use is refused in this test")

socket.socket.connect = refuse
socket.socket.connect_ex = refuse
socket.create_connection = refuse
socket.getaddrinfo = refuse
socket.gethostbyname = refuse
socket.gethostbyname_ex = refuse

keys_file = os.environ.get("TR_TEST_ISSUER_KEYS")
if keys_file:
    # A test's own key set, answered in place of the two documents the tool
    # would fetch from the issuer. Every other address still goes to the
    # refused sockets above.
    issuer = "https://confidentialcomputing.googleapis.com"
    with open(keys_file, "rb") as handle:
        answers = {
            issuer + "/.well-known/openid-configuration": json.dumps(
                {"jwks_uri": issuer + "/keys-in-test"}
            ).encode("ascii"),
            issuer + "/keys-in-test": handle.read(),
        }
    real_urlopen = urllib.request.urlopen

    def urlopen(url, *args, **kwargs):
        if isinstance(url, str) and url in answers:
            return io.BytesIO(answers[url])
        return real_urlopen(url, *args, **kwargs)

    urllib.request.urlopen = urlopen

sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


class PyOpenSSLLoopbackTransportTests(VerifierTestCase):
    def setUp(self) -> None:
        super().setUp()
        if os.environ.get("TR_REQUIRE_CRYPTO") != "1":
            self.skipTest("TR_REQUIRE_CRYPTO=1 required for pyOpenSSL loopback transport test")
        self.require_crypto_feature(
            REAL_CRYPTOGRAPHY,
            "cryptography backend is unavailable for loopback TLS certificate generation",
        )
        self.require_crypto_feature(
            REAL_OPENSSL,
            "pyOpenSSL backend is unavailable for loopback TLS transport",
        )
        self.require_crypto_feature(
            hasattr(ssl, "TLSVersion") and getattr(ssl, "HAS_TLSv1_3", False),
            "Python ssl TLS 1.3 support is unavailable",
        )

    def loopback_client_context(self, *, ca_trust=True):
        ctx = VERIFIER.SSL.Context(VERIFIER.SSL.TLS_CLIENT_METHOD)
        if hasattr(ctx, "set_min_proto_version") and hasattr(VERIFIER.SSL, "TLS1_3_VERSION"):
            ctx.set_min_proto_version(VERIFIER.SSL.TLS1_3_VERSION)
        else:
            ctx.set_options(
                VERIFIER.SSL.OP_NO_TLSv1
                | VERIFIER.SSL.OP_NO_TLSv1_1
                | VERIFIER.SSL.OP_NO_TLSv1_2
            )
        ctx.set_verify(VERIFIER.SSL.VERIFY_NONE, lambda *_args: True)
        return ctx

    def serve_one(
        self,
        server_ctx: ssl.SSLContext,
        raw: socket.socket,
        nonce_hex: str,
        body: bytes,
        errors: list[BaseException],
    ) -> None:
        try:
            with raw:
                time.sleep(0.2)
                with server_ctx.wrap_socket(raw, server_side=True) as tls:
                    request = bytearray()
                    while b"\r\n\r\n" not in request:
                        chunk = tls.recv(4096)
                        if not chunk:
                            raise EOFError("loopback client closed before request headers")
                        request.extend(chunk)
                    request_line = bytes(request).split(b"\r\n", 1)[0].decode("ascii")
                    _method, target, _version = request_line.split(" ", 2)
                    query = urllib.parse.parse_qs(urllib.parse.urlsplit(target).query)
                    if query.get("nonce") != [nonce_hex]:
                        raise AssertionError(f"unexpected attestation nonce query: {query!r}")
                    response = (
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: application/jwt\r\n"
                        b"Connection: keep-alive\r\n"
                        + f"Content-Length: {len(body)}\r\n".encode("ascii")
                        + b"\r\n"
                        + body
                    )
                    tls.sendall(response)
                    if getattr(self, "probe_response", None) is not None:
                        probe = bytearray()
                        while b"\r\n\r\n" not in probe:
                            chunk = tls.recv(4096)
                            if not chunk:
                                raise EOFError("client did not send the policy probe on the attested socket")
                            probe.extend(chunk)
                        self.assertIn(b"Host: api.confidential.trustedrouter.com\r\n", probe)
                        probe_body = self.probe_response
                        tls.sendall(
                            b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n"
                            + f"Content-Length: {len(probe_body)}\r\n\r\n".encode("ascii")
                            + probe_body
                        )
        except BaseException as exc:
            errors.append(exc)

    def test_same_socket_fetch_retries_timeout_mode_tls_io(self) -> None:
        self.exercise_same_socket_fetch()

    def test_confidential_policy_probe_uses_attested_tls_socket(self) -> None:
        self.probe_response = b'{"error":{"code":"confidential_privacy_required"}}'
        self.exercise_same_socket_fetch()

    def test_old_binary_rejection_does_not_qualify_for_confidential_dns(self) -> None:
        self.probe_response = b'{"error":{"code":"invalid_api_key"}}'
        with self.assertRaisesRegex(SystemExit, "does not enforce"):
            self.exercise_same_socket_fetch()

    def exercise_same_socket_fetch(self) -> None:
        cert_pem, key_pem = make_cert_pem_pair(["localhost"], [])
        nonce_hex = "12" * 32
        body = jwt_for_payload({"iss": VERIFIER.GCP_ISSUER, "eat_nonce": [nonce_hex]})
        server_errors: list[BaseException] = []
        thread: threading.Thread | None = None
        unreturned_client_raw: socket.socket | None = None

        with tempfile.TemporaryDirectory() as temp_dir:
            cert_path = Path(temp_dir) / "cert.pem"
            key_path = Path(temp_dir) / "key.pem"
            cert_path.write_bytes(cert_pem)
            key_path.write_bytes(key_pem)

            server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            server_ctx.maximum_version = ssl.TLSVersion.TLSv1_3
            server_ctx.load_cert_chain(cert_path, key_path)

            original_context = VERIFIER._new_pyopenssl_context
            original_create_connection = VERIFIER.socket.create_connection

            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
                    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    try:
                        listener.bind(("127.0.0.1", 0))
                    except PermissionError:
                        client_raw, server_raw = socket.socketpair()
                        unreturned_client_raw = client_raw
                        port = 443

                        def fake_create_connection(_address, timeout=None):
                            nonlocal unreturned_client_raw
                            unreturned_client_raw = None
                            client_raw.settimeout(timeout)
                            return client_raw

                        VERIFIER.socket.create_connection = fake_create_connection
                        thread = threading.Thread(
                            target=self.serve_one,
                            args=(server_ctx, server_raw, nonce_hex, body, server_errors),
                            daemon=True,
                        )
                    else:
                        listener.listen(1)
                        port = listener.getsockname()[1]

                        def accept_and_serve() -> None:
                            raw, _addr = listener.accept()
                            self.serve_one(server_ctx, raw, nonce_hex, body, server_errors)

                        thread = threading.Thread(target=accept_and_serve, daemon=True)

                    thread.start()
                    VERIFIER._new_pyopenssl_context = self.loopback_client_context
                    cert_der, exporter, fetched_body, followup_nonce, followup_body = (
                        VERIFIER.fetch_attestation_same_tls_socket(
                            "localhost",
                            nonce_hex,
                            port,
                            connect_ip="127.0.0.1",
                            require_exporter=False,
                            require_pin=False,
                            timeout=5.0,
                            confidential_host=("api.confidential.trustedrouter.com" if getattr(self, "probe_response", None) is not None else None),
                        )
                    )
            finally:
                VERIFIER._new_pyopenssl_context = original_context
                VERIFIER.socket.create_connection = original_create_connection
                if unreturned_client_raw is not None:
                    unreturned_client_raw.close()
                if thread is not None:
                    thread.join(timeout=5)

        self.assertIsNotNone(thread, "loopback TLS server thread was not started")
        self.assertFalse(thread.is_alive(), "loopback TLS server thread did not finish")
        if server_errors:
            raise server_errors[0]
        self.assertTrue(cert_der)
        self.assertEqual(len(exporter), VERIFIER.EXPORTER_LENGTH)
        self.assertEqual(fetched_body, body)
        self.assertIsNone(followup_nonce)
        self.assertIsNone(followup_body)


class GCPLivenessModeTests(VerifierTestCase):
    def setUp(self) -> None:
        super().setUp()
        self._orig_verify_signature = VERIFIER.verify_gcp_jwt_signature
        VERIFIER.verify_gcp_jwt_signature = lambda _blob: None
        self.cert_der = b"offline leaf cert"
        self.cert_fp = hashlib.sha256(self.cert_der).hexdigest()
        self.exporter = bytes.fromhex("aa" * 32)
        self.nonce_hex = "bb" * 32
        self.digest = "sha256:offline-good"

    def tearDown(self) -> None:
        if VERIFIER is not None:
            VERIFIER.verify_gcp_jwt_signature = self._orig_verify_signature
        super().tearDown()

    def payload(self, *, nonces: list[str] | None = None, digest: str | None = None) -> dict:
        return {
            "iss": VERIFIER.GCP_ISSUER,
            "aud": [VERIFIER.GCP_AUDIENCE],
            "image_digest": digest or self.digest,
            "eat_nonce": nonces if nonces is not None else [self.cert_fp, self.nonce_hex],
        }

    def verify(self, payload: dict, *, require_exporter: bool) -> None:
        VERIFIER.verify_gcp_jwt(
            jwt_for_payload(payload),
            self.cert_der,
            exporter=self.exporter,
            expect_digest=self.digest,
            nonce_hex=self.nonce_hex,
            allow_debug=False,
            require_exporter=require_exporter,
        )

    def test_liveness_accepts_old_style_token_without_exporter(self) -> None:
        self.verify(self.payload(), require_exporter=False)

    def test_strict_rejects_old_style_token_without_exporter(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            self.verify(self.payload(), require_exporter=True)
        self.assertIn("TLS exporter channel binding is not bound", str(raised.exception))

    def test_liveness_rejects_missing_fresh_nonce(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            self.verify(self.payload(nonces=[self.cert_fp]), require_exporter=False)
        self.assertIn("fresh caller nonce not present", str(raised.exception))

    def test_liveness_rejects_wrong_digest(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            self.verify(self.payload(digest="sha256:wrong"), require_exporter=False)
        self.assertIn("image_digest mismatch", str(raised.exception))

    def test_present_but_empty_digest_pin_fails_closed(self) -> None:
        with self.assertRaisesRegex(SystemExit, "expected image digest pin is empty or malformed"):
            VERIFIER.verify_gcp_jwt(
                jwt_for_payload(self.payload()),
                self.cert_der,
                exporter=self.exporter,
                expect_digest="",
                nonce_hex=self.nonce_hex,
                allow_debug=False,
                require_exporter=False,
            )

    def test_liveness_rejects_unbound_cert(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            self.verify(self.payload(nonces=["00" * 32, self.nonce_hex]), require_exporter=False)
        self.assertIn("live TLS cert fingerprint is not bound", str(raised.exception))


class ConfidentialPolicyProbeTests(VerifierTestCase):
    def test_trusted_requires_distinct_rejection_even_with_fallbacks_enabled(self):
        for host in VERIFIER.TRUSTED_API_HOSTS:
            probe = VERIFIER.confidential_policy_probe(host)
            self.assertIn(f"Host: {host}\r\n".encode(), probe)
            self.assertIn(b'"min_privacy":"confidential"', probe)
            self.assertIn(b'"allow_fallbacks":true', probe)
            VERIFIER.verify_confidential_policy_response(
                "HTTP/1.1 400 Bad Request", b'{"error":{"code":"trusted_privacy_required"}}', host)
            for status, code in (("400", "confidential_privacy_required"), ("401", "trusted_privacy_required"), ("200", "trusted_privacy_required")):
                with self.assertRaises(SystemExit):
                    VERIFIER.verify_confidential_policy_response(f"HTTP/1.1 {status} response", json.dumps({"error":{"code":code}}).encode(), host)

    def test_probe_has_no_auth_or_prompt_and_checks_host(self) -> None:
        for host in VERIFIER.CONFIDENTIAL_API_HOSTS:
            request = VERIFIER.confidential_policy_probe(host)
            self.assertIn(f"Host: {host}\r\n".encode(), request)
            self.assertNotIn(b"Authorization", request)
            self.assertNotIn(b"messages", request)
            self.assertIn(b'"min_privacy":"any"', request)
        with self.assertRaises(ValueError):
            VERIFIER.confidential_policy_probe("api.confidential.trustedrouter.com\r\nX: bad")

    def test_only_specific_pre_auth_rejection_proves_policy(self) -> None:
        good = b'{"error":{"code":"confidential_privacy_required"}}'
        VERIFIER.verify_confidential_policy_response("HTTP/1.1 400 Bad Request", good)
        for status, body in [
            ("HTTP/1.1 401 Unauthorized", good),
            ("HTTP/1.1 200 OK", good),
            ("HTTP/1.1 400 Bad Request", b'{"error":{"code":"bad_request"}}'),
            ("HTTP/1.1 400 Bad Request", b'[]'),
            ("HTTP/1.1 400 Bad Request", b'not-json'),
        ]:
            with self.assertRaises(SystemExit):
                VERIFIER.verify_confidential_policy_response(status, body)

    def test_probe_cannot_silently_replace_strict_pin_verification(self) -> None:
        with self.assertRaises(ValueError):
            VERIFIER.fetch_attestation_same_tls_socket(
                "api.trustedrouter.com", "ab" * 32,
                confidential_host="api.confidential.trustedrouter.com",
            )


class GCPBindingStressVerificationTests(VerifierTestCase):
    def setUp(self) -> None:
        super().setUp()
        self._orig_fetch = VERIFIER.fetch_attestation_same_tls_socket
        self._orig_verify_signature = VERIFIER.verify_gcp_jwt_signature
        self.debug_status = "disabled"
        self.cert_der = b"stress leaf cert"
        self.exporter = bytes.fromhex("cc" * 32)
        self.digest = "sha256:stress-good"

        def fake_fetch(_host, nonce_hex, _port, **_kwargs):
            payload = {
                "iss": VERIFIER.GCP_ISSUER,
                "aud": [VERIFIER.GCP_AUDIENCE],
                "image_digest": self.digest,
                "dbgstat": self.debug_status,
                "eat_nonce": [
                    hashlib.sha256(self.cert_der).hexdigest(),
                    self.exporter.hex(),
                    nonce_hex,
                ],
            }
            return self.cert_der, self.exporter, jwt_for_payload(payload), None, None

        VERIFIER.fetch_attestation_same_tls_socket = fake_fetch

    def tearDown(self) -> None:
        if VERIFIER is not None:
            VERIFIER.fetch_attestation_same_tls_socket = self._orig_fetch
            VERIFIER.verify_gcp_jwt_signature = self._orig_verify_signature
        super().tearDown()

    def probe(self) -> dict:
        return VERIFIER._probe_binding(
            "api.trustedrouter.com",
            443,
            None,
            True,
            expect_digest=self.digest,
        )

    def test_rejects_unsigned_claims_even_when_all_bindings_match(self) -> None:
        VERIFIER.verify_gcp_jwt_signature = lambda _blob: (_ for _ in ()).throw(
            SystemExit("[FAIL] forged signature")
        )
        result = self.probe()
        self.assertFalse(result["bound"])
        self.assertIn("forged signature", result["binding_error"])

    def test_rejects_debug_guest_even_when_all_bindings_match(self) -> None:
        VERIFIER.verify_gcp_jwt_signature = lambda _blob: None
        self.debug_status = "enabled"
        result = self.probe()
        self.assertFalse(result["bound"])
        self.assertIn("debug status is enabled", result["binding_error"])


@unittest.skipIf(VERIFIER is None, f"verifier not importable: {LOAD_ERROR}")
class TestPCR0PinIsASet(unittest.TestCase):
    """A rolling EIF replacement spans two measurements; the pin must accept both.

    This is what unblocks changing PCR0 at all. The AWS enclave's network
    allowlist is compiled into the binary and therefore measured, so changing
    an allowed control-plane host REQUIRES a new PCR0 — and rolling to it means
    a window where both the published and incoming measurement are live.

    The sharp edge worth pinning: under the old equality check, writing
    "old,new" failed BOTH, because neither equals the literal joined string. So
    an operator following the obvious bind-window procedure would have turned
    the whole fleet red instead of widening the pin.
    """

    OLD = "2c12e22215d4269d1a788063d59fc5a8cf565b92bf1bee1761d7651b0b9ca5139274504adf001ca6626c7108fafc6883"
    NEW = "aa" * 48

    def test_single_pin_still_matches(self) -> None:
        VERIFIER.check_pcr0_pin(self.OLD, self.OLD)

    def test_single_pin_still_rejects_a_different_measurement(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            VERIFIER.check_pcr0_pin(self.NEW, self.OLD)
        self.assertIn("PCR0 mismatch", str(raised.exception))

    def test_bind_window_accepts_both_measurements(self) -> None:
        both = f"{self.OLD},{self.NEW}"
        VERIFIER.check_pcr0_pin(self.OLD, both)
        VERIFIER.check_pcr0_pin(self.NEW, both)

    def test_bind_window_still_rejects_a_third_measurement(self) -> None:
        with self.assertRaises(SystemExit) as raised:
            VERIFIER.check_pcr0_pin("bb" * 48, f"{self.OLD},{self.NEW}")
        self.assertIn("PCR0 mismatch", str(raised.exception))

    def test_whitespace_case_and_0x_prefix_are_tolerated(self) -> None:
        VERIFIER.check_pcr0_pin(self.OLD, f"  0X{self.OLD.upper()} , {self.NEW}  ")

    def test_unpinned_does_not_check(self) -> None:
        # Absent pin means "not asserting a measurement", not "accept nothing".
        VERIFIER.check_pcr0_pin(self.OLD, None)

    def test_present_but_empty_pin_fails_closed(self) -> None:
        for value in ("", "  ,  "):
            with self.subTest(value=value), self.assertRaisesRegex(SystemExit, "empty or malformed"):
                VERIFIER.check_pcr0_pin(self.OLD, value)


@unittest.skipIf(VERIFIER is None, f"verifier not importable: {LOAD_ERROR}")
class ReceiptVerifierTests(unittest.TestCase):
    def setUp(self) -> None:
        if not REAL_CRYPTOGRAPHY:
            self.skipTest("cryptography backend unavailable for Ed25519 receipt tests")
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        self.private_key = Ed25519PrivateKey.generate()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.original_gcp_signature_verifier = VERIFIER.verify_gcp_jwt_signature
        VERIFIER.verify_gcp_jwt_signature = lambda _blob: None

    def tearDown(self) -> None:
        VERIFIER.verify_gcp_jwt_signature = self.original_gcp_signature_verifier
        self.temp_dir.cleanup()

    @staticmethod
    def b64url(value: bytes) -> str:
        return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")

    @staticmethod
    def compact_json(value: object) -> bytes:
        return json.dumps(value, separators=(",", ":")).encode("utf-8")

    def public_key_bytes(self, private_key=None) -> bytes:
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        key = private_key or self.private_key
        return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    def commitment(self, public_key: bytes | None = None) -> bytes:
        raw = public_key or self.public_key_bytes()
        return hashlib.sha256(b"inference-receipt-key-v1\x00" + raw).digest()

    def attestation(
        self,
        commitment: bytes | None = None,
        *,
        launch_config_nonce: str | None = None,
    ) -> bytes:
        commitment_hex = (commitment or self.commitment()).hex()
        nonces = ["11" * 32, "22" * 32, commitment_hex]
        if launch_config_nonce is not None:
            nonces.append(launch_config_nonce)
        nonces.append(f"rkv1{commitment_hex}")
        return jwt_for_payload(
            {
                "iss": GOOGLE_ATTESTATION_ISSUER,
                "aud": [GATEWAY_TOKEN_AUDIENCE],
                "image_digest": "sha256:receipt-test",
                "eat_nonce": nonces,
                "dbgstat": "disabled",
            }
        )

    def base_claims(self, *, issued_at: int | None = None) -> dict:
        now = int(time.time()) if issued_at is None else issued_at
        return {
            "rv": 1,
            "iss": "https://api.test.invalid",
            "iat": now,
            "jti": "chatcmpl-receipt-test",
            "nonce": "nonce_123",
            "route": "chat.completions",
            "req": {"alg": "sha256", "hash": self.b64url(hashlib.sha256(b"request").digest()), "of": "body"},
            "resp": {"alg": "sha256", "hash": self.b64url(hashlib.sha256(b"response").digest()), "of": "body"},
            "model": {"requested": "m", "selected": "m", "provider": "p", "endpoint": "e"},
            "upstream": {"tier": "tls-webpki"},
        }

    def sign_receipt(
        self,
        claims: dict,
        *,
        flattened: bool,
        attestation: bytes,
        header_updates: dict | None = None,
    ) -> bytes:
        public_key = self.public_key_bytes()
        header = {
            "alg": "EdDSA",
            "typ": "inference-receipt+jws",
            "kid": self.b64url(hashlib.sha256(public_key).digest()),
            "jwk": {"kty": "OKP", "crv": "Ed25519", "x": self.b64url(public_key)},
        }
        if flattened:
            header.update({"att": attestation.decode("ascii"), "att_kind": "gcp-cs-jwt"})
        if header_updates:
            header.update(header_updates)
        protected = self.b64url(self.compact_json(header))
        payload = self.b64url(self.compact_json(claims))
        signature = self.b64url(self.private_key.sign(f"{protected}.{payload}".encode("ascii")))
        if flattened:
            return self.compact_json(
                {"protected": protected, "payload": payload, "signature": signature}
            )
        return f"{protected}.{payload}.{signature}".encode("ascii")

    def write(self, name: str, value: bytes) -> str:
        path = self.root / name
        path.write_bytes(value)
        return str(path)

    def args(
        self,
        receipt: bytes,
        *,
        attestation: bytes | None = None,
        request_body: bytes | None = None,
        response_body: bytes | None = None,
        response_stream: bytes | None = None,
        expected_nonce: str | None = None,
        max_age_seconds: int | None = None,
        expected_issuer: str | None = "https://api.test.invalid",
        allow_unbound: bool = True,
        expect_digest: str | None = "sha256:receipt-test",
        allow_unpinned_image: bool = False,
    ):
        # allow_unbound defaults True in the FACTORY only: most existing
        # tests target one layer (signature, claims, stream) in isolation.
        # The default-refusal behavior itself is pinned by the dedicated
        # binding tests below with allow_unbound=False.
        return types.SimpleNamespace(
            verify_receipt=self.write("receipt.jws", receipt),
            attestation=self.write("attestation.bin", attestation) if attestation is not None else None,
            request_body=self.write("request.bin", request_body) if request_body is not None else None,
            response_body=self.write("response.bin", response_body) if response_body is not None else None,
            response_stream=self.write("stream.sse", response_stream) if response_stream is not None else None,
            expected_nonce=expected_nonce,
            max_age_seconds=max_age_seconds,
            expected_issuer=expected_issuer,
            allow_unbound=allow_unbound,
            expect_digest=expect_digest,
            allow_unpinned_image=allow_unpinned_image,
            allow_debug=False,
            expected_pcr0=None,
            expected_hostdata=None,
            expected_maa_issuer=None,
            device_blob_sha=None,
        )

    def verify(self, args, stream=None) -> tuple[int, str]:
        output = stream if stream is not None else io.StringIO()
        with contextlib.redirect_stdout(output):
            result = VERIFIER.verify_receipt(args)
        if isinstance(output, io.TextIOWrapper):
            output.flush()
            return result, output.buffer.getvalue().decode(output.encoding)
        return result, output.getvalue()

    def compact_body_fixture(self, *, claims: dict | None = None, attestation: bytes | None = None):
        att = attestation or self.attestation()
        receipt_claims = claims or self.base_claims()
        receipt_claims["att_sha256"] = self.b64url(hashlib.sha256(att).digest())
        receipt = self.sign_receipt(receipt_claims, flattened=False, attestation=att)
        args = self.args(
            receipt,
            attestation=att,
            request_body=b"request",
            response_body=b"response",
        )
        return receipt, args

    def stream_fixture(self, domain: str, *, claims_update=None, attestation: bytes | None = None):
        att = attestation or self.attestation()
        if domain == "sse-data-v1":
            ordinary = [(b"", b'{"delta":"one"}'), (b"", b'{"delta":"two"}')]
        else:
            ordinary = [
                (b"response.created", b'{"type":"response.created"}'),
                (b"", b'{"type":"response.output_text.delta"}'),
            ]
        preimage = bytearray()
        for name, payload in ordinary:
            if domain == "sse-events-v1":
                preimage.extend(name + b"\n")
            preimage.extend(payload + b"\n")
        claims = self.base_claims()
        claims["route"] = "responses" if domain == "sse-events-v1" else "chat.completions"
        claims["resp"] = {
            "alg": "sha256",
            "hash": self.b64url(hashlib.sha256(preimage).digest()),
            "of": domain,
            "events": len(ordinary),
        }
        if claims_update:
            claims_update(claims)
        receipt = self.sign_receipt(claims, flattened=True, attestation=att)
        envelope = json.loads(receipt)
        stream = bytearray()
        for name, payload in ordinary:
            if name:
                stream.extend(b"event: " + name + b"\n")
            stream.extend(b"data: " + payload + b"\n\n")
        receipt_payload = self.compact_json(
            {"object": "chat.completion.chunk", "choices": [], "inference_receipt": envelope}
        )
        stream.extend(b"data: " + receipt_payload + b"\n\ndata: [DONE]\n\n")
        return receipt, bytes(stream), att

    def test_compact_body_roundtrip_passes(self) -> None:
        _receipt, args = self.compact_body_fixture()
        result, output = self.verify(args)
        self.assertEqual(result, 0, output)
        self.assertIn("Receipt verification PASSED", output)

    def test_flattened_stream_roundtrips_pass_in_both_domains(self) -> None:
        for domain in ("sse-data-v1", "sse-events-v1"):
            with self.subTest(domain=domain):
                receipt, stream, _att = self.stream_fixture(domain)
                result, output = self.verify(self.args(receipt, response_stream=stream))
                self.assertEqual(result, 0, output)

    def test_payload_and_claim_edits_with_stale_signatures_fail(self) -> None:
        receipt, args = self.compact_body_fixture()
        protected, payload, signature = receipt.decode("ascii").split(".")
        raw_payload = bytearray(VERIFIER.b64url_decode(payload))
        raw_payload[len(raw_payload) // 2] ^= 1
        flipped = f"{protected}.{self.b64url(bytes(raw_payload))}.{signature}".encode("ascii")
        args.verify_receipt = self.write("flipped.jws", flipped)
        self.assertEqual(self.verify(args)[0], 1)

        edited_claims = json.loads(VERIFIER.b64url_decode(payload))
        edited_claims["nonce"] = "edited"
        edited = f"{protected}.{self.b64url(self.compact_json(edited_claims))}.{signature}".encode("ascii")
        args.verify_receipt = self.write("edited.jws", edited)
        self.assertEqual(self.verify(args)[0], 1)

    def test_wrong_kid_and_stripped_flattened_attestation_fail(self) -> None:
        claims = self.base_claims()
        att = self.attestation()
        wrong_kid = self.sign_receipt(
            claims,
            flattened=True,
            attestation=att,
            header_updates={"kid": self.b64url(bytes(32))},
        )
        self.assertEqual(self.verify(self.args(wrong_kid))[0], 1)

        valid, _stream, _att = self.stream_fixture("sse-data-v1")
        envelope = json.loads(valid)
        header = json.loads(VERIFIER.b64url_decode(envelope["protected"]))
        del header["att"]
        envelope["protected"] = self.b64url(self.compact_json(header))
        stripped = self.compact_json(envelope)
        self.assertEqual(self.verify(self.args(stripped))[0], 1)

    def test_attestation_digest_mismatch_fails(self) -> None:
        claims = self.base_claims()
        claims["att_sha256"] = self.b64url(bytes(32))
        att = self.attestation()
        receipt = self.sign_receipt(claims, flattened=False, attestation=att)
        result, output = self.verify(self.args(receipt, attestation=att))
        self.assertEqual(result, 1)
        self.assertIn("att_sha256 does not match", output)

    def test_stream_position_payload_and_event_count_tampering_fail(self) -> None:
        receipt, stream, _att = self.stream_fixture("sse-data-v1")
        not_last = stream.replace(b"\ndata: [DONE]", b"\ndata: late\n\ndata: [DONE]")
        self.assertEqual(self.verify(self.args(receipt, response_stream=not_last))[0], 1)

        flipped = stream.replace(b'"delta":"one"', b'"delta":"One"', 1)
        self.assertEqual(self.verify(self.args(receipt, response_stream=flipped))[0], 1)

        off_receipt, off_stream, _att = self.stream_fixture(
            "sse-data-v1", claims_update=lambda claims: claims["resp"].update(events=3)
        )
        self.assertEqual(self.verify(self.args(off_receipt, response_stream=off_stream))[0], 1)

    def test_stream_rejects_multiline_data_and_non_data_event_fields(self) -> None:
        receipt, stream, _att = self.stream_fixture("sse-data-v1")
        multiline = stream.replace(
            b'data: {"delta":"one"}\n\n',
            b'data: {"delta":"one"}\ndata: second-line\n\n',
            1,
        )
        result, output = self.verify(self.args(receipt, response_stream=multiline))
        self.assertEqual(result, 1)
        self.assertIn("multi-line data", output)

        extra_field = stream.replace(
            b'data: {"delta":"one"}',
            b'id: forbidden\ndata: {"delta":"one"}',
            1,
        )
        result, output = self.verify(self.args(receipt, response_stream=extra_field))
        self.assertEqual(result, 1)
        self.assertIn("non-data/event field", output)

    def test_future_iat_and_invalid_tee_window_fail(self) -> None:
        future_claims = self.base_claims(issued_at=int(time.time()) + 120)
        _receipt, args = self.compact_body_fixture(claims=future_claims)
        self.assertEqual(self.verify(args)[0], 1)

        now = int(time.time())
        tee_claims = self.base_claims(issued_at=now)
        tee_claims["upstream"] = {
            "tier": "tee-verified",
            "verified_at": now - 10,
            "verification_expires_at": now,
        }
        _receipt, args = self.compact_body_fixture(claims=tee_claims)
        self.assertEqual(self.verify(args)[0], 1)

    def test_nonce_and_max_age_gates_pass_and_fail(self) -> None:
        claims = self.base_claims(issued_at=int(time.time()) - 20)
        _receipt, args = self.compact_body_fixture(claims=claims)
        args.expected_nonce = "nonce_123"
        args.max_age_seconds = 30
        self.assertEqual(self.verify(args)[0], 0)

        args.expected_nonce = "wrong"
        self.assertEqual(self.verify(args)[0], 1)
        args.expected_nonce = "nonce_123"
        args.max_age_seconds = 10
        self.assertEqual(self.verify(args)[0], 1)

    def test_commitment_membership_accepts_right_key_and_rejects_other_key(self) -> None:
        _receipt, args = self.compact_body_fixture()
        self.assertEqual(self.verify(args)[0], 0)

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        other_key = Ed25519PrivateKey.generate()
        wrong_att = self.attestation(self.commitment(self.public_key_bytes(other_key)))
        _receipt, wrong_args = self.compact_body_fixture(attestation=wrong_att)
        result, output = self.verify(wrong_args)
        self.assertEqual(result, 1)
        self.assertIn("labelled receipt-key entry", output)
        self.assertIn("older than this change", output)

    def test_gcp_live_attestation_shape_with_plain_commitment_is_rejected(self) -> None:
        live_shaped_att = jwt_for_payload(
            {
                "iss": GOOGLE_ATTESTATION_ISSUER,
                "aud": [GATEWAY_TOKEN_AUDIENCE],
                "image_digest": "sha256:receipt-test",
                "eat_nonce": ["11" * 32, "22" * 32, "aa" * 32, self.commitment().hex()],
                "dbgstat": "disabled",
            }
        )
        _receipt, args = self.compact_body_fixture(attestation=live_shaped_att)
        args.allow_unbound = False
        result, output = self.verify(args)
        self.assertEqual(result, 1, output)
        self.assertIn("labelled receipt-key entry", output)
        self.assertIn("older than this change", output)

    def test_gcp_labelled_receipt_key_shapes_4_and_5_entries_accept_and_reject_wrong_key(self) -> None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        other_commitment = self.commitment(self.public_key_bytes(Ed25519PrivateKey.generate()))

        for name, launch_cfg in (("4 entries", None), ("5 entries", "33" * 32)):
            with self.subTest(shape=name):
                good_att = self.attestation(launch_config_nonce=launch_cfg)
                _receipt, args = self.compact_body_fixture(attestation=good_att)
                args.allow_unbound = False
                result, output = self.verify(args)
                self.assertEqual(result, 0, output)
                self.assertIn("Receipt verification PASSED", output)

                wrong_att = self.attestation(other_commitment, launch_config_nonce=launch_cfg)
                _receipt, wrong_args = self.compact_body_fixture(attestation=wrong_att)
                wrong_args.allow_unbound = False
                result, output = self.verify(wrong_args)
                self.assertEqual(result, 1, output)
                self.assertIn("labelled receipt-key entry", output)

                # Plain hex(C) for the right key must not rescue a wrong labelled entry.
                mixed_nonces = ["11" * 32, "22" * 32, self.commitment().hex()]
                if launch_cfg is not None:
                    mixed_nonces.append(launch_cfg)
                mixed_nonces.append(f"rkv1{other_commitment.hex()}")
                mixed_att = jwt_for_payload(
                    {
                        "iss": GOOGLE_ATTESTATION_ISSUER,
                        "aud": [GATEWAY_TOKEN_AUDIENCE],
                        "image_digest": "sha256:receipt-test",
                        "eat_nonce": mixed_nonces,
                        "dbgstat": "disabled",
                    }
                )
                _receipt, mixed_args = self.compact_body_fixture(attestation=mixed_att)
                mixed_args.allow_unbound = False
                result, output = self.verify(mixed_args)
                self.assertEqual(result, 1, output)
                self.assertIn("labelled receipt-key entry", output)

    def test_gcp_legacy_receipt_key_shape_without_labelled_entry_is_rejected(self) -> None:
        legacy_att = jwt_for_payload(
            {
                "iss": GOOGLE_ATTESTATION_ISSUER,
                "aud": [GATEWAY_TOKEN_AUDIENCE],
                "image_digest": "sha256:receipt-test",
                "eat_nonce": ["11" * 32, "22" * 32, self.commitment().hex()],
                "dbgstat": "disabled",
            }
        )
        _receipt, args = self.compact_body_fixture(attestation=legacy_att)
        args.allow_unbound = False
        result, output = self.verify(args)
        self.assertEqual(result, 1, output)
        self.assertIn("labelled receipt-key entry", output)
        self.assertIn("older than this change", output)

    def test_gcp_labelled_entry_rejects_nested_nonces_uppercase_and_wrong_labels(self) -> None:
        hex_c = self.commitment().hex()
        labelled = f"rkv1{hex_c}"

        base = {
            "iss": GOOGLE_ATTESTATION_ISSUER,
            "aud": [GATEWAY_TOKEN_AUDIENCE],
            "image_digest": "sha256:receipt-test",
            "dbgstat": "disabled",
        }
        rejected_payloads = {
            # A receipt-key document always carries at least four entries, so
            # the claim is always a list; a lone string is not a commitment.
            "lone string instead of a list": {**base, "eat_nonce": labelled},
            "object instead of a list": {**base, "eat_nonce": {"0": labelled}},
            "number instead of a list": {**base, "eat_nonce": 42},
            "fraction instead of a list": {**base, "eat_nonce": 1.5},
            "true instead of a list": {**base, "eat_nonce": True},
            "null instead of a list": {**base, "eat_nonce": None},
            "claim missing": {**base},
            "empty list": {**base, "eat_nonce": []},
            "differently cased claim name": {
                **base,
                "EAT_NONCE": ["11" * 32, "22" * 32, hex_c, labelled],
            },
            "singular nonce claim only": {
                **base,
                "nonce": ["11" * 32, "22" * 32, hex_c, labelled],
            },
            "non-string elements": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, {"value": labelled}, 7, None],
            },
            "leading space": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, f" {labelled}"],
            },
            "trailing space": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, f"{labelled} "],
            },
            "trailing newline": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, f"{labelled}\n"],
            },
            "trailing CRLF": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, f"{labelled}\r\n"],
            },
            "leading newline": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, f"\n{labelled}"],
            },
            "trailing tab": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, f"{labelled}\t"],
            },
            "trailing NUL": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, f"{labelled}\x00"],
            },
            "one character short": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, labelled[:-1]],
            },
            "one character long": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, f"{labelled}0"],
            },
            "nested claim only": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32],
                "submods": {"container": {"eat_nonce": [labelled]}},
            },
            "nested list inside eat_nonce": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, [labelled]],
            },
            "top-level nonces claim only": {
                **base,
                "nonces": ["11" * 32, "22" * 32, hex_c, labelled],
            },
            "uppercase hex": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, f"rkv1{hex_c.upper()}"],
            },
            "wrong label rkv2": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, f"rkv2{hex_c}"],
            },
            "wrong label RKV1": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, f"RKV1{hex_c}"],
            },
            "wrong label rkv1:": {
                **base,
                "eat_nonce": ["11" * 32, "22" * 32, hex_c, f"rkv1:{hex_c}"],
            },
        }
        for name, payload in rejected_payloads.items():
            with self.subTest(case=name):
                att = jwt_for_payload(payload)
                _receipt, args = self.compact_body_fixture(attestation=att)
                args.allow_unbound = False
                result, output = self.verify(args)
                self.assertEqual(result, 1, output)
                self.assertIn("labelled receipt-key entry", output)


class ReceiptFailClosedTests(ReceiptVerifierTests):
    def test_unbound_verification_refused_by_default(self):
        receipt, _stream, _att = self.stream_fixture("sse-data-v1")
        code, output = self.verify(self.args(receipt, allow_unbound=False))
        self.assertEqual(code, 1)
        self.assertIn("binding check failed", output)
        self.assertIn("--allow-unbound", output)

    def test_partial_binding_refused_by_default(self):
        receipt, stream, _att = self.stream_fixture("sse-data-v1")
        code, output = self.verify(
            self.args(receipt, response_stream=stream, allow_unbound=False)
        )
        self.assertEqual(code, 1)
        self.assertIn("missing --request-body", output)

    def test_expected_issuer_is_required(self):
        receipt, _stream, _att = self.stream_fixture("sse-data-v1")
        code, output = self.verify(self.args(receipt, expected_issuer=None))
        self.assertEqual(code, 1)
        self.assertIn("--expected-issuer is required", output)

    def test_issuer_mismatch_refused(self):
        receipt, stream, _att = self.stream_fixture("sse-data-v1")
        code, output = self.verify(
            self.args(receipt, response_stream=stream, expected_issuer="https://evil.example")
        )
        self.assertEqual(code, 1)
        self.assertIn("iss check failed", output)

    def test_issuer_normalization_accepts_case_and_default_port(self):
        receipt, stream, _att = self.stream_fixture("sse-data-v1")
        _code, output = self.verify(
            self.args(
                receipt,
                response_stream=stream,
                expected_issuer="HTTPS://API.TEST.INVALID:443/",
            )
        )
        self.assertIn("iss matches --expected-issuer", output)

    def test_gcp_receipt_without_expect_digest_refused_by_default(self) -> None:
        parser = VERIFIER.build_parser()
        default_parsed = parser.parse_args(["--verify-receipt", "receipt.jws"])
        self.assertFalse(default_parsed.allow_unpinned_image)
        opt_out_parsed = parser.parse_args(
            ["--verify-receipt", "receipt.jws", "--allow-unpinned-image"]
        )
        self.assertTrue(opt_out_parsed.allow_unpinned_image)

        _receipt, args = self.compact_body_fixture()
        args.allow_unbound = False
        args.expect_digest = None
        args.allow_unpinned_image = False
        code, output = self.verify(args)
        self.assertEqual(code, 1, output)
        self.assertIn("--expect-digest", output)
        self.assertIn("--allow-unpinned-image", output)

        # A caller that builds the options itself and leaves the opt-out field
        # out has not opted out: no pin is still a refusal, and a pin is still
        # compared.
        _receipt, args = self.compact_body_fixture()
        args.allow_unbound = False
        args.expect_digest = None
        del args.allow_unpinned_image
        code, output = self.verify(args)
        self.assertEqual(code, 1, output)
        self.assertIn("requires --expect-digest", output)
        self.assertNotIn("Receipt verification PASSED", output)

        for pin, want in (("sha256:receipt-test", 0), ("sha256:other-image", 1)):
            _receipt, args = self.compact_body_fixture()
            args.allow_unbound = False
            args.expect_digest = pin
            del args.allow_unpinned_image
            code, output = self.verify(args)
            self.assertEqual(code, want, output)

    def test_gcp_receipt_with_allow_unpinned_image_proceeds_and_warns(self) -> None:
        _receipt, args = self.compact_body_fixture()
        args.allow_unbound = False
        args.expect_digest = None
        args.allow_unpinned_image = True
        code, output = self.verify(args)
        self.assertEqual(code, 0, output)
        self.assertIn("[warn]", output)
        self.assertIn("--allow-unpinned-image", output)
        self.assertIn("Receipt verification PASSED", output)

    def test_gcp_receipt_explicit_expect_digest_still_enforced_with_allow_unpinned_image(self) -> None:
        _receipt, args = self.compact_body_fixture()
        args.allow_unbound = False
        args.expect_digest = "sha256:other-image"
        args.allow_unpinned_image = True
        code, output = self.verify(args)
        self.assertEqual(code, 1, output)
        self.assertIn("image_digest mismatch", output)

        # A matching pin given with the opt-out is an ordinary pinned pass:
        # the pin is compared and reported, and nothing is waived.
        _receipt, args = self.compact_body_fixture()
        args.allow_unbound = False
        args.expect_digest = "sha256:receipt-test"
        args.allow_unpinned_image = True
        code, output = self.verify(args)
        self.assertEqual(code, 0, output)
        self.assertIn("GCP image_digest matches --expect-digest", output)
        self.assertNotIn("--allow-unpinned-image", output)
        self.assertNotIn("skipping GCP image_digest pin", output)

    def test_gcp_receipt_image_pin_fails_closed_without_a_usable_image_digest_claim(self) -> None:
        # The pin must fail when the token gives nothing to compare: a token
        # with no image_digest claim (or an empty one) is not "unpinned, so
        # fine", it is a token whose image nobody can name.
        commitment_hex = self.commitment().hex()
        base = {
            "iss": GOOGLE_ATTESTATION_ISSUER,
            "aud": [GATEWAY_TOKEN_AUDIENCE],
            "eat_nonce": ["11" * 32, "22" * 32, commitment_hex, f"rkv1{commitment_hex}"],
            "dbgstat": "disabled",
        }

        def run(extra: dict, *, expect_digest: str = "sha256:receipt-test") -> tuple[int, str]:
            att = jwt_for_payload({**base, **extra})
            _receipt, args = self.compact_body_fixture(attestation=att)
            args.allow_unbound = False
            args.expect_digest = expect_digest
            return self.verify(args)

        # Positive control: the same token with the pinned digest verifies,
        # so each refusal below is about the image_digest claim alone.
        code, output = run({"image_digest": "sha256:receipt-test"})
        self.assertEqual(code, 0, output)
        self.assertIn("GCP image_digest matches --expect-digest", output)

        unusable = {
            "claim missing": {},
            "empty string": {"image_digest": ""},
            "null": {"image_digest": None},
            "zero": {"image_digest": 0},
            "empty list": {"image_digest": []},
            "list holding the pinned digest": {"image_digest": ["sha256:receipt-test"]},
            "pinned digest with a trailing space": {"image_digest": "sha256:receipt-test "},
            "pinned digest with a leading space": {"image_digest": " sha256:receipt-test"},
            "pinned digest with a leading newline": {"image_digest": "\nsha256:receipt-test"},
            "pinned digest only as a suffix": {"image_digest": "xsha256:receipt-test"},
            "pinned digest only as a prefix": {"image_digest": "sha256:receipt-testx"},
            "pinned digest in the middle": {"image_digest": "x sha256:receipt-test x"},
            "pinned digest twice": {"image_digest": "sha256:receipt-test,sha256:receipt-test"},
            # The other direction: the token's value is a piece of the pin.
            "only the end of the pin": {"image_digest": "receipt-test"},
            "only the start of the pin": {"image_digest": "sha256:receipt"},
            "only the middle of the pin": {"image_digest": "256:receipt"},
            "one character of the pin": {"image_digest": "t"},
            "pinned digest with a trailing newline": {"image_digest": "sha256:receipt-test\n"},
            "pinned digest with a trailing CRLF": {"image_digest": "sha256:receipt-test\r\n"},
            "pinned digest with a trailing tab": {"image_digest": "sha256:receipt-test\t"},
            "only spaces": {"image_digest": "   "},
            "only a newline and a tab": {"image_digest": "\n\t"},
        }
        for label, extra in unusable.items():
            for where, placed in {
                "top level": extra,
                "container": (
                    {"submods": {"container": dict(extra)}} if extra else {"submods": {"container": {}}}
                ),
            }.items():
                with self.subTest(label, where=where):
                    code, output = run(placed)
                    self.assertEqual(code, 1, output)
                    self.assertIn("image_digest mismatch", output)
                    self.assertNotIn("Receipt verification PASSED", output)

        # A token whose submods, or its container entry, is not an object
        # names no image either, and is refused the same clean way.
        for label, placed in {
            "submods null": {"submods": None},
            "submods a list": {"submods": []},
            "submods a list holding a container object": {
                "submods": [{"container": {"image_digest": "sha256:receipt-test"}}]
            },
            "submods a string": {"submods": "container"},
            "container null": {"submods": {"container": None}},
            "container a list holding the digest": {"submods": {"container": ["sha256:receipt-test"]}},
            "container a list holding an object": {
                "submods": {"container": [{"image_digest": "sha256:receipt-test"}]}
            },
            "container the digest itself": {"submods": {"container": "sha256:receipt-test"}},
        }.items():
            with self.subTest(label):
                code, output = run(placed)
                self.assertEqual(code, 1, output)
                self.assertIn("image_digest mismatch", output)
                self.assertNotIn("receipt verification error", output)
                self.assertNotIn("Receipt verification PASSED", output)

        # A pin that names no digest at all is refused as a bad pin, even
        # when the token has no image_digest either.
        for label, pin in {"empty": "", "only separators": " , ,"}.items():
            for token_label, extra in {
                "token has a digest": {"image_digest": "sha256:receipt-test"},
                "token has none": {},
            }.items():
                with self.subTest(pin=label, token=token_label):
                    code, output = run(extra, expect_digest=pin)
                    self.assertEqual(code, 1, output)
                    self.assertIn("expected image digest pin is empty or malformed", output)
                    self.assertNotIn("Receipt verification PASSED", output)

    def test_gcp_image_pin_reads_the_digest_where_confidential_space_puts_it(self) -> None:
        # A Confidential Space token carries the digest at
        # submods.container.image_digest; the pin must work on that shape.
        commitment_hex = self.commitment().hex()
        base = {
            "iss": GOOGLE_ATTESTATION_ISSUER,
            "aud": [GATEWAY_TOKEN_AUDIENCE],
            "eat_nonce": ["11" * 32, "22" * 32, commitment_hex, f"rkv1{commitment_hex}"],
            "dbgstat": "disabled",
        }

        def run(container: dict) -> tuple[int, str]:
            att = jwt_for_payload({**base, "submods": {"container": container}})
            _receipt, args = self.compact_body_fixture(attestation=att)
            args.allow_unbound = False
            args.expect_digest = "sha256:receipt-test"
            return self.verify(args)

        code, output = run({"image_digest": "sha256:receipt-test"})
        self.assertEqual(code, 0, output)
        self.assertIn("GCP image_digest matches --expect-digest", output)

        refused = {
            "another image": {"image_digest": "sha256:other-image"},
            "empty string": {"image_digest": ""},
            "not a string": {"image_digest": ["sha256:receipt-test"]},
            "no digest in the container claims": {"image_reference": "sha256:receipt-test"},
        }
        for label, container in refused.items():
            with self.subTest(label):
                code, output = run(container)
                self.assertEqual(code, 1, output)
                self.assertIn("image_digest mismatch", output)
                self.assertNotIn("Receipt verification PASSED", output)

        # Only a top-level claim named exactly image_digest stands in front
        # of the container claim. A claim whose name contains that name, is
        # a part of it, or differs from it in letter case or by whitespace
        # is some other claim: the container claim is still the one read.
        other_names = (
            "image_digest_v2", "container_image_digest", "x_image_digest_x", "image_digestimage_digest",
            " image_digest", "image_digest ", "\timage_digest\n", "IMAGE_DIGEST", "Image_Digest",
            "image", "digest", "image_", "_digest", "image_diges", "mage_digest", "age_dig", "i", "t", "",
            "image-digest", "imagedigest",
        )
        for name in other_names:
            for value in ("sha256:other-image", "", None, 7, ["sha256:other-image"]):
                with self.subTest("a top-level claim of another name", name=name, value=value):
                    att = jwt_for_payload(
                        {
                            **base,
                            name: value,
                            "submods": {"container": {"image_digest": "sha256:receipt-test"}},
                        }
                    )
                    _receipt, args = self.compact_body_fixture(attestation=att)
                    args.allow_unbound = False
                    args.expect_digest = "sha256:receipt-test"
                    code, output = self.verify(args)
                    self.assertEqual(code, 0, output)
                    self.assertIn("GCP image_digest matches --expect-digest", output)
            with self.subTest("another name does not name the image", name=name):
                att = jwt_for_payload({**base, name: "sha256:receipt-test"})
                _receipt, args = self.compact_body_fixture(attestation=att)
                args.allow_unbound = False
                args.expect_digest = "sha256:receipt-test"
                code, output = self.verify(args)
                self.assertEqual(code, 1, output)
                self.assertIn("image_digest mismatch", output)

    def test_gcp_image_pin_prefers_the_top_level_claim_when_both_are_present(self) -> None:
        # A top-level image_digest decides whenever the token has that key,
        # whatever its value; the container claim is read only when the key
        # is absent. An unusable top-level value is refused, not skipped.
        commitment_hex = self.commitment().hex()
        base = {
            "iss": GOOGLE_ATTESTATION_ISSUER,
            "aud": [GATEWAY_TOKEN_AUDIENCE],
            "eat_nonce": ["11" * 32, "22" * 32, commitment_hex, f"rkv1{commitment_hex}"],
            "dbgstat": "disabled",
        }
        cases = {
            "top-level pinned, container another": ("sha256:receipt-test", "sha256:other-image", 0),
            "top-level another, container pinned": ("sha256:other-image", "sha256:receipt-test", 1),
            "top-level empty, container pinned": ("", "sha256:receipt-test", 1),
            "top-level null, container pinned": (None, "sha256:receipt-test", 1),
            "top-level false, container pinned": (False, "sha256:receipt-test", 1),
            "top-level zero, container pinned": (0, "sha256:receipt-test", 1),
            "top-level empty list, container pinned": ([], "sha256:receipt-test", 1),
            "top-level list of the pinned digest, container pinned": (
                ["sha256:receipt-test"],
                "sha256:receipt-test",
                1,
            ),
            "top-level object, container pinned": ({}, "sha256:receipt-test", 1),
            "top-level only spaces, container pinned": ("   ", "sha256:receipt-test", 1),
            "top-level a newline and a tab, container pinned": ("\n\t", "sha256:receipt-test", 1),
        }
        for label, (top, container, want) in cases.items():
            with self.subTest(label):
                att = jwt_for_payload(
                    {**base, "image_digest": top, "submods": {"container": {"image_digest": container}}}
                )
                _receipt, args = self.compact_body_fixture(attestation=att)
                args.allow_unbound = False
                args.expect_digest = "sha256:receipt-test"
                code, output = self.verify(args)
                self.assertEqual(code, want, output)
                if want:
                    self.assertIn("image_digest mismatch", output)
                    self.assertNotIn("Receipt verification PASSED", output)

        # The same with the pin waived: an unusable top-level claim is still
        # the claim that decides, so the token names no image.
        for label, top in {
            "empty": "",
            "null": None,
            "false": False,
            "list": ["sha256:receipt-test"],
            "only spaces": "   ",
            "a newline and a tab": "\n\t",
        }.items():
            with self.subTest(f"opt-out, top-level {label}"):
                att = jwt_for_payload(
                    {
                        **base,
                        "image_digest": top,
                        "submods": {"container": {"image_digest": "sha256:receipt-test"}},
                    }
                )
                _receipt, args = self.compact_body_fixture(attestation=att)
                args.allow_unbound = False
                args.expect_digest = None
                args.allow_unpinned_image = True
                code, output = self.verify(args)
                self.assertEqual(code, 1, output)
                self.assertIn("no usable image_digest claim", output)
                self.assertNotIn("Receipt verification PASSED", output)

        # Positive control for the second place: with NO top-level key the
        # container claim is the one read, with a pin and with the opt-out.
        for label, expect_digest, allow_unpinned in (
            ("pinned", "sha256:receipt-test", False),
            ("opt-out", None, True),
        ):
            with self.subTest(f"no top-level key, {label}"):
                att = jwt_for_payload(
                    {**base, "submods": {"container": {"image_digest": "sha256:receipt-test"}}}
                )
                _receipt, args = self.compact_body_fixture(attestation=att)
                args.allow_unbound = False
                args.expect_digest = expect_digest
                args.allow_unpinned_image = allow_unpinned
                code, output = self.verify(args)
                self.assertEqual(code, 0, output)

    def test_gcp_image_pin_ignores_case_on_the_token_side_too(self) -> None:
        commitment_hex = self.commitment().hex()
        base = {
            "iss": GOOGLE_ATTESTATION_ISSUER,
            "aud": [GATEWAY_TOKEN_AUDIENCE],
            "eat_nonce": ["11" * 32, "22" * 32, commitment_hex, f"rkv1{commitment_hex}"],
            "dbgstat": "disabled",
        }
        for token_digest in ("SHA256:RECEIPT-TEST", "Sha256:Receipt-Test"):
            for where, placed in {
                "top level": {"image_digest": token_digest},
                "container": {"submods": {"container": {"image_digest": token_digest}}},
            }.items():
                with self.subTest(token_digest=token_digest, where=where):
                    att = jwt_for_payload({**base, **placed})
                    _receipt, args = self.compact_body_fixture(attestation=att)
                    args.allow_unbound = False
                    args.expect_digest = "sha256:receipt-test"
                    code, output = self.verify(args)
                    self.assertEqual(code, 0, output)
                    self.assertIn("GCP image_digest matches --expect-digest", output)

    def test_gcp_unpinned_opt_out_still_needs_a_token_that_names_an_image(self) -> None:
        # The opt-out waives the comparison against a pin. It does not turn a
        # token with no image digest (or one that is not a string) into an
        # acceptable document.
        commitment_hex = self.commitment().hex()
        base = {
            "iss": GOOGLE_ATTESTATION_ISSUER,
            "aud": [GATEWAY_TOKEN_AUDIENCE],
            "eat_nonce": ["11" * 32, "22" * 32, commitment_hex, f"rkv1{commitment_hex}"],
            "dbgstat": "disabled",
        }

        def run(extra: dict) -> tuple[int, str]:
            att = jwt_for_payload({**base, **extra})
            _receipt, args = self.compact_body_fixture(attestation=att)
            args.allow_unbound = False
            args.expect_digest = None
            args.allow_unpinned_image = True
            return self.verify(args)

        # Positive controls: a top-level digest and a container digest both
        # pass under the opt-out, with the warning.
        for extra in (
            {"image_digest": "sha256:any-image"},
            {"submods": {"container": {"image_digest": "sha256:any-image"}}},
        ):
            code, output = run(extra)
            self.assertEqual(code, 0, output)
            self.assertIn("--allow-unpinned-image: skipping GCP image_digest pin", output)

        unusable = {
            "claim missing": {},
            "empty string": {"image_digest": ""},
            "null": {"image_digest": None},
            "true": {"image_digest": True},
            "number": {"image_digest": 123},
            "empty list": {"image_digest": []},
            "list holding a digest": {"image_digest": ["sha256:any-image"]},
            "object": {"image_digest": {"sha256": "any-image"}},
            "only spaces": {"image_digest": "   "},
            "only a newline and a tab": {"image_digest": "\n\t"},
        }
        for label, extra in unusable.items():
            for where, placed in {
                "top level": extra,
                "container": (
                    {"submods": {"container": dict(extra)}} if extra else {"submods": {"container": {}}}
                ),
            }.items():
                with self.subTest(label, where=where):
                    code, output = run(placed)
                    self.assertEqual(code, 1, output)
                    self.assertIn("no usable image_digest claim", output)
                    self.assertNotIn("Receipt verification PASSED", output)

        # A token whose submods, or its container entry, is not an object
        # names no image either, and is refused the same clean way.
        for label, placed in {
            "submods null": {"submods": None},
            "submods a list": {"submods": []},
            "submods a list holding a container object": {
                "submods": [{"container": {"image_digest": "sha256:any-image"}}]
            },
            "submods a string": {"submods": "container"},
            "container null": {"submods": {"container": None}},
            "container a list holding the digest": {"submods": {"container": ["sha256:any-image"]}},
            "container a list holding an object": {
                "submods": {"container": [{"image_digest": "sha256:any-image"}]}
            },
            "container the digest itself": {"submods": {"container": "sha256:any-image"}},
        }.items():
            with self.subTest(label):
                code, output = run(placed)
                self.assertEqual(code, 1, output)
                self.assertIn("no usable image_digest claim", output)
                self.assertNotIn("receipt verification error", output)
                self.assertNotIn("Receipt verification PASSED", output)

    def test_gcp_image_pin_accepts_any_digest_of_a_comma_separated_pin(self) -> None:
        cases = {
            "pinned digest second": ("sha256:older-image,sha256:receipt-test", 0),
            "pinned digest first": ("sha256:receipt-test,sha256:older-image", 0),
            "spaces around the entries": (" sha256:older-image , sha256:receipt-test ", 0),
            "capitals in the pin": ("SHA256:RECEIPT-TEST", 0),
            "neither entry matches": ("sha256:older-image,sha256:other-image", 1),
            "pinned digest only as a prefix": ("sha256:receipt-test-2", 1),
            "pinned digest only as a suffix": ("x-sha256:receipt-test", 1),
            "pinned digest only in the middle": ("x-sha256:receipt-test-2", 1),
            "the token's digest is the end of a longer pin": ("repo@sha256:receipt-test", 1),
            "pinned digest third": ("sha256:a,sha256:b,sha256:receipt-test", 0),
            "pinned digest first of three": ("sha256:receipt-test,sha256:a,sha256:b", 0),
            "pinned digest second of three": ("sha256:a,sha256:receipt-test,sha256:b", 0),
            "pinned digest first of five": (
                "sha256:receipt-test,sha256:a,sha256:b,sha256:c,sha256:d",
                0,
            ),
            "pinned digest last of five": (
                "sha256:a,sha256:b,sha256:c,sha256:d,sha256:receipt-test",
                0,
            ),
            "tabs around three entries": ("sha256:a,\tsha256:b\t,\tsha256:receipt-test\t", 0),
            "newlines around the entries": ("sha256:a\n,\nsha256:receipt-test\n", 0),
            "an empty entry between two": ("sha256:a,,sha256:receipt-test", 0),
        }
        for label, (pin, want) in cases.items():
            with self.subTest(label):
                _receipt, args = self.compact_body_fixture()
                args.allow_unbound = False
                args.expect_digest = pin
                code, output = self.verify(args)
                self.assertEqual(code, want, output)
                if want == 0:
                    self.assertIn("GCP image_digest matches --expect-digest", output)
                else:
                    self.assertIn("image_digest mismatch", output)
                    self.assertNotIn("Receipt verification PASSED", output)

    def test_gcp_empty_image_pin_is_refused_even_with_the_unpinned_opt_out(self) -> None:
        # An explicit pin that names nothing is a mistake to report, not a
        # request to skip the pin: the opt-out does not excuse it.
        pins = (
            "", " ", " , ,", "\t", "\n", "\r", "\v", "\f", "\r\n", " \t , \n ", "\t,\r\n",
            "\u00a0", "\u2003", ",", ",,,",
        )  # fmt: skip
        for pin in pins:
            for opt_out in (True, False):
                with self.subTest(pin=pin, opt_out=opt_out):
                    _receipt, args = self.compact_body_fixture()
                    args.allow_unbound = False
                    args.expect_digest = pin
                    args.allow_unpinned_image = opt_out
                    code, output = self.verify(args)
                    self.assertEqual(code, 1, output)
                    self.assertIn(
                        "[FAIL] expected image digest pin is empty or malformed", output.splitlines()
                    )
                    self.assertNotIn("Receipt verification PASSED", output)
        # Whitespace of any kind around a pin, and empty places in the list,
        # are not part of the pin.
        for pin in (
            "\tsha256:receipt-test\r\n",
            "sha256:receipt-test,\t",
            "\n,sha256:receipt-test",
            "\u00a0sha256:receipt-test\u2003",
            "\v,\f,sha256:another,\r,sha256:receipt-test",
        ):
            with self.subTest(pin=pin):
                _receipt, args = self.compact_body_fixture()
                args.allow_unbound = False
                args.expect_digest = pin
                code, output = self.verify(args)
                self.assertEqual(code, 0, output)

    def test_gcp_image_pin_never_compares_a_non_string_claim_through_its_text(self) -> None:
        # str(True) is "True" and str(123) is "123": a pin of that text must
        # not be satisfied by a claim that is not a string at all.
        commitment_hex = self.commitment().hex()
        base = {
            "iss": GOOGLE_ATTESTATION_ISSUER,
            "aud": [GATEWAY_TOKEN_AUDIENCE],
            "eat_nonce": ["11" * 32, "22" * 32, commitment_hex, f"rkv1{commitment_hex}"],
            "dbgstat": "disabled",
        }
        missing = object()
        cases = [
            (True, "true"),
            (True, "True"),
            (False, "false"),
            (123, "123"),
            (0, "0"),
            (1.5, "1.5"),
            (None, "none"),
            (None, "None"),
            (missing, "none"),
            (missing, "None"),
            ([], "[]"),
            (["sha256:receipt-test"], "['sha256:receipt-test']"),
            ({"a": 1}, "{'a': 1}"),
        ]
        for claim, pin in cases:
            with self.subTest(claim="claim missing" if claim is missing else claim, pin=pin):
                extra = {} if claim is missing else {"image_digest": claim}
                att = jwt_for_payload({**base, **extra})
                _receipt, args = self.compact_body_fixture(attestation=att)
                args.allow_unbound = False
                args.expect_digest = pin
                code, output = self.verify(args)
                self.assertEqual(code, 1, output)
                self.assertIn("image_digest mismatch", output)
                self.assertNotIn("Receipt verification PASSED", output)

    def test_gcp_labelled_entry_is_sufficient_wherever_it_sits_in_the_list(self) -> None:
        # The label is the proof: no position is required, the plain hex(C)
        # entry is not required beside it, and elements that are not strings
        # are skipped rather than spoiling the list. The label is written out
        # here on purpose, so this test does not follow the tool's constant.
        hex_c = self.commitment().hex()
        labelled = "rkv1" + hex_c
        base = {
            "iss": GOOGLE_ATTESTATION_ISSUER,
            "aud": [GATEWAY_TOKEN_AUDIENCE],
            "image_digest": "sha256:receipt-test",
            "dbgstat": "disabled",
        }
        accepted = {
            "label alone": [labelled],
            "label first": [labelled, "11" * 32, "22" * 32],
            "label in the middle": ["11" * 32, labelled, "22" * 32],
            "label last, no plain entry": ["11" * 32, "22" * 32, "33" * 32, labelled],
            "label second of six": ["11" * 32, labelled, "22" * 32, "33" * 32, "44" * 32, "55" * 32],
            "beside elements that are not strings": [7, None, ["x"], {"a": 1}, labelled, True],
            "label twice": [labelled, labelled],
            "label twice, apart": [labelled, "11" * 32, labelled],
            "label three times": [labelled, labelled, labelled],
        }
        # Every position of every list of one to ten entries.
        filler = [f"{value:02x}" * 32 for value in range(0x11, 0x1A)]
        for length in range(1, 11):
            for index in range(length):
                nonces = filler[: length - 1]
                nonces.insert(index, labelled)
                accepted[f"label at index {index} of {length}"] = nonces
        # Another key's labelled entry beside this key's changes nothing.
        other_labelled = "rkv1" + hashlib.sha256(b"inference-receipt-key-v1\x00" + bytes(32)).hexdigest()
        accepted["after another key's labelled entry"] = [other_labelled, labelled]
        accepted["before another key's labelled entry"] = [labelled, other_labelled]
        self.assertEqual(len(accepted), 6 + 3 + 55 + 2)
        for label, nonces in accepted.items():
            with self.subTest(label):
                att = jwt_for_payload({**base, "eat_nonce": nonces})
                _receipt, args = self.compact_body_fixture(attestation=att)
                args.allow_unbound = False
                code, output = self.verify(args)
                self.assertEqual(code, 0, output)
                self.assertIn("Receipt verification PASSED", output)

    def test_allow_unpinned_image_is_refused_outside_receipt_mode(self) -> None:
        # The opt-out belongs to --verify-receipt. Given to another mode it is
        # an error before anything is fetched or verified.
        from unittest import mock

        def reached(*_args, **_kwargs):
            raise AssertionError("main() went past the receipt-only option check")

        blob_path = self.write("blob.bin", b"not-a-receipt")
        for argv in (
            ["verify-attestation.py", "--allow-unpinned-image"],
            ["verify-attestation.py", "--allow-unpinned-image", blob_path],
            ["verify-attestation.py", "--allow-unpinned-image", "--expect-digest", "sha256:x"],
            ["verify-attestation.py", "--binding-stress", "--allow-unpinned-image"],
            ["verify-attestation.py", "--allow-unpinned-image", "--binding-stress", "--connect-ip", "192.0.2.1"],
        ):
            with self.subTest(argv=argv[1:]):
                with (
                    mock.patch.object(sys, "argv", argv),
                    mock.patch.object(VERIFIER, "read_blob", reached),
                    mock.patch.object(VERIFIER, "binding_stress", reached),
                    mock.patch.object(VERIFIER, "fetch_live_cert_der", reached),
                    mock.patch.object(VERIFIER, "fetch_attestation_same_tls_socket", reached),
                    mock.patch.object(VERIFIER, "verify_receipt", reached),
                    self.assertRaises(SystemExit) as raised,
                ):
                    VERIFIER.main()
                self.assertIn(
                    "receipt verification options require --verify-receipt",
                    str(raised.exception),
                )

    def test_main_hands_receipt_mode_options_to_verify_receipt(self) -> None:
        # Every other receipt test calls verify_receipt() directly. This one
        # goes through the command line, so a dispatch that dropped or
        # refused the opt-out in receipt mode would show.
        from unittest import mock

        receipt_path = self.write("receipt.jws", b"not-a-receipt")
        seen: list = []

        def fake_verify_receipt(args):
            seen.append(args)
            return 7

        def reached(*_args, **_kwargs):
            raise AssertionError("main() went past receipt mode")

        cases = {
            "opt-out": (["--allow-unpinned-image"], True, None),
            "pin": (["--expect-digest", "sha256:abc"], False, "sha256:abc"),
            "pin and opt-out": (
                ["--expect-digest", "sha256:abc", "--allow-unpinned-image"],
                True,
                "sha256:abc",
            ),
            "neither": ([], False, None),
        }
        for label, (extra, want_opt_out, want_pin) in cases.items():
            for order in ("options last", "options first"):
                argv = ["verify-attestation.py"]
                if order == "options first":
                    argv += [*extra, "--verify-receipt", receipt_path]
                else:
                    argv += ["--verify-receipt", receipt_path, *extra]
                with self.subTest(label, order=order):
                    seen.clear()
                    with (
                        mock.patch.object(sys, "argv", argv),
                        mock.patch.object(VERIFIER, "verify_receipt", fake_verify_receipt),
                        mock.patch.object(VERIFIER, "read_blob", reached),
                        mock.patch.object(VERIFIER, "binding_stress", reached),
                        mock.patch.object(VERIFIER, "fetch_live_cert_der", reached),
                        mock.patch.object(VERIFIER, "fetch_attestation_same_tls_socket", reached),
                    ):
                        code = VERIFIER.main()
                    # main() returns what verify_receipt() returned.
                    self.assertEqual(code, 7)
                    self.assertEqual(len(seen), 1)
                    self.assertEqual(seen[0].verify_receipt, receipt_path)
                    self.assertIs(seen[0].allow_unpinned_image, want_opt_out)
                    self.assertEqual(seen[0].expect_digest, want_pin)

    def test_main_runs_a_receipt_end_to_end_with_and_without_the_opt_out(self) -> None:
        # The same through the real verify_receipt(): the command line with
        # the opt-out passes with the warning, with a matching pin passes
        # without it, and with neither is refused for want of a pin.
        from unittest import mock

        _receipt, args = self.compact_body_fixture()
        base_argv = [
            "verify-attestation.py",
            "--verify-receipt",
            args.verify_receipt,
            "--request-body",
            args.request_body,
            "--response-body",
            args.response_body,
            "--attestation",
            args.attestation,
            "--expected-issuer",
            args.expected_issuer,
        ]

        def reached(*_args, **_kwargs):
            # A dispatch that fell out of receipt mode would otherwise go on
            # to the live checks, which open a connection.
            raise AssertionError("main() went past receipt mode")

        def run(extra: list[str]) -> tuple[int, str]:
            out = io.StringIO()
            with (
                mock.patch.object(sys, "argv", [*base_argv, *extra]),
                mock.patch.object(VERIFIER, "read_blob", reached),
                mock.patch.object(VERIFIER, "binding_stress", reached),
                mock.patch.object(VERIFIER, "fetch_live_cert_der", reached),
                mock.patch.object(VERIFIER, "fetch_attestation_same_tls_socket", reached),
                contextlib.redirect_stdout(out),
                contextlib.redirect_stderr(out),
            ):
                code = VERIFIER.main()
            return code, out.getvalue()

        code, output = run(["--allow-unpinned-image"])
        self.assertEqual(code, 0, output)
        self.assertIn("--allow-unpinned-image: skipping GCP image_digest pin", output)
        self.assertIn("Receipt verification PASSED", output)

        code, output = run(["--expect-digest", "sha256:receipt-test"])
        self.assertEqual(code, 0, output)
        self.assertIn("GCP image_digest matches --expect-digest", output)
        self.assertNotIn("skipping GCP image_digest pin", output)

        code, output = run([])
        self.assertEqual(code, 1, output)
        self.assertIn("requires --expect-digest", output)
        self.assertNotIn("Receipt verification PASSED", output)

        code, output = run(["--expect-digest", "sha256:other-image", "--allow-unpinned-image"])
        self.assertEqual(code, 1, output)
        self.assertIn("image_digest mismatch", output)
        self.assertNotIn("Receipt verification PASSED", output)

    def gcp_receipt_payload(self) -> dict:
        commitment_hex = self.commitment().hex()
        return {
            "iss": GOOGLE_ATTESTATION_ISSUER,
            "aud": [GATEWAY_TOKEN_AUDIENCE],
            "eat_nonce": ["11" * 32, "ab" * 32, commitment_hex, f"rkv1{commitment_hex}"],
            "dbgstat": "disabled",
            "image_digest": "sha256:receipt-test",
        }

    def run_gcp_receipt(self, payload: dict, **overrides) -> tuple[int, str]:
        att = jwt_for_payload(payload)
        _receipt, args = self.compact_body_fixture(attestation=att)
        args.allow_unbound = False
        args.expect_digest = "sha256:receipt-test"
        for name, value in overrides.items():
            setattr(args, name, value)
        return self.verify(args)

    def test_the_tool_expects_the_issuer_and_audience_a_real_token_carries(self) -> None:
        self.assertEqual(VERIFIER.GCP_ISSUER, "https://confidentialcomputing.googleapis.com")
        self.assertEqual(VERIFIER.GCP_AUDIENCE, "quill-cloud")

    def test_gcp_receipt_hands_the_exact_document_to_the_signature_check(self) -> None:
        # setUp swaps the Google signature check for one that accepts, so the
        # other tests need no Google key. Here the swap records what it is
        # given, and in turn accepts or refuses: the receipt path must hand it
        # the exact document, once, and its refusal must fail the receipt.
        from unittest import mock

        file_document = jwt_for_payload(self.gcp_receipt_payload())
        stream_receipt, stream, embedded_document = self.stream_fixture("sse-data-v1")

        def run(check, *, embedded: bool) -> tuple[int, str]:
            if embedded:
                args = self.args(stream_receipt, response_stream=stream)
            else:
                _receipt, args = self.compact_body_fixture(attestation=file_document)
                args.allow_unbound = False
            with mock.patch.object(VERIFIER, "verify_gcp_jwt_signature", check):
                return self.verify(args)

        for embedded, document in ((False, file_document), (True, embedded_document)):
            with self.subTest("the check accepts", embedded=embedded):
                seen: list[bytes] = []
                code, output = run(seen.append, embedded=embedded)
                self.assertEqual(code, 0, output)
                self.assertEqual(seen, [document])

            with self.subTest("the check refuses the way the tool's own checks do", embedded=embedded):
                seen = []

                def refuse_by_exit(blob: bytes) -> None:
                    seen.append(blob)
                    sys.exit("[FAIL] GCP JWT kid not found in issuer JWKS: refused-in-test")

                code, output = run(refuse_by_exit, embedded=embedded)
                self.assertEqual(code, 1, output)
                self.assertEqual(seen, [document])
                self.assertIn("[FAIL] GCP JWT kid not found in issuer JWKS: refused-in-test", output)
                self.assertIn("Receipt verification FAILED.", output)
                self.assertNotIn("Receipt verification PASSED", output)

            with self.subTest("the check raises, as a bad signature does", embedded=embedded):
                seen = []

                def refuse_by_raising(blob: bytes) -> None:
                    seen.append(blob)
                    raise ValueError("signature-did-not-verify-in-test")

                code, output = run(refuse_by_raising, embedded=embedded)
                self.assertEqual(code, 1, output)
                self.assertEqual(seen, [document])
                self.assertIn("signature-did-not-verify-in-test", output)
                self.assertIn("Receipt verification FAILED.", output)
                self.assertNotIn("Receipt verification PASSED", output)

    def local_issuer(self) -> types.SimpleNamespace:
        # A local RSA key standing in for Google's, for tests of the tool's
        # real signature check. Only the key set the tool would fetch is
        # replaced, so nothing is fetched.
        from unittest import mock

        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = key.public_key().public_numbers()

        def b64url_uint(value: int) -> str:
            return self.b64url(value.to_bytes((value.bit_length() + 7) // 8, "big"))

        def key_entry(**fields: object) -> dict:
            entry: dict = {
                "kty": "RSA",
                "kid": "key-in-test",
                "n": b64url_uint(numbers.n),
                "e": b64url_uint(numbers.e),
            }
            entry.update(fields)
            return entry

        def parts(
            payload: object,
            *,
            signer=key,
            kid: object = "key-in-test",
            alg: str = "RS256",
            header: bytes | None = None,
            claims: bytes | None = None,
        ) -> list[str]:
            # header and claims, when given, are the exact bytes of those two
            # parts: the way to sign something that is not a JSON object.
            if header is None:
                header = self.compact_json({"alg": alg, "kid": kid, "typ": "JWT"})
            if claims is None:
                claims = self.compact_json(payload)
            signed = f"{self.b64url(header)}.{self.b64url(claims)}"
            signature = signer.sign(signed.encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
            return [*signed.split("."), self.b64url(signature)]

        def run(
            token_parts: list[str],
            *,
            key_set: dict | None = None,
            embedded: bool = False,
            stdout=None,
            **overrides: object,
        ) -> tuple[int, str]:
            document = ".".join(token_parts).encode("ascii")
            if embedded:
                receipt, stream, _att = self.stream_fixture("sse-data-v1", attestation=document)
                args = self.args(receipt, request_body=b"request", response_stream=stream, allow_unbound=False)
            else:
                _receipt, args = self.compact_body_fixture(attestation=document)
                args.allow_unbound = False
            for name, value in overrides.items():
                setattr(args, name, value)
            published = key_set if key_set is not None else {"keys": [key_entry()]}
            with (
                mock.patch.object(VERIFIER, "verify_gcp_jwt_signature", self.original_gcp_signature_verifier),
                mock.patch.object(VERIFIER, "fetch_gcp_jwks", lambda: published),
            ):
                return self.verify(args, stdout)

        return types.SimpleNamespace(
            key=key, key_entry=key_entry, parts=parts, run=run, uint=b64url_uint
        )

    def test_gcp_receipt_checks_the_token_signature_against_the_issuer_keys(self) -> None:
        from cryptography.hazmat.primitives.asymmetric import rsa

        issuer = self.local_issuer()
        parts, run = issuer.parts, issuer.run
        another_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

        payload = self.gcp_receipt_payload()
        good = parts(payload)
        code, output = run(good)
        self.assertEqual(code, 0, output)
        self.assertIn("GCP JWT signature validates against issuer JWKS", output)
        # Each check reports once: no line of a passing report is repeated,
        # for a document in a file and for one embedded in the receipt.
        for embedded in (False, True):
            with self.subTest("no line is repeated", embedded=embedded):
                code, output = run(good, embedded=embedded)
                self.assertEqual(code, 0, output)
                lines = [line for line in output.splitlines() if line.strip()]
                self.assertGreater(len(lines), 5, output)
                self.assertEqual(sorted(lines), sorted(set(lines)), output)

        # A token Google signed for another receipt key, edited to name this
        # one: every claim is then right, and only the signature says no.
        payload_for_another_key = dict(payload)
        another_commitment = self.commitment(bytes(32)).hex()
        payload_for_another_key["eat_nonce"] = ["11" * 32, "ab" * 32, another_commitment, "rkv1" + another_commitment]
        signed_for_another_key = parts(payload_for_another_key)
        code, output = run(signed_for_another_key)
        self.assertEqual(code, 1, output)
        self.assertIn("labelled", output)

        flipped = bytearray(base64.urlsafe_b64decode(good[2] + "=" * (-len(good[2]) % 4)))
        flipped[-1] ^= 1
        refused = {
            "claims edited after signing": [signed_for_another_key[0], good[1], signed_for_another_key[2]],
            "one bit of the signature changed": [good[0], good[1], self.b64url(bytes(flipped))],
            "signed by a key the issuer does not publish": parts(payload, signer=another_key),
            "a key id the issuer does not publish": parts(payload, kid="another-key-id"),
            "no signature, algorithm none": [
                self.b64url(self.compact_json({"alg": "none", "kid": "key-in-test"})),
                good[1],
                "",
            ],
            "an algorithm other than RS256": parts(payload, alg="PS256"),
            "an empty signature": [good[0], good[1], ""],
        }
        for label, token_parts in refused.items():
            with self.subTest(label):
                code, output = run(token_parts)
                self.assertEqual(code, 1, output)
                self.assertIn("Receipt verification FAILED.", output)
                self.assertNotIn("Receipt verification PASSED", output)
                self.assertNotIn("receipt public-key commitment is present", output)

    def test_gcp_rules_hold_for_a_document_embedded_in_the_receipt(self) -> None:
        # Most tests here hand the document over as a file. A receipt in a
        # stream carries it inside its own header, and the same rules decide.
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        hex_c = self.commitment().hex()
        other_hex_c = self.commitment(self.public_key_bytes(Ed25519PrivateKey.generate())).hex()

        def run(payload: dict, **overrides) -> tuple[int, str]:
            receipt, stream, _att = self.stream_fixture("sse-data-v1", attestation=jwt_for_payload(payload))
            args = self.args(receipt, request_body=b"request", response_stream=stream, allow_unbound=False)
            for name, value in overrides.items():
                setattr(args, name, value)
            return self.verify(args)

        good = self.gcp_receipt_payload()
        code, output = run(good)
        self.assertEqual(code, 0, output)
        self.assertIn("loaded embedded gcp-cs-jwt attestation", output)
        self.assertIn("labelled GCP eat_nonce entry", output)
        self.assertIn("GCP image_digest matches --expect-digest", output)

        code, output = run(good, expect_digest=None, allow_unpinned_image=True)
        self.assertEqual(code, 0, output)
        self.assertIn("--allow-unpinned-image: skipping GCP image_digest pin", output)

        refused = {
            "labelled for another key": (
                {**good, "eat_nonce": ["11" * 32, "ab" * 32, other_hex_c, "rkv1" + other_hex_c]},
                {},
                "labelled receipt-key entry",
            ),
            "plain entry for this key, label for another": (
                {**good, "eat_nonce": ["11" * 32, "ab" * 32, hex_c, "rkv1" + other_hex_c]},
                {},
                "labelled receipt-key entry",
            ),
            "plain entry only, as before this change": (
                {**good, "eat_nonce": ["11" * 32, "ab" * 32, hex_c]},
                {},
                "labelled receipt-key entry",
            ),
            "plain entry where a caller's nonce goes": (
                {**good, "eat_nonce": ["11" * 32, "ab" * 32, "cd" * 32, hex_c]},
                {},
                "labelled receipt-key entry",
            ),
            "label in capitals": (
                {**good, "eat_nonce": ["11" * 32, "ab" * 32, hex_c, "RKV1" + hex_c]},
                {},
                "labelled receipt-key entry",
            ),
            "label inside a nested list": (
                {**good, "eat_nonce": ["11" * 32, "ab" * 32, hex_c, ["rkv1" + hex_c]]},
                {},
                "labelled receipt-key entry",
            ),
            "label under another claim": (
                {**good, "eat_nonce": ["11" * 32, "ab" * 32, hex_c], "nonces": ["rkv1" + hex_c]},
                {},
                "labelled receipt-key entry",
            ),
            "another image": ({**good, "image_digest": "sha256:other-image"}, {}, "image_digest mismatch"),
            "no pin and no opt-out": (good, {"expect_digest": None}, "requires --expect-digest"),
            "no image named, with the opt-out": (
                {key: value for key, value in good.items() if key != "image_digest"},
                {"expect_digest": None, "allow_unpinned_image": True},
                "no usable image_digest claim",
            ),
            "another issuer": ({**good, "iss": "https://issuer.example.invalid"}, {}, "GCP issuer mismatch"),
            "another audience": ({**good, "aud": "https://sts.googleapis.com"}, {}, "GCP audience mismatch"),
            "a debug workload": ({**good, "dbgstat": "enabled"}, {}, "debug status is enabled"),
            "a device list the token does not bind": (good, {"device_blob_sha": "cd" * 32}, "device-blob hash is not bound"),
        }
        for label, (payload, overrides, message) in refused.items():
            with self.subTest(label):
                code, output = run(payload, **overrides)
                self.assertEqual(code, 1, output)
                self.assertIn(message, output)
                self.assertIn("Receipt verification FAILED.", output)
                self.assertNotIn("Receipt verification PASSED", output)

    def test_gcp_receipt_refuses_a_token_from_another_issuer(self) -> None:
        code, output = self.run_gcp_receipt(self.gcp_receipt_payload())
        self.assertEqual(code, 0, output)

        issuer = GOOGLE_ATTESTATION_ISSUER
        cases = {
            "another issuer": "https://issuer.example.invalid",
            "issuer with a trailing slash": issuer + "/",
            "issuer in capitals": issuer.upper(),
            "issuer with a space after it": issuer + " ",
            "issuer with a space before it": " " + issuer,
            "issuer with a line end after it": issuer + "\n",
            "issuer with a tab before it": "\t" + issuer,
            "issuer without its last letter": issuer[:-1],
            "issuer with a letter added": issuer + "x",
            "issuer with a port": issuer + ":443",
            "issuer over http": "http" + issuer[len("https") :],
            "issuer without its first letter": issuer[1:],
            "only the issuer's host": issuer[len("https://") :],
            "only the end of the issuer's host": "googleapis.com",
            "only the issuer's last letter": issuer[-1],
            "only the issuer's first letter": issuer[0],
            "only the issuer's scheme": "https://",
            "an empty issuer": "",
            "the issuer twice": issuer + issuer,
            "issuer as a list": [issuer],
            "null": None,
            "missing": ...,
        }
        for label, value in cases.items():
            payload = self.gcp_receipt_payload()
            if value is ...:
                del payload["iss"]
            else:
                payload["iss"] = value
            with self.subTest(label):
                # A document supplied as a file is classified by its issuer,
                # so this path refuses before the Google Cloud checks run.
                code, output = self.run_gcp_receipt(payload)
                self.assertEqual(code, 1, output)
                self.assertIn("issuer", output)
                self.assertNotIn("Receipt verification PASSED", output)

                # An embedded document is classified by the receipt header, so
                # the Google Cloud branch must compare the issuer itself.
                _receipt, args = self.compact_body_fixture()
                args.allow_unbound = False
                with (
                    self.assertRaises(SystemExit) as raised,
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    VERIFIER._verify_gcp_receipt_attestation(jwt_for_payload(payload), args)
                self.assertIn("GCP issuer mismatch", str(raised.exception))

        # Positive control for the direct call: the same token with the right
        # issuer comes back as the verified payload.
        _receipt, args = self.compact_body_fixture()
        args.allow_unbound = False
        with contextlib.redirect_stdout(io.StringIO()):
            verified = VERIFIER._verify_gcp_receipt_attestation(
                jwt_for_payload(self.gcp_receipt_payload()), args
            )
        self.assertEqual(verified["iss"], issuer)

    def test_gcp_receipt_requires_the_gateway_audience_as_a_whole_value(self) -> None:
        audience = GATEWAY_TOKEN_AUDIENCE
        accepted = {
            "a string (the shape a real token has)": audience,
            "a one-element list": [audience],
            "a list holding it beside another": ["https://sts.googleapis.com", audience],
            "the last of seven": [f"https://other-{n}.example" for n in range(6)] + [audience],
            "twice": [audience, audience],
        }
        for label, value in accepted.items():
            with self.subTest(label):
                code, output = self.run_gcp_receipt({**self.gcp_receipt_payload(), "aud": value})
                self.assertEqual(code, 0, output)

        refused = {
            "another audience": "https://sts.googleapis.com",
            "the audience as a prefix": audience + "-other",
            "the audience inside a longer string": "x" + audience + "x",
            "a list without it": ["https://sts.googleapis.com"],
            "a list holding only a longer string": [audience + "x"],
            "an empty list": [],
            "a nested list": [[audience]],
            "an object keyed by it": {audience: True},
            "in capitals": audience.upper(),
            "null": None,
            "with a space after it": audience + " ",
            "with a space before it": " " + audience,
            "with a line end after it": audience + "\n",
            "with a tab before it": "\t" + audience,
            "without its last letter": audience[:-1],
            "without its first letter": audience[1:],
            "a list holding it with a space after it": [audience + " "],
            "a list holding it in capitals": [audience.upper()],
            "a list holding a list that holds it": ["https://sts.googleapis.com", [audience]],
            "a number": 7,
            "true": True,
        }
        for label, value in refused.items():
            with self.subTest(label):
                code, output = self.run_gcp_receipt({**self.gcp_receipt_payload(), "aud": value})
                self.assertEqual(code, 1, output)
                self.assertIn("GCP audience mismatch", output)
                self.assertNotIn("Receipt verification PASSED", output)
        with self.subTest("audience missing"):
            payload = self.gcp_receipt_payload()
            del payload["aud"]
            code, output = self.run_gcp_receipt(payload)
            self.assertEqual(code, 1, output)
            self.assertIn("GCP audience mismatch", output)

    def test_gcp_receipt_refuses_a_debug_workload_unless_allowed(self) -> None:
        for status in ("disabled", "disabled-since-boot"):
            with self.subTest(status=status):
                code, output = self.run_gcp_receipt({**self.gcp_receipt_payload(), "dbgstat": status})
                self.assertEqual(code, 0, output)

        debug = {**self.gcp_receipt_payload(), "dbgstat": "enabled"}
        code, output = self.run_gcp_receipt(debug)
        self.assertEqual(code, 1, output)
        self.assertIn("debug status is enabled", output)
        self.assertNotIn("Receipt verification PASSED", output)

        code, output = self.run_gcp_receipt(debug, allow_debug=True)
        self.assertEqual(code, 0, output)

        # Every spelling the tool reads as "debug on", wherever the claim sits
        # and however its name is cased.
        base = self.gcp_receipt_payload()
        del base["dbgstat"]
        enabled = {
            "enable": {"dbgstat": "enable"},
            "true": {"dbgstat": "true"},
            "1": {"dbgstat": "1"},
            "debug": {"dbgstat": "debug"},
            "JSON true": {"dbgstat": True},
            "the number 1": {"dbgstat": 1},
            "in capitals": {"dbgstat": "ENABLED"},
            "with surrounding whitespace": {"dbgstat": " enabled\n"},
            "true, in capitals with whitespace": {"dbgstat": "\tTRUE "},
            "the claim name in capitals": {"DBGSTAT": "enabled"},
            "the claim name in mixed case": {"DbgStat": "enabled"},
            "inside a nested claim": {"submods": {"container": {"dbgstat": "enabled"}}},
            "inside a list of objects": {"extra": [{"dbgstat": "enabled"}]},
            "disabled at the top and enabled inside": {
                "dbgstat": "disabled-since-boot",
                "submods": {"dbgstat": "enabled"},
            },
        }
        for label, claims in enabled.items():
            with self.subTest(label):
                payload = {**base, **claims}
                code, output = self.run_gcp_receipt(payload)
                self.assertEqual(code, 1, output)
                self.assertIn("[FAIL] Confidential Space debug status is enabled", output)
                self.assertNotIn("Receipt verification PASSED", output)
                code, output = self.run_gcp_receipt(payload, allow_debug=True)
                self.assertEqual(code, 0, output)

        # Only a claim whose whole name is dbgstat, in any letter case, is the
        # debug status. A name that merely resembles it is some other claim:
        # it is not read, and it does not hide the real one.
        near_names = (
            " dbgstat", "dbgstat ", "\tdbgstat", "dbgstat\n", "dbgstat\u00a0", "dbgstat\x00", "dbgstatx", "xdbgstat",
            "dbgsta", "bgstat", "dbg_stat", "dbg-stat", "dbgstat2", "dbgstatdbgstat", "dbg", "stat", "",
            # A long s is not an s here: the name is lowercased, not case-folded.
            "dbg\u017ftat",
        )
        for near in near_names:
            for place, claims in {
                "at the top": {near: "enabled"},
                "inside a nested claim": {"submods": {near: "enabled"}},
                "inside a list of objects": {"extra": [{near: True}]},
            }.items():
                with self.subTest(near_name=near, place=place):
                    code, output = self.run_gcp_receipt({**base, **claims})
                    self.assertEqual(code, 0, output)
                    self.assertIn("[ok] GCP dbgstat claim absent", output.splitlines())
                    code, output = self.run_gcp_receipt({**base, **claims, "dbgstat": "disabled-since-boot"})
                    self.assertEqual(code, 0, output)
                    self.assertIn("[ok] GCP dbgstat not enabled (['disabled-since-boot'])", output.splitlines())
                    code, output = self.run_gcp_receipt({**base, **claims, "DbgStat": "enabled"})
                    self.assertEqual(code, 1, output)
                    self.assertIn("[FAIL] Confidential Space debug status is enabled", output)

        # The tool says which of the two passing cases it saw. A token with no
        # such claim passes (Google's tokens always carry one).
        code, output = self.run_gcp_receipt({**base, "dbgstat": "disabled-since-boot"})
        self.assertEqual(code, 0, output)
        self.assertIn("[ok] GCP dbgstat not enabled (['disabled-since-boot'])", output.splitlines())
        self.assertNotIn("dbgstat claim absent", output)
        code, output = self.run_gcp_receipt(base)
        self.assertEqual(code, 0, output)
        self.assertIn("[ok] GCP dbgstat claim absent", output.splitlines())
        self.assertNotIn("dbgstat not enabled", output)

    def test_gcp_receipt_device_blob_option_requires_the_hash_in_the_token(self) -> None:
        payload = self.gcp_receipt_payload()
        for label, value in {
            "as minted": "ab" * 32,
            "in capitals": "AB" * 32,
            "with surrounding whitespace": "  " + "ab" * 32 + "\n",
        }.items():
            with self.subTest(label):
                code, output = self.run_gcp_receipt(payload, device_blob_sha=value)
                self.assertEqual(code, 0, output)

        for label, value in {
            "another hash": "cd" * 32,
            "a prefix of the bound hash": "ab" * 16,
            "empty": "",
        }.items():
            with self.subTest(label):
                code, output = self.run_gcp_receipt(payload, device_blob_sha=value)
                self.assertEqual(code, 1, output)
                self.assertIn("[FAIL] device-blob hash is not bound in GCP attestation", output.splitlines())
                self.assertNotIn("Receipt verification PASSED", output)

        # Where the hash sits in the list is not part of the rule.
        hex_c = self.commitment().hex()
        labelled = f"rkv1{hex_c}"
        device = "ab" * 32
        filler = [f"{n:02x}" * 32 for n in range(1, 7)]
        placements = {
            "first": [device, "11" * 32, hex_c, labelled],
            "last": ["11" * 32, hex_c, labelled, device],
            "seventh of eight": [*filler[:5], labelled, device, filler[5]],
            "twice": ["11" * 32, device, hex_c, device, labelled],
        }
        for label, entries in placements.items():
            with self.subTest(label):
                code, output = self.run_gcp_receipt({**payload, "eat_nonce": entries}, device_blob_sha=device)
                self.assertEqual(code, 0, output)

        # The token's entry must be the whole hash. The token's own text is
        # lowercased before the comparison and is never trimmed.
        for label, entry in {
            "in capitals": device.upper(),
            "in mixed capitals": "Ab" * 32,
        }.items():
            with self.subTest("the token's hash", entry=label):
                code, output = self.run_gcp_receipt(
                    {**payload, "eat_nonce": ["11" * 32, entry, hex_c, labelled]}, device_blob_sha=device
                )
                self.assertEqual(code, 0, output)
        for label, entries in {
            "its first half": [device[:32]],
            "its last half": [device[32:]],
            "all but its last character": [device[:-1]],
            "all but its first character": [device[1:]],
            "one character of it": ["a"],
            "an empty string": [""],
            "both halves as two entries": [device[:32], device[32:]],
            "itself and more after it": [device + "ab"],
            "itself and more before it": ["ab" + device],
            "a space before it": [" " + device],
            "a newline after it": [device + "\n"],
            "a tab before and after it": ["\t" + device + "\t"],
            "a no-break space after it": [device + "\u00a0"],
        }.items():
            with self.subTest("the token holds only", entries=label):
                code, output = self.run_gcp_receipt(
                    {**payload, "eat_nonce": ["11" * 32, *entries, hex_c, labelled]}, device_blob_sha=device
                )
                self.assertEqual(code, 1, output)
                self.assertIn("[FAIL] device-blob hash is not bound in GCP attestation", output.splitlines())
                self.assertNotIn("Receipt verification PASSED", output)
        # A long s is not an s, a dotless i is not an i and a sharp s is not
        # two of them: both sides are lowercased, never uppercased or folded.
        for label, (entry, wanted) in {
            "a long s in the token": ("\u017f" * 64, "s" * 64),
            "a long s in the option": ("s" * 64, "\u017f" * 64),
            "a dotless i in the token": ("\u0131" * 64, "i" * 64),
            "a dotless i in the option": ("i" * 64, "\u0131" * 64),
            "a sharp s in the token": ("\u00df" * 32, "ss" * 32),
            "a sharp s in the option": ("ss" * 32, "\u00df" * 32),
        }.items():
            with self.subTest(label):
                code, output = self.run_gcp_receipt(
                    {**payload, "eat_nonce": ["11" * 32, entry, hex_c, labelled]}, device_blob_sha=wanted
                )
                self.assertEqual(code, 1, output)
                self.assertIn("[FAIL] device-blob hash is not bound in GCP attestation", output.splitlines())

    def test_top_level_eat_nonce_helper_returns_only_direct_strings(self) -> None:
        # An empty string is a string: it is an entry like any other.
        entries = VERIFIER.gcp_top_level_eat_nonce_entries(
            {
                "eat_nonce": ["first", 1, None, ["nested"], {"key": "value"}, True, "", "Last ", ""],
                "nonces": ["other-claim"],
                "submods": {"eat_nonce": ["nested-claim"]},
            }
        )
        self.assertEqual(entries, ["first", "", "Last ", ""])
        self.assertEqual(VERIFIER.gcp_top_level_eat_nonce_entries({"eat_nonce": [""]}), [""])
        self.assertEqual(VERIFIER.gcp_top_level_eat_nonce_entries({"eat_nonce": []}), [])
        for label, value in {
            "lone string": "first",
            "number": 7,
            "object": {"first": True},
            "null": None,
        }.items():
            with self.subTest(label):
                self.assertEqual(VERIFIER.gcp_top_level_eat_nonce_entries({"eat_nonce": value}), [])
        self.assertEqual(VERIFIER.gcp_top_level_eat_nonce_entries({}), [])

    def test_commitment_check_refuses_evidence_that_is_not_an_object(self) -> None:
        raw_key = self.public_key_bytes()
        for kind in ("gcp-cs-jwt", "aws-nitro-cose", "azure-maa-jwt"):
            for label, evidence in {"null": None, "list": [], "string": "x", "number": 1}.items():
                with self.subTest(kind=kind, evidence=label):
                    with (
                        self.assertRaises(VERIFIER.ReceiptVerificationError) as raised,
                        contextlib.redirect_stdout(io.StringIO()),
                    ):
                        VERIFIER.verify_receipt_key_commitment(kind, evidence, raw_key)
                    self.assertIn("is not", str(raised.exception))

    def test_commitment_check_refuses_an_unknown_attestation_kind(self) -> None:
        raw_key = self.public_key_bytes()
        commitment = self.commitment()
        everything = {
            "eat_nonce": [f"rkv1{commitment.hex()}"],
            "user_data": bytes(96) + commitment,
            "receipt_key_fp": commitment.hex(),
        }
        known = ("gcp-cs-jwt", "aws-nitro-cose", "azure-maa-jwt")
        near = {"", "gcp", "aws", "azure", "azure-maa", "x"}
        for kind in known:
            # Control: the evidence above satisfies each cloud's own rule.
            with contextlib.redirect_stdout(io.StringIO()):
                VERIFIER.verify_receipt_key_commitment(kind, everything, raw_key)
            near |= {
                kind + " ", " " + kind, "\t" + kind + "\n", kind + "\u00a0", kind + "x", "x" + kind, kind[:-1],
                kind[1:], kind + kind, kind.upper(), kind.title(), kind.replace("-", "_"),
            }
        self.assertFalse(near & set(known))
        for kind in sorted(near):
            with self.subTest(kind=kind):
                with (
                    self.assertRaises(VERIFIER.ReceiptVerificationError) as raised,
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    VERIFIER.verify_receipt_key_commitment(kind, everything, raw_key)
                self.assertEqual(str(raised.exception), f"unsupported attestation kind {kind!r} for key commitment")

    def test_commitment_check_reports_one_line_for_each_cloud(self) -> None:
        # What an accepted commitment prints, word for word, once.
        raw_key = self.public_key_bytes()
        commitment = self.commitment()
        accepted = {
            "gcp-cs-jwt": (
                {"eat_nonce": [f"rkv1{commitment.hex()}"]},
                "[PASS] receipt public-key commitment is present as labelled GCP eat_nonce entry (rkv1)",
            ),
            "aws-nitro-cose": (
                {"user_data": bytes(96) + commitment},
                "[PASS] receipt public-key commitment is present in the attestation",
            ),
            "azure-maa-jwt": (
                {"receipt_key_fp": commitment.hex()},
                "[PASS] receipt public-key commitment is present in the attestation",
            ),
        }
        for kind, (evidence, line) in accepted.items():
            with self.subTest(kind=kind):
                printed = io.StringIO()
                with contextlib.redirect_stdout(printed):
                    self.assertIsNone(VERIFIER.verify_receipt_key_commitment(kind, evidence, raw_key))
                self.assertEqual(printed.getvalue().splitlines(), [line])
        # A refusal prints nothing itself: the caller reports it.
        refused = {
            "gcp-cs-jwt": {"eat_nonce": [commitment.hex()]},
            "aws-nitro-cose": {"user_data": commitment + bytes(96)},
            "azure-maa-jwt": {"receipt_key_fp": "00" * 32},
        }
        for kind, evidence in refused.items():
            with self.subTest("refused", kind=kind):
                printed = io.StringIO()
                with self.assertRaises(VERIFIER.ReceiptVerificationError), contextlib.redirect_stdout(printed):
                    VERIFIER.verify_receipt_key_commitment(kind, evidence, raw_key)
                self.assertEqual(printed.getvalue(), "")

    def test_azure_commitment_is_the_receipt_key_fp_field(self) -> None:
        raw_key = self.public_key_bytes()
        commitment_hex = self.commitment().hex()

        def check(evidence: dict) -> None:
            with contextlib.redirect_stdout(io.StringIO()):
                VERIFIER.verify_receipt_key_commitment("azure-maa-jwt", evidence, raw_key)

        check({"receipt_key_fp": commitment_hex})
        # Evidence shaped for another cloud is not read on Azure.
        check({"receipt_key_fp": commitment_hex, "user_data": bytes(128), "eat_nonce": []})
        # The tool has always compared this field trimmed and without case.
        check({"receipt_key_fp": commitment_hex.upper()})
        check({"receipt_key_fp": f"  {commitment_hex}\n"})
        # Older behaviour, written down: whitespace of any kind around the
        # value is trimmed, a no-break space or an em space as much as a tab.
        for around in ("\t", "\r\n", "\x0b", "\x0c", "\u00a0", "\u2003", "\u3000", " \u00a0\t"):
            with self.subTest(whitespace_around=around):
                check({"receipt_key_fp": around + commitment_hex})
                check({"receipt_key_fp": commitment_hex + around})
                check({"receipt_key_fp": around + commitment_hex.upper() + around})
        # ... and only around it, and only whitespace.
        for label, value in {
            "a space inside": commitment_hex[:32] + " " + commitment_hex[32:],
            "a no-break space inside": commitment_hex[:32] + "\u00a0" + commitment_hex[32:],
            "a NUL after": commitment_hex + "\x00",
            "a zero-width space after": commitment_hex + "\u200b",
            "a full stop after": commitment_hex + ".",
            "quoted": f'"{commitment_hex}"',
            # The field must hold the whole commitment, once.
            "empty": "",
            "only whitespace": " \t\u00a0",
            "its first half": commitment_hex[:32],
            "its last half": commitment_hex[32:],
            "all but its last character": commitment_hex[:-1],
            "all but its first character": commitment_hex[1:],
            "one character of it": commitment_hex[0],
            "itself twice": commitment_hex * 2,
            "itself and more": commitment_hex + "00",
        }.items():
            with self.subTest(label), self.assertRaises(VERIFIER.ReceiptVerificationError):
                check({"receipt_key_fp": value})
        # The value is lowercased, never uppercased or case-folded: a
        # ligature that only becomes "ff" in capitals is not "ff".
        keys_tried = 0
        for number in range(256):
            other_key = bytes([number]) * 32
            other_hex = self.commitment(other_key).hex()
            if "ff" not in other_hex:
                continue
            keys_tried += 1
            with contextlib.redirect_stdout(io.StringIO()):
                VERIFIER.verify_receipt_key_commitment(
                    "azure-maa-jwt", {"receipt_key_fp": other_hex}, other_key
                )
            for label, value in {
                "the first ff as a ligature": other_hex.replace("ff", "\ufb00", 1),
                "every ff as a ligature": other_hex.replace("ff", "\ufb00"),
            }.items():
                with self.subTest(label, key=number):
                    self.assertEqual(value.upper(), other_hex.upper())
                    with (
                        contextlib.redirect_stdout(io.StringIO()),
                        self.assertRaises(VERIFIER.ReceiptVerificationError),
                    ):
                        VERIFIER.verify_receipt_key_commitment(
                            "azure-maa-jwt", {"receipt_key_fp": value}, other_key
                        )
            if keys_tried == 6:
                break
        self.assertEqual(keys_tried, 6)

        refused = {
            "another key's commitment": {"receipt_key_fp": hashlib.sha256(b"x").hexdigest()},
            "field missing": {},
            "field null": {"receipt_key_fp": None},
            "commitment under another name": {"receipt_key": commitment_hex},
            "commitment in a list": {"receipt_key_fp": [commitment_hex]},
            "commitment only in AWS and GCP places": {
                "user_data": bytes(96) + self.commitment(),
                "eat_nonce": [f"rkv1{commitment_hex}"],
            },
        }
        for label, evidence in refused.items():
            with self.subTest(label), self.assertRaises(VERIFIER.ReceiptVerificationError):
                check(evidence)

    def test_aws_commitment_has_one_place_the_last_32_bytes_of_user_data(self) -> None:
        # certFP(32) || deviceHash(32) || exporter-or-zeros(32) || C(32).
        raw_key = self.public_key_bytes()
        commitment = self.commitment()
        other = bytes(range(32))
        zeros = bytes(32)

        def check(user_data: object) -> None:
            with contextlib.redirect_stdout(io.StringIO()):
                VERIFIER.verify_receipt_key_commitment(
                    "aws-nitro-cose", {"user_data": user_data}, raw_key
                )

        check(other + other + zeros + commitment)
        check(other + other + other + commitment)
        check(bytearray(other + other + zeros + commitment))
        # The last slot decides. The same 32 bytes in an earlier slot as well
        # change nothing.
        check(commitment + other + zeros + commitment)
        check(other + commitment + zeros + commitment)
        check(other + other + commitment + commitment)
        check(commitment + zeros + zeros + commitment)
        check(commitment * 4)

        refused = {
            "commitment in the first slot": commitment + other + zeros + zeros,
            "commitment in the second slot": other + commitment + zeros + zeros,
            "commitment in the exporter slot": other + other + commitment + zeros,
            "commitment in every slot but the last": commitment * 3 + other,
            "another key's commitment": other + other + zeros + hashlib.sha256(b"x").digest(),
            "96 bytes ending in the commitment": other + other + commitment,
            "160 bytes ending in the commitment": other * 4 + commitment,
            "commitment shifted by one byte": other + other + zeros[:-1] + commitment + b"\x00",
            "first byte of the slot changed": (
                other + other + zeros + bytes([commitment[0] ^ 1]) + commitment[1:]
            ),
            "last byte of the slot changed": (
                other + other + zeros + commitment[:-1] + bytes([commitment[-1] ^ 1])
            ),
            "a middle byte of the slot changed": (
                other + other + zeros + commitment[:16] + bytes([commitment[16] ^ 0x80]) + commitment[17:]
            ),
            "not bytes": (other + other + zeros + commitment).hex(),
            "a 128-character string": "a" * 128,
            "a list of 128 numbers": list(other + other + zeros + commitment),
            "missing": None,
            "127 bytes ending in the commitment": (other + other + zeros)[1:] + commitment,
            "129 bytes ending in the commitment": b"\x00" + other + other + zeros + commitment,
            "129 bytes with the commitment in the last slot of the first 128": (
                other + other + zeros + commitment + b"\x00"
            ),
            "empty": b"",
            "the commitment alone": commitment,
            "a bytearray of 96 bytes ending in the commitment": bytearray(other + other + commitment),
            "a bytearray of 127 bytes": bytearray((other + other + zeros)[1:] + commitment),
            "a bytearray of 129 bytes": bytearray(b"\x00" + other + other + zeros + commitment),
            "an empty bytearray": bytearray(),
            "a bytearray with the commitment in the exporter slot": bytearray(
                other + other + commitment + zeros
            ),
        }
        not_bytes = {"not bytes", "a 128-character string", "a list of 128 numbers", "missing"}
        wrong_length = {
            "96 bytes ending in the commitment": 96,
            "160 bytes ending in the commitment": 160,
            "127 bytes ending in the commitment": 127,
            "129 bytes ending in the commitment": 129,
            "129 bytes with the commitment in the last slot of the first 128": 129,
            "empty": 0,
            "the commitment alone": 32,
            "a bytearray of 96 bytes ending in the commitment": 96,
            "a bytearray of 127 bytes": 127,
            "a bytearray of 129 bytes": 129,
            "an empty bytearray": 0,
        }
        for label, user_data in refused.items():
            with self.subTest(label):
                with self.assertRaises(VERIFIER.ReceiptVerificationError) as raised:
                    check(user_data)
                # Each refusal says which rule was broken: the length rule
                # (with the length it found), or the one slot the commitment has.
                if label in not_bytes:
                    self.assertEqual(
                        str(raised.exception),
                        "AWS receipt attestation user_data must be 128 bytes; got non-bytes",
                    )
                elif label in wrong_length:
                    self.assertEqual(
                        str(raised.exception),
                        f"AWS receipt attestation user_data must be 128 bytes; got {wrong_length[label]}",
                    )
                else:
                    self.assertIn("user_data[96:128]", str(raised.exception))

    def test_aws_commitment_slot_is_compared_byte_for_byte(self) -> None:
        # The slot holds 32 raw bytes. A byte that is the other letter case
        # of the commitment's byte, read as ASCII, is another byte.
        zeros = bytes(32)

        def check(user_data: bytes, raw_key: bytes) -> None:
            with contextlib.redirect_stdout(io.StringIO()):
                VERIFIER.verify_receipt_key_commitment("aws-nitro-cose", {"user_data": user_data}, raw_key)

        keys_tried = 0
        for number in range(256):
            raw_key = bytes([number]) * 32
            commitment = self.commitment(raw_key)
            letters = [
                index for index, byte in enumerate(commitment)
                if 0x41 <= byte <= 0x5A or 0x61 <= byte <= 0x7A
            ]
            if not letters:
                continue
            keys_tried += 1
            check(zeros * 3 + commitment, raw_key)
            slots = {
                f"byte {index} in the other letter case": (
                    commitment[:index] + bytes([commitment[index] ^ 0x20]) + commitment[index + 1 :]
                )
                for index in letters
            }
            slots["every letter byte in the other case"] = bytes(
                byte ^ 0x20 if index in letters else byte for index, byte in enumerate(commitment)
            )
            for label, slot in slots.items():
                with self.subTest(label, key=number):
                    self.assertNotEqual(slot, commitment)
                    with self.assertRaises(VERIFIER.ReceiptVerificationError) as raised:
                        check(zeros * 3 + slot, raw_key)
                    self.assertIn("user_data[96:128]", str(raised.exception))
            if keys_tried == 12:
                break
        self.assertEqual(keys_tried, 12)

        # A whitespace byte at either end of the commitment is part of it:
        # nothing is trimmed, on either side of the comparison.
        whitespace = b" \t\n\r\x0b\x0c"
        found = {"first": 0, "last": 0}
        for number in range(4_000):
            raw_key = number.to_bytes(32, "big")
            commitment = self.commitment(raw_key)
            first = commitment[0] in whitespace and found["first"] < 3
            last = commitment[-1] in whitespace and found["last"] < 3
            if not (first or last):
                continue
            found["first"] += 1 if first else 0
            found["last"] += 1 if last else 0
            check(zeros * 3 + commitment, raw_key)
            check(bytearray(zeros * 3 + commitment), raw_key)
            trimmed = commitment.strip()
            self.assertLess(len(trimmed), 32)
            for label, slot in {
                "the first byte moved to the end": commitment[1:] + commitment[:1],
                "the last byte moved to the front": commitment[-1:] + commitment[:-1],
                "trimmed, then zeros after": trimmed.ljust(32, b"\x00"),
                "trimmed, then zeros before": trimmed.rjust(32, b"\x00"),
                "trimmed, then spaces after": trimmed.ljust(32, b" "),
                "trimmed, then spaces before": trimmed.rjust(32, b" "),
            }.items():
                if slot == commitment:
                    continue
                with self.subTest(label, key=number):
                    with self.assertRaises(VERIFIER.ReceiptVerificationError) as raised:
                        check(zeros * 3 + slot, raw_key)
                    self.assertIn("user_data[96:128]", str(raised.exception))
            if found == {"first": 3, "last": 3}:
                break
        self.assertEqual(found, {"first": 3, "last": 3})

    def test_gcp_signature_refusals_read_the_same_outside_receipt_mode(self) -> None:
        # The signature check is shared with live verification, where the
        # text it exits with is what the program prints last. Each refusal
        # is that text exactly: one [FAIL] mark, then the reason.
        from unittest import mock

        issuer = self.local_issuer()
        payload = self.gcp_receipt_payload()
        published = {"keys": [issuer.key_entry()]}

        def exit_text(token_parts: list[str], key_set: dict) -> object:
            blob = ".".join(token_parts).encode("ascii")
            with mock.patch.object(VERIFIER, "fetch_gcp_jwks", lambda: key_set):
                with self.assertRaises(SystemExit) as raised:
                    self.original_gcp_signature_verifier(blob)
            return raised.exception.code

        refusals = {
            "another algorithm": (
                issuer.parts(payload, alg="RS512"),
                published,
                "[FAIL] unsupported GCP JWT alg: 'RS512'",
            ),
            "no algorithm": (
                issuer.parts(payload, header=self.compact_json({"kid": "key-in-test"})),
                published,
                "[FAIL] unsupported GCP JWT alg: None",
            ),
            "an empty key id": (issuer.parts(payload, kid=""), published, "[FAIL] GCP JWT has no kid"),
            "a key id that is a number": (issuer.parts(payload, kid=7), published, "[FAIL] GCP JWT has no kid"),
            "a key id the issuer does not publish": (
                issuer.parts(payload, kid="another-key-id"),
                published,
                "[FAIL] GCP JWT kid not found in issuer JWKS: 'another-key-id'",
            ),
            "a key of another type": (
                issuer.parts(payload),
                {"keys": [issuer.key_entry(kty="EC")]},
                "[FAIL] unsupported GCP JWT key type: 'EC'",
            ),
            "a key of no type": (
                issuer.parts(payload),
                {"keys": [issuer.key_entry(kty=None)]},
                "[FAIL] unsupported GCP JWT key type: None",
            ),
        }
        for label, (token_parts, key_set, text) in refusals.items():
            with self.subTest(label):
                self.assertEqual(exit_text(token_parts, key_set), text)
        # A good token gets through the same call without an exit.
        with mock.patch.object(VERIFIER, "fetch_gcp_jwks", lambda: published):
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.original_gcp_signature_verifier(".".join(issuer.parts(payload)).encode("ascii"))
        self.assertEqual(
            output.getvalue(), "[ok] GCP JWT signature validates against issuer JWKS kid=key-in-test...\n"
        )

    def gcp_document_check(self, payload: dict, **options) -> tuple[object, list[str]]:
        """The Google Cloud document check called by itself: what it returned
        or the exit it raised, and the lines it printed."""
        _receipt, args = self.compact_body_fixture()
        args.allow_unbound = False
        for name, value in options.items():
            setattr(args, name, value)
        printed = io.StringIO()
        try:
            with contextlib.redirect_stdout(printed):
                result: object = VERIFIER._verify_gcp_receipt_attestation(jwt_for_payload(payload), args)
        except SystemExit as exc:
            result = exc
        return result, printed.getvalue().splitlines()

    def test_gcp_document_refusals_and_reports_are_worded_once_and_exactly(self) -> None:
        # Receipt mode prints every refusal through one handler that marks it
        # [FAIL] once, so a refusal that lost its mark would read the same
        # there. Here the check is called by itself and its words compared
        # whole: each refusal is one exit, marked once, with nothing printed
        # that was not earned; each report line is printed once.
        good = self.gcp_receipt_payload()
        matches = "[PASS] GCP image_digest matches --expect-digest (sha256:receipt-test...)"
        quiet = "[ok] GCP dbgstat not enabled (['disabled'])"

        result, printed = self.gcp_document_check(good)
        self.assertEqual(result, good)
        self.assertEqual(printed, [matches, quiet])

        def refusal(payload: dict, **options) -> tuple[str, list[str]]:
            result, printed = self.gcp_document_check(payload, **options)
            self.assertIsInstance(result, SystemExit)
            return str(result), printed

        without_digest = {name: value for name, value in good.items() if name != "image_digest"}
        without_status = {name: value for name, value in good.items() if name != "dbgstat"}
        many_pins = [f"sha256:pin-{number:04}" for number in range(1_200)]
        cases: dict[str, tuple[dict, dict, str, list[str]]] = {
            "another issuer": (
                {**good, "iss": "https://other.example"}, {},
                "[FAIL] GCP issuer mismatch: 'https://other.example'", [],
            ),
            "no issuer": (
                {name: value for name, value in good.items() if name != "iss"}, {},
                "[FAIL] GCP issuer mismatch: None", [],
            ),
            "another audience": ({**good, "aud": "other"}, {}, "[FAIL] GCP audience mismatch: 'other'", []),
            "a list of other audiences": (
                {**good, "aud": ["a", "b"]}, {}, "[FAIL] GCP audience mismatch: ['a', 'b']", [],
            ),
            "no pin and no opt-out": (
                good, {"expect_digest": None},
                "[FAIL] GCP receipt verification requires --expect-digest to pin the Confidential Space "
                "image_digest (without an image pin any Confidential Space workload could mint the "
                "attestation; pass --allow-unpinned-image to knowingly allow an unpinned image)",
                [],
            ),
            "no pin, no opt-out and a token naming no image: the missing pin is what is named": (
                without_digest, {"expect_digest": None},
                "[FAIL] GCP receipt verification requires --expect-digest to pin the Confidential Space "
                "image_digest (without an image pin any Confidential Space workload could mint the "
                "attestation; pass --allow-unpinned-image to knowingly allow an unpinned image)",
                [],
            ),
            "the opt-out and a token naming no image": (
                without_digest, {"expect_digest": None, "allow_unpinned_image": True},
                "[FAIL] GCP attestation has no usable image_digest claim (got None); "
                "--allow-unpinned-image waives the pin, not the claim",
                [],
            ),
            "a pin with nothing in it": (
                good, {"expect_digest": " , ,"}, "[FAIL] expected image digest pin is empty or malformed", [],
            ),
            "another image, against three pins": (
                good, {"expect_digest": "sha256:ccc, sha256:AAA ,sha256:bbb"},
                "[FAIL] image_digest mismatch: attestation='sha256:receipt-test', "
                "expected one of ['sha256:aaa', 'sha256:bbb', 'sha256:ccc']",
                [],
            ),
            "another image, against 1,200 pins: every pin is named, in order": (
                good, {"expect_digest": ",".join(reversed(many_pins))},
                "[FAIL] image_digest mismatch: attestation='sha256:receipt-test', "
                f"expected one of {many_pins!r}",
                [],
            ),
            "a device hash the token does not carry": (
                good, {"device_blob_sha": "cd" * 32},
                "[FAIL] device-blob hash is not bound in GCP attestation", [matches],
            ),
            "a debug workload": (
                {**good, "dbgstat": "enabled"}, {},
                "[FAIL] Confidential Space debug status is enabled: ['enabled']", [matches],
            ),
        }
        for label, (payload, options, words, lines_before) in cases.items():
            with self.subTest(label):
                said, printed = refusal(payload, **options)
                self.assertEqual(said, words)
                self.assertEqual(printed, lines_before)
                # Through receipt mode the same refusal is one [FAIL] line. (A
                # document supplied as a file is sorted by its issuer first, so
                # another issuer is refused there before this check runs.)
                code, output = self.run_gcp_receipt(payload, **options)
                self.assertEqual(code, 1, output)
                self.assertEqual(output.count("[FAIL]"), 1, output)
                if "issuer" not in label:
                    self.assertIn(words, output.splitlines())

        # The reports of the accepting paths, each line once.
        result, printed = self.gcp_document_check(good, expect_digest=None, allow_unpinned_image=True)
        self.assertEqual(result, good)
        self.assertEqual(
            printed,
            [
                "[warn] --allow-unpinned-image: skipping GCP image_digest pin (attestation image_digest="
                "'sha256:receipt-test'; any Confidential Space workload could have minted this document)",
                quiet,
            ],
        )
        result, printed = self.gcp_document_check(without_status)
        self.assertEqual(result, without_status)
        self.assertEqual(printed, [matches, "[ok] GCP dbgstat claim absent"])
        result, printed = self.gcp_document_check({**good, "dbgstat": "enabled"}, allow_debug=True)
        self.assertEqual(result, {**good, "dbgstat": "enabled"})
        self.assertEqual(printed, [matches])
        long_digest = "sha256:" + "0123456789abcdef" * 4
        result, printed = self.gcp_document_check({**good, "image_digest": long_digest}, expect_digest=long_digest)
        self.assertEqual(printed[0], f"[PASS] GCP image_digest matches --expect-digest ({long_digest[:24]}...)")

    def test_gcp_image_pin_is_found_anywhere_in_a_long_list_of_pins(self) -> None:
        # --expect-digest takes a comma-separated list. However long it is,
        # every pin in it counts, wherever it stands.
        good = self.gcp_receipt_payload()
        right = good["image_digest"]
        for length in (11, 101, 1_001, 1_200):
            others = [f"sha256:other-{number}" for number in range(length)]
            for place, pins in {
                "last": [*others, right],
                "first": [right, *others],
                "in the middle": [*others[: length // 2], right, *others[length // 2 :]],
            }.items():
                with self.subTest(pins=length + 1, the_right_one=place):
                    result, _printed = self.gcp_document_check(good, expect_digest=",".join(pins))
                    self.assertEqual(result, good)
                    result, _printed = self.gcp_document_check(good, expect_digest=" , ".join(pins) + " ,")
                    self.assertEqual(result, good)
            with self.subTest(pins=length, the_right_one="absent"):
                result, _printed = self.gcp_document_check(good, expect_digest=",".join(others))
                self.assertIsInstance(result, SystemExit)
                self.assertIn("image_digest mismatch", str(result))
        # Fifty tokens, each naming one of 2,000 pinned images: all accepted.
        pinned = [f"sha256:image-{number:04}" for number in range(2_000)]
        pin = ",".join(pinned)
        for number in range(0, 2_000, 40):
            token = {**good, "image_digest": pinned[number]}
            result, _printed = self.gcp_document_check(token, expect_digest=pin)
            self.assertEqual(result, token, number)

    def test_gcp_image_pin_and_token_digest_are_lowercased_and_compared_whole(self) -> None:
        # Both sides are lowercased and then compared whole. Letters that
        # only become equal when uppercased or case-folded stay different.
        good = self.gcp_receipt_payload()
        right = good["image_digest"]
        self.assertEqual(right, "sha256:receipt-test")
        for label, (digest, pin) in {
            "capitals in the token": (right.upper(), right),
            "capitals in the pin": (right, right.upper()),
            "capitals in both, differently": ("Sha256:Receipt-Test", "sHA256:rECEIPT-tEST"),
        }.items():
            with self.subTest(label):
                token = {**good, "image_digest": digest}
                result, _printed = self.gcp_document_check(token, expect_digest=pin)
                self.assertEqual(result, token)
        for label, (digest, pin) in {
            "a long s in the token": ("\u017fha256:receipt-test", right),
            "a long s in the pin": (right, "\u017fha256:receipt-test"),
            "a dotless i in the token": ("sha256:rece\u0131pt-test", right),
            "a dotless i in the pin": (right, "sha256:rece\u0131pt-test"),
            "a sharp s in the token": ("sha256:receipt-te\u00dft", "sha256:receipt-tesst"),
            "a sharp s in the pin": ("sha256:receipt-tesst", "sha256:receipt-te\u00dft"),
        }.items():
            with self.subTest(label):
                result, _printed = self.gcp_document_check({**good, "image_digest": digest}, expect_digest=pin)
                self.assertIsInstance(result, SystemExit)
                self.assertIn("image_digest mismatch", str(result))

    def test_the_debug_status_reader_reports_once_and_compares_whole_values(self) -> None:
        # Older helper, written down. It refuses five spellings of "on",
        # compared whole after trimming and lowercasing, and passes every
        # other value: a deny-list. (Google documents two values, `enabled`
        # and `disabled-since-boot`. Accepting only the documented "off"
        # would be a separate change.)
        def read(payload: dict) -> tuple[object, list[str]]:
            printed = io.StringIO()
            try:
                with contextlib.redirect_stdout(printed):
                    result: object = VERIFIER.verify_no_gcp_debug(payload)
            except SystemExit as exc:
                result = str(exc)
            return result, printed.getvalue().splitlines()

        self.assertEqual(read({}), (None, ["[ok] GCP dbgstat claim absent"]))
        self.assertEqual(read({"other": {"claims": [1, "enabled"]}}), (None, ["[ok] GCP dbgstat claim absent"]))
        self.assertEqual(
            read({"dbgstat": "disabled-since-boot"}),
            (None, ["[ok] GCP dbgstat not enabled (['disabled-since-boot'])"]),
        )
        self.assertEqual(
            read({"dbgstat": "disabled-since-boot", "submods": {"DbgStat": "off"}}),
            (None, ["[ok] GCP dbgstat not enabled (['disabled-since-boot', 'off'])"]),
        )
        self.assertEqual(
            read({"dbgstat": "enabled"}), ("[FAIL] Confidential Space debug status is enabled: ['enabled']", [])
        )
        self.assertEqual(
            read({"dbgstat": "disabled-since-boot", "submods": {"dbgstat": True}, "list": [{"dbgstat": " Debug "}]}),
            ("[FAIL] Confidential Space debug status is enabled: [True, ' Debug ']", []),
        )
        for on in ("enabled", "enable", "true", "1", "debug"):
            for spelled in (on, on.upper(), on.title(), f" {on}", f"{on}\n", f"\t{on} "):
                with self.subTest(on=spelled):
                    self.assertEqual(
                        read({"dbgstat": spelled}),
                        (f"[FAIL] Confidential Space debug status is enabled: [{spelled!r}]", []),
                    )
        for other in (
            "", " ", "e", "en", "enabl", "nabled", "abled", "enabledx", "xenabled", "enabled enabled",
            "enabled-since-boot", "not-enabled", "re-enabled", "enable d", "enablee", "tru", "rue", "true-ish",
            "untrue", "truee", "0", "10", "01", "11", "1.0", "debu", "ebug", "bug", "debugging", "nodebug",
            "disabled", "disabled-since-boot", "off", "false", "no",
        ):
            with self.subTest(not_on=other):
                self.assertEqual(read({"dbgstat": other}), (None, [f"[ok] GCP dbgstat not enabled ([{other!r}])"]))

    def test_the_claim_walk_and_the_lenient_nonce_reader_are_unchanged(self) -> None:
        # Older helpers, written down. They serve the checks that look
        # through a whole token: debug status, and the device hash among
        # the nonces. The receipt-key rule does not use them: it reads the
        # top-level eat_nonce list and nothing else.
        flatten, walk, nonces = VERIFIER.flatten_strings, VERIFIER.walk_values, VERIFIER.gcp_nonce_values
        # flatten_strings: nothing for null; a string as it is; lists to any
        # depth, in order; anything else as its text.
        self.assertEqual(flatten(None), [])
        self.assertEqual(flatten(""), [""])
        self.assertEqual(flatten("Ab"), ["Ab"])
        self.assertEqual(flatten([]), [])
        self.assertEqual(flatten([None, [None, []]]), [])
        self.assertEqual(flatten(["a", ["b", ["c", None, "d"]], "e"]), ["a", "b", "c", "d", "e"])
        self.assertEqual(flatten(7), ["7"])
        self.assertEqual(flatten([True, 2.5, {"k": 1}]), ["True", "2.5", "{'k': 1}"])
        for length in (11, 101, 1_001, 1_200):
            self.assertEqual(flatten([str(number) for number in range(length)]), [str(n) for n in range(length)])
            self.assertEqual(flatten([[str(number)] for number in range(length)]), [str(n) for n in range(length)])
            # One item that itself holds many strings is read to its end too.
            many = [str(number) for number in range(length)]
            self.assertEqual(flatten([many]), many)
            self.assertEqual(flatten([[many]]), many)
            self.assertEqual(flatten(["first", many, "last"]), ["first", *many, "last"])
        # walk_values: every key of every object with its value, objects
        # first and then what is inside them, through lists, in order.
        self.assertEqual(list(walk({})), [])
        self.assertEqual(list(walk([])), [])
        self.assertEqual(list(walk("text")), [])
        self.assertEqual(list(walk(None)), [])
        self.assertEqual(list(walk({"a": 1, 2: "two"})), [("a", 1), ("2", "two")])
        tree = {"a": {"b": [{"c": 1}, "skip", [{"d": 2}]]}, "e": [3, {"f": {"g": 4}}]}
        self.assertEqual(
            list(walk(tree)),
            [
                ("a", tree["a"]),
                ("b", tree["a"]["b"]),
                ("c", 1),
                ("d", 2),
                ("e", tree["e"]),
                ("f", {"g": 4}),
                ("g", 4),
            ],
        )
        for length in (11, 101, 1_001, 1_200):
            wide = {f"k{number}": number for number in range(length)}
            expected = [(f"k{number}", number) for number in range(length)]
            self.assertEqual(list(walk(wide)), expected)
            self.assertEqual(list(walk([wide])), expected)
            self.assertEqual(list(walk([[wide]])), expected)
            self.assertEqual(list(walk({"outer": wide}))[1:], expected)
            self.assertEqual(list(walk([{f"k{number}": number} for number in range(length)])), expected)
        # gcp_nonce_values: the strings under every claim named exactly
        # eat_nonce or nonces, anywhere in the token, in lower case.
        self.assertEqual(nonces({}), [])
        self.assertEqual(nonces({"eat_nonce": None, "nonces": None}), [])
        self.assertEqual(nonces({"eat_nonce": "AbC"}), ["abc"])
        self.assertEqual(nonces({"nonces": ["Ab", ["Cd"]], "eat_nonce": ["Ef"]}), ["ab", "cd", "ef"])
        self.assertEqual(
            nonces({"x": {"eat_nonce": ["A"]}, "list": [{"nonces": "B"}, [{"eat_nonce": ["C", None]}]]}),
            ["a", "b", "c"],
        )
        for other in ("nonce", "EAT_NONCE", "Nonces", "eat_nonces", "eat_nonce ", " nonces", "eat-nonce", "xnonces", ""):
            with self.subTest(claim=other):
                self.assertEqual(nonces({other: ["A"], "x": [{other: "B"}]}), [])
        for length in (11, 101, 1_001, 1_200):
            self.assertEqual(
                nonces({"eat_nonce": [f"N{number}" for number in range(length)]}),
                [f"n{number}" for number in range(length)],
            )
            # The claim is found after many other claims, and before them.
            others = {f"k{number}": number for number in range(length)}
            self.assertEqual(nonces({**others, "eat_nonce": ["Last"]}), ["last"])
            self.assertEqual(nonces({"nonces": ["First"], **others}), ["first"])
            self.assertEqual(nonces({"nonces": ["First"], **others, "eat_nonce": ["Last"]}), ["first", "last"])
            self.assertEqual(nonces({"deep": [others, {"eat_nonce": ["Inside"]}], **others}), ["inside"])

    def test_a_claim_path_is_followed_to_its_last_segment(self) -> None:
        # Older helper, written down: each dot-separated segment is one
        # object key. A missing key, or a value that is not an object where
        # a segment is still to be read, gives None and nothing else.
        claim_path = VERIFIER.claim_path
        nested = {"a": {"b": {"c": {"d": {"e": "end"}}}}}
        self.assertEqual(claim_path(nested, "a"), nested["a"])
        self.assertEqual(claim_path(nested, "a.b"), {"c": {"d": {"e": "end"}}})
        self.assertEqual(claim_path(nested, "a.b.c"), {"d": {"e": "end"}})
        self.assertEqual(claim_path(nested, "a.b.c.d"), {"e": "end"})
        self.assertEqual(claim_path(nested, "a.b.c.d.e"), "end")
        for missing in ("x", "a.x", "a.b.x", "a.b.c.x", "a.b.c.d.x", "a.b.c.d.e.f", "b", "a.a", "e", ""):
            with self.subTest(path=missing):
                self.assertIsNone(claim_path(nested, missing))
        for value in (0, False, "", [], [{"b": 1}], "b", 7, 2.5):
            with self.subTest(value=value):
                self.assertEqual(claim_path({"a": value}, "a"), value)
                self.assertIsNone(claim_path({"a": value}, "a.b"))
                self.assertIsNone(claim_path({"a": value}, "a.b.c"))
        # A path of any length is read to its end.
        for length in (6, 11, 101, 1_001, 1_500):
            with self.subTest(length=length):
                deep: object = "end"
                for index in reversed(range(length)):
                    deep = {f"k{index}": deep}
                whole = ".".join(f"k{index}" for index in range(length))
                self.assertEqual(claim_path(deep, whole), "end")
                self.assertEqual(claim_path(deep, whole.rsplit(".", 1)[0]), {f"k{length - 1}": "end"})
                self.assertIsNone(claim_path(deep, whole + ".more"))
        # A segment is a key as it is written: whitespace is part of it, and
        # an empty segment is the empty key.
        spaced = {" a": "before", "a ": "after", "a": {" b": "inner", "b": "plain"}, "": {"": "empty"}}
        self.assertEqual(claim_path(spaced, " a"), "before")
        self.assertEqual(claim_path(spaced, "a "), "after")
        self.assertEqual(claim_path(spaced, "a. b"), "inner")
        self.assertEqual(claim_path(spaced, "a.b"), "plain")
        self.assertIsNone(claim_path(spaced, "a.b "))
        self.assertIsNone(claim_path({"a": 1}, " a"))
        self.assertIsNone(claim_path({"a": 1}, "a\n"))
        self.assertEqual(claim_path(spaced, ""), {"": "empty"})
        self.assertEqual(claim_path(spaced, "."), "empty")

    def test_a_document_is_taken_for_a_token_by_two_dots_and_a_leading_e(self) -> None:
        # Older code, written down: the shape test that sorts a compact
        # receipt's document file into "a token" or "not a token". It only
        # sorts: whichever check the document is sent to still has to pass.
        tokens = (b"e.x.y", b"E.x.y", b"eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJ4In0.c2ln", b"e..", b"E..", b"ee.e.e")
        not_tokens = (
            b"", b"e", b"E", b"e.", b"e.x", b"E.x", b"e.x.y.z", b"E.x.y.z", b"e...", b"e....",
            b"a.x.y", b"f.x.y", b"d.x.y", b"F.x.y", b"D.x.y", b"x.e.y", b".e.", b"..", b" e.x.y",
            b"\x84.x.y", b"\xd2.x.y", b"Ex.x", b"x", b"xyz",
        )
        for blob in tokens:
            with self.subTest(blob=blob):
                self.assertIs(VERIFIER.looks_like_jwt(blob), True)
        for blob in not_tokens:
            with self.subTest(blob=blob):
                self.assertIs(VERIFIER.looks_like_jwt(blob), False)

    def test_gcp_signature_check_reads_the_token_header_and_the_key_set_strictly(self) -> None:
        issuer = self.local_issuer()
        entry = issuer.key_entry
        payload = self.gcp_receipt_payload()
        good = issuer.parts(payload)

        def refused(
            label: str,
            token_parts: list[str],
            message: str,
            *,
            key_set: dict | None = None,
            embedded: bool = False,
            signature_holds: bool = False,
        ) -> None:
            with self.subTest(label, embedded=embedded):
                code, output = issuer.run(token_parts, key_set=key_set, embedded=embedded)
                self.assertEqual(code, 1, output)
                # A line of the report begins with the message, mark first.
                self.assertTrue(any(line.startswith(message) for line in output.splitlines()), output)
                self.assertEqual(output.count("[FAIL]"), 1, output)
                # The tool's own refusal, not an error it ran into further on.
                self.assertNotIn("receipt verification error", output)
                self.assertEqual("signature validates" in output, signature_holds, output)
                self.assertNotIn("Receipt verification PASSED", output)

        # The key id is a string with something in it. A key set entry that
        # would "match" a missing, empty or non-string id is never used, even
        # when it holds the right key.
        for label, kid in {
            "an empty string": "",
            "a number": 7,
            "null": None,
            "true": True,
            "a list": ["key-in-test"],
        }.items():
            refused(
                f"the key id is {label}",
                issuer.parts(payload, kid=kid),
                "[FAIL] GCP JWT has no kid",
                key_set={"keys": [entry(kid=kid)]},
            )
        entry_without_id = entry()
        del entry_without_id["kid"]
        refused(
            "no key id",
            issuer.parts(payload, header=self.compact_json({"alg": "RS256", "typ": "JWT"})),
            "[FAIL] GCP JWT has no kid",
            key_set={"keys": [entry_without_id]},
        )

        for label, key_set in {
            "a key id the issuer does not publish": None,
            "an empty key set": {"keys": []},
        }.items():
            refused(
                label,
                issuer.parts(payload, kid="another-key-id"),
                "[FAIL] GCP JWT kid not found in issuer JWKS: 'another-key-id'",
                key_set=key_set,
            )

        # Only an RSA key is used, even when an entry of another type carries
        # the numbers of the right key.
        refused(
            "the matching key says it is of another type",
            good,
            "[FAIL] unsupported GCP JWT key type: 'EC'",
            key_set={"keys": [entry(kty="EC")]},
        )
        refused(
            "the matching key names no type",
            good,
            "[FAIL] unsupported GCP JWT key type: None",
            key_set={"keys": [entry(kty=None)]},
        )
        # The type is the three letters RSA: not another letter case, not
        # with anything before or after, and not a part of it.
        for kty in (
            "rsa", "Rsa", "rSA", " RSA", "RSA ", "\tRSA", "RSA\n", "RSAx", "xRSA", "RSARSA",
            "RSA-PSS", "RS", "SA", "R", "A", "", 7, True, ["RSA"], {"kty": "RSA"},
        ):
            refused(
                f"the matching key says its type is {kty!r}",
                good,
                f"[FAIL] unsupported GCP JWT key type: {kty!r}",
                key_set={"keys": [entry(kty=kty)]},
            )

        with self.subTest("entries of the key set that are not objects are passed over"):
            code, output = issuer.run(good, key_set={"keys": ["key-in-test", None, 7, ["key-in-test"], entry()]})
            self.assertEqual(code, 0, output)
            self.assertIn("GCP JWT signature validates against issuer JWKS", output)

        with self.subTest("the pass line shows the first twelve characters of the key id"):
            long_id = "key-in-test-with-a-long-name"
            code, output = issuer.run(issuer.parts(payload, kid=long_id), key_set={"keys": [entry(kid=long_id)]})
            self.assertEqual(code, 0, output)
            self.assertIn(
                "[ok] GCP JWT signature validates against issuer JWKS kid=key-in-test-...",
                output.splitlines(),
            )

        # A header that is not a JSON object. (Only a document embedded in the
        # receipt gets this far: a file is first sorted by its shape.)
        for label, header, message in (
            ("not JSON", b"not-json", "[FAIL] invalid JWT header"),
            ("a list", b'["RS256"]', "[FAIL] JWT header is not an object"),
            ("a string", b'"RS256"', "[FAIL] JWT header is not an object"),
            ("a number", b"7", "[FAIL] JWT header is not an object"),
            ("null", b"null", "[FAIL] JWT header is not an object"),
        ):
            refused(f"the header is {label}", issuer.parts(payload, header=header), message, embedded=True)

        # Claims that are not a JSON object, properly signed. A file is
        # refused when it is sorted by issuer, before its signature is looked
        # at; an embedded document is refused after its signature has held.
        for label, claims, message in (
            ("not JSON", b"not-json", "[FAIL] invalid JWT attestation"),
            ("a list", self.compact_json([payload]), "[FAIL] JWT payload is not an object"),
            ("a string", b'"claims"', "[FAIL] JWT payload is not an object"),
            ("a number", b"7", "[FAIL] JWT payload is not an object"),
            ("null", b"null", "[FAIL] JWT payload is not an object"),
        ):
            for embedded in (False, True):
                refused(
                    f"the claims are {label}",
                    issuer.parts(None, claims=claims),
                    message,
                    embedded=embedded,
                    signature_holds=embedded,
                )

        # A token is three parts. A file with more or fewer dots is not sorted
        # as a token at all; an embedded document is refused by name.
        part_counts = {
            "a fourth part after the signature": [*good, "extra"],
            "an empty fourth part": [*good, ""],
            "five parts": [*good, "extra", "more"],
            "two parts": good[:2],
            "one part": good[:1],
        }
        for label, token_parts in part_counts.items():
            with self.subTest(label, embedded=False):
                code, output = issuer.run(token_parts)
                self.assertEqual(code, 1, output)
                self.assertNotIn("signature validates", output)
                self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
            refused(
                label,
                token_parts,
                f"[FAIL] invalid JWT header: expected 3 dot-separated parts, found {len(token_parts)}",
                embedded=True,
            )
        for label, token_parts in part_counts.items():
            document = ".".join(token_parts).encode("ascii")
            for parser, name in (
                (VERIFIER.parse_jwt_header, "header"),
                (VERIFIER.parse_jwt_payload, "attestation"),
            ):
                with self.subTest(label, parser=name):
                    with self.assertRaises(SystemExit) as raised:
                        parser(document)
                    self.assertEqual(
                        str(raised.exception),
                        f"[FAIL] invalid JWT {name}: expected 3 dot-separated parts, "
                        f"found {len(token_parts)}",
                    )
        self.assertEqual(VERIFIER.jwt_segments(b"a.b.c"), ["a", "b", "c"])
        self.assertEqual(VERIFIER.jwt_segments(b".."), ["", "", ""])

    def test_each_kind_of_document_goes_to_its_own_cloud_verifier(self) -> None:
        # Whatever waivers are given: none of them chooses the verifier, lets
        # a pin of another cloud through, or finds a verifier for a kind
        # that has none.
        from itertools import combinations
        from unittest import mock

        verifier_of = {
            "gcp-cs-jwt": "_verify_gcp_receipt_attestation",
            "aws-nitro-cose": "_verify_aws_receipt_attestation",
            "azure-maa-jwt": "_verify_maa_receipt_attestation",
        }
        cloud_of = {"gcp-cs-jwt": "GCP", "aws-nitro-cose": "AWS", "azure-maa-jwt": "MAA"}
        own_pin = {
            "gcp-cs-jwt": "expect_digest",
            "aws-nitro-cose": "expected_pcr0",
            "azure-maa-jwt": "expected_hostdata",
        }
        flag_of = {
            "expect_digest": "--expect-digest",
            "expected_pcr0": "--expected-pcr0",
            "expected_hostdata": "--expected-hostdata",
        }

        waivers = ("allow_debug", "allow_unbound", "allow_unpinned_image")
        sets_of_waivers = [
            frozenset(chosen) for size in range(len(waivers) + 1) for chosen in combinations(waivers, size)
        ]
        self.assertEqual(len(sets_of_waivers), 8)

        def run(kind: object, given: frozenset = frozenset(), **pins: str):
            calls: list[tuple[str, bytes, object]] = []

            def recorder(name: str):
                def record(blob: bytes, options: object) -> dict:
                    calls.append((name, blob, options))
                    return {"checked-by": name}

                return record

            options = types.SimpleNamespace(
                **{"expect_digest": None, "expected_pcr0": None, "expected_hostdata": None, **pins},
                **{waiver: waiver in given for waiver in waivers},
            )
            evidence = refusal = None
            printed = io.StringIO()
            with contextlib.ExitStack() as stack:
                for name in verifier_of.values():
                    stack.enter_context(mock.patch.object(VERIFIER, name, recorder(name)))
                stack.enter_context(contextlib.redirect_stdout(printed))
                try:
                    evidence = VERIFIER.verify_receipt_attestation_chain(kind, b"the-document", options)
                except (SystemExit, VERIFIER.ReceiptVerificationError) as raised:
                    refusal = raised
            lines_printed.append(printed.getvalue())
            return calls, evidence, refusal, options

        lines_printed: list[str] = []
        for given, (kind, name) in ((g, item) for g in sets_of_waivers for item in verifier_of.items()):
            for label, pins in {"no pin": {}, "its own pin": {own_pin[kind]: "pinned-value"}}.items():
                with self.subTest(kind=kind, pins=label, waivers=sorted(given)):
                    calls, evidence, refusal, options = run(kind, given, **pins)
                    self.assertIsNone(refusal)
                    # One line says which kind of document passed its checks.
                    self.assertEqual(
                        lines_printed[-1],
                        f"[PASS] {kind} attestation signature chain and evidence checks passed\n",
                    )
                    self.assertEqual([(called, blob) for called, blob, _ in calls], [(name, b"the-document")])
                    self.assertIs(calls[0][2], options)
                    self.assertEqual(evidence, {"checked-by": name})

            # A pin that belongs to another cloud is refused before the
            # document is looked at, with or without this cloud's own pin.
            for other_pin, flag in flag_of.items():
                if other_pin == own_pin[kind]:
                    continue
                for label, pins in {
                    "alone": {other_pin: "pinned-value"},
                    "beside its own pin": {other_pin: "pinned-value", own_pin[kind]: "pinned-value"},
                }.items():
                    with self.subTest(kind=kind, pin_of_another_cloud=other_pin, given=label, waivers=sorted(given)):
                        calls, evidence, refusal, _options = run(kind, given, **pins)
                        self.assertIsInstance(refusal, SystemExit)
                        self.assertEqual(lines_printed[-1], "")
                        self.assertIn(
                            f"[FAIL] {flag} was supplied, but this attestation came from {cloud_of[kind]}.",
                            str(refusal),
                        )
                        self.assertIn(f"Use {flag_of[own_pin[kind]]} for {cloud_of[kind]}.", str(refusal))
                        self.assertEqual(calls, [])
                        self.assertIsNone(evidence)

        for kind in (
            "",
            "gcp",
            "aws",
            "azure",
            "GCP-CS-JWT",
            "gcp-cs-jwt ",
            "gcp-cs-jwtx",
            "aws-nitro-cosex",
            "azure-maa-jwtx",
            " gcp-cs-jwt",
            "xgcp-cs-jwt",
            "Gcp-Cs-Jwt",
            "\tgcp-cs-jwt\n",
            "AWS-NITRO-COSE",
            "Aws-Nitro-Cose",
            "aws-nitro-cose ",
            " aws-nitro-cose",
            "\taws-nitro-cose\n",
            "xaws-nitro-cose",
            "aws-nitro-cos",
            "AZURE-MAA-JWT",
            "Azure-Maa-Jwt",
            "azure-maa-jwt ",
            " azure-maa-jwt",
            "\tazure-maa-jwt\n",
            "xazure-maa-jwt",
            "azure-maa-jw",
            None,
        ):
            for given in sets_of_waivers:
                with self.subTest("a kind no verifier is written for", kind=kind, waivers=sorted(given)):
                    calls, evidence, refusal, _options = run(kind, given)
                    self.assertIsInstance(refusal, VERIFIER.ReceiptVerificationError)
                    self.assertIn("unsupported attestation kind", str(refusal))
                    self.assertEqual(calls, [])
                    self.assertIsNone(evidence)

    def test_gcp_receipt_refuses_a_pin_that_belongs_to_another_cloud(self) -> None:
        document = jwt_for_payload(self.gcp_receipt_payload())
        stream_receipt, stream, _att = self.stream_fixture("sse-data-v1", attestation=document)
        for embedded in (False, True):
            for option, flag, other in (
                ("expected_pcr0", "--expected-pcr0", "AWS"),
                ("expected_hostdata", "--expected-hostdata", "MAA"),
            ):
                with self.subTest(option, embedded=embedded):
                    if embedded:
                        args = self.args(
                            stream_receipt, request_body=b"request", response_stream=stream, allow_unbound=False
                        )
                    else:
                        _receipt, args = self.compact_body_fixture(attestation=document)
                        args.allow_unbound = False
                    code, output = self.verify(args)
                    self.assertEqual(code, 0, output)
                    setattr(args, option, "ab" * 32)
                    code, output = self.verify(args)
                    self.assertEqual(code, 1, output)
                    self.assertIn(f"[FAIL] {flag} was supplied, but this attestation came from GCP.", output)
                    self.assertNotIn("GCP image_digest matches", output)
                    self.assertNotIn("Receipt verification PASSED", output)
                    # The refusal whole: its later lines are set in under the mark.
                    self.assertEqual(
                        output.splitlines()[-5:],
                        [
                            f"[FAIL] {flag} was supplied, but this attestation came from GCP.",
                            f"    {flag} pins the {other} workload measurement and means nothing here; "
                            "ignoring it would",
                            "    report a pinned verification that never happened. Use --expect-digest for GCP.",
                            "",
                            "Receipt verification FAILED.",
                        ],
                    )

    def test_gcp_image_pin_messages_show_a_prefix_of_the_digest_and_the_pins_in_order(self) -> None:
        digest = "sha256:" + "0123456789abcdef" * 4
        payload = {**self.gcp_receipt_payload(), "image_digest": digest}
        code, output = self.run_gcp_receipt(payload, expect_digest=digest)
        self.assertEqual(code, 0, output)
        self.assertIn(
            "[PASS] GCP image_digest matches --expect-digest (sha256:0123456789abcdef0...)",
            output.splitlines(),
        )

        code, output = self.run_gcp_receipt(payload, expect_digest="sha256:bbb, sha256:aaa ,sha256:ccc")
        self.assertEqual(code, 1, output)
        self.assertIn(
            f"[FAIL] image_digest mismatch: attestation={digest!r}, "
            "expected one of ['sha256:aaa', 'sha256:bbb', 'sha256:ccc']",
            output.splitlines(),
        )

    def test_receipt_checks_the_request_and_response_bodies_it_is_given(self) -> None:
        _receipt, args = self.compact_body_fixture()
        code, output = self.verify(args)
        self.assertEqual(code, 0, output)
        self.assertIn("[PASS] req.hash matches exact body bytes", output.splitlines())
        self.assertIn("[PASS] resp.hash matches exact body bytes", output.splitlines())

        for label, option, body, message in (
            ("another request", "request_body", b"another request", "req.hash does not match the exact bytes"),
            ("an empty request", "request_body", b"", "req.hash does not match the exact bytes"),
            ("the response where the request goes", "request_body", b"response", "req.hash does not match"),
            ("another response", "response_body", b"another response", "resp.hash does not match the exact bytes"),
            ("an empty response", "response_body", b"", "resp.hash does not match the exact bytes"),
            ("the request where the response goes", "response_body", b"request", "resp.hash does not match"),
        ):
            for allow_unbound in (True, False):
                with self.subTest(label, allow_unbound=allow_unbound):
                    _receipt, args = self.compact_body_fixture()
                    args.allow_unbound = allow_unbound
                    setattr(args, option, self.write(f"{option}.other", body))
                    code, output = self.verify(args)
                    self.assertEqual(code, 1, output)
                    self.assertIn(f"[FAIL] {message}", output)
                    self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
                    self.assertNotIn("Receipt verification PASSED", output)

    def test_binding_refusal_names_exactly_what_is_missing(self) -> None:
        receipt, stream, _att = self.stream_fixture("sse-data-v1")
        hint = " (pass --allow-unbound for signature-only inspection)"
        cases = {
            "nothing given": ({}, "--request-body and --response-body/--response-stream"),
            "only the request": ({"request_body": b"request"}, "--response-body/--response-stream"),
            "only a response body": ({"response_body": b"response"}, "--request-body"),
            "only a response stream": ({"response_stream": stream}, "--request-body"),
        }
        for label, (given, missing) in cases.items():
            with self.subTest(label):
                code, output = self.verify(self.args(receipt, allow_unbound=False, **given))
                self.assertEqual(code, 1, output)
                self.assertIn(f"[FAIL] binding check failed: missing {missing}{hint}", output.splitlines())
                self.assertNotIn("Receipt verification PASSED", output)

        with self.subTest("the request and a response stream"):
            code, output = self.verify(
                self.args(receipt, request_body=b"request", response_stream=stream, allow_unbound=False)
            )
            self.assertEqual(code, 0, output)
        with self.subTest("the request and a response body"):
            _compact, args = self.compact_body_fixture()
            args.allow_unbound = False
            code, output = self.verify(args)
            self.assertEqual(code, 0, output)

    def test_the_receipt_issuer_must_equal_the_expected_one(self) -> None:
        # Both are brought to scheme://host[:port] and compared for equality.
        # Another origin is refused whether it sorts before or after the
        # receipt's. One that differs from it only by a character outside
        # printable ASCII is not compared with it (the end of this test).
        receipt, stream, _att = self.stream_fixture("sse-data-v1")
        own = "https://api.test.invalid"
        for same in (own, own.upper(), own + ":443", own + "/", "api.test.invalid"):
            with self.subTest("the same origin", expected=same):
                code, output = self.verify(self.args(receipt, response_stream=stream, expected_issuer=same))
                self.assertEqual(code, 0, output)
                self.assertIn("[PASS] iss matches --expected-issuer", output.splitlines())
        others = {
            "an origin that sorts before": "https://aaa.test.invalid",
            "an origin that sorts after": "https://zzz.test.invalid",
            "only its beginning": "https://api.test",
            "its beginning, one letter short": own[:-1],
            "it and more": own + ".example",
            "it with a letter added": own + "x",
            "another port": own + ":8443",
        }
        for label, other in others.items():
            canonical = VERIFIER._canonical_https_origin(other, "control")
            self.assertNotEqual(canonical, own, label)
            with self.subTest("--expected-issuer is", other=label):
                code, output = self.verify(self.args(receipt, response_stream=stream, expected_issuer=other))
                self.assertEqual(code, 1, output)
                self.assertIn(
                    f"[FAIL] iss check failed: receipt issuer {own!r} does not equal --expected-issuer {canonical!r}",
                    output.splitlines(),
                )
                self.assertNotIn("Receipt verification PASSED", output)
            with self.subTest("the receipt's iss is", other=label):

                def claim_origin(claims: dict, origin: str = other) -> None:
                    claims["iss"] = origin

                other_receipt, other_stream, _att = self.stream_fixture("sse-data-v1", claims_update=claim_origin)
                code, output = self.verify(self.args(other_receipt, response_stream=other_stream))
                self.assertEqual(code, 1, output)
                self.assertIn(
                    f"[FAIL] iss check failed: receipt issuer {canonical!r} does not equal --expected-issuer {own!r}",
                    output.splitlines(),
                )
                self.assertNotIn("Receipt verification PASSED", output)
        # An origin that differs from the receipt's only by a character
        # outside printable ASCII is not compared with it: each side is
        # refused for the character, under its own name.
        not_ascii = "origin holds a character that is not printable ASCII"
        not_origins = {
            "a space after it": own + " ",
            "a no-break space after it": own + chr(0xA0),
            "a space inside it": "https://api.test .invalid",
            # A long s is not an s, and is never lowercased or case-folded
            # into one: it is not ASCII.
            "a long s in place of an s": "https://api.te" + chr(0x17F) + "t.invalid",
        }
        for label, other in not_origins.items():
            with self.subTest("--expected-issuer is", other=label):
                code, output = self.verify(self.args(receipt, response_stream=stream, expected_issuer=other))
                self.assertEqual(code, 1, output)
                self.assertIn(f"[FAIL] --expected-issuer check failed: {not_ascii}", output.splitlines())
                self.assertNotIn("Receipt verification PASSED", output)
            with self.subTest("the receipt's iss is", other=label):

                def claim_other(claims: dict, origin: str = other) -> None:
                    claims["iss"] = origin

                other_receipt, other_stream, _att = self.stream_fixture("sse-data-v1", claims_update=claim_other)
                code, output = self.verify(self.args(other_receipt, response_stream=other_stream))
                self.assertEqual(code, 1, output)
                self.assertIn(f"[FAIL] iss check failed: {not_ascii}", output.splitlines())
                self.assertNotIn("Receipt verification PASSED", output)

    def test_issuer_refusals_say_which_origin_was_wrong(self) -> None:
        receipt, stream, _att = self.stream_fixture("sse-data-v1")
        shapes = (
            ("not https", "http://api.test.invalid", "origin must use https"),
            ("with a path", "https://api.test.invalid/v1", "origin must be scheme://host[:port] only"),
            ("empty", "", "empty origin"),
        )
        for label, origin, problem in shapes:
            with self.subTest("--expected-issuer", origin=label):
                code, output = self.verify(self.args(receipt, response_stream=stream, expected_issuer=origin))
                self.assertEqual(code, 1, output)
                self.assertIn(f"[FAIL] --expected-issuer check failed: {problem}", output.splitlines())

            with self.subTest("the receipt's iss", origin=label):

                def claim_origin(claims: dict, origin: str = origin) -> None:
                    claims["iss"] = origin

                other_receipt, other_stream, _att = self.stream_fixture("sse-data-v1", claims_update=claim_origin)
                code, output = self.verify(self.args(other_receipt, response_stream=other_stream))
                self.assertEqual(code, 1, output)
                self.assertIn(f"[FAIL] iss check failed: {problem}", output.splitlines())

        # A receipt whose issuer only resembles the expected origin is
        # refused by name, and so is an expected origin written that way:
        # a tab or a line break anywhere, a control character or a space in
        # front, a letter that lowercases into ASCII.
        kelvin = chr(0x212A)
        not_ascii = "origin holds a character that is not printable ASCII"
        resembling = {
            "a line break in the host": ("https://api.test.invalid", "https://api.test." + chr(10) + "invalid"),
            "a tab in the scheme": ("https://api.test.invalid", "ht" + chr(9) + "tps://api.test.invalid"),
            "a carriage return at the end": ("https://api.test.invalid", "https://api.test.invalid" + chr(13)),
            "a line break at the end": ("https://api.test.invalid", "https://api.test.invalid" + chr(10)),
            "a space in front": ("https://api.test.invalid", " https://api.test.invalid"),
            "a NUL in front": ("https://api.test.invalid", chr(0) + "https://api.test.invalid"),
            "the Kelvin sign for k": ("https://kelvin.test.invalid", "https://" + kelvin + "elvin.test.invalid"),
        }
        for label, (origin, written) in resembling.items():

            def claim_plain(claims: dict, origin: str = origin) -> None:
                claims["iss"] = origin

            def claim_written(claims: dict, written: str = written) -> None:
                claims["iss"] = written

            with self.subTest("both origins plain", label=label):
                plain_receipt, plain_stream, _att = self.stream_fixture("sse-data-v1", claims_update=claim_plain)
                code, output = self.verify(
                    self.args(plain_receipt, response_stream=plain_stream, expected_issuer=origin)
                )
                self.assertEqual(code, 0, output)
            with self.subTest("the receipt's iss", label=label):
                other_receipt, other_stream, _att = self.stream_fixture("sse-data-v1", claims_update=claim_written)
                code, output = self.verify(
                    self.args(other_receipt, response_stream=other_stream, expected_issuer=origin)
                )
                self.assertEqual(code, 1, output)
                self.assertIn(f"[FAIL] iss check failed: {not_ascii}", output.splitlines())
                self.assertEqual(output.count("[FAIL]"), 1, output)
                self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
            with self.subTest("--expected-issuer", label=label):
                code, output = self.verify(
                    self.args(plain_receipt, response_stream=plain_stream, expected_issuer=written)
                )
                self.assertEqual(code, 1, output)
                self.assertIn(f"[FAIL] --expected-issuer check failed: {not_ascii}", output.splitlines())
                self.assertEqual(output.count("[FAIL]"), 1, output)
                self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
            with self.subTest("both written that way", label=label):
                code, output = self.verify(
                    self.args(other_receipt, response_stream=other_stream, expected_issuer=written)
                )
                self.assertEqual(code, 1, output)
                self.assertIn(f"[FAIL] --expected-issuer check failed: {not_ascii}", output.splitlines())

        with self.subTest("the receipt has no iss"):

            def drop_issuer(claims: dict) -> None:
                del claims["iss"]

            other_receipt, other_stream, _att = self.stream_fixture("sse-data-v1", claims_update=drop_issuer)
            code, output = self.verify(self.args(other_receipt, response_stream=other_stream))
            self.assertEqual(code, 1, output)
            self.assertIn("[FAIL] iss check failed: empty origin", output.splitlines())

    def test_a_refusal_is_printed_once_with_the_fail_mark(self) -> None:
        from unittest import mock

        def refuse_with(message: str):
            def check(_blob: bytes) -> None:
                sys.exit(message)

            return check

        _receipt, args = self.compact_body_fixture()
        for message, line in (
            ("[FAIL] marked-in-test", "[FAIL] marked-in-test"),
            ("unmarked-in-test", "[FAIL] unmarked-in-test"),
        ):
            with self.subTest(message):
                with mock.patch.object(VERIFIER, "verify_gcp_jwt_signature", refuse_with(message)):
                    code, output = self.verify(args)
                self.assertEqual(code, 1, output)
                self.assertIn(line, output.splitlines())
                self.assertNotIn("[FAIL] [FAIL]", output)
                self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

    # ---- added after review round five ------------------------------------

    def test_gcp_signature_is_checked_over_the_bytes_received(self) -> None:
        # The signature covers the token's first two parts as they arrived.
        # A token signed over a header or claims written with spaces, or in
        # another key order, verifies as it stands. The same token with a
        # part written out again after signing does not, though it decodes
        # to the same header and the same claims.
        issuer = self.local_issuer()
        payload = self.gcp_receipt_payload()
        header = {"alg": "RS256", "kid": "key-in-test", "typ": "JWT"}
        spaced_header = json.dumps(header, indent=2).encode("ascii")
        reordered_header = self.compact_json(dict(reversed(list(header.items()))))
        spaced_claims = json.dumps(payload, indent=1).encode("ascii")
        for rewritten, original in (
            (spaced_header, header),
            (reordered_header, header),
            (spaced_claims, payload),
        ):
            self.assertEqual(json.loads(rewritten), original)
        self.assertNotEqual(spaced_header, self.compact_json(header))
        self.assertNotEqual(reordered_header, self.compact_json(header))
        self.assertNotEqual(spaced_claims, self.compact_json(payload))
        # A header whose base64 form can also be written with "=" at its end.
        padded_header = next(
            candidate
            for candidate in (
                self.compact_json({**header, "pad": "x" * count}) for count in range(4)
            )
            if len(self.b64url(candidate)) % 4
        )
        padding = "=" * (-len(self.b64url(padded_header)) % 4)

        good = issuer.parts(payload)
        with_spaced_header = issuer.parts(payload, header=spaced_header)
        with_spaced_claims = issuer.parts(payload, claims=spaced_claims)
        with_padded_header = issuer.parts(payload, header=padded_header)
        signed_as_written = {
            "the compact form": good,
            "a header written with spaces": with_spaced_header,
            "a header in another key order": issuer.parts(payload, header=reordered_header),
            "claims written with spaces": with_spaced_claims,
            "header and claims written with spaces": issuer.parts(
                payload, header=spaced_header, claims=spaced_claims
            ),
            "a header whose base64 could take padding": with_padded_header,
        }
        written_again_after_signing = {
            "the header, with spaces": [self.b64url(spaced_header), good[1], good[2]],
            "the header, in another key order": [self.b64url(reordered_header), good[1], good[2]],
            "the claims, with spaces": [good[0], self.b64url(spaced_claims), good[2]],
            "a spaced header, made compact": [good[0], *with_spaced_header[1:]],
            "spaced claims, made compact": [with_spaced_claims[0], good[1], with_spaced_claims[2]],
            "the header, with base64 padding": [with_padded_header[0] + padding, *with_padded_header[1:]],
        }
        for embedded in (False, True):
            for label, token_parts in signed_as_written.items():
                with self.subTest(label, embedded=embedded):
                    code, output = issuer.run(token_parts, embedded=embedded)
                    self.assertEqual(code, 0, output)
                    self.assertIn("GCP JWT signature validates against issuer JWKS", output)
            for label, token_parts in written_again_after_signing.items():
                with self.subTest(label, embedded=embedded):
                    code, output = issuer.run(token_parts, embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertNotIn("signature validates", output)
                    self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

    def test_a_keys_numbers_are_read_most_significant_byte_first(self) -> None:
        # A key set gives a key's modulus and exponent as bytes, the most
        # significant first. The usual exponent, 65537, is bytes 01 00 01 and
        # reads the same from either end, so the key here has the exponent
        # 65539, bytes 01 00 03, and signs a token that must verify.
        import math

        from cryptography.hazmat.primitives.asymmetric import rsa

        exponent = 65539
        self.assertEqual(exponent.to_bytes(3, "big"), bytes([1, 0, 3]))
        self.assertNotEqual(int.from_bytes(bytes([1, 0, 3]), "little"), exponent)
        for _attempt in range(8):
            issuer = self.local_issuer()
            base = issuer.key.private_numbers()
            if math.gcd(exponent, (base.p - 1) * (base.q - 1)) == 1:
                break
        else:
            self.fail("no key in 8 tries whose primes allow the exponent 65539")
        modulus = base.p * base.q
        private_exponent = pow(exponent, -1, (base.p - 1) * (base.q - 1))
        signer = rsa.RSAPrivateNumbers(
            p=base.p,
            q=base.q,
            d=private_exponent,
            dmp1=private_exponent % (base.p - 1),
            dmq1=private_exponent % (base.q - 1),
            iqmp=pow(base.q, -1, base.p),
            public_numbers=rsa.RSAPublicNumbers(e=exponent, n=modulus),
        ).private_key()
        self.assertEqual(issuer.uint(exponent), "AQAD")
        entry = issuer.key_entry(kid="odd-exponent", e="AQAD")
        self.assertEqual(entry["n"], issuer.uint(modulus))
        read = VERIFIER.rsa_key_from_jwk(entry).public_numbers()
        self.assertEqual((read.e, read.n), (exponent, modulus))
        self.assertNotEqual(int.from_bytes(modulus.to_bytes(256, "big"), "little"), modulus)

        token = issuer.parts(self.gcp_receipt_payload(), signer=signer, kid="odd-exponent")
        for embedded in (False, True):
            with self.subTest("signed under the exponent 65539", embedded=embedded):
                code, output = issuer.run(token, key_set={"keys": [entry]}, embedded=embedded)
                self.assertEqual(code, 0, output)
                self.assertIn(
                    "[ok] GCP JWT signature validates against issuer JWKS kid=odd-exponent...",
                    output.splitlines(),
                )
            # The exponent the entry gives is the one used: the same token is
            # refused under the same modulus with the usual exponent.
            with self.subTest("the same token under the exponent 65537", embedded=embedded):
                usual = issuer.key_entry(kid="odd-exponent")
                self.assertEqual(usual["e"], "AQAB")
                code, output = issuer.run(token, key_set={"keys": [usual]}, embedded=embedded)
                self.assertEqual(code, 1, output)
                self.assertNotIn("signature validates", output)
                self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

    def test_gcp_signature_names_its_algorithm_and_its_key_exactly(self) -> None:
        # Every token here is properly signed by a key the issuer publishes.
        # Only the name of the algorithm, or of the key, is a near match.
        from cryptography.hazmat.primitives.asymmetric import rsa

        issuer = self.local_issuer()
        entry = issuer.key_entry
        payload = self.gcp_receipt_payload()
        good = issuer.parts(payload)

        def refused(label: str, token_parts: list[str], line: str, key_set: dict | None = None) -> None:
            for embedded in (False, True):
                with self.subTest(label, embedded=embedded):
                    code, output = issuer.run(token_parts, key_set=key_set, embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertIn(line, output.splitlines())
                    self.assertNotIn("signature validates", output)
                    self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

        for alg in (
            "rs256", "Rs256", "rS256", "RS256 ", " RS256", "RS256\n", "\tRS256", "RS-256", "RS2560",
            "S256", "RS25", "RS384", "RS512", "PS256", "ES256", "HS256", "none", "None", "",
        ):  # fmt: skip
            refused(
                f"algorithm {alg!r}",
                issuer.parts(payload, alg=alg),
                f"[FAIL] unsupported GCP JWT alg: {alg!r}",
            )
        for label, alg in {"null": None, "a number": 256, "true": True, "a list": ["RS256"]}.items():
            refused(
                f"algorithm is {label}",
                issuer.parts(payload, header=self.compact_json({"alg": alg, "kid": "key-in-test"})),
                f"[FAIL] unsupported GCP JWT alg: {alg!r}",
            )
        refused(
            "no algorithm",
            issuer.parts(payload, header=self.compact_json({"kid": "key-in-test", "typ": "JWT"})),
            "[FAIL] unsupported GCP JWT alg: None",
        )

        near_matches = (
            "KEY-IN-TEST", "Key-In-Test", "key-in-tesT", " key-in-test", "key-in-test ",
            "key-in-test\n", "\tkey-in-test", "key-in", "in-test", "y-in-t", "k", "t",
            "key-in-testx", "xkey-in-test", "key-in-test\x00", "key_in_test", "key-in-test-",
        )  # fmt: skip
        for kid in near_matches:
            refused(
                f"the token names {kid!r}, the issuer publishes the exact id",
                issuer.parts(payload, kid=kid),
                f"[FAIL] GCP JWT kid not found in issuer JWKS: {kid!r}",
            )
            refused(
                f"the issuer publishes {kid!r}, the token names the exact id",
                good,
                "[FAIL] GCP JWT kid not found in issuer JWKS: 'key-in-test'",
                key_set={"keys": [entry(kid=kid)]},
            )

        # The key is found wherever it stands in the key set, among any
        # number of other keys. The others hold another key's numbers, so
        # using one of them in its place would fail the signature.
        another = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        numbers = another.public_key().public_numbers()

        def other_entry(name: str) -> dict:
            return entry(kid=name, n=issuer.uint(numbers.n), e=issuer.uint(numbers.e))

        for length in (2, 3, 7, 11, 12, 101, 1_001):
            others = [other_entry(f"other-key-{number}") for number in range(length)]
            with self.subTest("a key set without the key", length=length):
                code, output = issuer.run(good, key_set={"keys": others})
                self.assertEqual(code, 1, output)
                self.assertIn(
                    "[FAIL] GCP JWT kid not found in issuer JWKS: 'key-in-test'", output.splitlines()
                )
            wanted = {0, 1, 2, 5, 6, 9, 10, 11, 99, 100, 999, 1_000}
            wanted |= {length // 2, length - 2, length - 1}
            for index in sorted(index for index in wanted if 0 <= index < length):
                keys = list(others)
                keys[index] = entry()
                with self.subTest("the key among others", length=length, index=index):
                    code, output = issuer.run(good, key_set={"keys": keys})
                    self.assertEqual(code, 0, output)
                    self.assertIn("GCP JWT signature validates against issuer JWKS", output)

        # Two entries under one id: the first is the one used.
        same_id_other_key = other_entry("key-in-test")
        code, output = issuer.run(good, key_set={"keys": [entry(), same_id_other_key]})
        self.assertEqual(code, 0, output)
        code, output = issuer.run(good, key_set={"keys": [same_id_other_key, entry()]})
        self.assertEqual(code, 1, output)
        self.assertNotIn("signature validates", output)
        # Nor is an entry passed over for what else it says about itself. A
        # first entry marked for another use, another algorithm or other
        # operations is still the first entry under the id: the token is
        # refused by the signature check on that entry's numbers, though the
        # entry after it is the key that signed the token.
        for label, marks in {
            "marked for encryption": {"use": "enc"},
            "marked for another algorithm": {"alg": "RS384"},
            "marked for other operations": {"key_ops": ["encrypt"]},
            "marked in all three ways": {"use": "enc", "alg": "RS384", "key_ops": ["encrypt"]},
            "marked as Google marks its keys": {"use": "sig", "alg": "RS256"},
        }.items():
            marked_other = {**same_id_other_key, **marks}
            for embedded in (False, True):
                with self.subTest("two entries under one id, the first another key", marked=label, embedded=embedded):
                    code, output = issuer.run(good, key_set={"keys": [marked_other, entry()]}, embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertNotIn("signature validates", output)
                    self.assertEqual(
                        [line.rstrip() for line in output.splitlines()[-3:]],
                        ["[FAIL] receipt verification error:", "", "Receipt verification FAILED."],
                    )
        # The marks Google's own key set carries on each key change nothing
        # about the key that is used.
        for embedded in (False, True):
            with self.subTest("the key marked as Google marks its keys", embedded=embedded):
                code, output = issuer.run(
                    good, key_set={"keys": [entry(use="sig", alg="RS256")]}, embedded=embedded
                )
                self.assertEqual(code, 0, output)
                self.assertIn("GCP JWT signature validates against issuer JWKS", output)
        # Nor does anything go on to the second entry when the first cannot
        # be used at all. The token is refused for what the first entry is,
        # though the entry after it is the very key that signed the token.
        by_name = "[FAIL] JWT signing key has no modulus and exponent as text"
        usable = entry()
        unusable = {
            "a key of another kind": (
                {"kty": "EC", "kid": "key-in-test", "crv": "P-256", "x": "AA", "y": "AA"},
                "[FAIL] unsupported GCP JWT key type: 'EC'",
            ),
            "a key of no kind": ({"kid": "key-in-test"}, "[FAIL] unsupported GCP JWT key type: None"),
            "a kind written in small letters": (entry(kty="rsa"), "[FAIL] unsupported GCP JWT key type: 'rsa'"),
            "an RSA key without its numbers": ({"kty": "RSA", "kid": "key-in-test"}, by_name),
            "an RSA key without its modulus": (
                {name: value for name, value in usable.items() if name != "n"}, by_name,
            ),
            "an RSA key without its exponent": (
                {name: value for name, value in usable.items() if name != "e"}, by_name,
            ),
            "an RSA key with a number for its modulus": (entry(n=7), by_name),
            "an RSA key with a list for its exponent": (entry(e=[usable["e"]]), by_name),
        }
        for label, (first, line) in unusable.items():
            refused(
                f"two entries under one id, the first is {label}", good, line, key_set={"keys": [first, usable]}
            )
            for embedded in (False, True):
                with self.subTest("the usable entry first", then=label, embedded=embedded):
                    code, output = issuer.run(good, key_set={"keys": [usable, first]}, embedded=embedded)
                    self.assertEqual(code, 0, output)
        # A first entry whose modulus is text, but no modulus of the key
        # that signed: whatever refuses it, nothing goes on to the second.
        for label, modulus in {
            "one character": "A",
            "no base64url at all": "!!!!",
            "another key's": issuer.uint(numbers.n),
        }.items():
            for embedded in (False, True):
                with self.subTest("two entries under one id, the first has for its modulus", modulus=label, embedded=embedded):
                    code, output = issuer.run(good, key_set={"keys": [entry(n=modulus), usable]}, embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertNotIn("signature validates", output)
                    self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
        # The order inside the check, when more than one thing is wrong: a
        # key id the issuer does not publish is reported first, then a third
        # part that is not the signature's one spelling, and only then is
        # the entry read as a key.
        padded = [good[0], good[1], good[2] + "="]
        respelled = [good[0], good[1], good[2][:-1]]
        no_rsa_key = {"keys": [{"kty": "EC", "kid": "key-in-test"}]}
        refused(
            "an unpublished key id and a padded third part",
            padded,
            "[FAIL] GCP JWT kid not found in issuer JWKS: 'key-in-test'",
            key_set={"keys": [entry(kid="another-key")]},
        )
        refused(
            "a padded third part and an entry that is no RSA key",
            padded,
            "[FAIL] GCP JWT signature part is not unpadded base64url",
            key_set=no_rsa_key,
        )
        refused(
            "a third part one character short and an entry that is no RSA key",
            respelled,
            "[FAIL] GCP JWT signature part is not canonical unpadded base64url",
            key_set=no_rsa_key,
        )
        refused(
            "the signature as it is and an entry that is no RSA key",
            good,
            "[FAIL] unsupported GCP JWT key type: 'EC'",
            key_set=no_rsa_key,
        )
        # A key id that is only whitespace is a key id like any other: it is
        # looked up as it is written, and found when the issuer publishes it.
        backslash = chr(92)
        for kid, shown in {" ": " ", "  ": "  ", chr(9): backslash + "t", chr(0xA0): backslash + "xa0"}.items():
            token = issuer.parts(payload, kid=kid)
            refused(
                f"a key id of whitespace {kid!a} that the issuer does not publish",
                token,
                f"[FAIL] GCP JWT kid not found in issuer JWKS: {kid!r}",
            )
            for embedded in (False, True):
                with self.subTest("a key id of whitespace that the issuer publishes", kid=ascii(kid), embedded=embedded):
                    code, output = issuer.run(token, key_set={"keys": [entry(kid=kid)]}, embedded=embedded)
                    self.assertEqual(code, 0, output)
                    self.assertIn(
                        f"[ok] GCP JWT signature validates against issuer JWKS kid={shown}...", output.splitlines()
                    )
        # Signed by the other key under its own published id: accepted, so
        # the entries above really do hold a working key.
        code, output = issuer.run(
            issuer.parts(payload, signer=another, kid="other-key-0"),
            key_set={"keys": [entry(), other_entry("other-key-0")]},
        )
        self.assertEqual(code, 0, output)

    def test_a_verdict_is_printed_on_a_stream_that_cannot_encode_what_it_quotes(self) -> None:
        # A refusal quotes text from the receipt or its document. Whatever
        # that text holds and whatever the output stream can encode, the
        # verdict is printed and the result is returned: no encoding error
        # gets out of receipt verification.
        from unittest import mock

        issuer = self.local_issuer()
        payload = self.gcp_receipt_payload()

        class AsciiOnly(io.StringIO):
            # A stream that takes ASCII and cannot be told to do otherwise.
            def write(self, text: str) -> int:
                text.encode("ascii")
                return super().write(text)

        def strict(encoding: str) -> io.TextIOWrapper:
            return io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors="strict")

        # The streams above do refuse the text used below.
        with self.assertRaises(UnicodeEncodeError):
            print("clé", file=AsciiOnly())
        for stream, sample in ((strict("ascii"), "clé"), (strict("utf-8"), "\ud800")):
            with self.assertRaises(UnicodeEncodeError):
                print(sample, file=stream)
                stream.flush()

        def refuse_with(error: BaseException):
            def check(_blob: bytes) -> None:
                raise error

            return check

        def refusing_to_be_reconfigured(error: type[Exception]) -> type:
            class Refusing(AsciiOnly):
                # A stream that has a way to be reconfigured and refuses, as
                # a closed or a detached one does.
                def reconfigure(self, **_options: object) -> None:
                    raise error("cannot be reconfigured in test")

            return Refusing

        for error in (OSError, ValueError):
            with self.assertRaises(error):
                refusing_to_be_reconfigured(error)().reconfigure(errors="backslashreplace")

        streams = {
            "ASCII whose reconfiguring fails with OSError": (
                refusing_to_be_reconfigured(OSError), "café", "caf\\xe9",
            ),
            "ASCII whose reconfiguring fails with ValueError": (
                refusing_to_be_reconfigured(ValueError), "café", "caf\\xe9",
            ),
            "ASCII that cannot be reconfigured": (AsciiOnly, "café", "caf\\xe9"),
            "strict ASCII": (lambda: strict("ascii"), "café", "caf\\xe9"),
            "strict UTF-8": (lambda: strict("utf-8"), "half \ud800 pair", "half \\ud800 pair"),
        }
        for stream_name, (make_stream, quoted, shown) in streams.items():
            refusals = {
                "the tool's own refusal": (
                    VERIFIER.ReceiptVerificationError(f"refused-in-test {quoted}"),
                    f"[FAIL] refused-in-test {shown}",
                ),
                "an exit with a marked message": (
                    SystemExit(f"[FAIL] exit-in-test {quoted}"),
                    f"[FAIL] exit-in-test {shown}",
                ),
                "an exit with an unmarked message": (
                    SystemExit(f"exit-in-test {quoted}"),
                    f"[FAIL] exit-in-test {shown}",
                ),
                "an error nobody expected": (
                    RuntimeError(f"error-in-test {quoted}"),
                    f"[FAIL] receipt verification error: error-in-test {shown}",
                ),
            }
            for label, (error, line) in refusals.items():
                with self.subTest(label, stream=stream_name):
                    _receipt, args = self.compact_body_fixture()
                    with mock.patch.object(VERIFIER, "verify_gcp_jwt_signature", refuse_with(error)):
                        code, output = self.verify(args, make_stream())
                    self.assertEqual(code, 1, output)
                    self.assertIn(line, output.splitlines())
                    self.assertEqual(output.count("[FAIL]"), 1, output)
                    self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

            # The key id of a token is quoted in a refusal of the real check.
            with self.subTest("a key id the issuer does not publish", stream=stream_name):
                code, output = issuer.run(issuer.parts(payload, kid=quoted), stdout=make_stream())
                self.assertEqual(code, 1, output)
                self.assertIn(
                    f"[FAIL] GCP JWT kid not found in issuer JWKS: '{shown}'", output.splitlines()
                )
                self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

            # A line that reports a check passed is printed the same way.
            with self.subTest("a passing line", stream=stream_name):
                output_stream = make_stream()
                with contextlib.redirect_stdout(output_stream):
                    VERIFIER._receipt_tolerant_stdout()
                    VERIFIER._receipt_pass(f"passed-in-test {quoted}")
                if isinstance(output_stream, io.TextIOWrapper):
                    output_stream.flush()
                    printed = output_stream.buffer.getvalue().decode(output_stream.encoding)
                else:
                    printed = output_stream.getvalue()
                self.assertEqual(printed, f"[PASS] passed-in-test {shown}\n")

        # A good receipt whose key id the stream cannot encode passes on
        # every one of these streams, also on one that cannot be told to
        # escape: the passing line of the signature check shows the key id
        # in ASCII, with an escape for any other character, whatever the
        # stream could have taken.
        accented = "clé-in-test"
        keys = {"keys": [issuer.key_entry(kid=accented)]}
        every_stream = {name: make_stream for name, (make_stream, _quoted, _shown) in streams.items()}
        every_stream["one that takes every character"] = io.StringIO
        self.assertEqual(len(every_stream), 6)
        for stream_name, make_stream in every_stream.items():
            for embedded in (False, True):
                with self.subTest("a good receipt", stream=stream_name, embedded=embedded):
                    code, output = issuer.run(
                        issuer.parts(payload, kid=accented),
                        key_set=keys,
                        embedded=embedded,
                        stdout=make_stream(),
                    )
                    self.assertEqual(code, 0, output)
                    self.assertIn(
                        "[ok] GCP JWT signature validates against issuer JWKS kid=cl\\xe9-in-test...",
                        output.splitlines(),
                    )
                    self.assertEqual(output.splitlines()[-1], "Receipt verification PASSED.")

    def test_a_refusal_of_any_kind_is_reported_once_and_ends_the_report(self) -> None:
        from unittest import mock

        def refuse_with(error: BaseException):
            def check(_blob: bytes) -> None:
                raise error

            return check

        cases = {
            "the tool's own refusal": (
                VERIFIER.ReceiptVerificationError("refused-in-test"),
                "[FAIL] refused-in-test",
            ),
            "the tool's own refusal, already marked": (
                VERIFIER.ReceiptVerificationError("[FAIL] marked-refusal-in-test"),
                "[FAIL] marked-refusal-in-test",
            ),
            "an exit with a number": (SystemExit(3), "[FAIL] 3"),
            "an exit with nothing": (SystemExit(), "[FAIL] "),
            "an error nobody expected": (
                RuntimeError("error-in-test"),
                "[FAIL] receipt verification error: error-in-test",
            ),
            "an error whose message is marked": (
                ValueError("[FAIL] marked-error-in-test"),
                "[FAIL] receipt verification error: [FAIL] marked-error-in-test",
            ),
            "a missing key": (KeyError("claim-in-test"), "[FAIL] receipt verification error: 'claim-in-test'"),
        }
        for label, (error, line) in cases.items():
            for embedded in (False, True):
                with self.subTest(label, embedded=embedded):
                    if embedded:
                        receipt, stream, _att = self.stream_fixture("sse-data-v1")
                        args = self.args(receipt, request_body=b"request", response_stream=stream)
                    else:
                        _receipt, args = self.compact_body_fixture()
                    with mock.patch.object(VERIFIER, "verify_gcp_jwt_signature", refuse_with(error)):
                        code, output = self.verify(args)
                    self.assertEqual(code, 1, output)
                    lines = output.splitlines()
                    self.assertEqual(lines[-3:], [line, "", "Receipt verification FAILED."])
                    self.assertEqual(sum(1 for text in lines if text.startswith("[FAIL]")), 1, output)
                    self.assertNotIn("PASSED", output)

    def test_a_receipt_whose_issuer_is_not_a_string_is_refused_by_name(self) -> None:
        for label, value in {
            "null": None,
            "a number": 7,
            "true": True,
            "a list": ["https://api.test.invalid"],
            "an object": {"origin": "https://api.test.invalid"},
        }.items():
            for expected in ("https://api.test.invalid", "https://none", "https://7", "none"):
                with self.subTest(label, expected=expected):
                    claims = self.base_claims()
                    claims["iss"] = value
                    _receipt, args = self.compact_body_fixture(claims=claims)
                    args.expected_issuer = expected
                    code, output = self.verify(args)
                    self.assertEqual(code, 1, output)
                    self.assertIn(
                        "[FAIL] iss check failed: receipt issuer is not a string", output.splitlines()
                    )
                    self.assertNotIn("iss matches", output)

    def lines_of_every_other_mode(self, blob_path: str) -> list[list[str]]:
        # Command lines that hold no option of --verify-receipt: nothing at
        # all, a document in a file, every other option of the tool by
        # itself, and the lines that ask for a confidential or trusted host.
        receipt_options = {
            "--verify-receipt", "--request-body", "--response-body", "--response-stream", "--expected-nonce",
            "--expected-issuer", "--allow-unbound", "--allow-unpinned-image", "--max-age-seconds", "--attestation",
        }
        other_options = {
            "--api-host", "--port", "--connect-ip", "--samples", "--expected-pcr0", "--expected-hostdata",
            "--expected-maa-issuer", "--expect-digest", "--device-blob-sha", "--allow-debug",
            "--no-require-exporter-binding", "--attested-cert-only", "--binding-stress", "--binding-stress-hosts",
            "--binding-stress-concurrency", "--binding-stress-rounds",
        }
        host_options = {"--require-confidential-host", "--require-privacy-host"}
        lines: list[list[str]] = [[], [blob_path]]
        named: set[str] = set()
        for action in VERIFIER.build_parser()._actions:
            named.update(action.option_strings)
            if not action.option_strings or action.option_strings[0] not in other_options:
                continue
            flag = action.option_strings[0]
            if action.nargs == 0:
                lines.append([flag])
            elif action.type is int:
                lines.append([flag, "2"])
            else:
                lines.append([flag, "x"])
        # Every option the tool has is in one of the three groups: a new one
        # has to be put in a group here before this passes again.
        self.assertEqual(named - {"-h", "--help"}, receipt_options | other_options | host_options)
        self.assertEqual(len(lines), 2 + len(other_options))
        confidential = sorted(VERIFIER.CONFIDENTIAL_API_HOSTS - VERIFIER.TRUSTED_API_HOSTS)[0]
        trusted = sorted(VERIFIER.TRUSTED_API_HOSTS)[0]
        lines += [
            ["--require-confidential-host", confidential, "--no-require-exporter-binding"],
            ["--require-privacy-host", confidential, "--no-require-exporter-binding"],
            [
                "--require-confidential-host", trusted, "--api-host", trusted,
                "--no-require-exporter-binding", "--expect-digest", "sha256:x",
            ],
        ]
        return lines

    def test_each_receipt_only_option_is_refused_outside_receipt_mode(self) -> None:
        # Each option that belongs to --verify-receipt, given without it, is
        # an error before anything is read, fetched or verified: whatever its
        # value, and whichever other mode the rest of the line asks for.
        from unittest import mock

        def reached(*_args, **_kwargs):
            raise AssertionError("main() went past the receipt-only option check")

        some_file = self.write("some-file.bin", b"x")
        blob_path = self.write("blob.bin", b"not-a-receipt")
        options = {
            "--request-body": (some_file, ""),
            "--response-body": (some_file, ""),
            "--response-stream": (some_file, ""),
            "--attestation": (some_file, ""),
            "--expected-nonce": ("nonce-in-test", ""),
            "--expected-issuer": ("https://api.test.invalid", ""),
            "--max-age-seconds": ("60", "0"),
        }
        rest_of_line = self.lines_of_every_other_mode(blob_path)
        # Each of those lines goes past the check when no receipt option is
        # on it, so a line that stops at the check stops because of the
        # option, in whichever mode the rest of the line asks for.
        for rest in rest_of_line:
            with self.subTest("no receipt option", rest=rest):
                with (
                    mock.patch.object(sys, "argv", ["verify-attestation.py", *rest]),
                    mock.patch.object(VERIFIER, "read_blob", reached),
                    mock.patch.object(VERIFIER, "binding_stress", reached),
                    mock.patch.object(VERIFIER, "fetch_live_cert_der", reached),
                    mock.patch.object(VERIFIER, "fetch_attestation_same_tls_socket", reached),
                    mock.patch.object(VERIFIER, "verify_receipt", reached),
                    self.assertRaises(AssertionError),
                ):
                    VERIFIER.main()
        for option, values in options.items():
            for value in values:
                for rest in rest_of_line:
                    for argv in (
                        ["verify-attestation.py", option, value, *rest],
                        ["verify-attestation.py", *rest, option, value],
                    ):
                        with self.subTest(argv=argv[1:]):
                            with (
                                mock.patch.object(sys, "argv", argv),
                                mock.patch.object(VERIFIER, "read_blob", reached),
                                mock.patch.object(VERIFIER, "binding_stress", reached),
                                mock.patch.object(VERIFIER, "fetch_live_cert_der", reached),
                                mock.patch.object(VERIFIER, "fetch_attestation_same_tls_socket", reached),
                                mock.patch.object(VERIFIER, "verify_receipt", reached),
                                self.assertRaises(SystemExit) as raised,
                            ):
                                VERIFIER.main()
                            self.assertEqual(
                                str(raised.exception),
                                "[FAIL] receipt verification options require --verify-receipt RECEIPT_FILE",
                            )

    def test_receipt_mode_reports_an_option_of_another_mode_itself(self) -> None:
        # With --verify-receipt on the line, an option that belongs to
        # another mode is a refused receipt, reported like any other: the
        # reason, then the verdict, and the value 1. Nothing is verified.
        from unittest import mock

        def reached(*_args, **_kwargs):
            raise AssertionError("main() went past the receipt mode option check")

        receipt_path = self.write("receipt.jws", b"not-a-receipt")
        blob_path = self.write("blob.bin", b"not-an-attestation")
        blob = "[FAIL] positional attestation blob and --verify-receipt are mutually exclusive"
        stress = "[FAIL] --binding-stress and --verify-receipt are mutually exclusive"
        host_mode = "[FAIL] --require-confidential-host and --verify-receipt are mutually exclusive"
        cases: dict[str, tuple[list[str], str]] = {
            "a positional document": ([blob_path], blob),
            "a positional document and the stress test": ([blob_path, "--binding-stress"], blob),
            "the stress test": (["--binding-stress"], stress),
            "the stress test with its options": (
                ["--binding-stress", "--connect-ip", "192.0.2.1", "--binding-stress-rounds", "1"],
                stress,
            ),
            "the stress test and a host to require": (
                ["--binding-stress", "--require-confidential-host", sorted(VERIFIER.CONFIDENTIAL_API_HOSTS)[0]],
                stress,
            ),
        }
        hosts = sorted(VERIFIER.CONFIDENTIAL_API_HOSTS | VERIFIER.TRUSTED_API_HOSTS)
        self.assertGreaterEqual(len(hosts), 2)
        self.assertTrue(VERIFIER.TRUSTED_API_HOSTS)
        for host in hosts:
            for option in ("--require-confidential-host", "--require-privacy-host"):
                cases[f"{option} {host}"] = ([option, host], host_mode)
                cases[f"{option} {host} in its own mode"] = (
                    [option, host, "--no-require-exporter-binding", "--api-host", host],
                    host_mode,
                )
                cases[f"{option} {host} with a pin"] = (
                    [option, host, "--api-host", host, "--expect-digest", "sha256:x"],
                    host_mode,
                )
        for label, (extra, line) in cases.items():
            for receipt_option in (["--verify-receipt", receipt_path], ["--verify-receipt", ""]):
                for argv in (
                    ["verify-attestation.py", *receipt_option, *extra],
                    ["verify-attestation.py", *extra, *receipt_option],
                ):
                    with self.subTest(label, argv=argv[1:]):
                        out = io.StringIO()
                        with (
                            mock.patch.object(sys, "argv", argv),
                            mock.patch.object(VERIFIER, "read_blob", reached),
                            mock.patch.object(VERIFIER, "binding_stress", reached),
                            mock.patch.object(VERIFIER, "fetch_live_cert_der", reached),
                            mock.patch.object(VERIFIER, "fetch_attestation_same_tls_socket", reached),
                            mock.patch.object(VERIFIER, "verify_receipt", reached),
                            contextlib.redirect_stdout(out),
                            contextlib.redirect_stderr(out),
                        ):
                            code = VERIFIER.main()
                        self.assertEqual(code, 1, out.getvalue())
                        self.assertEqual(
                            out.getvalue().splitlines(), [line, "", "Receipt verification FAILED."]
                        )

        # A receipt path that is an empty string is still receipt mode.
        seen: list = []

        def fake_verify_receipt(args):
            seen.append(args.verify_receipt)
            return 7

        with (
            mock.patch.object(sys, "argv", ["verify-attestation.py", "--verify-receipt", ""]),
            mock.patch.object(VERIFIER, "verify_receipt", fake_verify_receipt),
            mock.patch.object(VERIFIER, "read_blob", reached),
            mock.patch.object(VERIFIER, "binding_stress", reached),
            mock.patch.object(VERIFIER, "fetch_live_cert_der", reached),
            mock.patch.object(VERIFIER, "fetch_attestation_same_tls_socket", reached),
        ):
            self.assertEqual(VERIFIER.main(), 7)
        self.assertEqual(seen, [""])

    def test_gcp_checks_read_long_lists_and_many_claims_to_the_end(self) -> None:
        # No real token is this long (Google's holds at most six nonces). The
        # lengths sit either side of ten, a hundred and a thousand, so that
        # reading only part of a list would show whichever part is left out.
        hex_c = self.commitment().hex()
        labelled = f"rkv1{hex_c}"
        device = "ab" * 32
        audience = GATEWAY_TOKEN_AUDIENCE
        base = self.gcp_receipt_payload()

        def places(length: int) -> list[int]:
            wanted = {0, 1, length // 2, length - 2, length - 1}
            if length <= 2_000:
                wanted |= {2, 9, 10, 11, 99, 100, 101, 999, 1_000, 1_001, length - 3}
            return sorted(index for index in wanted if 0 <= index < length)

        self.assertEqual(places(11), [0, 1, 2, 5, 8, 9, 10])
        self.assertEqual(places(10_000), [0, 1, 5_000, 9_998, 9_999])

        for length in (11, 12, 13, 17, 33, 100, 101, 257, 1_000, 1_001, 2_000, 10_000):
            fillers = [f"{number:064x}" for number in range(1, length + 1)]
            with self.subTest("no labelled entry", length=length):
                code, output = self.run_gcp_receipt({**base, "eat_nonce": fillers})
                self.assertEqual(code, 1, output)
                self.assertIn("labelled", output)
            for index in places(length):
                where = {"length": length, "index": index}
                nonces = list(fillers)
                nonces[index] = labelled
                with self.subTest("the labelled entry", **where):
                    code, output = self.run_gcp_receipt({**base, "eat_nonce": nonces})
                    self.assertEqual(code, 0, output)
                nonces[index] = hex_c
                with self.subTest("the plain hex in its place", **where):
                    code, output = self.run_gcp_receipt({**base, "eat_nonce": nonces})
                    self.assertEqual(code, 1, output)
                    self.assertIn("labelled", output)
                # The device hash, asked for with --device-blob-sha.
                nonces = [*fillers, labelled]
                with self.subTest("no device hash", **where):
                    code, output = self.run_gcp_receipt({**base, "eat_nonce": nonces}, device_blob_sha=device)
                    self.assertEqual(code, 1, output)
                    self.assertIn("[FAIL] device-blob hash is not bound in GCP attestation", output.splitlines())
                nonces[index] = device
                with self.subTest("the device hash", **where):
                    code, output = self.run_gcp_receipt({**base, "eat_nonce": nonces}, device_blob_sha=device)
                    self.assertEqual(code, 0, output)
                # The audience among others.
                audiences = [f"https://other-{number}.example" for number in range(length)]
                with self.subTest("no gateway audience", **where):
                    code, output = self.run_gcp_receipt({**base, "aud": audiences})
                    self.assertEqual(code, 1, output)
                    self.assertIn("GCP audience mismatch", output)
                audiences[index] = audience
                with self.subTest("the gateway audience", **where):
                    code, output = self.run_gcp_receipt({**base, "aud": audiences})
                    self.assertEqual(code, 0, output)

        # Debug status is looked for through the whole token: after any
        # number of other claims, and in any object of a long list.
        quiet = dict(base)
        del quiet["dbgstat"]
        for length in (11, 12, 101, 1_001, 2_000):
            others = [(f"claim-{number}", number) for number in range(length)]
            objects: list[object] = [{"other": number} for number in range(length)]
            with self.subTest("no debug claim among many", length=length):
                code, output = self.run_gcp_receipt({**quiet, **dict(others), "extra": objects})
                self.assertEqual(code, 0, output)
                self.assertIn("[ok] GCP dbgstat claim absent", output.splitlines())
            for index in places(length):
                where = {"length": length, "index": index}
                claims = list(others)
                claims[index] = ("dbgstat", "enabled")
                holders = list(objects)
                holders[index] = {"dbgstat": "enabled"}
                quiet_holders: list[object] = [{"dbgstat": "disabled-since-boot"} for _ in range(length)]
                quiet_holders[index] = {"dbgstat": "enabled"}
                for label, payload in {
                    "among many claims": {**quiet, **dict(claims)},
                    "before the token's own claims": {**dict(claims), **quiet},
                    "in one object of a long list": {**quiet, "extra": holders},
                    "among many that say disabled": {**base, "extra": quiet_holders},
                    # One object of many claims, itself an entry of a list.
                    "in a long object inside a list": {**quiet, "extra": [dict(claims)]},
                    "in a long object inside lists and objects": {
                        **quiet,
                        "extra": [{"more": [[dict(claims)]]}],
                    },
                }.items():
                    with self.subTest(f"debug enabled {label}", **where):
                        code, output = self.run_gcp_receipt(payload)
                        self.assertEqual(code, 1, output)
                        self.assertIn("[FAIL] Confidential Space debug status is enabled", output)
                        code, output = self.run_gcp_receipt(payload, allow_debug=True)
                        self.assertEqual(code, 0, output)

    def test_whitespace_of_any_kind_is_whitespace(self) -> None:
        # Where the tool ignores surrounding whitespace it ignores every
        # kind, and a value that is only whitespace is empty.
        base = self.gcp_receipt_payload()
        kinds = (" ", "\t", "\n", "\r", "\v", "\f", "\r\n", "\u00a0", "\u2003", " \t\r\n\v\f")
        for space in kinds:
            with self.subTest("an image digest that is only whitespace", space=space):
                for opt_out in (False, True):
                    code, output = self.run_gcp_receipt(
                        {**base, "image_digest": space},
                        expect_digest=None if opt_out else "sha256:receipt-test",
                        allow_unpinned_image=opt_out,
                    )
                    self.assertEqual(code, 1, output)
                    self.assertNotIn("Receipt verification PASSED", output)
                    self.assertIn(
                        "no usable image_digest claim" if opt_out else "image_digest mismatch", output
                    )
            for status in ("enabled", "TRUE", "1", "debug", "enable"):
                for padded in (space + status, status + space, space + status + space):
                    with self.subTest("debug status inside whitespace", status=padded):
                        code, output = self.run_gcp_receipt({**base, "dbgstat": padded})
                        self.assertEqual(code, 1, output)
                        self.assertIn("[FAIL] Confidential Space debug status is enabled", output)
            with self.subTest("a device hash option inside whitespace", space=space):
                code, output = self.run_gcp_receipt(base, device_blob_sha=space + "AB" * 32 + space)
                self.assertEqual(code, 0, output)
            # The token's own values are never trimmed.
            with self.subTest("an image digest inside whitespace", space=space):
                code, output = self.run_gcp_receipt({**base, "image_digest": space + "sha256:receipt-test"})
                self.assertEqual(code, 1, output)
                self.assertIn("image_digest mismatch", output)
                code, output = self.run_gcp_receipt({**base, "image_digest": "sha256:receipt-test" + space})
                self.assertEqual(code, 1, output)
                self.assertIn("image_digest mismatch", output)

    # ---- added after review round six -------------------------------------

    # Text a receipt or its document could carry in the hope of writing
    # lines of its own into the report: marks, verdicts, and the characters
    # other than "\n" that a terminal or a line splitter takes as a line end.
    HOSTILE_TEXT = (
        "quoted-in-test\n[FAIL] injected\n[PASS] injected\nReceipt verification PASSED."
        "\rReceipt verification PASSED.\u2028[FAIL] injected\x1b[2K\n\nReceipt verification PASSED."
    )
    # The same text as a message of the report shows it, after its first line.
    HOSTILE_TEXT_SHOWN = [
        "  [FAIL] injected",
        "  [PASS] injected",
        "  Receipt verification PASSED.\\rReceipt verification PASSED.\\u2028[FAIL] injected\\x1b[2K",
        "  ",
        "  Receipt verification PASSED.",
    ]

    def assert_only_the_tool_wrote_marks_and_verdict(self, output: str, *, passed: bool = False) -> None:
        # The report is whole lines, and nothing but "\n" ends a line in it.
        self.assertTrue(output.endswith("\n"), output)
        lines = output[:-1].split("\n")
        self.assertEqual(output.splitlines(), lines, output)
        verdict = "Receipt verification PASSED." if passed else "Receipt verification FAILED."
        self.assertEqual(lines[-1], verdict, output)
        self.assertEqual([line for line in lines if line.startswith("Receipt verification")], [verdict], output)
        self.assertEqual(sum(line.startswith("[FAIL]") for line in lines), 0 if passed else 1, output)
        for line in lines:
            self.assertFalse(line.startswith(("[FAIL] injected", "[PASS] injected")), output)

    def test_each_receipt_only_switch_is_refused_outside_receipt_mode(self) -> None:
        # The two switches that belong to --verify-receipt, given without it,
        # are refused as its options that take a value are: before anything
        # is read, fetched or verified, whatever else is on the line.
        from unittest import mock

        def reached(*_args, **_kwargs):
            raise AssertionError("main() went past the receipt-only option check")

        def run_main(argv: list[str]) -> None:
            with (
                mock.patch.object(sys, "argv", ["verify-attestation.py", *argv]),
                mock.patch.object(VERIFIER, "read_blob", reached),
                mock.patch.object(VERIFIER, "binding_stress", reached),
                mock.patch.object(VERIFIER, "fetch_live_cert_der", reached),
                mock.patch.object(VERIFIER, "fetch_attestation_same_tls_socket", reached),
                mock.patch.object(VERIFIER, "verify_receipt", reached),
            ):
                VERIFIER.main()

        blob_path = self.write("blob.bin", b"not-a-receipt")
        rest_of_line = self.lines_of_every_other_mode(blob_path)
        # The lines below do go past the check when no receipt option is on
        # them, so a line that stops at the check stops because of the option.
        for rest in rest_of_line:
            with self.subTest("no receipt option", rest=rest):
                with self.assertRaises(AssertionError):
                    run_main(rest)
        switches = (
            ["--allow-unbound"],
            ["--allow-unpinned-image"],
            ["--allow-unbound", "--allow-unpinned-image"],
        )
        for switch in switches:
            for rest in rest_of_line:
                for argv in ([*switch, *rest], [*rest, *switch]):
                    with self.subTest(argv=argv):
                        with self.assertRaises(SystemExit) as raised:
                            run_main(argv)
                        self.assertEqual(
                            str(raised.exception),
                            "[FAIL] receipt verification options require --verify-receipt RECEIPT_FILE",
                        )

    def test_receipt_mode_refuses_an_empty_positional_document_too(self) -> None:
        # A positional document that is an empty string is still a
        # positional document beside --verify-receipt.
        from unittest import mock

        def reached(*_args, **_kwargs):
            raise AssertionError("main() went past the receipt mode option check")

        receipt_path = self.write("receipt.jws", b"not-a-receipt")
        for argv in (
            ["--verify-receipt", receipt_path, ""],
            ["", "--verify-receipt", receipt_path],
            ["--verify-receipt", "", ""],
        ):
            with self.subTest(argv=argv):
                out = io.StringIO()
                with (
                    mock.patch.object(sys, "argv", ["verify-attestation.py", *argv]),
                    mock.patch.object(VERIFIER, "read_blob", reached),
                    mock.patch.object(VERIFIER, "binding_stress", reached),
                    mock.patch.object(VERIFIER, "fetch_live_cert_der", reached),
                    mock.patch.object(VERIFIER, "fetch_attestation_same_tls_socket", reached),
                    mock.patch.object(VERIFIER, "verify_receipt", reached),
                    contextlib.redirect_stdout(out),
                    contextlib.redirect_stderr(out),
                ):
                    code = VERIFIER.main()
                self.assertEqual(code, 1, out.getvalue())
                self.assertEqual(
                    out.getvalue().splitlines(),
                    [
                        "[FAIL] positional attestation blob and --verify-receipt are mutually exclusive",
                        "",
                        "Receipt verification FAILED.",
                    ],
                )

    def test_a_printed_message_keeps_what_it_quotes_inside_itself(self) -> None:
        # Each line after the first is indented by two spaces, and each
        # character that does not print is shown as an escape. What prints
        # is left exactly as it is.
        shown = VERIFIER._receipt_shown
        cases = {
            "": "",
            "one line": "one line",
            "two\nlines": "two\n  lines",
            "a\n\nb": "a\n  \n  b",
            "ends with a line end\n": "ends with a line end\n  ",
            "\nstarts with one": "\n  starts with one",
            "already\n  indented": "already\n    indented",
            "[FAIL] a\n[FAIL] b\n[PASS] c\nReceipt verification PASSED.": (
                "[FAIL] a\n  [FAIL] b\n  [PASS] c\n  Receipt verification PASSED."
            ),
            "carriage\rreturn": "carriage\\rreturn",
            "both\r\nends": "both\\r\n  ends",
            "a\ttab": "a\\ttab",
            "an\x1b[2Kescape": "an\\x1b[2Kescape",
            "a\x00null": "a\\x00null",
            "vertical\x0btab": "vertical\\x0btab",
            "form\x0cfeed": "form\\x0cfeed",
            "file\x1cseparator": "file\\x1cseparator",
            "group\x1dseparator": "group\\x1dseparator",
            "record\x1eseparator": "record\\x1eseparator",
            "a\x7fdelete": "a\\x7fdelete",
            "next\x85line": "next\\x85line",
            "line\u2028separator": "line\\u2028separator",
            "paragraph\u2029separator": "paragraph\\u2029separator",
            "no-break\u00a0space": "no-break\\xa0space",
            "right-to-left\u202eoverride": "right-to-left\\u202eoverride",
            "zero-width\u200bspace": "zero-width\\u200bspace",
            "byte-order\ufeffmark": "byte-order\\ufeffmark",
            "half a \ud800 pair": "half a \\ud800 pair",
            "a tag \U000e0001 character": "a tag \\U000e0001 character",
            self.HOSTILE_TEXT: "\n".join(["quoted-in-test", *self.HOSTILE_TEXT_SHOWN]),
            # What prints is not touched: letters of any script, a plain
            # space, quotes, and a backslash that is already there.
            "accents é ü, 漢字, \U0001f600, and a space": (
                "accents é ü, 漢字, \U0001f600, and a space"
            ),
            "a backslash \\n is two characters": "a backslash \\n is two characters",
            "quotes ' and \"": "quotes ' and \"",
        }
        for text, expected in cases.items():
            with self.subTest(text=text):
                self.assertEqual(shown(text), expected)
                # Only "\n" ends a line in what is shown, and no line after
                # the first starts at the margin.
                pieces = expected.splitlines(keepends=True)
                self.assertTrue(all(piece.endswith("\n") for piece in pieces[:-1]), pieces)
                self.assertTrue(all(line.startswith("  ") for line in expected.split("\n")[1:]))

    def test_quoted_text_adds_no_mark_and_no_verdict_line_to_a_report(self) -> None:
        from unittest import mock

        hostile = self.HOSTILE_TEXT

        def refuse_with(error: BaseException):
            def check(_blob: bytes) -> None:
                raise error

            return check

        # A refusal of each kind whose message carries the text as it came.
        refusals = {
            "an exit with a marked message": (
                SystemExit(f"[FAIL] exit-in-test {hostile}"),
                "[FAIL] exit-in-test quoted-in-test",
            ),
            "an exit with an unmarked message": (
                SystemExit(f"exit-in-test {hostile}"),
                "[FAIL] exit-in-test quoted-in-test",
            ),
            "the tool's own refusal": (
                VERIFIER.ReceiptVerificationError(f"refused-in-test {hostile}"),
                "[FAIL] refused-in-test quoted-in-test",
            ),
            "an error nobody expected": (
                RuntimeError(f"error-in-test {hostile}"),
                "[FAIL] receipt verification error: error-in-test quoted-in-test",
            ),
        }
        stream_receipt, stream, _att = self.stream_fixture("sse-data-v1")
        for label, (error, first_line) in refusals.items():
            for embedded in (False, True):
                with self.subTest(label, embedded=embedded):
                    if embedded:
                        args = self.args(stream_receipt, response_stream=stream)
                    else:
                        _receipt, args = self.compact_body_fixture()
                    with mock.patch.object(VERIFIER, "verify_gcp_jwt_signature", refuse_with(error)):
                        code, output = self.verify(args)
                    self.assertEqual(code, 1, output)
                    expected = [first_line, *self.HOSTILE_TEXT_SHOWN, "", "Receipt verification FAILED."]
                    self.assertEqual(output.splitlines()[-len(expected):], expected)
                    self.assert_only_the_tool_wrote_marks_and_verdict(output)

        # A line that reports a check passed is shown the same way.
        with self.subTest("a passing line"):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                VERIFIER._receipt_pass(f"passed-in-test {hostile}")
            self.assertEqual(
                out.getvalue(),
                "\n".join(["[PASS] passed-in-test quoted-in-test", *self.HOSTILE_TEXT_SHOWN]) + "\n",
            )

    def azure_document_run(
        self,
        document: bytes,
        *,
        embedded: bool,
        key_set: dict | None = None,
        stdout=None,
        expected_hostdata: str | None = "c3" * 32,
        **overrides: object,
    ) -> tuple[int, str]:
        # A receipt whose key document is an Azure token, checked with one
        # trusted issuer named. No key set is fetched: either the test gives
        # one, or reaching for one fails the test.
        from unittest import mock

        if embedded:
            receipt = self.sign_receipt(
                self.base_claims(),
                flattened=True,
                attestation=document,
                header_updates={"att_kind": "azure-maa-jwt"},
            )
            args = self.args(receipt)
        else:
            _receipt, args = self.compact_body_fixture(attestation=document)
        args.expect_digest = None
        args.expected_hostdata = expected_hostdata
        args.expected_maa_issuer = "https://trusted.attest.azure.net"
        for name, value in overrides.items():
            setattr(args, name, value)

        def fetch(_issuer: str) -> dict:
            if key_set is None:
                raise AssertionError("a key set was fetched for an issuer that is not trusted")
            return key_set

        with mock.patch.object(VERIFIER, "fetch_maa_jwks", fetch):
            return self.verify(args, stdout)

    def test_an_azure_document_cannot_write_report_lines_through_its_issuer_or_key_id(self) -> None:
        # The Azure checks quote the token's issuer and key id as they came.
        # Whatever those hold, the report has one [FAIL] line and one verdict.
        hostile = self.HOSTILE_TEXT
        issuer = self.local_issuer()
        another = self.local_issuer()

        # 1. An issuer under the Azure attestation domain that is not the
        #    trusted one. It is refused before any key is fetched.
        untrusted = "https://untrusted.attest.azure.net/" + hostile
        self.assertTrue(VERIFIER.is_maa_issuer(untrusted))
        document = jwt_for_payload({"iss": untrusted})
        for embedded in (False, True):
            with self.subTest("the issuer", embedded=embedded):
                code, output = self.azure_document_run(document, embedded=embedded)
                self.assertEqual(code, 1, output)
                lines = output.splitlines()
                start = lines.index("[FAIL] MAA issuer is not a trusted attestation instance:")
                self.assertEqual(
                    lines[start + 1 : start + 2 + len(self.HOSTILE_TEXT_SHOWN)],
                    [
                        "    token issuer:    https://untrusted.attest.azure.net/quoted-in-test",
                        *self.HOSTILE_TEXT_SHOWN,
                    ],
                )
                self.assert_only_the_tool_wrote_marks_and_verdict(output)

        # 2. A trusted issuer, and a key id the issuer does not publish, or
        #    publishes for another key.
        trusted = {"iss": "https://trusted.attest.azure.net"}
        document = ".".join(issuer.parts(trusted, kid=hostile)).encode("ascii")
        key_sets = {
            "a key id the issuer does not publish": (
                {"keys": []},
                "[FAIL] MAA JWT kid not found in issuer JWKS: quoted-in-test",
            ),
            "a key id published for another key": (
                {"keys": [another.key_entry(kid=hostile)]},
                "[FAIL] MAA JWT signature does not validate against issuer JWKS kid=quoted-in-test",
            ),
        }
        for label, (key_set, first_line) in key_sets.items():
            for embedded in (False, True):
                with self.subTest(label, embedded=embedded):
                    code, output = self.azure_document_run(document, embedded=embedded, key_set=key_set)
                    self.assertEqual(code, 1, output)
                    lines = output.splitlines()
                    start = lines.index(first_line)
                    self.assertEqual(lines[start + 1 : start + 3], self.HOSTILE_TEXT_SHOWN[:2])
                    self.assert_only_the_tool_wrote_marks_and_verdict(output)

    def test_a_gcp_document_cannot_write_report_lines_through_what_it_names(self) -> None:
        # The GCP checks quote a token's values in quotation marks, on one
        # line. This holds each of them to the same report shape.
        hostile = self.HOSTILE_TEXT
        issuer = self.local_issuer()
        good = self.gcp_receipt_payload()
        signed = {
            "the audience": issuer.parts({**good, "aud": [hostile]}),
            "the audience as one string": issuer.parts({**good, "aud": hostile}),
            "the image digest": issuer.parts({**good, "image_digest": hostile}),
            "the key id": issuer.parts(good, kid=hostile),
            "the algorithm": issuer.parts(good, alg=hostile),
        }
        for label, token_parts in signed.items():
            for embedded in (False, True):
                with self.subTest(label, embedded=embedded):
                    code, output = issuer.run(token_parts, embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assert_only_the_tool_wrote_marks_and_verdict(output)
        # A debug status the tool does not know as "enabled" is not a
        # refusal (older behaviour), and its line quotes the value: the
        # report of that passing receipt keeps its shape too.
        for embedded in (False, True):
            with self.subTest("the debug status", embedded=embedded):
                code, output = issuer.run(issuer.parts({**good, "dbgstat": hostile}), embedded=embedded)
                self.assertEqual(code, 0, output)
                self.assertIn(f"[ok] GCP dbgstat not enabled ({[hostile]!r})", output.splitlines())
                self.assert_only_the_tool_wrote_marks_and_verdict(output, passed=True)
        # The image digest is quoted on two lines of a passing report: the
        # warning that no image is pinned, and the line that says the pin
        # matched (its first 24 characters). Neither lets it write a line.
        backslash = chr(92)
        # The warning quotes the digest the way repr() does: a letter outside
        # ASCII that can be printed is shown as it is, not as an escape.
        accented = "sha256:caf" + chr(0xE9)
        self.assertEqual(repr(accented), "'sha256:caf" + chr(0xE9) + "'")
        for digest in (hostile, accented):
            for embedded in (False, True):
                with self.subTest("the image digest, with no image pinned", digest=ascii(digest), embedded=embedded):
                    code, output = issuer.run(
                        issuer.parts({**good, "image_digest": digest}),
                        embedded=embedded,
                        expect_digest=None,
                        allow_unpinned_image=True,
                    )
                    self.assertEqual(code, 0, output)
                    self.assertIn(
                        "[warn] --allow-unpinned-image: skipping GCP image_digest pin "
                        f"(attestation image_digest={digest!r}; any Confidential Space workload "
                        "could have minted this document)",
                        output.splitlines(),
                    )
                    self.assert_only_the_tool_wrote_marks_and_verdict(output, passed=True)
        short_digest = "a" + chr(10) + "[PASS] injected" + chr(13) + chr(0x1B) + "[2K" + chr(0x2028) + "b"
        self.assertEqual(len(short_digest), 24)
        pinned = {
            hostile: ["[PASS] GCP image_digest matches --expect-digest (quoted-in-test", "  [FAIL] in...)"],
            short_digest: [
                "[PASS] GCP image_digest matches --expect-digest (a",
                "  [PASS] injected" + backslash + "r" + backslash + "x1b[2K" + backslash + "u2028b...)",
            ],
        }
        for digest, shown in pinned.items():
            for embedded in (False, True):
                with self.subTest("the image digest, pinned", digest=ascii(digest), embedded=embedded):
                    code, output = issuer.run(
                        issuer.parts({**good, "image_digest": digest}), embedded=embedded, expect_digest=digest
                    )
                    self.assertEqual(code, 0, output)
                    lines = output.splitlines()
                    self.assertIn(shown[0], lines)
                    at = lines.index(shown[0])
                    self.assertEqual(lines[at : at + len(shown)], shown)
                    self.assert_only_the_tool_wrote_marks_and_verdict(output, passed=True)
        # An issuer that is neither cloud's, in a document given as a file
        # (an embedded one is routed by the receipt, not by the token).
        with self.subTest("the issuer"):
            code, output = issuer.run(issuer.parts({**good, "iss": hostile}))
            self.assertEqual(code, 1, output)
            self.assert_only_the_tool_wrote_marks_and_verdict(output)

    def test_each_waiver_waives_only_what_it_names(self) -> None:
        # --allow-debug, --allow-unbound and --allow-unpinned-image each take
        # away one refusal and no other. With any set of them given, a
        # receipt with something wrong is refused unless every waiver that
        # names what is wrong is in the set; what no waiver names is refused
        # under all of them together.
        from itertools import combinations
        from unittest import mock

        good = self.gcp_receipt_payload()
        hex_c = self.commitment().hex()
        debug = {**good, "dbgstat": "enabled"}
        no_image = {name: value for name, value in good.items() if name != "image_digest"}
        waivers = ("allow_debug", "allow_unbound", "allow_unpinned_image")
        never = None

        def refusing_signature(_blob: bytes) -> None:
            sys.exit("[FAIL] GCP JWT kid not found in issuer JWKS: refused-in-test")

        # What is wrong with the receipt: the document's claims, whether the
        # request and response are given, the options changed, whether the
        # signature check accepts, and the waivers it takes to pass (never:
        # no set of waivers lets it pass).
        faults = {
            "nothing": (good, True, {}, True, set()),
            "the workload can be debugged": (debug, True, {}, True, {"allow_debug"}),
            "no image is pinned": (good, True, {"expect_digest": None}, True, {"allow_unpinned_image"}),
            "no request or response is given": (good, False, {}, True, {"allow_unbound"}),
            "debugging, and no image pinned": (
                debug, True, {"expect_digest": None}, True, {"allow_debug", "allow_unpinned_image"},
            ),
            "debugging, and nothing to bind to": (debug, False, {}, True, {"allow_debug", "allow_unbound"}),
            "no image pinned, and nothing to bind to": (
                good, False, {"expect_digest": None}, True, {"allow_unbound", "allow_unpinned_image"},
            ),
            "all three at once": (debug, False, {"expect_digest": None}, True, set(waivers)),
            "only the unlabelled commitment": (
                {**good, "eat_nonce": ["11" * 32, "ab" * 32, hex_c]}, True, {}, True, never,
            ),
            "no commitment at all": ({**good, "eat_nonce": ["11" * 32, "ab" * 32]}, True, {}, True, never),
            "the commitment of another key": (
                {**good, "eat_nonce": ["11" * 32, "ab" * 32, "cd" * 32, "rkv1" + "cd" * 32]}, True, {}, True, never,
            ),
            "another image than the pinned one": (good, True, {"expect_digest": "sha256:another"}, True, never),
            "a token that names no image": (no_image, True, {}, True, never),
            "a token that names no image, and no pin": (no_image, True, {"expect_digest": None}, True, never),
            "another audience": ({**good, "aud": ["another-audience"]}, True, {}, True, never),
            "a signature check that refuses": (good, True, {}, False, never),
            "another receipt issuer": (good, True, {"expected_issuer": "https://other.test.invalid"}, True, never),
            "another request than the one hashed": (good, True, {"request_body": b"another request"}, True, never),
            "another token issuer": ({**good, "iss": "https://issuer.test.invalid"}, True, {}, True, never),
            "a token with no issuer": (
                {name: value for name, value in good.items() if name != "iss"}, True, {}, True, never,
            ),
            "a pin with nothing in it": (good, True, {"expect_digest": ""}, True, never),
            "a pin of only commas and spaces": (good, True, {"expect_digest": " , ,"}, True, never),
            "a device hash the token does not hold": (good, True, {"device_blob_sha": "ef" * 32}, True, never),
            "a device hash, and debugging": (debug, True, {"device_blob_sha": "ef" * 32}, True, never),
            "a pin of another cloud": (good, True, {"expected_pcr0": "ab" * 48}, True, never),
            # Not a fault: a device hash the token does hold, in any letter case.
            "a device hash the token holds": (good, True, {"device_blob_sha": "AB" * 32}, True, set()),
            "a device hash the token holds, and debugging": (
                debug, True, {"device_blob_sha": " " + "ab" * 32 + "\n"}, True, {"allow_debug"},
            ),
        }
        sets_of_waivers = [
            set(chosen) for size in range(len(waivers) + 1) for chosen in combinations(waivers, size)
        ]
        self.assertEqual(len(sets_of_waivers), 8)
        for label, (payload, bodies, options, signature_accepts, needed) in faults.items():
            document = jwt_for_payload(payload)
            for embedded in (False, True):
                for given in sets_of_waivers:
                    with self.subTest(label, embedded=embedded, waivers=sorted(given)):
                        if embedded:
                            receipt, stream, _att = self.stream_fixture("sse-data-v1", attestation=document)
                            supplied = {"request_body": b"request", "response_stream": stream} if bodies else {}
                            args = self.args(receipt, allow_unbound=False, **supplied)
                        else:
                            _receipt, args = self.compact_body_fixture(attestation=document)
                            if not bodies:
                                args.request_body = None
                                args.response_body = None
                        for name, value in options.items():
                            if isinstance(value, bytes):
                                value = self.write(f"{name}.other", value) if bodies else None
                            setattr(args, name, value)
                        for waiver in waivers:
                            setattr(args, waiver, waiver in given)
                        check = (lambda _blob: None) if signature_accepts else refusing_signature
                        with mock.patch.object(VERIFIER, "verify_gcp_jwt_signature", check):
                            code, output = self.verify(args)
                        if needed is not never and needed <= given:
                            self.assertEqual(code, 0, output)
                            self.assertEqual(output.splitlines()[-1], "Receipt verification PASSED.")
                        else:
                            self.assertEqual(code, 1, output)
                            self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
                            self.assertNotIn("Receipt verification PASSED", output)

    def test_gcp_token_bytes_are_not_trimmed_before_they_are_split_or_checked(self) -> None:
        # Whitespace around a token is part of the bytes received: nothing
        # trims it before the parts are split, or before the signature is
        # checked over them.
        self.assertEqual(VERIFIER.jwt_segments(b" a.b.c\n"), [" a", "b", "c\n"])
        self.assertEqual(VERIFIER.jwt_segments(b"\ta. b .c "), ["\ta", " b ", "c "])
        issuer = self.local_issuer()
        good = issuer.parts(self.gcp_receipt_payload())
        header = {"alg": "RS256", "kid": "key-in-test", "typ": "JWT"}
        for embedded in (False, True):
            code, output = issuer.run(good, embedded=embedded)
            self.assertEqual(code, 0, output)
        for label, before in {
            "four spaces": "    ",
            "four line ends": "\n\n\n\n",
            "four tabs": "\t\t\t\t",
            "a line end, a carriage return and two spaces": "\n\r  ",
        }.items():
            token_parts = [before + good[0], good[1], good[2]]
            # The header still decodes: base64 passes over whitespace, and
            # four more characters leave its length decodable. So only the
            # signature check stands between this token and a pass.
            self.assertEqual(VERIFIER.parse_jwt_header(".".join(token_parts).encode("ascii")), header)
            with self.subTest(label, embedded=True):
                code, output = issuer.run(token_parts, embedded=True)
                self.assertEqual(code, 1, output)
                self.assertNotIn("signature validates", output)
                self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
            # Given as a file, it does not begin as a token does.
            with self.subTest(label, embedded=False):
                code, output = issuer.run(token_parts, embedded=False)
                self.assertEqual(code, 1, output)
                self.assertNotIn("signature validates", output)
                self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

    def test_gcp_token_parts_are_ascii_and_nothing_else(self) -> None:
        header = self.b64url(self.compact_json({"alg": "RS256", "kid": "key-in-test"}))
        claims = self.b64url(self.compact_json({"iss": "x"}))
        accent = "é".encode("utf-8")
        whole = f"{header}.{claims}.sig".encode("ascii")
        self.assertEqual(VERIFIER.parse_jwt_header(whole), {"alg": "RS256", "kid": "key-in-test"})
        self.assertEqual(VERIFIER.parse_jwt_payload(whole), {"iss": "x"})
        blobs = {
            "an accented letter in the signature": f"{header}.{claims}.".encode("ascii") + accent,
            "an accented letter after the header": header.encode("ascii") + accent + f".{claims}.sig".encode("ascii"),
            "an accented letter after the claims": f"{header}.{claims}".encode("ascii") + accent + b".sig",
            "a byte that is not UTF-8 either": f"{header}.{claims}.".encode("ascii") + b"\xff",
        }
        for label, blob in blobs.items():
            with self.subTest(label):
                with self.assertRaises(UnicodeDecodeError):
                    VERIFIER.jwt_segments(blob)
                for parse in (VERIFIER.parse_jwt_header, VERIFIER.parse_jwt_payload):
                    with self.assertRaises(SystemExit) as raised:
                        parse(blob)
                    self.assertIn("'ascii' codec can't decode", str(raised.exception))

    def test_gcp_key_set_entry_whose_key_id_is_not_a_string_is_never_the_key(self) -> None:
        # The token's key id is a string. An entry whose `kid` is a number,
        # true, null, a list, or missing is not that string, whatever its
        # text form would be.
        issuer = self.local_issuer()
        payload = self.gcp_receipt_payload()
        entry = issuer.key_entry
        without_kid = {name: value for name, value in entry().items() if name != "kid"}
        cases = {
            "the number 7": ("7", entry(kid=7)),
            "the number 7.5": ("7.5", entry(kid=7.5)),
            "true": ("True", entry(kid=True)),
            "true, as JSON writes it": ("true", entry(kid=True)),
            "null": ("None", entry(kid=None)),
            "null, as JSON writes it": ("null", entry(kid=None)),
            "no kid at all": ("None", without_kid),
            "a list holding the key id": ("key-in-test", entry(kid=["key-in-test"])),
            "a list, by its text form": ("['key-in-test']", entry(kid=["key-in-test"])),
            "an object, by its text form": ("{'kid': 'key-in-test'}", entry(kid={"kid": "key-in-test"})),
        }
        for label, (token_kid, published) in cases.items():
            for embedded in (False, True):
                with self.subTest(label, embedded=embedded):
                    code, output = issuer.run(
                        issuer.parts(payload, kid=token_kid), key_set={"keys": [published]}, embedded=embedded
                    )
                    self.assertEqual(code, 1, output)
                    self.assertIn(
                        f"[FAIL] GCP JWT kid not found in issuer JWKS: {token_kid!r}", output.splitlines()
                    )
                    self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
            # The same token passes once the entry's kid is that string.
            with self.subTest(label, control=True):
                code, output = issuer.run(
                    issuer.parts(payload, kid=token_kid), key_set={"keys": [entry(kid=token_kid)]}
                )
                self.assertEqual(code, 0, output)

    def test_an_empty_path_for_a_body_is_a_path_given_and_not_one_left_out(self) -> None:
        # --request-body "" names a file that cannot be read. It is not the
        # same as leaving the option out: the receipt is refused for the
        # unreadable file, with or without --allow-unbound.
        stream_receipt, stream, _att = self.stream_fixture("sse-data-v1")
        for allow_unbound in (True, False):
            for option in ("request_body", "response_body"):
                with self.subTest(option, allow_unbound=allow_unbound):
                    _receipt, args = self.compact_body_fixture()
                    args.allow_unbound = allow_unbound
                    setattr(args, option, "")
                    code, output = self.verify(args)
                    self.assertEqual(code, 1, output)
                    self.assertIn("[FAIL] cannot read '': ", output)
                    self.assertNotIn("binding check failed", output)
                    self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
            with self.subTest("response_stream", allow_unbound=allow_unbound):
                args = self.args(
                    stream_receipt, request_body=b"request", response_stream=stream, allow_unbound=allow_unbound
                )
                code, output = self.verify(args)
                self.assertEqual(code, 0, output)
                args.response_stream = ""
                code, output = self.verify(args)
                self.assertEqual(code, 1, output)
                self.assertIn("[FAIL] cannot read '': ", output)
                self.assertNotIn("binding check failed", output)
                self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
            # With only an empty path given and nothing else, it is still the
            # unreadable file that is reported.
            for option in ("request_body", "response_body", "response_stream"):
                with self.subTest("nothing else given", option=option, allow_unbound=allow_unbound):
                    args = self.args(stream_receipt, allow_unbound=allow_unbound)
                    setattr(args, option, "")
                    code, output = self.verify(args)
                    self.assertEqual(code, 1, output)
                    self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
                    if allow_unbound:
                        self.assertNotIn("binding check failed", output)

    def test_a_good_receipt_passes_on_a_stream_that_cannot_show_what_it_quotes(self) -> None:
        # A passing line and the warning of an unpinned image quote the
        # document's image digest. On a stream that cannot encode it, and
        # cannot be told to escape, the lines are escaped and the receipt
        # still passes.
        from itertools import combinations

        class AsciiOnly(io.StringIO):
            def write(self, text: str) -> int:
                text.encode("ascii")
                return super().write(text)

        class RefusingToBeReconfigured(AsciiOnly):
            def reconfigure(self, **_options: object) -> None:
                raise OSError("cannot be reconfigured in test")

        def strict(encoding: str) -> io.TextIOWrapper:
            return io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors="strict")

        with self.assertRaises(UnicodeEncodeError):
            print("café", file=AsciiOnly())
        payload = {**self.gcp_receipt_payload(), "image_digest": "sha256:café"}
        document = jwt_for_payload(payload)
        streams = {
            "ASCII that cannot be reconfigured": AsciiOnly,
            "ASCII whose reconfiguring fails": RefusingToBeReconfigured,
            "strict ASCII": lambda: strict("ascii"),
        }
        for stream_name, make_stream in streams.items():
            with self.subTest("a pinned image", stream=stream_name):
                _receipt, args = self.compact_body_fixture(attestation=document)
                args.expect_digest = "sha256:café"
                code, output = self.verify(args, make_stream())
                self.assertEqual(code, 0, output)
                self.assertIn(
                    "[PASS] GCP image_digest matches --expect-digest (sha256:caf\\xe9...)", output.splitlines()
                )
                self.assertEqual(output.splitlines()[-1], "Receipt verification PASSED.")
            with self.subTest("an unpinned image", stream=stream_name):
                _receipt, args = self.compact_body_fixture(attestation=document)
                args.expect_digest = None
                args.allow_unpinned_image = True
                code, output = self.verify(args, make_stream())
                self.assertEqual(code, 0, output)
                self.assertIn(
                    "[warn] --allow-unpinned-image: skipping GCP image_digest pin "
                    "(attestation image_digest='sha256:caf\\xe9'; any Confidential Space workload "
                    "could have minted this document)",
                    output.splitlines(),
                )
                self.assertEqual(output.splitlines()[-1], "Receipt verification PASSED.")

        # A stream that takes UTF-8 and nothing else is told to escape, for
        # the lines of the older checks too: a key id that holds half a
        # surrogate pair is shown as an escape, and the receipt passes.
        issuer = self.local_issuer()
        half = "key-\ud800-test"
        with self.assertRaises(UnicodeEncodeError):
            stream = strict("utf-8")
            print(half, file=stream)
            stream.flush()
        keys = {"keys": [issuer.key_entry(kid=half)]}
        good = self.gcp_receipt_payload()
        waivers = ("allow_debug", "allow_unbound", "allow_unpinned_image")
        sets_of_waivers = [
            set(chosen) for size in range(len(waivers) + 1) for chosen in combinations(waivers, size)
        ]
        self.assertEqual(len(sets_of_waivers), 8)
        for embedded in (False, True):
            for given in sets_of_waivers:
                with self.subTest(
                    "half a surrogate pair in the key id", embedded=embedded, waivers=sorted(given)
                ):
                    code, output = issuer.run(
                        issuer.parts(good, kid=half),
                        key_set=keys,
                        embedded=embedded,
                        stdout=strict("utf-8"),
                        **{waiver: waiver in given for waiver in waivers},
                    )
                    self.assertEqual(code, 0, output)
                    self.assertIn(
                        "[ok] GCP JWT signature validates against issuer JWKS kid=key-\\ud800-test...",
                        output.splitlines(),
                    )
                    self.assertEqual(output.splitlines()[-1], "Receipt verification PASSED.")

    def test_gcp_key_set_is_fetched_over_https_from_the_address_the_issuer_names(self) -> None:
        # The key set's address comes from the issuer's own metadata, read
        # from a fixed address. An address that does not begin "https://" is
        # never opened, and an answer without a list of keys is never kept.
        from unittest import mock

        metadata = "https://confidentialcomputing.googleapis.com/.well-known/openid-configuration"
        opened: list[object] = []

        def answering(config: object, keys: object):
            def urlopen(url, *args, **kwargs):
                # Each of the two fetches gives up after ten seconds.
                self.assertEqual((args, kwargs), ((), {"timeout": 10}))
                opened.append(url)
                return io.BytesIO(json.dumps(config if url == metadata else keys).encode("ascii"))

            return urlopen

        def fetch(config: object, keys: object):
            opened.clear()
            with (
                mock.patch.object(VERIFIER, "_GCP_JWKS", None),
                mock.patch.object(VERIFIER.urllib.request, "urlopen", answering(config, keys)),
            ):
                first = VERIFIER.fetch_gcp_jwks()
                # A key set that was accepted is kept: it is not fetched twice.
                self.assertIs(VERIFIER.fetch_gcp_jwks(), first)
                return first

        key_set = {"keys": [{"kty": "RSA", "kid": "key-in-test"}]}
        address = "https://keys.test.invalid/certs"
        self.assertEqual(fetch({"jwks_uri": address}, key_set), key_set)
        self.assertEqual(opened, [metadata, address])
        # A list of keys that is empty is still a list of keys: the answer is
        # kept like any other and not fetched twice. (A token then finds no
        # key under its id, which is its own refusal.)
        no_keys: dict[str, list[object]] = {"keys": []}
        self.assertEqual(fetch({"jwks_uri": address}, no_keys), no_keys)
        self.assertEqual(opened, [metadata, address])
        # The rule is that beginning and nothing more: an address that has
        # it is opened exactly as the issuer wrote it.
        for written in (
            "https://",
            "https://keys.test.invalid",
            "https://user:secret@keys.test.invalid/certs",
            "https://keys.test.invalid/certs?x=1#part",
            "https://KEYS.test.invalid/CERTS",
            "https:// keys.test.invalid/certs ",
            "https://keys.test.invalid/" + chr(0xE9),
            "https://https://",
        ):
            with self.subTest("an address that begins https://", written=ascii(written)):
                self.assertEqual(fetch({"jwks_uri": written}, key_set), key_set)
                self.assertEqual(opened, [metadata, written])

        for label, jwks_uri in {
            "plain http": "http://keys.test.invalid/certs",
            "a file": "file:///keys-in-test",
            "https in capitals": "HTTPS://keys.test.invalid/certs",
            "a space before https": " https://keys.test.invalid/certs",
            "no scheme": "keys.test.invalid/certs",
            "https without its slashes": "https:keys.test.invalid/certs",
            "https with one slash": "https:/keys.test.invalid/certs",
            "https and its slashes after a letter": "xhttps://keys.test.invalid/certs",
            "empty": "",
            "null": None,
            "a number": 7,
            "a list holding an address": [address],
        }.items():
            with self.subTest("an address that is not https", jwks_uri=label):
                with self.assertRaises(SystemExit) as raised:
                    fetch({"jwks_uri": jwks_uri}, key_set)
                self.assertEqual(
                    str(raised.exception), f"[FAIL] GCP issuer metadata has invalid jwks_uri: {jwks_uri!r}"
                )
                self.assertEqual(opened, [metadata])
        with self.subTest("metadata that names no address"):
            with self.assertRaises(SystemExit) as raised:
                fetch({}, key_set)
            self.assertEqual(str(raised.exception), "[FAIL] GCP issuer metadata has invalid jwks_uri: None")
            self.assertEqual(opened, [metadata])

        for label, answer in {
            "a list": [key_set],
            "an object without keys": {},
            "keys that are an object": {"keys": {"kid": "key-in-test"}},
            "keys that are a string": {"keys": "key-in-test"},
            "keys that are null": {"keys": None},
            "a string": "keys",
            "null": None,
        }.items():
            with self.subTest("an answer without a list of keys", answer=label):
                opened.clear()
                with (
                    mock.patch.object(VERIFIER, "_GCP_JWKS", None),
                    mock.patch.object(VERIFIER.urllib.request, "urlopen", answering({"jwks_uri": address}, answer)),
                ):
                    with self.assertRaises(SystemExit) as raised:
                        VERIFIER.fetch_gcp_jwks()
                    self.assertEqual(str(raised.exception), "[FAIL] GCP JWKS response has no keys")
                    self.assertIsNone(VERIFIER._GCP_JWKS)
                self.assertEqual(opened, [metadata, address])

    def test_an_origin_with_user_information_is_refused(self) -> None:
        # scheme://host[:port] has no "user@" part: not a name, not a name
        # and a password, and not a password with an empty name.
        receipt, stream, _att = self.stream_fixture("sse-data-v1")
        origins = {
            "a user name": "https://user@api.test.invalid",
            "a user name and a password": "https://user:secret@api.test.invalid",
            "a password and an empty name": "https://:secret@api.test.invalid",
            "an empty name": "https://@api.test.invalid",
            "an empty name and an empty password": "https://:@api.test.invalid",
            "a user name before a port": "https://user@api.test.invalid:443",
            "no scheme and a user name": "user@api.test.invalid",
        }
        problem = "origin must be scheme://host[:port] only"
        for label, origin in origins.items():
            with self.subTest("--expected-issuer", origin=label):
                code, output = self.verify(self.args(receipt, response_stream=stream, expected_issuer=origin))
                self.assertEqual(code, 1, output)
                self.assertIn(f"[FAIL] --expected-issuer check failed: {problem}", output.splitlines())
                self.assertNotIn("Receipt verification PASSED", output)
            with self.subTest("the receipt's iss", origin=label):

                def claim_origin(claims: dict, origin: str = origin) -> None:
                    claims["iss"] = origin

                other_receipt, other_stream, _att = self.stream_fixture("sse-data-v1", claims_update=claim_origin)
                code, output = self.verify(self.args(other_receipt, response_stream=other_stream))
                self.assertEqual(code, 1, output)
                self.assertIn(f"[FAIL] iss check failed: {problem}", output.splitlines())
                self.assertNotIn("Receipt verification PASSED", output)

    def test_an_empty_pin_of_another_cloud_is_no_pin(self) -> None:
        # Older behaviour, written down: a pin option of another cloud that
        # is given an empty value counts as not given, as it does when a
        # script passes a variable that is empty for this cloud. With a
        # value in it, it is refused.
        payload = self.gcp_receipt_payload()
        for option, flag in (("expected_pcr0", "--expected-pcr0"), ("expected_hostdata", "--expected-hostdata")):
            with self.subTest(option, value="empty"):
                code, output = self.run_gcp_receipt(payload, **{option: ""})
                self.assertEqual(code, 0, output)
            with self.subTest(option, value="given"):
                code, output = self.run_gcp_receipt(payload, **{option: "ab" * 32})
                self.assertEqual(code, 1, output)
                self.assertIn(f"[FAIL] {flag} was supplied, but this attestation came from GCP.", output.splitlines())
                self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

    def test_gcp_device_hash_is_looked_for_where_the_older_reader_looks(self) -> None:
        # Older behaviour, written down: --device-blob-sha is looked for by
        # the reader the live checks use, which also reads a `nonces` claim
        # and claims nested inside others. The receipt-key entry is not: it
        # is read from top-level eat_nonce only.
        base = self.gcp_receipt_payload()
        hex_c = self.commitment().hex()
        device = "ab" * 32
        without = {**base, "eat_nonce": ["11" * 32, hex_c, f"rkv1{hex_c}"]}
        code, output = self.run_gcp_receipt(without, device_blob_sha=device)
        self.assertEqual(code, 1, output)
        self.assertIn("[FAIL] device-blob hash is not bound in GCP attestation", output.splitlines())
        for label, extra in {
            "a nonces claim": {"nonces": [device]},
            "a nonces claim that is one string": {"nonces": device},
            "a nonces claim in capitals": {"nonces": [device.upper()]},
            "eat_nonce inside another claim": {"submods": {"container": {"eat_nonce": [device]}}},
            "nonces inside another claim": {"submods": {"nonces": [device]}},
        }.items():
            with self.subTest(label):
                code, output = self.run_gcp_receipt({**without, **extra}, device_blob_sha=device)
                self.assertEqual(code, 0, output)
        # The labelled receipt-key entry in any of those places is not read.
        labelled = f"rkv1{hex_c}"
        unlabelled = {**base, "eat_nonce": ["11" * 32, device, hex_c]}
        for label, extra in {
            "a nonces claim": {"nonces": [labelled]},
            "eat_nonce inside another claim": {"submods": {"container": {"eat_nonce": [labelled]}}},
            "nonces inside another claim": {"submods": {"nonces": [labelled]}},
        }.items():
            with self.subTest("the labelled entry in", place=label):
                code, output = self.run_gcp_receipt({**unlabelled, **extra}, device_blob_sha=device)
                self.assertEqual(code, 1, output)
                self.assertNotIn("Receipt verification PASSED", output)

    def require_the_tools_own_dependencies(self) -> None:
        # The child process has none of this file's stand-in modules, so it
        # needs the real ones. (A stand-in has no import spec.)
        real_cbor2 = getattr(sys.modules.get("cbor2"), "__spec__", None) is not None
        if REAL_CRYPTOGRAPHY and REAL_OPENSSL and real_cbor2:
            return
        reason = "the tool's own dependencies are needed to run it as a program"
        if os.environ.get("TR_REQUIRE_CRYPTO") == "1":
            self.fail(f"TR_REQUIRE_CRYPTO=1 but {reason}")
        self.skipTest(reason)

    def run_receipt_as_a_program(
        self, args, key_set: dict, *, encoding: str = "utf-8"
    ) -> tuple[int, str, str]:
        # The tool as a program, on the files of one receipt. Nothing here
        # can reach a network: the child process refuses every connection and
        # name lookup (NO_NETWORK_RUNNER), the host options point at this
        # machine, and the issuer's key set is answered from a file of the
        # test's own.
        keys_file = self.write("issuer-keys.json", json.dumps(key_set).encode("ascii"))
        completed = subprocess.run(
            [
                sys.executable, "-c", NO_NETWORK_RUNNER,
                str(Path(__file__).with_name("verify-attestation.py")),
                "--verify-receipt", args.verify_receipt,
                "--attestation", args.attestation,
                "--request-body", args.request_body,
                "--response-body", args.response_body,
                "--expected-issuer", args.expected_issuer,
                "--expect-digest", args.expect_digest,
                "--api-host", "localhost", "--connect-ip", "127.0.0.1", "--port", "1",
            ],  # fmt: skip
            capture_output=True,
            timeout=300,
            check=False,
            env={
                **os.environ,
                "TR_TEST_ISSUER_KEYS": keys_file,
                "PYTHONIOENCODING": f"{encoding}:strict",
                "PYTHONUTF8": "0",
            },
        )
        return (
            completed.returncode,
            completed.stdout.decode(encoding),
            completed.stderr.decode("utf-8", "replace"),
        )

    def test_as_a_program_a_good_receipt_exits_0_and_a_refused_one_exits_1(self) -> None:
        self.require_the_tools_own_dependencies()
        issuer = self.local_issuer()
        payload = self.gcp_receipt_payload()
        key_set = {"keys": [issuer.key_entry()]}

        def program(token_parts: list[str], published: dict = key_set, **overrides: object):
            document = ".".join(token_parts).encode("ascii")
            _receipt, args = self.compact_body_fixture(attestation=document)
            for name, value in overrides.items():
                setattr(args, name, value)
            return self.run_receipt_as_a_program(args, published)

        code, out, err = program(issuer.parts(payload))
        report = out + err
        self.assertEqual(code, 0, report)
        self.assertEqual(out.splitlines()[-1], "Receipt verification PASSED.", report)
        self.assertIn(
            "[ok] GCP JWT signature validates against issuer JWKS kid=key-in-test...", out.splitlines()
        )
        self.assertIn(
            "[PASS] receipt public-key commitment is present as labelled GCP eat_nonce entry (rkv1)",
            out.splitlines(),
        )
        self.assertNotIn("[FAIL]", report)
        self.assertNotIn("Traceback", report)
        self.assertNotIn("network use is refused", report)

        without_label = {**payload, "eat_nonce": payload["eat_nonce"][:3]}
        refusals = {
            "a token without the labelled entry": (
                issuer.parts(without_label), key_set, {}, "does not carry the labelled",
            ),
            "a token signed by a key the issuer does not publish": (
                issuer.parts(payload), {"keys": []}, {},
                "[FAIL] GCP JWT kid not found in issuer JWKS: 'key-in-test'",
            ),
            "an image other than the pinned one": (
                issuer.parts(payload), key_set, {"expect_digest": "sha256:another-image"},
                "image_digest mismatch",
            ),
        }  # fmt: skip
        for label, (token_parts, published, overrides, message) in refusals.items():
            with self.subTest(label):
                code, out, err = program(token_parts, published, **overrides)
                report = out + err
                self.assertEqual(code, 1, report)
                self.assertIn(message, out, report)
                self.assertEqual(out.splitlines()[-1], "Receipt verification FAILED.", report)
                self.assertNotIn("PASSED", report)
                self.assertNotIn("Traceback", report)
                self.assertNotIn("network use is refused", report)

    def test_as_a_program_text_the_output_cannot_encode_is_shown_escaped(self) -> None:
        self.require_the_tools_own_dependencies()
        issuer = self.local_issuer()
        payload = self.gcp_receipt_payload()

        def program(kid: str, published: dict, encoding: str):
            document = ".".join(issuer.parts(payload, kid=kid)).encode("ascii")
            _receipt, args = self.compact_body_fixture(attestation=document)
            return self.run_receipt_as_a_program(args, published, encoding=encoding)

        unpublished = {"keys": [issuer.key_entry()]}
        refusals = {
            "half of a surrogate pair, on UTF-8": ("\ud800", "utf-8", "'\\ud800'"),
            "an accented letter, on ASCII": ("clé", "ascii", "'cl\\xe9'"),
            "an accented letter, on UTF-8": ("clé", "utf-8", "'clé'"),
        }
        for label, (kid, encoding, shown) in refusals.items():
            with self.subTest(label):
                code, out, err = program(kid, unpublished, encoding)
                report = out + err
                self.assertEqual(code, 1, report)
                self.assertIn(f"[FAIL] GCP JWT kid not found in issuer JWKS: {shown}", out.splitlines(), report)
                self.assertEqual(out.splitlines()[-1], "Receipt verification FAILED.", report)
                self.assertNotIn("Traceback", report)
        with self.subTest("a good receipt whose key id has an accented letter, on ASCII"):
            accented = "clé-in-test"
            code, out, err = program(accented, {"keys": [issuer.key_entry(kid=accented)]}, "ascii")
            report = out + err
            self.assertEqual(code, 0, report)
            self.assertIn(
                "[ok] GCP JWT signature validates against issuer JWKS kid=cl\\xe9-in-test...",
                out.splitlines(),
                report,
            )
            self.assertEqual(out.splitlines()[-1], "Receipt verification PASSED.", report)
            self.assertNotIn("Traceback", report)

    # ---- added after the sweep that followed review round six ---------------

    def test_an_origin_is_https_a_host_and_at_most_a_port(self) -> None:
        # Older behaviour, written down. The receipt's issuer and
        # --expected-issuer are each reduced to https://host[:port] before
        # they are compared: a value with no scheme is taken as https, the
        # host is lowercased, and port 443 is the same as no port.
        base = "https://api.test.invalid"
        accepted = {
            "https://api.test.invalid": base,
            "HTTPS://API.TEST.INVALID": base,
            "Https://Api.Test.Invalid/": base,
            "https://api.test.invalid/": base,
            "https://api.test.invalid:443": base,
            "https://api.test.invalid:443/": base,
            "https://api.test.invalid:00443": base,
            "https://api.test.invalid:8443": base + ":8443",
            "https://api.test.invalid:8443/": base + ":8443",
            "https://api.test.invalid:1": base + ":1",
            "https://api.test.invalid:44": base + ":44",
            "https://api.test.invalid:442": base + ":442",
            "https://api.test.invalid:444": base + ":444",
            "https://api.test.invalid:4430": base + ":4430",
            "https://api.test.invalid:65535": base + ":65535",
            # No scheme: https is assumed.
            "api.test.invalid": base,
            "api.test.invalid/": base,
            "API.test.invalid:443": base,
            "api.test.invalid:443/": base,
            "api.test.invalid:8443": base + ":8443",
            "localhost": "https://localhost",
            "a": "https://a",
            "a:8443/": "https://a:8443",
            # An empty query, an empty fragment, an empty port and port 0 say
            # nothing, and are passed over.
            "https://api.test.invalid?": base,
            "https://api.test.invalid#": base,
            "https://api.test.invalid/?#": base,
            "https://api.test.invalid:": base,
            "https://api.test.invalid:0": base,
            # A trailing dot is part of the host. The brackets around an IPv6
            # address are not kept.
            "https://api.test.invalid.": base + ".",
            "https://[::1]": "https://::1",
            "https://[::1]:8443": "https://::1:8443",
            # A zone after an IPv6 address is lowercased with the rest of the
            # host, so two spellings of one zone are one origin.
            "https://[fe80::1%25ETH0]": "https://fe80::1%25eth0",
            "https://[FE80::1%25eth0]:8443": "https://fe80::1%25eth0:8443",
        }
        for value, canonical in accepted.items():
            for what in ("iss", "--expected-issuer"):
                with self.subTest("accepted", value=value, what=what):
                    self.assertEqual(VERIFIER._canonical_https_origin(value, what), canonical)

        no_https = "origin must use https"
        no_host = "origin has no host"
        more = "origin must be scheme://host[:port] only"
        refused = {
            "": "empty origin",
            "http://api.test.invalid": no_https,
            "HTTP://api.test.invalid": no_https,
            "httpsx://api.test.invalid": no_https,
            "xhttps://api.test.invalid": no_https,
            "xhttpsx://api.test.invalid": no_https,
            "ttps://api.test.invalid": no_https,
            "s://api.test.invalid": no_https,
            "h://api.test.invalid": no_https,
            "a://api.test.invalid": no_https,
            "https+x://api.test.invalid": no_https,
            "ftp://api.test.invalid": no_https,
            "zzz://api.test.invalid": no_https,
            # "://" with nothing before it names no scheme, and what stands
            # before "://" is the scheme wherever in the value "://" is.
            "://api.test.invalid": no_https,
            "api.test.invalid://": no_https,
            "api.test.invalid/a://b": no_https,
            "http://a://b": no_https,
            # "://" is looked for in the whole value, however far in it
            # stands: shown as far as 100,000 characters in.
            "a" * 30 + "/b://c": no_https,
            "a" * 150 + "/b://c": no_https,
            "a" * 100_000 + "/b://c": no_https,
            # The scheme is looked at first, then the host, then the rest.
            "http://": no_https,
            "http:///v1": no_https,
            "http://user@/v1?q": no_https,
            "https://": no_host,
            "https:///": no_host,
            "https://:8443": no_host,
            "https://?x=1": no_host,
            "https://#f": no_host,
            "https:///v1": no_host,
            "https://user@": no_host,
            "//api.test.invalid": no_host,
            "/api.test.invalid": no_host,
            ":8443": no_host,
            "https://api.test.invalid/v1": more,
            "https://api.test.invalid//": more,
            "https://api.test.invalid?x=1": more,
            "https://api.test.invalid/?x=1": more,
            "https://api.test.invalid#f": more,
            "https://api.test.invalid/#f": more,
            "https://api.test.invalid/?x=1#f": more,
            "https://api.test.invalid://x": more,
            "https://api.test.invalid/a://b": more,
            "https:/api.test.invalid": more,
            "api.test.invalid/v1": more,
            "api.test.invalid?x=1": more,
            "api.test.invalid#f": more,
            # User information, however much of it and however far in.
            "https://a@b@api.test.invalid": more,
            "https://" + "u" * 150 + "@api.test.invalid": more,
            "https://" + "u" * 1500 + "@api.test.invalid": more,
        }
        for value, why in refused.items():
            for what in ("iss", "--expected-issuer"):
                with self.subTest("refused", value=value[:60], what=what):
                    with self.assertRaises(VERIFIER.ReceiptVerificationError) as raised:
                        VERIFIER._canonical_https_origin(value, what)
                    self.assertEqual(str(raised.exception), f"{what} check failed: {why}")
        # An origin is printable ASCII with no space in it. The URL parser
        # drops a tab or a line break wherever it stands and control
        # characters and spaces at the start, and lowercasing turns the
        # Kelvin sign into "k": left to them, such text would be read as the
        # origin it resembles. It is refused before it is parsed, whatever
        # else is wrong with it.
        from urllib.parse import urlsplit

        kelvin = chr(0x212A)
        self.assertEqual(urlsplit("https://api.test." + chr(10) + "invalid").hostname, "api.test.invalid")
        self.assertEqual(urlsplit(chr(9) + "https://api.test.invalid").hostname, "api.test.invalid")
        self.assertEqual(urlsplit(" " + chr(0) + "https://api.test.invalid").scheme, "https")
        self.assertEqual(kelvin.lower(), "k")
        not_ascii = "origin holds a character that is not printable ASCII"
        plain = "https://kelvin.test.invalid:8443"
        self.assertEqual(VERIFIER._canonical_https_origin(plain, "iss"), plain)
        other_characters = [chr(code) for code in range(0x21)] + [
            chr(0x7F),  # DEL
            chr(0x80),
            chr(0x85),  # next line
            chr(0xA0),  # no-break space
            chr(0xE9),  # a letter of Latin-1
            kelvin,
            chr(0x2028),  # line separator
            chr(0xFF41),  # a full-width letter
            chr(0xD800),  # half a surrogate pair
            chr(0x10FFFF),
        ]
        self.assertEqual(len(other_characters), 43)
        places = sorted({0, 2, 5, 8, 9, 14, len(plain) - 5, len(plain) - 2, len(plain)})
        self.assertEqual(len(places), 9)
        refused_for_a_character = 0
        for char in other_characters:
            for place in places:
                value = plain[:place] + char + plain[place:]
                for what in ("iss", "--expected-issuer"):
                    with self.subTest("another character", code=hex(ord(char)), place=place, what=what):
                        with self.assertRaises(VERIFIER.ReceiptVerificationError) as raised:
                            VERIFIER._canonical_https_origin(value, what)
                        self.assertEqual(str(raised.exception), f"{what} check failed: {not_ascii}")
                        refused_for_a_character += 1
        self.assertEqual(refused_for_a_character, 43 * 9 * 2)
        # The whole value is looked at, however long it is: in an origin of
        # more than 500 characters such a character is found at every place,
        # added to it or standing in for one of its own.
        long_origin = "https://" + ".".join(["kelvin" * 10] * 8) + ".test.invalid:8443"
        self.assertEqual(len(long_origin), 513)
        self.assertEqual(VERIFIER._canonical_https_origin(long_origin, "iss"), long_origin)
        long_places = sorted(
            {0, 1, 2, 7, 8, 9, 63, 64, 99, 100, 101, 127, 128, 199, 200, 254, 255, 256, 257, 300, 301, 498, 499, 510, 511, 512}
        )
        refused_in_a_long_origin = 0
        for char in (chr(0xE9), " ", chr(9), chr(10), chr(0), chr(0x7F), kelvin):
            values = {"added at the very end": long_origin + char}
            for place in long_places:
                values[f"added at {place}"] = long_origin[:place] + char + long_origin[place:]
                values[f"in place of the character at {place}"] = long_origin[:place] + char + long_origin[place + 1 :]
            for label, value in values.items():
                with self.subTest("a long origin", code=hex(ord(char)), how=label):
                    with self.assertRaises(VERIFIER.ReceiptVerificationError) as raised:
                        VERIFIER._canonical_https_origin(value, "iss")
                    self.assertEqual(str(raised.exception), f"iss check failed: {not_ascii}")
                    refused_in_a_long_origin += 1
        self.assertEqual(refused_in_a_long_origin, 7 * (1 + 2 * 26))
        # Nothing shortens the value before it is looked at. In an origin of
        # more than a hundred thousand characters such a character is still
        # found: after the first thousand, two thousand, ten thousand and
        # hundred thousand characters, on either side of 65,536, and as the
        # last character but one and the last. (No real host has a name this
        # long. Only how far the rule reaches is being tested.)
        very_long_origin = "https://" + ".".join(["kelvin" * 10] * 1700) + ".test.invalid:8443"
        self.assertEqual(len(very_long_origin), 103_725)
        self.assertEqual(VERIFIER._canonical_https_origin(very_long_origin, "iss"), very_long_origin)
        very_long_places = (1_000, 1_001, 2_000, 10_000, 10_001, 65_535, 65_536, 100_000, 103_724, 103_725)
        refused_in_a_very_long_origin = 0
        for char in (chr(0xE9), " ", chr(10), kelvin):
            for place in very_long_places:
                with self.subTest("a very long origin", code=hex(ord(char)), place=place):
                    with self.assertRaises(VERIFIER.ReceiptVerificationError) as raised:
                        VERIFIER._canonical_https_origin(
                            very_long_origin[:place] + char + very_long_origin[place:], "iss"
                        )
                    self.assertEqual(str(raised.exception), f"iss check failed: {not_ascii}")
                    refused_in_a_very_long_origin += 1
        self.assertEqual(refused_in_a_very_long_origin, 4 * 10)
        # Three values the parser itself refuses, with an error of its own
        # kind: an address with half its brackets, and a full-width solidus
        # or colon after the host. The character is still what is reported,
        # because it is looked for before the value is parsed.
        the_parser_refuses = (
            "https://[::1" + chr(9),
            "https://kelvin.test.invalid" + chr(0xFF0F),
            "https://kelvin.test.invalid" + chr(0xFF1A) + "8443",
        )
        for value in the_parser_refuses:
            with self.subTest("the parser refuses", value=ascii(value)):
                with self.assertRaises(ValueError) as parser_refusal:
                    urlsplit(value)
                self.assertNotIsInstance(parser_refusal.exception, VERIFIER.ReceiptVerificationError)
        also_wrong_otherwise = (
            " ",
            chr(10),
            "https://" + kelvin + "elvin.test.invalid:8443",
            "KELVIN.TEST.INVALID".replace("K", kelvin),
            "kelvin.test.invalid" + chr(10),
            chr(9) + "kelvin.test.invalid",
            "http://kelvin.test.invalid" + chr(13),
            "https://kelvin.test.invalid/v1 ",
            "https://user@kelvin.test.invalid" + chr(0xA0),
            "https://" + chr(10),
            "https://kelvin.test.invalid:port" + chr(9),
            *the_parser_refuses,
        )
        for value in also_wrong_otherwise:
            for what in ("iss", "--expected-issuer"):
                with self.subTest("another character first", value=ascii(value), what=what):
                    with self.assertRaises(VERIFIER.ReceiptVerificationError) as raised:
                        VERIFIER._canonical_https_origin(value, what)
                    self.assertEqual(str(raised.exception), f"{what} check failed: {not_ascii}")
        # Every printable ASCII character but the space is let through to
        # the parser: with one of them added, a value is accepted or refused
        # for what it is, never for the character.
        let_through = 0
        for code in range(0x21, 0x7F):
            for value in (plain + chr(code), chr(code) + plain, "kelvin" + chr(code) + ".test.invalid"):
                with self.subTest("printable ASCII", code=hex(code), value=value):
                    try:
                        VERIFIER._canonical_https_origin(value, "iss")
                    except (VERIFIER.ReceiptVerificationError, ValueError) as refused_otherwise:
                        self.assertNotIn("printable ASCII", str(refused_otherwise))
                    let_through += 1
        self.assertEqual(let_through, 94 * 3)
        # A port that is not a number from 0 to 65535 is refused by the URL
        # parser itself; a whole run reports that as it does any refusal
        # (the next test).
        for value in (
            "https://api.test.invalid:65536",
            "https://api.test.invalid:99999",
            "https://api.test.invalid:port",
            "https://api.test.invalid:8443x",
            "https://api.test.invalid:-1",
            "a:b",
        ):
            with self.subTest("a port that is no port", value=value):
                with self.assertRaises(ValueError) as refusal:
                    VERIFIER._canonical_https_origin(value, "iss")
                self.assertTrue(str(refusal.exception).startswith("Port "), refusal.exception)

    def test_the_receipt_issuer_and_the_expected_one_agree_on_the_port_too(self) -> None:
        def run(iss: str, expected: str) -> tuple[int, str]:
            def claim_origin(claims: dict) -> None:
                claims["iss"] = iss

            receipt, stream, _att = self.stream_fixture("sse-data-v1", claims_update=claim_origin)
            return self.verify(
                self.args(
                    receipt,
                    request_body=b"request",
                    response_stream=stream,
                    allow_unbound=False,
                    expected_issuer=expected,
                )
            )

        base = "https://api.test.invalid"
        same = {
            "the same port": (base + ":8443", base + ":8443"),
            "the same port, one given without a scheme": (base + ":8443", "API.test.invalid:8443/"),
            "port 443 and no port": (base + ":443", base),
            "no port and port 443": (base, "api.test.invalid:443"),
            "the same port below 443": (base + ":44", "api.test.invalid:44"),
        }
        for label, (iss, expected) in same.items():
            with self.subTest(label):
                code, output = run(iss, expected)
                self.assertEqual(code, 0, output)
                self.assertIn("[PASS] iss matches --expected-issuer", output.splitlines())
                self.assert_only_the_tool_wrote_marks_and_verdict(output, passed=True)
        # issuer in the receipt, --expected-issuer, and the two as the refusal shows them
        differ = {
            "another port": (base + ":8443", base + ":9443", base + ":8443", base + ":9443"),
            "a port and no port": (base + ":8443", base, base + ":8443", base),
            "no port and a port": (base, base + ":8443", base, base + ":8443"),
            "a port below 443 and no port": (base + ":44", base, base + ":44", base),
            "no port and a port below 443": (base, "api.test.invalid:44", base, base + ":44"),
            "port 443 and another port": (base + ":443", base + ":4430", base, base + ":4430"),
            "another host on the same port": (
                "https://other.test.invalid:8443", base + ":8443", "https://other.test.invalid:8443", base + ":8443",
            ),
            "a host with a dot after it": (base + ".", base, base + ".", base),
        }
        for label, (iss, expected, iss_shown, expected_shown) in differ.items():
            with self.subTest(label):
                code, output = run(iss, expected)
                self.assertEqual(code, 1, output)
                self.assertIn(
                    f"[FAIL] iss check failed: receipt issuer {iss_shown!r} does not equal "
                    f"--expected-issuer {expected_shown!r}",
                    output.splitlines(),
                )
                self.assert_only_the_tool_wrote_marks_and_verdict(output)
        for label, (iss, expected) in {
            "an expected port out of range": (base, base + ":99999"),
            "an expected port that is not a number": (base, base + ":port"),
            "a port out of range in the receipt": (base + ":65536", base),
            "a port that is not a number in the receipt": (base + ":8443x", base),
        }.items():
            with self.subTest(label):
                code, output = run(iss, expected)
                self.assertEqual(code, 1, output)
                self.assert_only_the_tool_wrote_marks_and_verdict(output)
                refusal = next(line for line in output.splitlines() if line.startswith("[FAIL]"))
                self.assertTrue(refusal.startswith("[FAIL] receipt verification error: Port "), output)

    def test_a_long_message_is_shown_whole(self) -> None:
        # Every line of a message is shown, however many there are.
        lines = [f"line {number}" for number in range(1500)]
        message = "\n".join(lines)
        self.assertEqual(
            VERIFIER._receipt_shown(message).split("\n"),
            [lines[0], *("  " + line for line in lines[1:])],
        )
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            self.assertEqual(VERIFIER._receipt_refused(message), 1)
        self.assertEqual(
            printed.getvalue().split("\n"),
            ["[FAIL] line 0", *("  " + line for line in lines[1:]), "", "Receipt verification FAILED.", ""],
        )
        printed = io.StringIO()
        with contextlib.redirect_stdout(printed):
            VERIFIER._receipt_pass(message)
        self.assertEqual(
            printed.getvalue().split("\n"),
            ["[PASS] line 0", *("  " + line for line in lines[1:]), ""],
        )

    def test_a_refusal_is_marked_once_at_the_margin(self) -> None:
        # A message that already begins with the mark, exactly, is printed
        # as it is. Any other message gets the mark put before it: one that
        # begins with part of the mark, with the mark after a space, or with
        # the mark in other letters.
        first_lines = {
            "[FAIL] already marked": "[FAIL] already marked",
            "[FAIL]": "[FAIL]",
            "[FAIL]already marked": "[FAIL]already marked",
            "not marked": "[FAIL] not marked",
            "": "[FAIL] ",
            "[FAIL": "[FAIL] [FAIL",
            "[FAI": "[FAIL] [FAI",
            "[FAILURE of something": "[FAIL] [FAILURE of something",
            "[FAI] x": "[FAIL] [FAI] x",
            " [FAIL] after a space": "[FAIL]  [FAIL] after a space",
            "\t[FAIL] after a tab": "[FAIL] \\t[FAIL] after a tab",
            "[fail] in small letters": "[FAIL] [fail] in small letters",
            "[PASS] another mark": "[FAIL] [PASS] another mark",
            "FAIL] no bracket": "[FAIL] FAIL] no bracket",
        }
        for message, first_line in first_lines.items():
            with self.subTest(message=message):
                printed = io.StringIO()
                with contextlib.redirect_stdout(printed):
                    self.assertEqual(VERIFIER._receipt_refused(message), 1)
                self.assertEqual(printed.getvalue().split("\n"), [first_line, "", "Receipt verification FAILED.", ""])

    def test_gcp_signature_part_is_unpadded_base64url_and_nothing_else(self) -> None:
        # The signature does not cover the token's third part, so that part
        # is read as unpadded base64url and nothing else, in its one
        # spelling. A lenient decoder passes over other characters and takes
        # "+" and "/" for "-" and "_", so each of these would verify like the
        # token it was made from.
        from unittest import mock

        issuer = self.local_issuer()
        payload = self.gcp_receipt_payload()
        good: list[str] = []
        for attempt in range(64):
            good = issuer.parts({**payload, "attempt": attempt})
            if "-" in good[2] and "_" in good[2]:
                break
        else:
            self.fail("no signature with both URL-safe characters in 64 tries")
        signature = good[2]
        self.assertRegex(signature, r"\A[A-Za-z0-9_-]{342}\Z")
        for embedded in (False, True):
            with self.subTest("the token as it was signed", embedded=embedded):
                code, output = issuer.run(good, embedded=embedded)
                self.assertEqual(code, 0, output)
        other_third_parts = {
            "a line end after it": signature + "\n",
            "two line ends after it": signature + "\n\n",
            "four line ends after it": signature + "\n\n\n\n",
            "a space before it": " " + signature,
            "four spaces before it": "    " + signature,
            "a line end inside it": signature[:100] + "\n" + signature[100:],
            "four characters outside the alphabet inside it": signature[:100] + "!!!!" + signature[100:],
            "its padding written out": signature + "==",
            "the standard alphabet in place of the URL-safe one": signature.replace("-", "+").replace("_", "/"),
            "a plus for each hyphen and nothing else changed": signature.replace("-", "+"),
            "a slash for each underscore and nothing else changed": signature.replace("_", "/"),
            "one plus for one hyphen": signature.replace("-", "+", 1),
            "one slash for one underscore": signature.replace("_", "/", 1),
            "a NUL after it": signature + "\x00",
            "four NULs after it": signature + "\x00\x00\x00\x00",
            "nothing at all": "",
            "only padding": "==",
        }
        self.assertNotEqual(other_third_parts["the standard alphabet in place of the URL-safe one"], signature)
        for label, has, has_not in (
            ("a plus for each hyphen and nothing else changed", "+_", "-/"),
            ("a slash for each underscore and nothing else changed", "/-", "_+"),
            ("one plus for one hyphen", "+_", "/"),
            ("one slash for one underscore", "/-", "+"),
        ):
            for char in has:
                self.assertIn(char, other_third_parts[label], label)
            for char in has_not:
                self.assertNotIn(char, other_third_parts[label], label)
        refusal = "[FAIL] GCP JWT signature part is not unpadded base64url"
        published = {"keys": [issuer.key_entry()]}
        for label, third_part in other_third_parts.items():
            token_parts = [good[0], good[1], third_part]
            blob = ".".join(token_parts).encode("ascii")
            with self.subTest(label, called="directly"):
                with mock.patch.object(VERIFIER, "fetch_gcp_jwks", lambda: published):
                    with self.assertRaises(SystemExit) as raised:
                        self.original_gcp_signature_verifier(blob)
                self.assertEqual(str(raised.exception), refusal)
            for embedded in (False, True):
                with self.subTest(label, embedded=embedded):
                    code, output = issuer.run(token_parts, embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertIn(refusal, output.splitlines())
                    self.assertNotIn("signature validates", output)
                    self.assert_only_the_tool_wrote_marks_and_verdict(output)
        # Control: the same decoder does read each of these as the signature,
        # which is why the part is checked before it is decoded.
        for label in (
            "four line ends after it",
            "four spaces before it",
            "four characters outside the alphabet inside it",
            "its padding written out",
            "the standard alphabet in place of the URL-safe one",
        ):
            with self.subTest("the decoder alone would take it", third_part=label):
                self.assertEqual(
                    VERIFIER.b64url_decode(other_third_parts[label]), VERIFIER.b64url_decode(signature)
                )

        # Every ASCII character outside the alphabet is refused the same
        # way, wherever it stands: inside the signature, in place of one of
        # its characters, before it, after it, or as the whole part. (The
        # full stop is left out here: it ends a part.)
        url_safe = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        outside = [chr(code) for code in range(128) if chr(code) not in url_safe and chr(code) != "."]
        self.assertEqual(len(outside), 63)
        for char in outside:
            for where, third_part in {
                "inside it": signature[:100] + char + signature[100:],
                "in place of a character": signature[:100] + char + signature[101:],
                "before it": char + signature,
                "after it": signature + char,
                "in place of the last character": signature[:-1] + char,
                "as the whole part": char,
                "twice as the whole part": char + char,
            }.items():
                blob = ".".join([good[0], good[1], third_part]).encode("ascii")
                with self.subTest("a character outside the alphabet", char=ascii(char), where=where):
                    with mock.patch.object(VERIFIER, "fetch_gcp_jwks", lambda: published):
                        with self.assertRaises(SystemExit) as raised:
                            self.original_gcp_signature_verifier(blob)
                    self.assertEqual(str(raised.exception), refusal)
        for char in ("+", "/", "=", "@", ",", "~", "$", chr(9), chr(13), chr(92)):
            for embedded in (False, True):
                with self.subTest("a character outside the alphabet, in a receipt", char=ascii(char), embedded=embedded):
                    code, output = issuer.run(
                        [good[0], good[1], signature[:100] + char + signature[101:]], embedded=embedded
                    )
                    self.assertEqual(code, 1, output)
                    self.assertIn(refusal, output.splitlines())
                    self.assertNotIn("signature validates", output)
                    self.assert_only_the_tool_wrote_marks_and_verdict(output)

        # Nor is the part another spelling of the same bytes. A signature of
        # 256 bytes is 342 characters, and the last one holds two bits of it
        # and four that stand for nothing: fifteen other characters there
        # decode to the same signature. One character short is no encoding
        # of any bytes at all.
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        last = alphabet.index(signature[-1])
        self.assertEqual(last % 16, 0)
        other_spellings = {
            f"its last character {alphabet[last + extra]!r} for {signature[-1]!r}": signature[:-1]
            + alphabet[last + extra]
            for extra in range(1, 16)
        }
        self.assertEqual(len(other_spellings), 15)
        for label, third_part in other_spellings.items():
            with self.subTest("the decoder alone reads the same bytes", third_part=label):
                self.assertNotEqual(third_part, signature)
                self.assertEqual(VERIFIER.b64url_decode(third_part), VERIFIER.b64url_decode(signature))
        other_spellings["one character short"] = signature[:-1]
        with self.assertRaises(ValueError):
            VERIFIER.b64url_decode(signature[:-1])
        not_canonical = "[FAIL] GCP JWT signature part is not canonical unpadded base64url"
        for label, third_part in other_spellings.items():
            token_parts = [good[0], good[1], third_part]
            blob = ".".join(token_parts).encode("ascii")
            with self.subTest(label, called="directly"):
                with mock.patch.object(VERIFIER, "fetch_gcp_jwks", lambda: published):
                    with self.assertRaises(SystemExit) as raised:
                        self.original_gcp_signature_verifier(blob)
                self.assertEqual(str(raised.exception), not_canonical)
            for embedded in (False, True):
                with self.subTest(label, embedded=embedded):
                    code, output = issuer.run(token_parts, embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertIn(not_canonical, output.splitlines())
                    self.assertNotIn("signature validates", output)
                    self.assert_only_the_tool_wrote_marks_and_verdict(output)
        # A short part is held to the same rule. One character, or five, is
        # no encoding of any bytes; two characters that spell one byte with
        # bits that stand for nothing are not its one spelling. Each is
        # refused as not canonical, and not as holding a foreign character.
        for third_part in ("A", "-", "_", "9", "z", "AB", "A_", "-9", "AAB", "AAAAA", "AAAAAAAAA"):
            token_parts = [good[0], good[1], third_part]
            blob = ".".join(token_parts).encode("ascii")
            with self.subTest("a short part that is not canonical", third_part=third_part, called="directly"):
                with mock.patch.object(VERIFIER, "fetch_gcp_jwks", lambda: published):
                    with self.assertRaises(SystemExit) as raised:
                        self.original_gcp_signature_verifier(blob)
                self.assertEqual(str(raised.exception), not_canonical)
            for embedded in (False, True):
                with self.subTest("a short part that is not canonical", third_part=third_part, embedded=embedded):
                    code, output = issuer.run(token_parts, embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertIn(not_canonical, output.splitlines())
                    self.assert_only_the_tool_wrote_marks_and_verdict(output)
        # A short part in its one spelling is left to the signature check.
        for third_part in ("AA", "AAA", "AAAA", "-w", "__8"):
            self.assertEqual(VERIFIER._b64url_encode(VERIFIER.b64url_decode(third_part)), third_part)
            for embedded in (False, True):
                with self.subTest("a short part in its one spelling", third_part=third_part, embedded=embedded):
                    code, output = issuer.run([good[0], good[1], third_part], embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertNotIn("signature validates", output)
                    self.assertNotIn(not_canonical, output)
                    self.assertNotIn(refusal, output)
                    self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

        # Nor is there a longest part. A part of any length in its one
        # spelling is left to the signature check: shown as far as 100,000
        # characters. Called directly, what refuses it is the signature
        # check's own error and neither of the two refusals above.
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric import rsa

        for length in (343, 344, 500, 502, 512, 683, 684, 1_000, 4_096, 100_000):
            third_part = "A" * length
            self.assertEqual(VERIFIER._b64url_encode(VERIFIER.b64url_decode(third_part)), third_part)
            blob = ".".join([good[0], good[1], third_part]).encode("ascii")
            with self.subTest("a long part in its one spelling", length=length, called="directly"):
                with mock.patch.object(VERIFIER, "fetch_gcp_jwks", lambda: published):
                    with self.assertRaises(InvalidSignature):
                        self.original_gcp_signature_verifier(blob)
        for length in (344, 512, 4_096):
            for embedded in (False, True):
                with self.subTest("a long part in its one spelling", length=length, embedded=embedded):
                    code, output = issuer.run([good[0], good[1], "A" * length], embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertNotIn("signature validates", output)
                    self.assertNotIn(not_canonical, output)
                    self.assertNotIn(refusal, output)
                    self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
        # And a genuine signature longer than 342 characters verifies: a key
        # of 3072 bits signs 384 bytes, which are 512 characters.
        longer = rsa.generate_private_key(public_exponent=65537, key_size=3072)
        longer_numbers = longer.public_key().public_numbers()
        longer_set = {
            "keys": [
                issuer.key_entry(
                    kid="longer-key", n=issuer.uint(longer_numbers.n), e=issuer.uint(longer_numbers.e)
                )
            ]
        }
        longer_parts = issuer.parts(payload, signer=longer, kid="longer-key")
        self.assertEqual(len(longer_parts[2]), 512)
        self.assertEqual(set(longer_parts[2]) - set(url_safe), set())
        for embedded in (False, True):
            with self.subTest("a signature of 512 characters", embedded=embedded):
                code, output = issuer.run(longer_parts, key_set=longer_set, embedded=embedded)
                self.assertEqual(code, 0, output)
                self.assertIn(
                    "[ok] GCP JWT signature validates against issuer JWKS kid=longer-key...", output.splitlines()
                )

        # A part that is the true spelling of other bytes is left to the
        # signature check, which refuses it.
        for label, third_part in {
            "a character more": signature + "A",
            "the signature of another token": issuer.parts({**payload, "attempt": "another"})[2],
        }.items():
            for embedded in (False, True):
                with self.subTest(label, embedded=embedded):
                    code, output = issuer.run([good[0], good[1], third_part], embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertNotIn("signature validates", output)
                    self.assertNotIn(not_canonical, output)
                    self.assertNotIn(refusal, output)
                    self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

    def test_a_token_that_names_no_usable_key_is_refused_before_any_key_set_is_fetched(self) -> None:
        # The algorithm and the key id are read from the token before
        # anything is fetched: a token that could not be checked against any
        # key set costs no request. The algorithm is looked at first.
        from unittest import mock

        issuer = self.local_issuer()
        payload = self.gcp_receipt_payload()

        def fetched() -> dict:
            raise AssertionError("the key set was fetched")

        def with_header(header: dict) -> bytes:
            return ".".join(issuer.parts(payload, header=self.compact_json(header))).encode("ascii")

        no_kid = "[FAIL] GCP JWT has no kid"
        headers = {
            "another algorithm": ({"alg": "RS384", "kid": "key-in-test"}, "[FAIL] unsupported GCP JWT alg: 'RS384'"),
            "no algorithm at all": ({"alg": "none", "kid": "key-in-test"}, "[FAIL] unsupported GCP JWT alg: 'none'"),
            "an algorithm left out": ({"kid": "key-in-test"}, "[FAIL] unsupported GCP JWT alg: None"),
            "an algorithm that is not a string": (
                {"alg": ["RS256"], "kid": "key-in-test"}, "[FAIL] unsupported GCP JWT alg: ['RS256']",
            ),
            "no key id": ({"alg": "RS256"}, no_kid),
            "an empty key id": ({"alg": "RS256", "kid": ""}, no_kid),
            "a key id that is a number": ({"alg": "RS256", "kid": 7}, no_kid),
            "a key id that is null": ({"alg": "RS256", "kid": None}, no_kid),
            "a key id that is a list": ({"alg": "RS256", "kid": ["key-in-test"]}, no_kid),
            "another algorithm and no key id": ({"alg": "HS256"}, "[FAIL] unsupported GCP JWT alg: 'HS256'"),
        }
        for label, (header, refusal) in headers.items():
            with self.subTest(label):
                with mock.patch.object(VERIFIER, "fetch_gcp_jwks", fetched):
                    with self.assertRaises(SystemExit) as raised:
                        self.original_gcp_signature_verifier(with_header(header))
                self.assertEqual(str(raised.exception), refusal)
        # Control: a token that does name a key reaches the fetch.
        with mock.patch.object(VERIFIER, "fetch_gcp_jwks", fetched):
            with self.assertRaises(AssertionError):
                self.original_gcp_signature_verifier(with_header({"alg": "RS256", "kid": "key-in-test"}))
        # So does one whose key id is only whitespace: that is a key id, and
        # it is never taken for an empty one.
        for kid in (" ", "  ", chr(9), chr(10), chr(13) + chr(10), chr(0xA0), chr(0x2003)):
            with self.subTest("a key id of whitespace reaches the fetch", kid=ascii(kid)):
                with mock.patch.object(VERIFIER, "fetch_gcp_jwks", fetched):
                    with self.assertRaises(AssertionError):
                        self.original_gcp_signature_verifier(with_header({"alg": "RS256", "kid": kid}))

    def test_a_key_of_another_type_is_refused_for_its_type(self) -> None:
        # The key's type is looked at before anything else in the entry: an
        # entry of another type is refused for that, whatever else it lacks.
        issuer = self.local_issuer()
        good = issuer.parts(self.gcp_receipt_payload())
        entries = {
            "an elliptic-curve key": ({"kty": "EC", "kid": "key-in-test", "crv": "P-256", "x": "AA", "y": "AA"}, "'EC'"),
            "a type in small letters": ({"kty": "rsa", "kid": "key-in-test"}, "'rsa'"),
            "no type": ({"kid": "key-in-test"}, "None"),
            "a type that is a list": ({"kty": ["RSA"], "kid": "key-in-test"}, "['RSA']"),
        }
        for label, (entry, shown) in entries.items():
            for embedded in (False, True):
                with self.subTest(label, embedded=embedded):
                    code, output = issuer.run(good, key_set={"keys": [entry]}, embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertIn(f"[FAIL] unsupported GCP JWT key type: {shown}", output.splitlines())
                    self.assert_only_the_tool_wrote_marks_and_verdict(output)

    # ---- added after the sweep that followed review round six, second part ---

    def receipt_with(
        self,
        *,
        embedded: bool,
        document: bytes | None = None,
        claims_update=None,
        header_updates: dict | None = None,
        signed_by=None,
    ):
        """A receipt in either form with its request and response, and the
        options that verify it: (options, the response stream or None).

        ``claims_update`` changes the claims before they are signed,
        ``header_updates`` the protected header, and ``signed_by`` is a key
        that signs in place of the one the header names.
        """
        from unittest import mock

        named_key = self.private_key
        sign_receipt = self.sign_receipt

        class NamesOneKeyAndSignsWithAnother:
            def public_key(self):
                return named_key.public_key()

            def sign(self, data: bytes) -> bytes:
                return signed_by.sign(data)

        def sign_with_header(claims, *, flattened, attestation, header_updates=None):
            return sign_receipt(
                claims, flattened=flattened, attestation=attestation, header_updates=changed_header
            )

        changed_header = header_updates
        with contextlib.ExitStack() as changes:
            if header_updates is not None:
                changes.enter_context(mock.patch.object(self, "sign_receipt", sign_with_header))
            if signed_by is not None:
                changes.enter_context(
                    mock.patch.object(self, "private_key", NamesOneKeyAndSignsWithAnother())
                )
            if embedded:
                receipt, stream, _att = self.stream_fixture(
                    "sse-data-v1", claims_update=claims_update, attestation=document
                )
                args = self.args(
                    receipt, request_body=b"request", response_stream=stream, allow_unbound=False
                )
                return args, stream
            claims = self.base_claims()
            if claims_update is not None:
                claims_update(claims)
            _receipt, args = self.compact_body_fixture(claims=claims, attestation=document)
            args.allow_unbound = False
            return args, None

    def cannot_read(self, path: str, what: str = "") -> str:
        """The refusal for a file that cannot be read, as the tool words it."""
        try:
            Path(path).read_bytes()
        except OSError as exc:
            return f"[FAIL] cannot read {what}{path!r}: {exc}"
        raise AssertionError(f"{path!r} can be read")

    def test_the_unpinned_image_opt_out_does_not_waive_the_azure_host_data_pin(self) -> None:
        # --allow-unpinned-image is about a GCP image digest. On Azure the
        # workload is named by its host data, and --expected-hostdata stays
        # required: with the opt-out given, a document is still refused when
        # no pin is given, when the pin is empty, and when it is another one.
        issuer = self.local_issuer()
        hostdata = "c3" * 32
        claims = {
            "iss": "https://trusted.attest.azure.net",
            "exp": int(time.time()) + 600,
            "x-ms-attestation-type": "sevsnpvm",
            "x-ms-sevsnpvm-hostdata": hostdata,
        }
        document = ".".join(issuer.parts(claims)).encode("ascii")
        keys = {"keys": [issuer.key_entry()]}
        required = "[FAIL] --expected-hostdata is required to verify an Azure attestation."
        mismatch = "[FAIL] MAA hostdata mismatch:"
        checked = f"[ok] MAA hostdata (SEV-SNP HOST_DATA) {hostdata[:24]}..."
        for embedded in (False, True):
            for allow_unpinned_image in (False, True):
                for label, pin, line in (
                    ("no pin", None, required),
                    ("an empty pin", "", required),
                    ("another pin", "d4" * 32, mismatch),
                    ("a pin of only commas", ",,", mismatch),
                ):
                    with self.subTest(label, embedded=embedded, allow_unpinned_image=allow_unpinned_image):
                        code, output = self.azure_document_run(
                            document,
                            embedded=embedded,
                            key_set=keys,
                            expected_hostdata=pin,
                            allow_unpinned_image=allow_unpinned_image,
                        )
                        self.assertEqual(code, 1, output)
                        self.assertIn(line, output.splitlines())
                        self.assertNotIn(checked, output)
                        self.assert_only_the_tool_wrote_marks_and_verdict(output)
                # Control: with the pin given, that check passes and the
                # report goes on to the next one (this document carries
                # nothing more, so it is refused there).
                with self.subTest("the pin", embedded=embedded, allow_unpinned_image=allow_unpinned_image):
                    code, output = self.azure_document_run(
                        document,
                        embedded=embedded,
                        key_set=keys,
                        expected_hostdata=hostdata,
                        allow_unpinned_image=allow_unpinned_image,
                    )
                    self.assertEqual(code, 1, output)
                    self.assertIn(checked, output.splitlines())
                    self.assertNotIn(required, output)
                    self.assertNotIn(mismatch, output)
                    self.assertTrue(
                        any(line.startswith("[FAIL] MAA token has no usable x-ms-runtime claim") for line in output.splitlines()),
                        output,
                    )

    def test_an_empty_path_for_the_key_document_is_a_path_given_and_not_one_left_out(self) -> None:
        # --attestation "" names a file that cannot be read. Beside a receipt
        # that embeds its document that is not the same as leaving the option
        # out, and beside a compact receipt it is the unreadable file that is
        # reported, not a missing option.
        unreadable = self.cannot_read("")
        stream_receipt, stream, _att = self.stream_fixture("sse-data-v1")
        args = self.args(stream_receipt, request_body=b"request", response_stream=stream)
        with self.subTest("an embedded document, the option left out"):
            code, output = self.verify(args)
            self.assertEqual(code, 0, output)
            self.assertIn("[PASS] loaded embedded gcp-cs-jwt attestation", output.splitlines())
        with self.subTest("an embedded document, an empty path"):
            args.attestation = ""
            code, output = self.verify(args)
            self.assertEqual(code, 1, output)
            self.assertIn(unreadable, output.splitlines())
            self.assertNotIn("loaded embedded", output)
            self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

        _receipt, args = self.compact_body_fixture()
        with self.subTest("a compact receipt, its document given"):
            code, output = self.verify(args)
            self.assertEqual(code, 0, output)
        with self.subTest("a compact receipt, an empty path"):
            args.attestation = ""
            code, output = self.verify(args)
            self.assertEqual(code, 1, output)
            self.assertIn(unreadable, output.splitlines())
            self.assertNotIn("requires --attestation FILE", output)
            self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
        with self.subTest("a compact receipt, the option left out"):
            args.attestation = None
            code, output = self.verify(args)
            self.assertEqual(code, 1, output)
            self.assertIn("[FAIL] compact receipt verification requires --attestation FILE", output.splitlines())
            self.assertNotIn("cannot read", output)

    def test_zero_seconds_of_age_and_an_empty_nonce_are_values_given(self) -> None:
        # --max-age-seconds 0 and --expected-nonce "" are values, not options
        # left out. Zero seconds refuses a receipt that is any older than
        # now, and the empty string is compared like any other nonce.
        issued = 1_700_000_000
        claims = self.base_claims(issued_at=issued)

        def check(now: float, *, max_age_seconds: int | None = None, expected_nonce: str | None = None) -> list[str]:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                VERIFIER.verify_receipt_claims(
                    claims, expected_nonce=expected_nonce, max_age_seconds=max_age_seconds, now=now
                )
            return out.getvalue().splitlines()

        def refused(line: str, now: float, **options) -> None:
            with self.assertRaises(VERIFIER.ReceiptVerificationError) as raised:
                check(now, **options)
            self.assertEqual(str(raised.exception), line)

        window = "[PASS] iat is within the allowed time window"
        future = "iat is more than 60s in the future"
        # No limit given: a receipt of any age.
        self.assertIn(window, check(issued + 10**9))
        # A limit of zero: issued this very second, or up to a minute ahead
        # of this clock, yes; any older, by a second or by half of one, no.
        for now in (issued, issued - 1, issued - 60):
            with self.subTest("zero seconds, not older than now", now=now - issued):
                self.assertIn(window, check(now, max_age_seconds=0))
        for now in (issued + 0.5, issued + 1, issued + 60, issued + 10**6):
            with self.subTest("zero seconds, older than now", now=now - issued):
                refused("receipt is older than --max-age-seconds=0", now, max_age_seconds=0)
        # Any limit: exactly that old passes, a second older does not.
        for limit in (1, 30, 86400):
            with self.subTest("at the limit", limit=limit):
                self.assertIn(window, check(issued + limit, max_age_seconds=limit))
                refused(f"receipt is older than --max-age-seconds={limit}", issued + limit + 1, max_age_seconds=limit)
        # A limit below zero is refused as a limit, whatever the receipt's age.
        for limit in (-1, -30):
            for now in (issued, issued - 30, issued + 30):
                with self.subTest("a limit below zero", limit=limit, now=now - issued):
                    refused("--max-age-seconds must be non-negative", now, max_age_seconds=limit)
        # More than a minute ahead of this clock is refused with or without
        # a limit, and before the limit is looked at.
        for options in ({}, {"max_age_seconds": 0}, {"max_age_seconds": 30}, {"max_age_seconds": -1}):
            with self.subTest("issued in the future", options=options):
                refused(future, issued - 61, **options)
                refused(future, issued - 60.5, **options)
        self.assertIn(window, check(issued - 60))

        matches = "[PASS] nonce matches --expected-nonce"
        no_match = "nonce does not match --expected-nonce"
        self.assertEqual(claims["nonce"], "nonce_123")
        self.assertIn(matches, check(issued, expected_nonce="nonce_123"))
        # None expected: the nonce is not compared and no line says it was.
        self.assertNotIn(matches, check(issued))
        for other in ("", " ", "nonce_123 ", " nonce_123", "NONCE_123", "nonce_12", "nonce_1234"):
            with self.subTest("another nonce expected", expected=other):
                refused(no_match, issued, expected_nonce=other)
        # A receipt whose nonce is the empty string matches "" and no other.
        claims["nonce"] = ""
        self.assertIn(matches, check(issued, expected_nonce=""))
        refused(no_match, issued, expected_nonce="nonce_123")
        self.assertNotIn(matches, check(issued))
        # A receipt without a nonce, or with one that is no string, matches
        # no expected nonce, the empty one included.
        for value in (None, 0, False, [], ["nonce_123"]):
            claims["nonce"] = value
            with self.subTest("a nonce that is no string", nonce=value):
                refused(no_match, issued, expected_nonce="")
                refused(no_match, issued, expected_nonce="nonce_123")
        del claims["nonce"]
        refused(no_match, issued, expected_nonce="")
        self.assertNotIn(matches, check(issued))

        # The same through the command's options: zero and the empty string
        # reach the check as they were given.
        _receipt, args = self.compact_body_fixture(claims=self.base_claims(issued_at=int(time.time()) - 20))
        code, output = self.verify(args)
        self.assertEqual(code, 0, output)
        args.max_age_seconds = 0
        code, output = self.verify(args)
        self.assertEqual(code, 1, output)
        self.assertIn("[FAIL] receipt is older than --max-age-seconds=0", output.splitlines())
        args.max_age_seconds = None
        args.expected_nonce = ""
        code, output = self.verify(args)
        self.assertEqual(code, 1, output)
        self.assertIn("[FAIL] nonce does not match --expected-nonce", output.splitlines())
        args.expected_nonce = "nonce_123"
        code, output = self.verify(args)
        self.assertEqual(code, 0, output)
        self.assertIn(matches, output.splitlines())

    def test_what_is_wrong_with_the_receipt_itself_is_refused_under_every_waiver(self) -> None:
        # --allow-debug and --allow-unpinned-image are about the document,
        # --allow-unbound about a request or response that was left out. None
        # of them waives a check of the receipt itself: with any set of them
        # given, a receipt that cannot be read, has no issuer to compare, is
        # signed by another key, carries another nonce, is too old or names
        # another response is refused, and for that reason. A request or a
        # response left out is waived by --allow-unbound and by nothing else,
        # and the refusal names exactly what was left out.
        from itertools import combinations

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        waivers = ("allow_debug", "allow_unbound", "allow_unpinned_image")
        sets_of_waivers = [
            set(chosen) for size in range(len(waivers) + 1) for chosen in combinations(waivers, size)
        ]
        self.assertEqual(len(sets_of_waivers), 8)
        hint = " (pass --allow-unbound for signature-only inspection)"
        never = None
        another_key = Ed25519PrivateKey.generate()
        other_document = jwt_for_payload({**self.gcp_receipt_payload(), "image_digest": "sha256:other"})
        missing = str(self.root / "no-such-file")

        def set_claim(name: str, value: object):
            def update(claims: dict) -> None:
                claims[name] = value

            return update

        def option(name: str, value: object):
            def change(args, _stream, _embedded: bool) -> None:
                setattr(args, name, value)

            return change

        def another_response(args, stream, embedded: bool) -> None:
            if embedded:
                changed = stream.replace(b'{"delta":"one"}', b'{"delta":"uno"}')
                self.assertNotEqual(changed, stream)
                args.response_stream = self.write("stream.other", changed)
            else:
                args.response_body = self.write("response.other", b"another response")

        def response_not_there(args, _stream, embedded: bool) -> None:
            setattr(args, "response_stream" if embedded else "response_body", missing)

        def no_response(args, _stream, _embedded: bool) -> None:
            args.response_body = None
            args.response_stream = None

        def neither(args, _stream, _embedded: bool) -> None:
            args.request_body = None
            args.response_body = None
            args.response_stream = None

        def another_request(args, _stream, _embedded: bool) -> None:
            args.request_body = self.write("request.other", b"another request")

        def another_document(args, _stream, _embedded: bool) -> None:
            args.attestation = self.write("attestation.other", other_document)

        def said(words: str):
            return lambda _args, _embedded: words

        def begins(words: str):
            return lambda _args, _embedded: (words,)

        # What is wrong: how the receipt is made, what is changed in the
        # options, the one [FAIL] line (a tuple: how the line begins), the
        # waivers it takes to pass (never: no set of them), and the forms of
        # receipt it applies to (None: both).
        faults: dict[str, tuple] = {
            "nothing": ({}, None, None, set(), None),
            "a receipt file that is not there": (
                {}, option("verify_receipt", missing),
                lambda _args, _embedded: self.cannot_read(missing, "receipt file "), never, None,
            ),
            "a receipt file that is not a receipt": (
                {}, lambda args, _stream, _embedded: setattr(
                    args, "verify_receipt", self.write("receipt.other", b"not-a-receipt")
                ),
                said("[FAIL] compact JWS must have exactly three non-empty segments"), never, None,
            ),
            "no issuer to expect": (
                {}, option("expected_issuer", None),
                said("[FAIL] --expected-issuer is required (spec §8.1)"), never, None,
            ),
            "an issuer to expect that is not an origin": (
                {}, option("expected_issuer", "http://api.test.invalid"),
                said("[FAIL] --expected-issuer check failed: origin must use https"), never, None,
            ),
            "a receipt issuer that is not text": (
                {"claims_update": set_claim("iss", 5)}, None,
                said("[FAIL] iss check failed: receipt issuer is not a string"), never, None,
            ),
            "a receipt issuer that is not an origin": (
                {"claims_update": set_claim("iss", "http://api.test.invalid")}, None,
                said("[FAIL] iss check failed: origin must use https"), never, None,
            ),
            "another receipt issuer": (
                {"claims_update": set_claim("iss", "https://other.test.invalid")}, None,
                said(
                    "[FAIL] iss check failed: receipt issuer 'https://other.test.invalid' does not "
                    "equal --expected-issuer 'https://api.test.invalid'"
                ),
                never, None,
            ),
            "a protected header of another type": (
                {"header_updates": {"typ": "another-type"}}, None,
                said(f"[FAIL] protected header typ must be {VERIFIER.RECEIPT_TYPE!r}"), never, None,
            ),
            "a signature made with another key": (
                {"signed_by": another_key}, None,
                begins("[FAIL] Ed25519 signature verification failed: "), never, None,
            ),
            "another version of receipt": (
                {"claims_update": set_claim("rv", 2)}, None, said("[FAIL] rv must equal 1"), never, None,
            ),
            "a receipt older than allowed": (
                {"claims_update": set_claim("iat", int(time.time()) - 1_000)},
                option("max_age_seconds", 10),
                said("[FAIL] receipt is older than --max-age-seconds=10"), never, None,
            ),
            "another nonce than the expected one": (
                {}, option("expected_nonce", "another-nonce"),
                said("[FAIL] nonce does not match --expected-nonce"), never, None,
            ),
            "another request than the one hashed": (
                {}, another_request,
                lambda args, _embedded: (
                    f"[FAIL] req.hash does not match the exact bytes in {args.request_body!r}"
                ),
                never, None,
            ),
            "a request that is not there": (
                {}, option("request_body", missing),
                lambda _args, _embedded: self.cannot_read(missing), never, None,
            ),
            "another response than the one hashed": (
                {}, another_response,
                lambda args, embedded: (
                    "[FAIL] resp.hash does not match the captured SSE hash domain"
                    if embedded
                    else f"[FAIL] resp.hash does not match the exact bytes in {args.response_body!r}"
                ),
                never, None,
            ),
            "a response that is not there": (
                {}, response_not_there, lambda _args, _embedded: self.cannot_read(missing), never, None,
            ),
            "a response body given for a receipt of a stream": (
                {}, lambda args, _stream, _embedded: setattr(
                    args, "response_body", self.write("response.bin", b"response")
                ),
                said("[FAIL] resp.of must be 'body'"), never, True,
            ),
            "a response stream given for a receipt of a body": (
                {}, lambda args, _stream, _embedded: setattr(
                    args, "response_stream", self.write("stream.sse", b"data: {}\n\n")
                ),
                said("[FAIL] resp.of must be 'sse-data-v1' or 'sse-events-v1' for --response-stream"),
                never, False,
            ),
            "no document for a receipt that carries none": (
                {}, option("attestation", None),
                said("[FAIL] compact receipt verification requires --attestation FILE"), never, False,
            ),
            "another document than the one the receipt names": (
                {}, another_document,
                lambda _args, embedded: (
                    "[FAIL] --attestation does not match the flattened receipt's embedded attestation"
                    if embedded
                    else "[FAIL] att_sha256 does not match the exact --attestation file bytes"
                ),
                never, None,
            ),
            "a document that is not there": (
                {}, option("attestation", missing),
                lambda _args, _embedded: self.cannot_read(missing), never, None,
            ),
            "no request is given": (
                {}, option("request_body", None),
                said(f"[FAIL] binding check failed: missing --request-body{hint}"), {"allow_unbound"}, None,
            ),
            "no response is given": (
                {}, no_response,
                said(f"[FAIL] binding check failed: missing --response-body/--response-stream{hint}"),
                {"allow_unbound"}, None,
            ),
            "neither is given": (
                {}, neither,
                said(
                    "[FAIL] binding check failed: missing --request-body and "
                    f"--response-body/--response-stream{hint}"
                ),
                {"allow_unbound"}, None,
            ),
        }
        refused = passed = 0
        for label, (made, change, line_for, needed, only_form) in faults.items():
            for embedded in (False, True):
                if only_form is not None and only_form is not embedded:
                    continue
                for given in sets_of_waivers:
                    with self.subTest(label, embedded=embedded, waivers=sorted(given)):
                        args, stream = self.receipt_with(embedded=embedded, **made)
                        if change is not None:
                            change(args, stream, embedded)
                        for waiver in waivers:
                            setattr(args, waiver, waiver in given)
                        code, output = self.verify(args)
                        lines = output.splitlines()
                        if needed is not never and needed <= given:
                            self.assertEqual(code, 0, output)
                            self.assertEqual(lines[-2:], ["", "Receipt verification PASSED."])
                            self.assertEqual([line for line in lines if line.startswith("[FAIL]")], [])
                            passed += 1
                            continue
                        self.assertEqual(code, 1, output)
                        self.assertEqual(lines[-2:], ["", "Receipt verification FAILED."])
                        self.assertNotIn("Receipt verification PASSED", output)
                        marked = [line for line in lines if line.startswith("[FAIL]")]
                        self.assertEqual(len(marked), 1, output)
                        self.assertEqual(lines[-3], marked[0])
                        expected = line_for(args, embedded)
                        if isinstance(expected, tuple):
                            self.assertTrue(marked[0].startswith(expected[0]), output)
                        else:
                            self.assertEqual(marked[0], expected)
                        refused += 1
        # Every case above ran: 18 refused in both forms and 3 in one, under
        # 8 sets of waivers; the 3 a waiver covers refused under the 4 sets
        # without it and passed under the 4 with it; the good receipt passed.
        self.assertEqual(refused, (18 * 2 + 3) * 8 + 3 * 2 * 4)
        self.assertEqual(passed, 2 * 8 + 3 * 2 * 4)

    def test_the_first_thing_wrong_in_the_order_of_checks_is_the_one_reported(self) -> None:
        # A receipt with several things wrong is refused for the first of
        # them in the order the checks are made, and a line that reports a
        # check as passed is printed only when that check was made and
        # passed, before the refusal. Starting from a receipt with
        # everything wrong, each thing is put right in turn, and each time
        # the whole report is compared: the lines earned so far, the next
        # refusal, and the verdict.
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        another_key = Ed25519PrivateKey.generate()
        good_payload = self.gcp_receipt_payload()
        missing = str(self.root / "no-such-receipt.jws")
        hint = " (pass --allow-unbound for signature-only inspection)"
        labelled = "[PASS] receipt public-key commitment is present as labelled GCP eat_nonce entry (rkv1)"
        report = {
            False: [
                "[PASS] parsed compact JWS envelope",
                "[PASS] iss matches --expected-issuer",
                "[PASS] protected header, Ed25519 JWK, and kid are valid",
                "[PASS] Ed25519 signature is valid",
                "[PASS] receipt version rv=1",
                "[PASS] iat is within the allowed time window",
                "[PASS] upstream claim is structurally valid",
                "[PASS] req.hash matches exact body bytes",
                "[PASS] resp.hash matches exact body bytes",
                "[PASS] att_sha256 matches the exact attestation file bytes",
                "[PASS] GCP image_digest matches --expect-digest (sha256:receipt-test...)",
                "[ok] GCP dbgstat not enabled (['disabled'])",
                "[PASS] gcp-cs-jwt attestation signature chain and evidence checks passed",
                labelled,
            ],
            True: [
                "[PASS] parsed flattened JWS envelope",
                "[PASS] iss matches --expected-issuer",
                "[PASS] protected header, Ed25519 JWK, and kid are valid",
                "[PASS] Ed25519 signature is valid",
                "[PASS] receipt version rv=1",
                "[PASS] iat is within the allowed time window",
                "[PASS] upstream claim is structurally valid",
                "[PASS] req.hash matches exact body bytes",
                "[PASS] receipt event is last before [DONE] and matches RECEIPT_FILE",
                "[PASS] resp.events matches 2 hashed events",
                "[PASS] resp.hash matches sse-data-v1 over 2 events",
                "[PASS] loaded embedded gcp-cs-jwt attestation",
                "[PASS] GCP image_digest matches --expect-digest (sha256:receipt-test...)",
                "[ok] GCP dbgstat not enabled (['disabled'])",
                "[PASS] gcp-cs-jwt attestation signature chain and evidence checks passed",
                labelled,
            ],
        }
        # In the order the checks are made: what is wrong, the refusal for
        # it (a tuple: how the line begins), and how many lines of the good
        # report were earned before it, for a receipt that carries no
        # document and for one that does.
        steps: list[tuple[str, object, int, int]] = [
            ("the receipt file is not there", None, 0, 0),
            ("the receipt file is not a receipt", "[FAIL] compact JWS must have exactly three non-empty segments", 0, 0),
            (
                "nothing is given to bind it to",
                f"[FAIL] binding check failed: missing --request-body and --response-body/--response-stream{hint}",
                1, 1,
            ),
            ("no issuer is expected", "[FAIL] --expected-issuer is required (spec §8.1)", 1, 1),
            (
                "the issuer to expect is not an origin",
                "[FAIL] --expected-issuer check failed: origin must use https", 1, 1,
            ),
            ("the receipt issuer is not text", "[FAIL] iss check failed: receipt issuer is not a string", 1, 1),
            ("the receipt issuer is not an origin", "[FAIL] iss check failed: origin must use https", 1, 1),
            (
                "the receipt issuer is another",
                "[FAIL] iss check failed: receipt issuer 'https://other.test.invalid' does not equal "
                "--expected-issuer 'https://api.test.invalid'",
                1, 1,
            ),
            (
                "the protected header is of another type",
                f"[FAIL] protected header typ must be {VERIFIER.RECEIPT_TYPE!r}", 2, 2,
            ),
            ("the signature was made with another key", ("[FAIL] Ed25519 signature verification failed: ",), 3, 3),
            ("the nonce is another", "[FAIL] nonce does not match --expected-nonce", 6, 6),
            ("the request is another", None, 7, 7),
            ("the response body is wrong", None, 8, 8),
            ("the response stream is wrong", None, 9, 10),
            ("the document is another", None, 9, 11),
            ("the document is for another audience", "[FAIL] GCP audience mismatch: ['another-audience']", 10, 12),
            (
                "the document commits to another key",
                "[FAIL] GCP attestation top-level eat_nonce does not carry the labelled receipt-key entry "
                "(rkv1<lowercase-hex>); plain hex(C) is no longer accepted, and documents minted by "
                "gateway images older than this change cannot be used",
                13, 15,
            ),
        ]
        names = [name for name, _line, _compact, _embedded in steps]
        self.assertEqual(len(set(names)), len(names))

        def build(wrong: set[str], embedded: bool):
            self.assertLessEqual(wrong, set(names))
            payload = dict(good_payload)
            if "the document is for another audience" in wrong:
                payload["aud"] = ["another-audience"]
            if "the document commits to another key" in wrong:
                payload["eat_nonce"] = ["11" * 32, "ab" * 32, "cd" * 32, "rkv1" + "cd" * 32]
            issuer: object = None
            if "the receipt issuer is not text" in wrong:
                issuer = 5
            elif "the receipt issuer is not an origin" in wrong:
                issuer = "http://api.test.invalid"
            elif "the receipt issuer is another" in wrong:
                issuer = "https://other.test.invalid"

            def claims_update(claims: dict) -> None:
                if issuer is not None:
                    claims["iss"] = issuer

            args, stream = self.receipt_with(
                embedded=embedded,
                document=jwt_for_payload(payload),
                claims_update=claims_update,
                header_updates=(
                    {"typ": "another-type"} if "the protected header is of another type" in wrong else None
                ),
                signed_by=another_key if "the signature was made with another key" in wrong else None,
            )
            said: dict[str, str] = {}
            if "the document is another" in wrong:
                args.attestation = self.write(
                    "attestation.other", jwt_for_payload({**good_payload, "image_digest": "sha256:other"})
                )
                said["the document is another"] = (
                    "[FAIL] --attestation does not match the flattened receipt's embedded attestation"
                    if embedded
                    else "[FAIL] att_sha256 does not match the exact --attestation file bytes"
                )
            if "the response stream is wrong" in wrong:
                if embedded:
                    changed = stream.replace(b'{"delta":"one"}', b'{"delta":"uno"}')
                    self.assertNotEqual(changed, stream)
                    args.response_stream = self.write("stream.other", changed)
                    said["the response stream is wrong"] = (
                        "[FAIL] resp.hash does not match the captured SSE hash domain"
                    )
                else:
                    args.response_stream = self.write("stream.sse", b"data: {}\n\n")
                    said["the response stream is wrong"] = (
                        "[FAIL] resp.of must be 'sse-data-v1' or 'sse-events-v1' for --response-stream"
                    )
            if "the response body is wrong" in wrong:
                if embedded:
                    args.response_body = self.write("response.bin", b"response")
                    said["the response body is wrong"] = "[FAIL] resp.of must be 'body'"
                else:
                    args.response_body = self.write("response.other", b"another response")
                    said["the response body is wrong"] = (
                        f"[FAIL] resp.hash does not match the exact bytes in {args.response_body!r}"
                    )
            if "the request is another" in wrong:
                args.request_body = self.write("request.other", b"another request")
                said["the request is another"] = (
                    f"[FAIL] req.hash does not match the exact bytes in {args.request_body!r}"
                )
            if "the nonce is another" in wrong:
                args.expected_nonce = "another-nonce"
            if "no issuer is expected" in wrong:
                args.expected_issuer = None
            elif "the issuer to expect is not an origin" in wrong:
                args.expected_issuer = "http://api.test.invalid"
            if "nothing is given to bind it to" in wrong:
                args.request_body = None
                args.response_body = None
                args.response_stream = None
            if "the receipt file is not a receipt" in wrong:
                args.verify_receipt = self.write("receipt.other", b"not-a-receipt")
            if "the receipt file is not there" in wrong:
                args.verify_receipt = missing
                said["the receipt file is not there"] = self.cannot_read(missing, "receipt file ")
            return args, said

        for embedded in (False, True):
            good = report[embedded]
            for first, (name, line, earned_compact, earned_embedded) in enumerate(steps):
                with self.subTest(name, embedded=embedded):
                    args, said = build(set(names[first:]), embedded)
                    code, output = self.verify(args)
                    lines = output.splitlines()
                    earned = earned_embedded if embedded else earned_compact
                    expected = line if line is not None else said[name]
                    self.assertEqual(code, 1, output)
                    self.assertEqual(lines[:-3], good[:earned], output)
                    if isinstance(expected, tuple):
                        self.assertTrue(lines[-3].startswith(expected[0]), output)
                    else:
                        self.assertEqual(lines[-3], expected, output)
                    self.assertEqual(lines[-2:], ["", "Receipt verification FAILED."])
            with self.subTest("nothing is wrong", embedded=embedded):
                args, said = build(set(), embedded)
                self.assertEqual(said, {})
                code, output = self.verify(args)
                self.assertEqual(code, 0, output)
                self.assertEqual(output.splitlines(), [*good, "", "Receipt verification PASSED."])

        # The line for a nonce that matches is earned in its place too.
        for embedded in (False, True):
            with self.subTest("the expected nonce is the receipt's", embedded=embedded):
                args, _said = build(set(), embedded)
                args.expected_nonce = "nonce_123"
                code, output = self.verify(args)
                good = report[embedded]
                self.assertEqual(code, 0, output)
                self.assertEqual(
                    output.splitlines(),
                    [*good[:6], "[PASS] nonce matches --expected-nonce", *good[6:], "", "Receipt verification PASSED."],
                )

        # A document supplied beside a receipt that carries the same one is
        # compared with it, and that line is earned in its place.
        args, _said = build(set(), True)
        args.attestation = self.write("attestation.same", jwt_for_payload(good_payload))
        code, output = self.verify(args)
        good = report[True]
        self.assertEqual(code, 0, output)
        self.assertEqual(
            output.splitlines(),
            [
                *good[:11],
                "[PASS] supplied attestation matches the embedded attestation",
                *good[11:],
                "",
                "Receipt verification PASSED.",
            ],
        )

    def test_a_waiver_changes_no_other_refusal_and_no_word_of_it(self) -> None:
        # Under every set of the three waivers, what is wrong with the
        # document is refused in the same words. A waiver takes away the one
        # refusal it names; it changes no word of any other, and no order:
        # of two things wrong, the first in the order of checks is reported.
        from itertools import combinations
        from unittest import mock

        good = self.gcp_receipt_payload()
        hex_c = self.commitment().hex()
        debug = {**good, "dbgstat": "enabled"}
        no_image = {name: value for name, value in good.items() if name != "image_digest"}
        unlabelled = ["11" * 32, "ab" * 32, hex_c]
        waivers = ("allow_debug", "allow_unbound", "allow_unpinned_image")
        sets_of_waivers = [
            set(chosen) for size in range(len(waivers) + 1) for chosen in combinations(waivers, size)
        ]
        self.assertEqual(len(sets_of_waivers), 8)

        requires_pin = (
            "[FAIL] GCP receipt verification requires --expect-digest to pin the Confidential Space "
            "image_digest (without an image pin any Confidential Space workload could mint the "
            "attestation; pass --allow-unpinned-image to knowingly allow an unpinned image)"
        )
        no_claim = (
            "[FAIL] GCP attestation has no usable image_digest claim (got None); "
            "--allow-unpinned-image waives the pin, not the claim"
        )
        not_labelled = (
            "[FAIL] GCP attestation top-level eat_nonce does not carry the labelled receipt-key entry "
            "(rkv1<lowercase-hex>); plain hex(C) is no longer accepted, and documents minted by "
            "gateway images older than this change cannot be used"
        )
        unknown_issuer = (
            "[FAIL] unknown JWT attestation issuer — not GCP Confidential Space "
            f"({VERIFIER.GCP_ISSUER}) and not Microsoft Azure Attestation "
            f"(https://<instance>{VERIFIER.MAA_ISSUER_HOST_SUFFIX}): 'https://issuer.test.invalid'"
        )
        other_issuer = "[FAIL] GCP issuer mismatch: 'https://issuer.test.invalid'"
        other_audience = "[FAIL] GCP audience mismatch: ['another-audience']"
        other_image = (
            "[FAIL] image_digest mismatch: attestation='sha256:receipt-test', expected one of ['sha256:another']"
        )
        no_device = "[FAIL] device-blob hash is not bound in GCP attestation"
        debugged = "[FAIL] Confidential Space debug status is enabled: ['enabled']"
        other_cloud = "[FAIL] --expected-pcr0 was supplied, but this attestation came from GCP."
        refused_signature = "[FAIL] GCP JWT kid not found in issuer JWKS: refused-in-test"

        def refusing_signature(_blob: bytes) -> None:
            sys.exit(refused_signature)

        def always(words: str):
            return lambda _given, _embedded: words

        def unless(waiver: str, words: str, then: str | None = None):
            return lambda given, _embedded: then if waiver in given else words

        # What is wrong: the document's claims, the options changed, whether
        # the signature check accepts, and the one [FAIL] line for a set of
        # waivers and a form of receipt (None: the receipt passes).
        cases: dict[str, tuple] = {
            "nothing": (good, {}, True, always(None)),
            "another token issuer": (
                {**good, "iss": "https://issuer.test.invalid"}, {}, True,
                # A document supplied as a file is sorted by its issuer first.
                lambda _given, embedded: other_issuer if embedded else unknown_issuer,
            ),
            "another audience": ({**good, "aud": ["another-audience"]}, {}, True, always(other_audience)),
            "a pin with nothing in it": (
                good, {"expect_digest": " , ,"}, True,
                always("[FAIL] expected image digest pin is empty or malformed"),
            ),
            "another image than the pinned one": (good, {"expect_digest": "sha256:another"}, True, always(other_image)),
            "a token that names no image": (
                no_image, {}, True,
                always("[FAIL] image_digest mismatch: attestation=None, expected one of ['sha256:receipt-test']"),
            ),
            "a token that names no image, and no pin": (
                no_image, {"expect_digest": None}, True, unless("allow_unpinned_image", requires_pin, no_claim),
            ),
            "no image is pinned": (good, {"expect_digest": None}, True, unless("allow_unpinned_image", requires_pin)),
            "a device hash the token does not hold": (good, {"device_blob_sha": "ef" * 32}, True, always(no_device)),
            "a pin of another cloud": (good, {"expected_pcr0": "ab" * 48}, True, always(other_cloud)),
            "a workload that can be debugged": (debug, {}, True, unless("allow_debug", debugged)),
            "only the unlabelled commitment": ({**good, "eat_nonce": unlabelled}, {}, True, always(not_labelled)),
            "a signature check that refuses": (good, {}, False, always(refused_signature)),
            # Two things wrong.
            "another token issuer, and another audience": (
                {**good, "iss": "https://issuer.test.invalid", "aud": ["another-audience"]}, {}, True,
                lambda _given, embedded: other_issuer if embedded else unknown_issuer,
            ),
            "a refused signature, and another token issuer": (
                {**good, "iss": "https://issuer.test.invalid"}, {}, False,
                lambda _given, embedded: refused_signature if embedded else unknown_issuer,
            ),
            "a refused signature, and another audience": (
                {**good, "aud": ["another-audience"]}, {}, False, always(refused_signature),
            ),
            "a pin of another cloud, and another audience": (
                {**good, "aud": ["another-audience"]}, {"expected_pcr0": "ab" * 48}, True, always(other_cloud),
            ),
            "a pin of another cloud, and a refused signature": (
                good, {"expected_pcr0": "ab" * 48}, False, always(other_cloud),
            ),
            "another audience, and no image pinned": (
                {**good, "aud": ["another-audience"]}, {"expect_digest": None}, True, always(other_audience),
            ),
            "another image, and a device hash the token does not hold": (
                good, {"expect_digest": "sha256:another", "device_blob_sha": "ef" * 32}, True, always(other_image),
            ),
            "no image pinned, and a device hash the token does not hold": (
                good, {"expect_digest": None, "device_blob_sha": "ef" * 32}, True,
                unless("allow_unpinned_image", requires_pin, no_device),
            ),
            "debugging, and a device hash the token does not hold": (
                debug, {"device_blob_sha": "ef" * 32}, True, always(no_device),
            ),
            "debugging, and another image than the pinned one": (
                debug, {"expect_digest": "sha256:another"}, True, always(other_image),
            ),
            "debugging, and no image pinned": (
                debug, {"expect_digest": None}, True,
                lambda given, _embedded: (
                    requires_pin if "allow_unpinned_image" not in given
                    else debugged if "allow_debug" not in given
                    else None
                ),
            ),
            "debugging, and only the unlabelled commitment": (
                {**debug, "eat_nonce": unlabelled}, {}, True, unless("allow_debug", debugged, not_labelled),
            ),
        }
        refused = passed = 0
        for label, (payload, options, signature_accepts, line_for) in cases.items():
            document = jwt_for_payload(payload)
            for embedded in (False, True):
                for given in sets_of_waivers:
                    with self.subTest(label, embedded=embedded, waivers=sorted(given)):
                        args, _stream = self.receipt_with(embedded=embedded, document=document)
                        for name, value in options.items():
                            setattr(args, name, value)
                        for waiver in waivers:
                            setattr(args, waiver, waiver in given)
                        check = (lambda _blob: None) if signature_accepts else refusing_signature
                        with mock.patch.object(VERIFIER, "verify_gcp_jwt_signature", check):
                            code, output = self.verify(args)
                        lines = output.splitlines()
                        marked = [line for line in lines if line.startswith("[FAIL]")]
                        expected = line_for(given, embedded)
                        if expected is None:
                            self.assertEqual(code, 0, output)
                            self.assertEqual(marked, [])
                            self.assertEqual(lines[-2:], ["", "Receipt verification PASSED."])
                            passed += 1
                        else:
                            self.assertEqual(code, 1, output)
                            self.assertEqual(marked, [expected], output)
                            self.assertEqual(lines[-2:], ["", "Receipt verification FAILED."])
                            self.assertNotIn("Receipt verification PASSED", output)
                            refused += 1
        # 25 cases in two forms under 8 sets of waivers. Passing: the good
        # receipt under all 8, an unpinned image and a workload that can be
        # debugged under the 4 that waive each, both at once under the 2.
        self.assertEqual(passed, 2 * (8 + 4 + 4 + 2))
        self.assertEqual(refused + passed, 25 * 2 * 8)

    def test_a_key_whose_numbers_are_not_text_is_refused_by_name(self) -> None:
        # The key set gives a key's modulus and exponent as base64url text.
        # An entry that gives a number, a list, an object, a truth value or
        # nothing there is refused by name: it is never read through its
        # text form, and no error of a library gets out in its place.
        from unittest import mock

        issuer = self.local_issuer()
        good = issuer.parts(self.gcp_receipt_payload())
        entry = issuer.key_entry()
        refusal = "[FAIL] JWT signing key has no modulus and exponent as text"
        for embedded in (False, True):
            with self.subTest("the key as it is published", embedded=embedded):
                code, output = issuer.run(good, key_set={"keys": [entry]}, embedded=embedded)
                self.assertEqual(code, 0, output)
        not_text: dict[str, object] = {
            "a number": 65537,
            "zero": 0,
            "a fraction": 2.5,
            "true": True,
            "false": False,
            "nothing": None,
            "a list holding the text": [entry["e"]],
            "an object": {"value": entry["e"]},
        }
        cases: dict[str, dict] = {}
        for name in ("n", "e"):
            cases[f"no {name} at all"] = {key: value for key, value in entry.items() if key != name}
            for label, value in not_text.items():
                cases[f"{name} is {label}"] = {**entry, name: value}
        cases["neither n nor e"] = {key: value for key, value in entry.items() if key not in ("n", "e")}
        cases["n and e are numbers"] = {**entry, "n": 123, "e": 65537}
        self.assertEqual(len(cases), 20)
        for label, changed in cases.items():
            with self.subTest(label, called="directly"):
                with self.assertRaises(SystemExit) as raised:
                    VERIFIER.rsa_key_from_jwk(changed)
                self.assertEqual(str(raised.exception), refusal)
            for embedded in (False, True):
                with self.subTest(label, embedded=embedded):
                    code, output = issuer.run(good, key_set={"keys": [changed]}, embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertIn(refusal, output.splitlines())
                    self.assertNotIn("signature validates", output)
                    self.assert_only_the_tool_wrote_marks_and_verdict(output)
        # The type of key is looked at first, and text is read as it is.
        with self.assertRaises(SystemExit) as raised:
            VERIFIER.rsa_key_from_jwk({"kty": "EC", "n": 1, "e": 2})
        self.assertEqual(str(raised.exception), "[FAIL] unsupported GCP JWT key type: 'EC'")
        key = VERIFIER.rsa_key_from_jwk(entry)
        self.assertEqual(key.public_numbers(), issuer.key.public_key().public_numbers())
        # A key of the other cloud's token with its numbers as text is read
        # the same way; one that gives a number there is refused by the name
        # above.
        self.assertEqual(
            VERIFIER.rsa_key_from_maa_jwk(entry).public_numbers(), issuer.key.public_key().public_numbers()
        )
        with self.assertRaises(SystemExit) as raised:
            VERIFIER.rsa_key_from_maa_jwk({**entry, "n": 123})
        self.assertEqual(str(raised.exception), refusal)

    def test_each_other_spelling_of_each_last_character_of_the_signature_is_refused(self) -> None:
        # The last character of a 256-byte signature holds its last two bits,
        # so it is one of four characters, and each has fifteen others that
        # decode to the same bytes. All sixty are refused: the part is
        # compared with its one spelling, never ordered against it (some of
        # the fifteen sort before the true character and some after it).
        from unittest import mock

        issuer = self.local_issuer()
        payload = self.gcp_receipt_payload()
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        by_last: dict[str, list[str]] = {}
        for attempt in range(400):
            signed = issuer.parts({**payload, "attempt": attempt})
            by_last.setdefault(signed[2][-1], signed)
            if len(by_last) == 4:
                break
        self.assertEqual(sorted(by_last), ["A", "Q", "g", "w"])
        not_canonical = "[FAIL] GCP JWT signature part is not canonical unpadded base64url"
        published = {"keys": [issuer.key_entry()]}

        def check(token_parts: list[str]) -> None:
            with (
                mock.patch.object(VERIFIER, "fetch_gcp_jwks", lambda: published),
                contextlib.redirect_stdout(io.StringIO()),
            ):
                self.original_gcp_signature_verifier(".".join(token_parts).encode("ascii"))

        refused = 0
        sorts = {"before": 0, "after": 0}
        for last_character, signed in sorted(by_last.items()):
            signature = signed[2]
            with self.subTest("as it was signed", last=last_character):
                check(signed)
            first = alphabet.index(last_character)
            self.assertEqual(first % 16, 0)
            for extra in range(1, 16):
                written = alphabet[first + extra]
                other = signature[:-1] + written
                with self.subTest(last=last_character, written=written):
                    self.assertEqual(VERIFIER.b64url_decode(other), VERIFIER.b64url_decode(signature))
                    with self.assertRaises(SystemExit) as raised:
                        check([signed[0], signed[1], other])
                    self.assertEqual(str(raised.exception), not_canonical)
                    refused += 1
                    sorts["before" if written < last_character else "after"] += 1
        self.assertEqual(refused, 60)
        # "w" is followed in the alphabet by x, y, z and then by the digits,
        # "-" and "_", which all sort before it.
        self.assertEqual(sorts, {"before": 12, "after": 48})
        # The same through a receipt, in both forms, for one character that
        # sorts before the true one and one that sorts after it.
        signed = by_last["w"]
        for written in ("0", "x"):
            other = signed[2][:-1] + written
            for embedded in (False, True):
                with self.subTest("through a receipt", written=written, embedded=embedded):
                    code, output = issuer.run([signed[0], signed[1], other], embedded=embedded)
                    self.assertEqual(code, 1, output)
                    self.assertIn(not_canonical, output.splitlines())
                    self.assertNotIn("signature validates", output)
                    self.assert_only_the_tool_wrote_marks_and_verdict(output)

    def test_a_key_whose_numbers_are_text_that_is_no_number_is_refused_modulus_first(self) -> None:
        # Text is read as it is: an empty text, or text that is not
        # base64url, is not "no text" and is not refused by that name. The
        # decoder or the key arithmetic refuses it, the modulus is read
        # before the exponent, and through a receipt the refusal is still one
        # line and a verdict, never a traceback.
        issuer = self.local_issuer()
        good = issuer.parts(self.gcp_receipt_payload())
        entry = issuer.key_entry()
        by_name = "[FAIL] JWT signing key has no modulus and exponent as text"
        cases: dict[str, tuple[dict, str]] = {
            "an empty modulus": ({**entry, "n": ""}, ""),
            "an empty exponent": ({**entry, "e": ""}, ""),
            "both empty": ({**entry, "n": "", "e": ""}, ""),
            "a modulus of one character": ({**entry, "n": "A"}, "data characters (1)"),
            "an exponent of one character": ({**entry, "e": "A"}, "data characters (1)"),
            "a modulus of one character and an exponent of five": (
                {**entry, "n": "A", "e": "AAAAA"},
                "data characters (1)",
            ),
            "a modulus of five characters and an exponent of one": (
                {**entry, "n": "AAAAA", "e": "A"},
                "data characters (5)",
            ),
            # A letter outside ASCII is refused, not passed over. With four
            # of them the padding still fits, so a decoder that skipped them
            # would read the true number (the control below).
            "a modulus with a letter outside ASCII in it": (
                {**entry, "n": entry["n"][:100] + "\u00e9" + entry["n"][100:]},
                "'ascii' codec can't encode",
            ),
            "a modulus with four letters outside ASCII in it": (
                {**entry, "n": entry["n"][:100] + "\u00e9" * 4 + entry["n"][100:]},
                "'ascii' codec can't encode",
            ),
            "a modulus followed by four letters outside Latin-1": (
                {**entry, "n": entry["n"] + "\u0416" * 4},
                "'ascii' codec can't encode",
            ),
            "an exponent followed by four letters outside ASCII": (
                {**entry, "e": entry["e"] + "\u00e9" * 4},
                "'ascii' codec can't encode",
            ),
            # Nor is whitespace outside ASCII trimmed away first: with four
            # no-break spaces around it the padding still fits.
            "a modulus between four no-break spaces": (
                {**entry, "n": "\u00a0\u00a0" + entry["n"] + "\u00a0\u00a0"},
                "'ascii' codec can't encode",
            ),
            "an exponent followed by four no-break spaces": (
                {**entry, "e": entry["e"] + "\u00a0" * 4},
                "'ascii' codec can't encode",
            ),
        }
        self.assertEqual(("\u00a0\u00a0" + entry["n"] + "\u00a0\u00a0").strip(), entry["n"])
        # Control: Python's own decoder passes over those letters once they
        # are bytes, and then reads the true number.
        for name in ("n", "e"):
            true_number = entry[name]
            with_letters = true_number[:1] + "\u00e9" * 4 + true_number[1:]
            padding = "=" * (-len(with_letters) % 4)
            self.assertEqual(padding, "=" * (-len(true_number) % 4))
            self.assertEqual(
                base64.urlsafe_b64decode((with_letters + padding).encode("utf-8")),
                base64.urlsafe_b64decode(true_number + padding),
            )
        for label, (changed, said) in cases.items():
            with self.subTest(label, called="directly"):
                with self.assertRaises(ValueError) as raised:
                    VERIFIER.rsa_key_from_jwk(changed)
                self.assertIn(said, str(raised.exception))
                self.assertNotIn("has no modulus", str(raised.exception))
            for embedded in (False, True):
                with self.subTest(label, embedded=embedded):
                    code, output = issuer.run(good, key_set={"keys": [changed]}, embedded=embedded)
                    self.assertEqual(code, 1, output)
                    lines = output.splitlines()
                    self.assertNotIn(by_name, lines)
                    refusals = [line for line in lines if line.startswith("[FAIL]")]
                    self.assertEqual(len(refusals), 1, output)
                    self.assertTrue(refusals[0].startswith("[FAIL] receipt verification error: "), output)
                    self.assertIn(said, refusals[0])
                    self.assertEqual(lines[-1], "Receipt verification FAILED.")
                    self.assertNotIn("signature validates", output)
                    self.assertNotIn("Traceback", output)

    def test_a_token_with_an_empty_header_or_empty_claims_is_refused_for_what_it_lacks(self) -> None:
        # An empty object is an object. A token whose header is {} is refused
        # for the algorithm it does not name, and one whose claims are {} for
        # the issuer it does not name: neither is called "not an object".
        issuer = self.local_issuer()
        payload = self.gcp_receipt_payload()
        not_an_object = ("[FAIL] JWT header is not an object", "[FAIL] JWT payload is not an object")
        empty_header = issuer.parts(payload, header=b"{}")
        self.assertEqual(empty_header[0], "e30")
        for embedded in (False, True):
            with self.subTest("an empty header", embedded=embedded):
                code, output = issuer.run(empty_header, embedded=embedded)
                self.assertEqual(code, 1, output)
                lines = output.splitlines()
                self.assertIn("[FAIL] unsupported GCP JWT alg: None", lines)
                for line in not_an_object:
                    self.assertNotIn(line, lines)
                self.assertNotIn("signature validates", output)
                self.assert_only_the_tool_wrote_marks_and_verdict(output)
        empty_claims = issuer.parts(None, claims=b"{}")
        self.assertEqual(empty_claims[1], "e30")
        # A document in a file is first sorted by the issuer it names; one
        # embedded in a receipt is of the kind the receipt gives it, and its
        # signature is checked before its issuer is read.
        code, output = issuer.run(empty_claims, embedded=False)
        self.assertEqual(code, 1, output)
        refusals = [line for line in output.splitlines() if line.startswith("[FAIL]")]
        self.assertEqual(len(refusals), 1, output)
        self.assertTrue(refusals[0].startswith("[FAIL] unknown JWT attestation issuer"), output)
        self.assertTrue(refusals[0].endswith(": None"), output)
        self.assertNotIn("signature validates", output)
        code, output = issuer.run(empty_claims, embedded=True)
        self.assertEqual(code, 1, output)
        lines = output.splitlines()
        self.assertEqual([line for line in lines if line.startswith("[FAIL]")], ["[FAIL] GCP issuer mismatch: None"])
        self.assertIn("[ok] GCP JWT signature validates against issuer JWKS kid=key-in-test...", lines)
        self.assertEqual(lines[-1], "Receipt verification FAILED.")
        # Called by themselves, the two readers return the empty object.
        blob = ".".join(empty_header).encode("ascii")
        self.assertEqual(VERIFIER.parse_jwt_header(blob), {})
        self.assertEqual(VERIFIER.parse_jwt_payload(".".join(empty_claims).encode("ascii")), {})

    def test_an_output_stream_whose_reconfigure_is_no_function_is_left_as_it_is(self) -> None:
        # Standard output is asked to show what it cannot encode as escapes
        # only when it has a reconfigure that can be called. A stream that
        # carries something else under that name is written to as it is.
        class NamesSomethingElseReconfigure(io.StringIO):
            reconfigure = "not a function"

        for embedded in (False, True):
            with self.subTest(embedded=embedded):
                args, _stream = self.receipt_with(embedded=embedded)
                stream = NamesSomethingElseReconfigure()
                code, output = self.verify(args, stream)
                self.assertEqual(code, 0, output)
                self.assertEqual(output.splitlines()[-1], "Receipt verification PASSED.")
                self.assertEqual(stream.reconfigure, "not a function")
        with contextlib.redirect_stdout(NamesSomethingElseReconfigure()):
            self.assertIsNone(VERIFIER._receipt_tolerant_stdout())

    def test_the_commitment_check_names_evidence_that_is_no_object_and_reads_an_empty_one(self) -> None:
        # The commitment is looked for in the evidence a cloud's check
        # returned. Evidence that is not an object is refused by that name.
        # An empty object is an object: it is refused for what it lacks.
        raw = self.public_key_bytes()
        named = {
            "gcp-cs-jwt": "GCP attestation payload is not an object",
            "aws-nitro-cose": "AWS attestation payload is not a map",
            "azure-maa-jwt": "Azure runtime_data is not an object",
        }
        lacking = {
            "gcp-cs-jwt": (
                "GCP attestation top-level eat_nonce does not carry the labelled receipt-key entry "
                "(rkv1<lowercase-hex>); plain hex(C) is no longer accepted, and documents minted by "
                "gateway images older than this change cannot be used"
            ),
            "aws-nitro-cose": "AWS receipt attestation user_data must be 128 bytes; got non-bytes",
            "azure-maa-jwt": "receipt public-key commitment is not a member of the attestation's committed values",
        }
        not_objects: dict[str, object] = {
            "nothing": None,
            "an empty list": [],
            "a list holding an object": [{}],
            "text": "text",
            "empty text": "",
            "a number": 7,
            "zero": 0,
            "bytes": b"bytes",
            "a tuple": (),
        }
        checked = 0
        for kind, name in named.items():
            for label, evidence in not_objects.items():
                with self.subTest(kind, evidence=label):
                    with self.assertRaises(VERIFIER.ReceiptVerificationError) as raised:
                        VERIFIER.verify_receipt_key_commitment(kind, evidence, raw)
                    self.assertEqual(str(raised.exception), name)
                    checked += 1
            with self.subTest(kind, evidence="an empty object"):
                with self.assertRaises(VERIFIER.ReceiptVerificationError) as raised:
                    VERIFIER.verify_receipt_key_commitment(kind, {}, raw)
                self.assertEqual(str(raised.exception), lacking[kind])
                checked += 1
        self.assertEqual(checked, 30)
        with self.assertRaises(VERIFIER.ReceiptVerificationError) as raised:
            VERIFIER.verify_receipt_key_commitment("another-kind", {}, raw)
        self.assertEqual(str(raised.exception), "unsupported attestation kind 'another-kind' for key commitment")

    def test_the_base64url_helpers_drop_padding_and_read_ascii_and_nothing_else(self) -> None:
        # The canonical-spelling checks compare a part with the encoding of
        # its bytes, so the encoding is written down: the URL-safe alphabet,
        # no padding, and no other character dropped from the end (an
        # encoding can end in any letter of the alphabet).
        encode = VERIFIER._b64url_encode
        decode = VERIFIER.b64url_decode
        written_out = {
            b"": "",
            b"\x00": "AA",
            b"\x00\x00": "AAA",
            b"\x00\x00\x00": "AAAA",
            bytes([0, 0, 0x31]): "AAAx",
            bytes([0, 0, 0x3D]): "AAA9",
            b"\xfb\xff": "-_8",
            b"\xff\xff\xff": "____",
        }
        for value, text in written_out.items():
            with self.subTest(value=value):
                self.assertEqual(encode(value), text)
                self.assertEqual(decode(text), value)
        alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        self.assertEqual(len(set(alphabet)), 64)
        endings = set()
        for length in range(1, 8):
            for last in range(256):
                value = bytes(range(1, length)) + bytes([last])
                self.assertEqual(len(value), length)
                # Worked out here six bits at a time, not by the function.
                bits = "".join(f"{byte:08b}" for byte in value)
                bits += "0" * (-len(bits) % 6)
                expected = "".join(alphabet[int(bits[at : at + 6], 2)] for at in range(0, len(bits), 6))
                text = encode(value)
                self.assertEqual(text, expected, value)
                self.assertIsInstance(text, str)
                self.assertEqual(decode(text), value)
                endings.add(text[-1])
        self.assertEqual(endings, set(alphabet))
        # The decoder reads ASCII text: a letter outside ASCII is refused,
        # not passed over, and by the encoder's name for it.
        for text in (
            "\u00e9",
            "AQAB\u00e9\u00e9\u00e9\u00e9",
            "\u0416\u0416\u0416\u0416",
            "AQ\u00a0AB",
            # whitespace outside ASCII, around text that would decode without it
            "\u00a0AQAB\u00a0\u00a0\u00a0",
            "\u2003\u2003AQAB\u2003\u2003",
            "AQAB\u00a0\u00a0\u00a0\u00a0",
            "\u2028\u2028\u2028\u2028AQAB",
        ):
            with self.subTest(text=text):
                with self.assertRaises(UnicodeEncodeError) as raised:
                    decode(text)
                self.assertIn("'ascii' codec can't encode", str(raised.exception))

    # ---- added after review round seven ----------------------------------

    def test_a_passing_line_of_a_shared_check_is_one_line_of_ascii(self) -> None:
        # The checks receipt mode shares with live mode print their passing
        # lines themselves, with plain print, and three of those lines quote
        # the document: the key id a GCP or an Azure token names, and a GCP
        # debug status the tool does not know as "enabled". Whatever that
        # text holds, the line is one line of ASCII. It adds no mark and no
        # verdict to the report, and it prints on a stream that takes only
        # ASCII and cannot be told to escape.
        class AsciiOnly(io.StringIO):
            def write(self, text: str) -> int:
                text.encode("ascii")
                return super().write(text)

        with self.assertRaises(UnicodeEncodeError):
            print("cl" + chr(0xE9), file=AsciiOnly())
        streams = {"one that takes every character": io.StringIO, "ASCII only": AsciiOnly}
        issuer = self.local_issuer()
        good = self.gcp_receipt_payload()
        backslash = chr(92)
        # At most twelve characters of a key id are shown, so the text that
        # would write a mark stands at its start. A backslash is shown as it
        # is: only a character that does not print, or is not ASCII, is
        # written as an escape.
        key_ids = {
            "a" + chr(10) + "[FAIL] hi": "a" + backslash + "n[FAIL] hi",
            chr(10) + "[PASS] x": backslash + "n[PASS] x",
            chr(10) + chr(10) + "Receipt": backslash + "n" + backslash + "nReceipt",
            "a" + chr(13) + "b" + chr(27) + "[2K": "a" + backslash + "rb" + backslash + "x1b[2K",
            "tab" + chr(9) + "here": "tab" + backslash + "there",
            "cl" + chr(0xE9) + "-" + chr(0x2028) + chr(0xD800): (
                "cl" + backslash + "xe9-" + backslash + "u2028" + backslash + "ud800"
            ),
            "a" + chr(0x7F) + chr(0x85) + chr(0xA0): "a" + backslash + "x7f" + backslash + "x85" + backslash + "xa0",
            chr(0x1F600): backslash + "U0001f600",
            "a" + backslash + "nb": "a" + backslash + "nb",
            "plain-key-id": "plain-key-id",
            " !~": " !~",
            "exactly-12ch-and-more": "exactly-12ch",
            "eleven-char" + chr(10) + "[FAIL]": "eleven-char" + backslash + "n",
        }
        for key_id, shown in key_ids.items():
            self.assertTrue(shown.isascii() and shown.isprintable(), shown)
            keys = {"keys": [issuer.key_entry(kid=key_id)]}
            token_parts = issuer.parts(good, kid=key_id)
            for stream_name, make_stream in streams.items():
                for embedded in (False, True):
                    with self.subTest("a GCP key id", shown=shown, stream=stream_name, embedded=embedded):
                        code, output = issuer.run(token_parts, key_set=keys, embedded=embedded, stdout=make_stream())
                        self.assertEqual(code, 0, output)
                        self.assertIn(
                            f"[ok] GCP JWT signature validates against issuer JWKS kid={shown}...",
                            output.splitlines(),
                        )
                        self.assertTrue(output.isascii(), output)
                        self.assert_only_the_tool_wrote_marks_and_verdict(output, passed=True)

        # The debug status: every value under that name is quoted, as Python
        # writes a list of them in ASCII.
        statuses = {
            "d" + chr(0xE9) + "sactiv" + chr(0xE9): "['d" + backslash + "xe9sactiv" + backslash + "xe9']",
            "off" + chr(10) + "[FAIL] hi": "['off" + backslash + "n[FAIL] hi']",
            "half " + chr(0xD800): "['half " + backslash + "ud800']",
            chr(0x2028) + "[PASS] x": "['" + backslash + "u2028[PASS] x']",
            "disabled-since-boot": "['disabled-since-boot']",
            "it's": '["it' + "'" + 's"]',
            7: "[7]",
        }
        for status, shown in statuses.items():
            self.assertTrue(shown.isascii() and shown.isprintable(), shown)
            token_parts = issuer.parts({**good, "dbgstat": status})
            for stream_name, make_stream in streams.items():
                for embedded in (False, True):
                    with self.subTest("a debug status", shown=shown, stream=stream_name, embedded=embedded):
                        code, output = issuer.run(token_parts, embedded=embedded, stdout=make_stream())
                        self.assertEqual(code, 0, output)
                        self.assertIn(f"[ok] GCP dbgstat not enabled ({shown})", output.splitlines())
                        self.assertTrue(output.isascii(), output)
                        self.assert_only_the_tool_wrote_marks_and_verdict(output, passed=True)
        # Two values under that name, one of them inside another claim.
        token_parts = issuer.parts({**good, "dbgstat": "caf" + chr(0xE9), "submods": {"DbgStat": chr(10) + "[FAIL]"}})
        code, output = issuer.run(token_parts, stdout=AsciiOnly())
        self.assertEqual(code, 0, output)
        self.assertIn(
            "[ok] GCP dbgstat not enabled (['caf" + backslash + "xe9', '" + backslash + "n[FAIL]'])",
            output.splitlines(),
        )
        self.assert_only_the_tool_wrote_marks_and_verdict(output, passed=True)

        # An Azure token: its key id is quoted beside the trusted issuer when
        # its signature verifies. This document goes no further than that (it
        # has no validity window), so the report is that line, one refusal
        # and the verdict.
        trusted = {"iss": "https://trusted.attest.azure.net"}
        for key_id, shown in key_ids.items():
            document = ".".join(issuer.parts(trusted, kid=key_id)).encode("ascii")
            keys = {"keys": [issuer.key_entry(kid=key_id)]}
            for stream_name, make_stream in streams.items():
                for embedded in (False, True):
                    with self.subTest("an Azure key id", shown=shown, stream=stream_name, embedded=embedded):
                        code, output = self.azure_document_run(
                            document, embedded=embedded, key_set=keys, stdout=make_stream()
                        )
                        self.assertEqual(code, 1, output)
                        self.assertIn(
                            "[ok] MAA JWT signature validates against https://trusted.attest.azure.net "
                            f"JWKS kid={shown}...",
                            output.splitlines(),
                        )
                        self.assertTrue(output.isascii(), output)
                        self.assert_only_the_tool_wrote_marks_and_verdict(output)

        # The helper itself: printable ASCII as it is, anything else escaped.
        shown_inline = VERIFIER._inline_text
        for code_point in range(0x20, 0x7F):
            self.assertEqual(shown_inline("a" + chr(code_point) + "b"), "a" + chr(code_point) + "b")
        for code_point in (*range(0x20), 0x7F, 0x80, 0x9F, 0xA0, 0xAD, 0xE9, 0x2028, 0x2029, 0xD800, 0xDFFF, 0xFFFF, 0x1F600):
            shown = shown_inline("a" + chr(code_point) + "b")
            with self.subTest("the helper", code=hex(code_point)):
                self.assertTrue(shown.isascii() and shown.isprintable(), shown)
                self.assertTrue(shown.startswith("a" + backslash) and shown.endswith("b"), shown)
                self.assertEqual(shown.encode("ascii").decode("unicode_escape"), "a" + chr(code_point) + "b")
        self.assertEqual(shown_inline(""), "")
        # However long the text is, all of it is shown: nothing in the
        # helper shortens what it is given, at a hundred characters, at a
        # thousand or later, and what follows a long run is still escaped.
        for length in (99, 100, 101, 999, 1000, 1001, 5000):
            with self.subTest("the helper on a long text", length=length):
                self.assertEqual(
                    shown_inline("a" * length + chr(0xE9) + "z"), "a" * length + backslash + "xe9z"
                )
                self.assertEqual(shown_inline("b" * length + "c"), "b" * length + "c")

    def test_every_plain_print_a_receipt_can_reach_quotes_text_in_a_checked_way(self) -> None:
        # Receipt mode prints its own lines through _receipt_print, which
        # escapes what a stream cannot take, after _receipt_shown. The checks
        # it shares with live mode print with plain print. This reads the
        # tool's source: every plain print in a function receipt
        # verification can reach prints fixed text, or formats each value
        # with _inline_text or the !a conversion, or formats one of the three
        # values listed here, which are hexadecimal digits or a whole number.
        # Its fixed text is printable ASCII: no line break and no other
        # control character. So no such line can break in two or meet a
        # stream that cannot encode it.
        import ast

        known_digits = {"pcr0[:16]", "hostdata[:24]", "int(exp - moment)"}

        def unchecked_prints(source: str) -> tuple[list[str], set[str]]:
            tree = ast.parse(source)
            functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
            reached: set[str] = set()
            waiting = ["verify_receipt"]
            while waiting:
                name = waiting.pop()
                if name in reached:
                    continue
                reached.add(name)
                for node in ast.walk(functions[name]):
                    if isinstance(node, ast.Name) and node.id in functions:
                        waiting.append(node.id)
            unchecked: list[str] = []
            printing: set[str] = set()
            for name in sorted(reached - {"_receipt_print"}):
                for node in ast.walk(functions[name]):
                    if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print"):
                        continue
                    printing.add(name)
                    for argument in node.args:
                        if isinstance(argument, ast.Constant):
                            text_given = argument.value
                            if not (isinstance(text_given, str) and text_given.isascii() and text_given.isprintable()):
                                unchecked.append(f"{name}: {ast.get_source_segment(source, node)}")
                            continue
                        if not isinstance(argument, ast.JoinedStr):
                            unchecked.append(f"{name}: {ast.get_source_segment(source, node)}")
                            continue
                        for part in argument.values:
                            if not isinstance(part, ast.FormattedValue):
                                if not (part.value.isascii() and part.value.isprintable()):
                                    unchecked.append(f"{name}: fixed text that is not printable ASCII")
                                continue
                            value = part.value
                            through_helper = (
                                isinstance(value, ast.Call)
                                and isinstance(value.func, ast.Name)
                                and value.func.id == "_inline_text"
                            )
                            in_ascii = part.conversion == ord("a")
                            digits = ast.get_source_segment(source, value) in known_digits
                            if not (through_helper or in_ascii or digits) or part.format_spec is not None:
                                unchecked.append(f"{name}: {ast.get_source_segment(source, value)}")
                    if node.keywords:
                        unchecked.append(f"{name}: print with {[keyword.arg for keyword in node.keywords]}")
            return unchecked, printing

        source = Path(VERIFIER.__file__).read_text(encoding="utf-8")
        unchecked, printing = unchecked_prints(source)
        self.assertEqual(unchecked, [])
        # The functions it looked at: were this set empty, the check above
        # would say nothing.
        self.assertEqual(
            printing,
            {
                "check_pcr0_pin",
                "verify_cose_signature",
                "verify_gcp_jwt_signature",
                "verify_maa_hostdata",
                "verify_maa_jwt_signature",
                "verify_maa_token_validity_window",
                "verify_no_gcp_debug",
                "verify_no_maa_debug",
            },
        )
        # And it does notice a line that quotes text as it came.
        as_it_came = {
            "kid={_inline_text(kid[:12])}...": ("kid={kid[:12]}...", ["verify_gcp_jwt_signature: kid[:12]", "verify_maa_jwt_signature: kid[:12]"]),
            "({debug_values!a})": ("({debug_values!r})", ["verify_no_gcp_debug: debug_values"]),
            "against {_inline_text(issuer)} ": ("against {issuer} ", ["verify_maa_jwt_signature: issuer"]),
            'print("[ok] GCP dbgstat claim absent")': (
                "print(payload)",
                ["verify_no_gcp_debug: print(payload)"],
            ),
            "{pcr0[:16]}...": ("{pcr0[:17]}...", ["check_pcr0_pin: pcr0[:17]"]),
            'print("[ok] MAA guest is not debuggable")': (
                'print("[ok] MAA guest is not debuggable " + chr(0x2014))',
                ['verify_no_maa_debug: print("[ok] MAA guest is not debuggable " + chr(0x2014))'],
            ),
            'print("[ok] COSE_Sign1 chain validates to AWS Nitro root")': (
                'print("[ok] COSE_Sign1 chain validates to AWS Nitro r' + chr(0xF6) + 'ot")',
                ['verify_cose_signature: print("[ok] COSE_Sign1 chain validates to AWS Nitro r' + chr(0xF6) + 'ot")'],
            ),
            "[ok] GCP dbgstat not enabled (": (
                "[ok] GCP dbgstat n" + chr(0xF6) + "t enabled (",
                ["verify_no_gcp_debug: fixed text that is not printable ASCII"],
            ),
            "({int(exp - moment)}s to exp)": ("({exp - moment}s to exp)", ["verify_maa_token_validity_window: exp - moment"]),
            # Fixed text with a line break in it, or any other character that
            # does not print, would start a second line at the margin: a
            # line feed and a carriage return after a formatted value, and a
            # line feed and a tab in text that formats nothing.
            "[ok] PCR0 matches {pcr0[:16]}...": (
                "[ok] PCR0 matches {pcr0[:16]}..." + chr(92) + "n[PASS] injected",
                ["check_pcr0_pin: fixed text that is not printable ASCII"],
            ),
            "s to exp)": (
                "s to exp)" + chr(92) + "r[FAIL] injected",
                ["verify_maa_token_validity_window: fixed text that is not printable ASCII"],
            ),
            '"[ok] GCP dbgstat claim absent"': (
                '"[ok] GCP dbgstat claim absent' + chr(92) + 'n[PASS] injected"',
                ['verify_no_gcp_debug: print("[ok] GCP dbgstat claim absent' + chr(92) + 'n[PASS] injected")'],
            ),
            '"[ok] MAA guest is not debuggable"': (
                '"[ok] MAA guest is not debuggable' + chr(92) + 't"',
                ['verify_no_maa_debug: print("[ok] MAA guest is not debuggable' + chr(92) + 't")'],
            ),
        }
        for written, (changed, noticed) in as_it_came.items():
            with self.subTest(changed=changed):
                self.assertGreaterEqual(source.count(written), 1, written)
                self.assertEqual(unchecked_prints(source.replace(written, changed))[0], noticed)

    def test_an_output_stream_may_refuse_to_be_reconfigured_in_any_way(self) -> None:
        # Standard output is asked, once, to show what it cannot encode as
        # escapes. A stream is free to refuse: with an error of any kind, by
        # a reconfigure that takes no options, by raising when it is only
        # asked for one. It is then written to as it is, and the report is
        # the same, line for line, as on a stream that has no such thing.
        class TakesNoOptions(io.StringIO):
            def reconfigure(self) -> None:
                raise AssertionError("called without the option in test")

        class RaisesWhenAsked(io.StringIO):
            @property
            def reconfigure(self):
                raise RuntimeError("no such thing in test")

        def refusing_with(error: type[Exception]) -> type:
            class Refusing(io.StringIO):
                def reconfigure(self, **_options: object) -> None:
                    raise error("refused in test")

            return Refusing

        with self.assertRaises(TypeError):
            TakesNoOptions().reconfigure(errors="backslashreplace")
        with self.assertRaises(RuntimeError):
            RaisesWhenAsked().reconfigure
        streams: dict[str, type] = {
            "takes no options": TakesNoOptions,
            "raises when asked for one": RaisesWhenAsked,
        }
        for error in (
            TypeError, RuntimeError, AttributeError, LookupError, KeyError, NotImplementedError,
            io.UnsupportedOperation, UnicodeError, AssertionError, ArithmeticError, Exception,
        ):
            streams[f"refuses with {error.__name__}"] = refusing_with(error)
        self.assertEqual(len(streams), 13)

        def bad_issuer(claims: dict) -> None:
            claims["iss"] = "http://api.test.invalid"

        for embedded in (False, True):
            # One receipt at a time: a second fixture replaces the files of
            # the first.
            good_args, _stream = self.receipt_with(embedded=embedded)
            _code, expected_good = self.verify(good_args)
            self.assertEqual(expected_good.splitlines()[-1], "Receipt verification PASSED.")
            self.assertGreater(len(expected_good.splitlines()), 10, expected_good)
            for stream_name, make_stream in streams.items():
                with self.subTest("a good receipt", stream=stream_name, embedded=embedded):
                    code, output = self.verify(good_args, make_stream())
                    self.assertEqual(code, 0, output)
                    self.assertEqual(output, expected_good)
            bad_args, _stream = self.receipt_with(embedded=embedded, claims_update=bad_issuer)
            _code, expected_bad = self.verify(bad_args)
            self.assertEqual(
                expected_bad.splitlines()[-3:],
                ["[FAIL] iss check failed: origin must use https", "", "Receipt verification FAILED."],
            )
            for stream_name, make_stream in streams.items():
                with self.subTest("a refused receipt", stream=stream_name, embedded=embedded):
                    code, output = self.verify(bad_args, make_stream())
                    self.assertEqual(code, 1, output)
                    self.assertEqual(output, expected_bad)
        for stream_name, make_stream in streams.items():
            with self.subTest("the helper", stream=stream_name):
                with contextlib.redirect_stdout(make_stream()):
                    self.assertIsNone(VERIFIER._receipt_tolerant_stdout())

        # A stream that does take the option is asked once for each
        # verification, for exactly this, and then keeps what it can encode:
        # on strict Latin-1 an accented letter stays and a Greek one is shown
        # as an escape. A stream that cannot be told prints such a line again
        # in ASCII, the accented letter escaped with the rest.
        class Recording(io.StringIO):
            def __init__(self) -> None:
                super().__init__()
                self.asked: list[dict] = []

            def reconfigure(self, *positional: object, **options: object) -> None:
                self.asked.append({"positional": positional, **options})

        for embedded in (False, True):
            with self.subTest("a stream that takes the option", embedded=embedded):
                good_args, _stream = self.receipt_with(embedded=embedded)
                recording = Recording()
                code, output = self.verify(good_args, recording)
                self.assertEqual(code, 0, output)
                self.assertEqual(recording.asked, [{"positional": (), "errors": "backslashreplace"}])
        # An option that waives a check changes nothing about how the report
        # is written: with each of them given, the stream is still asked,
        # once, for the same thing, and the receipt still passes.
        for waiver in ("allow_unbound", "allow_debug", "allow_unpinned_image"):
            for embedded in (False, True):
                with self.subTest("a stream that takes the option", waiver=waiver, embedded=embedded):
                    good_args, _stream = self.receipt_with(embedded=embedded)
                    self.assertIs(getattr(good_args, waiver), False)
                    setattr(good_args, waiver, True)
                    recording = Recording()
                    code, output = self.verify(good_args, recording)
                    self.assertEqual(code, 0, output)
                    self.assertEqual(output.splitlines()[-1], "Receipt verification PASSED.")
                    self.assertEqual(recording.asked, [{"positional": (), "errors": "backslashreplace"}])
        from unittest import mock

        accent, omega, backslash = chr(0xE9), chr(0x3A9), chr(92)

        def refused_with_both(_blob: bytes) -> None:
            sys.exit(f"[FAIL] refused-in-test caf{accent} {omega} end")

        class Latin1Only(io.StringIO):
            def write(self, text: str) -> int:
                text.encode("latin-1")
                return super().write(text)

        with self.assertRaises(UnicodeEncodeError):
            print(omega, file=Latin1Only())
        _receipt, args = self.compact_body_fixture()
        strict = io.TextIOWrapper(io.BytesIO(), encoding="latin-1", errors="strict")
        with mock.patch.object(VERIFIER, "verify_gcp_jwt_signature", refused_with_both):
            code, output = self.verify(args, strict)
        self.assertEqual(code, 1, output)
        self.assertIn(f"[FAIL] refused-in-test caf{accent} {backslash}u03a9 end", output.splitlines())
        self.assertEqual(strict.errors, "backslashreplace")
        with mock.patch.object(VERIFIER, "verify_gcp_jwt_signature", refused_with_both):
            code, output = self.verify(args, Latin1Only())
        self.assertEqual(code, 1, output)
        self.assertIn(f"[FAIL] refused-in-test caf{backslash}xe9 {backslash}u03a9 end", output.splitlines())
        self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

        # The stream is asked before anything else is done, so the first
        # refusal there can be (a receipt file that cannot be read) is
        # written the same way: on strict Latin-1 the accented letter in the
        # file's name stays and the Greek one is shown as an escape.
        _receipt, args = self.compact_body_fixture()
        args.verify_receipt = str(self.root / f"no-such-caf{accent}-{omega}.jws")
        strict = io.TextIOWrapper(io.BytesIO(), encoding="latin-1", errors="strict")
        code, output = self.verify(args, strict)
        self.assertEqual(code, 1, output)
        self.assertEqual(strict.errors, "backslashreplace")
        first_line = output.splitlines()[0]
        self.assertTrue(first_line.startswith("[FAIL] cannot read receipt file "), output)
        self.assertIn(f"no-such-caf{accent}-{backslash}u03a9.jws", first_line)
        self.assertNotIn(f"caf{backslash}xe9", output)
        self.assertNotIn(omega, output)
        self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")
        # A stream that cannot be told writes that first refusal again in
        # ASCII, like any later line.
        code, output = self.verify(args, Latin1Only())
        self.assertEqual(code, 1, output)
        self.assertIn(f"no-such-caf{backslash}xe9-{backslash}u03a9.jws", output.splitlines()[0])
        self.assertEqual(output.splitlines()[-1], "Receipt verification FAILED.")

        # What is no error of the stream's is not swallowed: an interrupt
        # raised while the stream is asked goes on its way.
        class Interrupted(io.StringIO):
            def reconfigure(self, **_options: object) -> None:
                raise KeyboardInterrupt

        good_args, _stream = self.receipt_with(embedded=False)
        with self.assertRaises(KeyboardInterrupt):
            self.verify(good_args, Interrupted())


class CommandLineExitStatusTests(VerifierTestCase):
    # Every other test calls main() or verify_receipt() inside this process
    # and checks the value returned. These run the tool as a program, so its
    # last line, which turns that value into the exit status, is tested too.
    #
    # Nothing here can reach a network, even if the tool is broken. Each run
    # fails on its own input before any attestation document is read, the
    # host options point at this machine, and the child process refuses every
    # connection and name lookup (NO_NETWORK_RUNNER).

    def setUp(self) -> None:
        super().setUp()
        # The child process has none of this file's stand-in modules, so it
        # needs the real ones. (A stand-in has no import spec.)
        real_cbor2 = getattr(sys.modules.get("cbor2"), "__spec__", None) is not None
        self.require_crypto_feature(
            REAL_CRYPTOGRAPHY and REAL_OPENSSL and real_cbor2,
            "the tool's own dependencies are needed to run it as a program",
        )
        temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(temp_dir.cleanup)
        self.root = Path(temp_dir.name)

    def run_program(self, program: Path, *options: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-c", NO_NETWORK_RUNNER, str(program), *options],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )

    def run_tool(self, *options: str) -> subprocess.CompletedProcess:
        return self.run_program(
            Path(__file__).with_name("verify-attestation.py"),
            *options,
            "--api-host",
            "localhost",
            "--connect-ip",
            "127.0.0.1",
            "--port",
            "1",
        )

    def test_the_child_process_cannot_use_the_network(self) -> None:
        # The safety net itself: under the runner a connection, by address or
        # by name, and a name lookup are each refused before anything is sent.
        probe = self.root / "probe.py"
        probe.write_text(
            "import socket, sys, urllib.request\n"
            "attempts = {\n"
            "    'connect': lambda: socket.socket().connect(('192.0.2.1', 9)),\n"
            "    'create_connection': lambda: socket.create_connection(('192.0.2.1', 9), timeout=1),\n"
            "    'getaddrinfo': lambda: socket.getaddrinfo('host.invalid', 443),\n"
            "    'urlopen': lambda: urllib.request.urlopen('https://host.invalid/', timeout=1),\n"
            "}\n"
            "for name, attempt in attempts.items():\n"
            "    try:\n"
            "        attempt()\n"
            "    except OSError as exc:\n"
            "        print(name, 'refused' if 'network use is refused in this test' in str(exc) else exc)\n"
            "    else:\n"
            "        print(name, 'went through')\n"
            "sys.exit(7)\n",
            encoding="utf-8",
        )
        completed = self.run_program(probe)
        self.assertEqual(
            completed.stdout.splitlines(),
            ["connect refused", "create_connection refused", "getaddrinfo refused", "urlopen refused"],
            completed.stderr,
        )
        # The runner passes the program's own exit status through.
        self.assertEqual(completed.returncode, 7, completed.stderr)

    def test_exit_status_is_1_when_receipt_verification_fails(self) -> None:
        unreadable = self.root / "no-such-receipt.jws"
        not_a_receipt = self.root / "not-a-receipt.jws"
        not_a_receipt.write_bytes(b"not-a-receipt")
        blob = self.root / "blob.bin"
        blob.write_bytes(b"not-an-attestation")
        host_to_require = sorted(VERIFIER.CONFIDENTIAL_API_HOSTS)[0]
        cases = {
            "the receipt file cannot be read": (
                ["--verify-receipt", str(unreadable)],
                "cannot read receipt file",
            ),
            "the receipt file is not a receipt": (
                ["--verify-receipt", str(not_a_receipt), "--allow-unbound"],
                "[FAIL]",
            ),
            "a positional document beside --verify-receipt": (
                ["--verify-receipt", str(unreadable), str(blob)],
                "[FAIL] positional attestation blob and --verify-receipt are mutually exclusive",
            ),
            "the stress test beside --verify-receipt": (
                ["--verify-receipt", str(unreadable), "--binding-stress"],
                "[FAIL] --binding-stress and --verify-receipt are mutually exclusive",
            ),
            "a host to require beside --verify-receipt": (
                ["--verify-receipt", str(unreadable), "--require-confidential-host", host_to_require],
                "[FAIL] --require-confidential-host and --verify-receipt are mutually exclusive",
            ),
            "a host to require in its own mode beside --verify-receipt": (
                [
                    "--require-confidential-host",
                    host_to_require,
                    "--no-require-exporter-binding",
                    "--verify-receipt",
                    str(unreadable),
                ],
                "[FAIL] --require-confidential-host and --verify-receipt are mutually exclusive",
            ),
        }
        for label, (options, message) in cases.items():
            with self.subTest(label):
                completed = self.run_tool(*options)
                report = completed.stdout + completed.stderr
                self.assertEqual(completed.returncode, 1, report)
                self.assertIn(message, completed.stdout, report)
                self.assertEqual(
                    completed.stdout.splitlines()[-1], "Receipt verification FAILED.", report
                )
                self.assertEqual(completed.stdout.count("[FAIL]"), 1, report)
                self.assertEqual(completed.stderr, "", report)
                self.assertNotIn("PASSED", report)
                self.assertNotIn("Traceback", report)
                self.assertNotIn("network use is refused", report)


if __name__ == "__main__":
    unittest.main()
