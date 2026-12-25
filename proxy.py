"""Agent Guard ephemeral local HTTP/HTTPS MITM proxy and local Root CA manager."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.parse
import zlib
from pathlib import Path
from typing import Any, Callable

from guard import DEFAULT_POLICY_FILENAME, add_allowed_host, default_policy, load_policy
from vault import FAKE_TOKEN_PREFIX, RollingScrubber, SecretScrubber, Vault

CA_CERT_FILENAME = "ca.crt"
CA_KEY_FILENAME = "ca.key"
CERTS_DIRNAME = "certs"

_MAX_HEADER_BYTES = 64 * 1024
_READ_CHUNK_SIZE = 4096
_LEAF_VALIDITY_DAYS = 365
_CA_VALIDITY_DAYS = 3650
_EXPIRY_LEEWAY_SECONDS = 3600

_FAKE_TOKEN_PATTERN = re.compile(r"ag_fake_[a-z0-9_]+_[0-9a-f]{12}")
_BASIC_HEADER_RE = re.compile(r"(?i)^(basic\s+)([A-Za-z0-9+/=_-]+)\s*$")
_HOP_BY_HOP_REQUEST_HEADERS = frozenset(
    {"connection", "proxy-connection", "proxy-authorization", "keep-alive", "transfer-encoding", "content-length"}
)
_HOP_BY_HOP_RESPONSE_HEADERS = frozenset(
    {"connection", "proxy-connection", "keep-alive", "transfer-encoding", "content-length"}
)


def _try_import_cryptography():
    try:
        from cryptography import x509  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives import hashes, serialization  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives.asymmetric import rsa  # type: ignore[import-not-found]
        from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID  # type: ignore[import-not-found]

        return x509, hashes, serialization, rsa, ExtendedKeyUsageOID, NameOID
    except ImportError:
        return None


def detect_cert_backend() -> dict[str, Any]:
    """Detect available local CA/leaf certificate generation backends."""
    has_crypto = _try_import_cryptography() is not None
    openssl_path = shutil.which("openssl")
    preferred = "cryptography" if has_crypto else ("openssl" if openssl_path else None)
    return {
        "cryptography": has_crypto,
        "openssl": openssl_path,
        "preferred": preferred,
    }


def proxy_env_vars(proxy_url: str, ca_cert_path: Path | str) -> dict[str, str]:
    """Return environment variables injected into wrapped child processes."""
    ca_abs = str(Path(ca_cert_path).resolve())
    return {
        "HTTP_PROXY": proxy_url,
        "HTTPS_PROXY": proxy_url,
        "http_proxy": proxy_url,
        "https_proxy": proxy_url,
        "SSL_CERT_FILE": ca_abs,
        "CURL_CA_BUNDLE": ca_abs,
        "REQUESTS_CA_BUNDLE": ca_abs,
        "NODE_EXTRA_CA_CERTS": ca_abs,
        "NODE_USE_ENV_PROXY": "1",
    }


def _atomic_write_bytes(path: Path, data: bytes, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        if mode is not None and os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _normalize_host(host: str) -> str:
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    return h.rstrip(".")


def _parse_host_port(authority: str, default_port: int) -> tuple[str, int]:
    text = authority.strip()
    if not text:
        raise ValueError("Empty authority")
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise ValueError(f"Invalid IPv6 authority: {authority}")
        host = _normalize_host(text[1:end])
        rest = text[end + 1 :]
        if rest.startswith(":"):
            return host, int(rest[1:])
        return host, default_port
    if ":" in text:
        host_part, port_part = text.rsplit(":", 1)
        if port_part.isdigit():
            return _normalize_host(host_part), int(port_part)
    return _normalize_host(text), default_port


def _safe_host_filename(host: str) -> str:
    normalized = _normalize_host(host)
    sanitized = re.sub(r"[^a-z0-9._-]", "_", normalized).strip("._-") or "host"
    if sanitized != normalized:
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:8]
        return f"{sanitized}_{digest}"
    return sanitized


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _cert_is_valid_with_leeway(cert_path: Path, key_path: Path) -> bool:
    if not cert_path.is_file() or not key_path.is_file():
        return False
    if cert_path.stat().st_size == 0 or key_path.stat().st_size == 0:
        return False

    crypto = _try_import_cryptography()
    if crypto is not None:
        x509 = crypto[0]
        try:
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            now = dt.datetime.now(dt.timezone.utc)
            not_after = getattr(cert, "not_valid_after_utc", None)
            if not_after is None:
                not_after = cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
            return not_after > (now + dt.timedelta(seconds=_EXPIRY_LEEWAY_SECONDS))
        except Exception:
            return False

    openssl = shutil.which("openssl")
    if openssl:
        proc = subprocess.run(
            [openssl, "x509", "-checkend", str(_EXPIRY_LEEWAY_SECONDS), "-noout", "-in", str(cert_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        return proc.returncode == 0
    return True


def inspect_ca_status(state_dir: Path | str) -> dict[str, Any]:
    """Return status dictionary for `.agent-guard/ca.crt` and `ca.key`."""
    sd = Path(state_dir)
    crt = sd / CA_CERT_FILENAME
    key = sd / CA_KEY_FILENAME
    exists = crt.is_file() and key.is_file()
    valid = _cert_is_valid_with_leeway(crt, key) if exists else False
    key_mode = None
    if os.name == "posix" and key.is_file():
        key_mode = oct(os.stat(key).st_mode & 0o777)
    return {
        "exists": exists,
        "valid": valid,
        "ca_cert_path": str(crt),
        "ca_key_path": str(key),
        "ca_key_mode": key_mode,
    }


class CertAuthority:
    """Local Root CA and cached per-host leaf certificate generator.

    Prefers Python `cryptography`, falling back to system `openssl` CLI.
    """

    def __init__(self, state_dir: Path | str, *, backend: str = "auto") -> None:
        self.state_dir = Path(state_dir)
        self.ca_cert_path = self.state_dir / CA_CERT_FILENAME
        self.ca_key_path = self.state_dir / CA_KEY_FILENAME
        self.certs_dir = self.state_dir / CERTS_DIRNAME

        self.backend = self._resolve_backend(backend)
        self._ca_lock = threading.Lock()
        self._locks_guard = threading.Lock()
        self._host_locks: dict[str, threading.Lock] = {}

    @staticmethod
    def _resolve_backend(backend: str) -> str:
        info = detect_cert_backend()
        if backend == "auto":
            if info["preferred"] is None:
                raise RuntimeError(
                    "Neither Python `cryptography` nor `openssl` CLI is available to generate local CA certs."
                )
            return str(info["preferred"])
        if backend == "cryptography":
            if not info["cryptography"]:
                raise RuntimeError("Requested `cryptography` backend is not installed.")
            return "cryptography"
        if backend == "openssl":
            if not info["openssl"]:
                raise RuntimeError("Requested `openssl` backend is not available on PATH.")
            return "openssl"
        raise ValueError(f"Unknown cert backend: {backend}")

    def _get_host_lock(self, host: str) -> threading.Lock:
        with self._locks_guard:
            lock = self._host_locks.get(host)
            if lock is None:
                lock = threading.Lock()
                self._host_locks[host] = lock
            return lock

    def ensure_ca(self) -> tuple[Path, Path]:
        """Ensure `.agent-guard/ca.crt` and `ca.key` (0o600) exist and are valid."""
        with self._ca_lock:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            self.certs_dir.mkdir(parents=True, exist_ok=True)
            if _cert_is_valid_with_leeway(self.ca_cert_path, self.ca_key_path):
                if os.name == "posix":
                    os.chmod(self.ca_key_path, 0o600)
                return self.ca_cert_path, self.ca_key_path

            if self.backend == "cryptography":
                self._generate_ca_cryptography()
            else:
                self._generate_ca_openssl()
            return self.ca_cert_path, self.ca_key_path

    def _generate_ca_cryptography(self) -> None:
        crypto = _try_import_cryptography()
        assert crypto is not None
        x509, hashes, serialization, rsa, _, NameOID = crypto

        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Agent Guard Local Root CA")])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=_CA_VALIDITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )

        key_pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        _atomic_write_bytes(self.ca_key_path, key_pem, mode=0o600)
        _atomic_write_bytes(self.ca_cert_path, cert_pem, mode=0o644)

    def _generate_ca_openssl(self) -> None:
        openssl = shutil.which("openssl")
        if not openssl:
            raise RuntimeError("`openssl` CLI not found on PATH.")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            cfg_path = tmp_dir / "ca.cnf"
            key_tmp = tmp_dir / "ca.key"
            crt_tmp = tmp_dir / "ca.crt"
            cfg_path.write_text(
                "[ req ]\n"
                "distinguished_name = dn\n"
                "x509_extensions = v3_ca\n"
                "prompt = no\n"
                "[ dn ]\n"
                "CN = Agent Guard Local Root CA\n"
                "[ v3_ca ]\n"
                "basicConstraints = critical,CA:TRUE\n"
                "keyUsage = critical,keyCertSign,cRLSign,digitalSignature\n"
                "subjectKeyIdentifier = hash\n"
                "authorityKeyIdentifier = keyid:always,issuer\n",
                encoding="utf-8",
            )
            subprocess.run(
                [openssl, "genrsa", "-out", str(key_tmp), "2048"],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            subprocess.run(
                [
                    openssl,
                    "req",
                    "-x509",
                    "-new",
                    "-nodes",
                    "-key",
                    str(key_tmp),
                    "-sha256",
                    "-days",
                    str(_CA_VALIDITY_DAYS),
                    "-out",
                    str(crt_tmp),
                    "-config",
                    str(cfg_path),
                    "-extensions",
                    "v3_ca",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            _atomic_write_bytes(self.ca_key_path, key_tmp.read_bytes(), mode=0o600)
            _atomic_write_bytes(self.ca_cert_path, crt_tmp.read_bytes(), mode=0o644)

    def get_or_create_leaf_cert(self, host: str) -> tuple[Path, Path]:
        """Return cached (cert_path, key_path) for `host`, minting it if missing/expired."""
        normalized = _normalize_host(host)
        if not normalized:
            raise ValueError("Host must not be empty.")
        self.ensure_ca()

        safe_name = _safe_host_filename(normalized)
        cert_path = self.certs_dir / f"{safe_name}.crt"
        key_path = self.certs_dir / f"{safe_name}.key"

        with self._get_host_lock(normalized):
            if _cert_is_valid_with_leeway(cert_path, key_path):
                return cert_path, key_path
            if self.backend == "cryptography":
                self._generate_leaf_cryptography(normalized, cert_path, key_path)
            else:
                self._generate_leaf_openssl(normalized, cert_path, key_path)
            return cert_path, key_path

    def _generate_leaf_cryptography(self, host: str, cert_path: Path, key_path: Path) -> None:
        crypto = _try_import_cryptography()
        assert crypto is not None
        x509, hashes, serialization, rsa, ExtendedKeyUsageOID, NameOID = crypto

        ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
        ca_key = serialization.load_pem_private_key(self.ca_key_path.read_bytes(), password=None)

        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cn = host[:64]
        san_entry = (
            x509.IPAddress(ipaddress.ip_address(host)) if _is_ip_literal(host) else x509.DNSName(host)
        )
        now = dt.datetime.now(dt.timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
            .issuer_name(ca_cert.subject)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=_LEAF_VALIDITY_DAYS))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=False)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName([san_entry]), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                critical=False,
            )
            .sign(ca_key, hashes.SHA256())
        )

        key_pem = leaf_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM)
        _atomic_write_bytes(key_path, key_pem, mode=0o600)
        _atomic_write_bytes(cert_path, cert_pem, mode=0o644)

    def _generate_leaf_openssl(self, host: str, cert_path: Path, key_path: Path) -> None:
        openssl = shutil.which("openssl")
        if not openssl:
            raise RuntimeError("`openssl` CLI not found on PATH.")

        san_line = f"IP:{host}" if _is_ip_literal(host) else f"DNS:{host}"
        cn = host[:64]

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            key_tmp = tmp_dir / "leaf.key"
            csr_tmp = tmp_dir / "leaf.csr"
            crt_tmp = tmp_dir / "leaf.crt"
            ext_tmp = tmp_dir / "leaf.ext"
            srl_tmp = tmp_dir / "ca.srl"

            ext_tmp.write_text(
                "basicConstraints = CA:FALSE\n"
                "keyUsage = critical,digitalSignature,keyEncipherment\n"
                "extendedKeyUsage = serverAuth\n"
                f"subjectAltName = {san_line}\n"
                "authorityKeyIdentifier = keyid,issuer\n",
                encoding="utf-8",
            )
            subprocess.run(
                [openssl, "genrsa", "-out", str(key_tmp), "2048"],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            subprocess.run(
                [openssl, "req", "-new", "-key", str(key_tmp), "-subj", f"/CN={cn}", "-out", str(csr_tmp)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            subprocess.run(
                [
                    openssl,
                    "x509",
                    "-req",
                    "-in",
                    str(csr_tmp),
                    "-CA",
                    str(self.ca_cert_path),
                    "-CAkey",
                    str(self.ca_key_path),
                    "-CAserial",
                    str(srl_tmp),
                    "-CAcreateserial",
                    "-out",
                    str(crt_tmp),
                    "-days",
                    str(_LEAF_VALIDITY_DAYS),
                    "-sha256",
                    "-extfile",
                    str(ext_tmp),
                ],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            _atomic_write_bytes(key_path, key_tmp.read_bytes(), mode=0o600)
            _atomic_write_bytes(cert_path, crt_tmp.read_bytes(), mode=0o644)


def _read_http_head(reader) -> tuple[str, list[tuple[str, str]]] | None:
    """Read HTTP start line + headers. Returns None on clean EOF before start line."""
    raw_lines: list[bytes] = []
    total = 0
    while True:
        line = reader.readline(_MAX_HEADER_BYTES - total + 1)
        if not line:
            if not raw_lines:
                return None
            break
        total += len(line)
        if total > _MAX_HEADER_BYTES:
            raise ValueError("HTTP headers exceed maximum size")
        if line in (b"\r\n", b"\n"):
            break
        raw_lines.append(line.rstrip(b"\r\n"))

    if not raw_lines:
        return None
    start_line = raw_lines[0].decode("latin-1")
    headers: list[tuple[str, str]] = []
    for raw in raw_lines[1:]:
        text = raw.decode("latin-1")
        if ":" in text:
            name, value = text.split(":", 1)
            headers.append((name.strip(), value.lstrip()))
    return start_line, headers


def _get_header(headers: list[tuple[str, str]], name: str) -> str | None:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return None


def _get_headers_all(headers: list[tuple[str, str]], name: str) -> list[str]:
    target = name.lower()
    return [v for k, v in headers if k.lower() == target]


def _read_chunked_body(reader) -> bytes:
    chunks: list[bytes] = []
    while True:
        size_line = reader.readline()
        if not size_line:
            break
        size_text = size_line.split(b";", 1)[0].strip()
        if not size_text:
            continue
        size = int(size_text, 16)
        if size == 0:
            # Consume trailing headers until blank line.
            while True:
                trailer = reader.readline()
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            break
        data = reader.read(size)
        chunks.append(data)
        reader.readline()  # consume trailing CRLF
    return b"".join(chunks)


def _iter_chunked_body(reader):
    while True:
        size_line = reader.readline()
        if not size_line:
            break
        size_text = size_line.split(b";", 1)[0].strip()
        if not size_text:
            continue
        size = int(size_text, 16)
        if size == 0:
            while True:
                trailer = reader.readline()
                if not trailer or trailer in (b"\r\n", b"\n"):
                    break
            break
        remaining = size
        while remaining > 0:
            part = reader.read(min(remaining, _READ_CHUNK_SIZE))
            if not part:
                break
            remaining -= len(part)
            yield part
        reader.readline()


def _read_request_body(reader, headers: list[tuple[str, str]]) -> bytes:
    te = (_get_header(headers, "transfer-encoding") or "").lower()
    if "chunked" in te:
        return _read_chunked_body(reader)
    cl = _get_header(headers, "content-length")
    if cl is not None:
        try:
            length = int(cl.strip())
        except ValueError:
            length = 0
        if length > 0:
            return reader.read(length)
    return b""


def _write_http_error(sock: socket.socket, status: int, reason: str, message: str) -> None:
    body = json.dumps(
        {
            "error": "blocked_by_agent_guard",
            "status": status,
            "message": message,
        }
    ).encode("utf-8")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("latin-1")
    try:
        sock.sendall(head + body)
    except OSError:
        pass


def _decode_basic_credentials(value: str) -> tuple[str, str] | None:
    match = _BASIC_HEADER_RE.match(value)
    if not match:
        return None
    prefix, token = match.group(1), match.group(2)
    padded = token + ("=" * (-len(token) % 4))
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            return prefix, decoder(padded).decode("utf-8")
        except Exception:
            continue
    return None


def _make_decompressor(content_encoding: str):
    enc = content_encoding.strip().lower()
    if enc in ("gzip", "x-gzip"):
        return ("gzip", zlib.decompressobj(16 + zlib.MAX_WBITS))
    if enc == "deflate":
        return ("deflate", zlib.decompressobj(zlib.MAX_WBITS))
    return (None, None)


def _decompress_chunk(kind: str | None, decomp: Any, chunk: bytes) -> tuple[bytes, Any]:
    if kind is None or decomp is None:
        return chunk, decomp
    try:
        return decomp.decompress(chunk), decomp
    except zlib.error:
        if kind == "deflate":
            raw_decomp = zlib.decompressobj(-zlib.MAX_WBITS)
            return raw_decomp.decompress(chunk), raw_decomp
        raise


def _status_has_no_body(method: str, status_code: int) -> bool:
    if method.upper() == "HEAD":
        return True
    return (100 <= status_code < 200) or status_code in (204, 304)


class _ProxyTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address, handler_class, proxy: "AgentGuardProxy"):
        self.proxy = proxy
        super().__init__(server_address, handler_class)


class _ProxyRequestHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        proxy: AgentGuardProxy = self.server.proxy  # type: ignore[attr-defined]
        conn: socket.socket = self.request
        conn.settimeout(30)
        reader = conn.makefile("rb")
        try:
            head = _read_http_head(reader)
            if head is None:
                return
            start_line, headers = head
            parts = start_line.split(" ", 2)
            if len(parts) < 2:
                _write_http_error(conn, 400, "Bad Request", "Malformed HTTP request line.")
                return
            method, target = parts[0], parts[1]
            if method.upper() == "CONNECT":
                proxy._handle_connect(conn, reader, target)
            else:
                proxy._handle_plain_http(conn, reader, method, target, headers)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, ssl.SSLError, OSError):
            return
        except ValueError as exc:
            _write_http_error(conn, 400, "Bad Request", str(exc))
        finally:
            try:
                reader.close()
            except OSError:
                pass


class AgentGuardProxy:
    """Ephemeral `127.0.0.1:0` HTTP/HTTPS MITM proxy enforcing Agent Guard secret policies."""

    def __init__(
        self,
        vault: Vault,
        *,
        policy_path: Path | str | None = None,
        policy: dict[str, Any] | None = None,
        state_dir: Path | str | None = None,
        on_unlisted_host: Callable[[str, str, str, str], str] | None = None,
        prompt_lock: threading.Lock | None = None,
        upstream_ssl_context: ssl.SSLContext | None = None,
        cert_backend: str = "auto",
        log_fn: Callable[[dict[str, Any]], Any] | None = None,
    ) -> None:
        self.vault = vault
        self.state_dir = Path(state_dir) if state_dir is not None else vault.state_dir
        self.policy_path = (
            Path(policy_path) if policy_path is not None else (vault.root_dir / DEFAULT_POLICY_FILENAME)
        )
        self._policy_lock = threading.Lock()
        if policy is not None:
            self._policy = policy
        elif self.policy_path.is_file():
            self._policy = load_policy(self.policy_path)
        else:
            self._policy = default_policy()

        self.on_unlisted_host = on_unlisted_host
        self.prompt_lock = prompt_lock or threading.Lock()
        self.upstream_ssl_context = upstream_ssl_context or ssl.create_default_context()
        self.ca = CertAuthority(self.state_dir, backend=cert_backend)
        self._log_fn = log_fn or (lambda event: print(json.dumps(event), file=sys.stderr, flush=True))

        self._server: _ProxyTCPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def host(self) -> str:
        return "127.0.0.1"

    @property
    def port(self) -> int:
        if self._server is None:
            raise RuntimeError("Proxy is not running.")
        return int(self._server.server_address[1])

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> int:
        """Ensure Root CA exists and start proxy thread on `127.0.0.1:0`."""
        self.ca.ensure_ca()
        self._server = _ProxyTCPServer(("127.0.0.1", 0), _ProxyRequestHandler, self)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        """Shut down proxy cleanly."""
        if self._server is not None:
            try:
                self._server.shutdown()
            finally:
                self._server.server_close()
                self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None

    def __enter__(self) -> "AgentGuardProxy":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    def _log(self, event: str, **fields: Any) -> None:
        payload = {"event": event, **fields}
        try:
            self._log_fn(payload)
        except Exception:
            pass

    def _is_host_allowed(self, key_name: str, host: str) -> bool:
        norm = _normalize_host(host)
        with self._policy_lock:
            secrets_cfg = self._policy.get("secrets", {})
            entry = secrets_cfg.get(key_name)
            if isinstance(entry, dict) and "allowed_hosts" in entry:
                allowed = entry["allowed_hosts"]
            else:
                allowed = self._policy.get("default_allowed_hosts", [])
            return norm in {_normalize_host(h) for h in allowed if isinstance(h, str)}

    def _persist_allowed_host(self, key_name: str, host: str) -> None:
        norm = _normalize_host(host)
        with self._policy_lock:
            if self.policy_path is not None:
                self._policy = add_allowed_host(self.policy_path, key_name, norm)
            else:
                entry = self._policy.setdefault("secrets", {}).setdefault(key_name, {})
                hosts = entry.setdefault("allowed_hosts", [])
                if norm not in {_normalize_host(h) for h in hosts}:
                    hosts.append(norm)

    def _find_fake_tokens_in_request(
        self, target: str, headers: list[tuple[str, str]], body: bytes
    ) -> tuple[list[str], bool]:
        """Return (known_fake_tokens_in_order, found_any_fake_marker)."""
        found: list[str] = []
        seen: set[str] = set()
        found_any = False

        def _scan_str(text: str) -> None:
            nonlocal found_any
            if FAKE_TOKEN_PREFIX in text:
                found_any = True
                for fake in self.vault.fake_to_real:
                    if fake in text and fake not in seen:
                        seen.add(fake)
                        found.append(fake)
                if _FAKE_TOKEN_PATTERN.search(text):
                    found_any = True

        _scan_str(target)
        for name, value in headers:
            _scan_str(value)
            if name.lower() == "authorization":
                decoded = _decode_basic_credentials(value)
                if decoded is not None:
                    _scan_str(decoded[1])
        if body:
            _scan_str(body.decode("latin-1"))

        return found, found_any

    def _authorize_tokens(
        self, fake_tokens: list[str], host: str, method: str, target: str
    ) -> tuple[bool, str | None]:
        """Verify every fake token is authorized for `host`, prompting if callback is set."""
        norm_host = _normalize_host(host)
        for fake in fake_tokens:
            key_name = self.vault.fake_to_key.get(fake, "UNKNOWN")
            if self._is_host_allowed(key_name, norm_host):
                continue

            if self.on_unlisted_host is None:
                self._log(
                    "blocked_unlisted_host",
                    key=key_name,
                    host=norm_host,
                    method=method,
                    target=target,
                )
                return False, f"Secret `{key_name}` is not allowlisted for `{norm_host}`."

            with self.prompt_lock:
                # Re-check under lock in case another concurrent request permanently allowed it.
                if self._is_host_allowed(key_name, norm_host):
                    continue
                try:
                    decision = self.on_unlisted_host(key_name, norm_host, method, target)
                except Exception:
                    decision = "block"

            if decision == "allow_permanent":
                self._persist_allowed_host(key_name, norm_host)
                self._log("allowed_host_permanent", key=key_name, host=norm_host)
            elif decision == "allow_once":
                self._log("allowed_host_once", key=key_name, host=norm_host)
            else:
                self._log(
                    "blocked_unlisted_host",
                    key=key_name,
                    host=norm_host,
                    method=method,
                    target=target,
                )
                return False, f"Blocked secret `{key_name}` for unlisted host `{norm_host}`."

        return True, None

    def _swap_request(
        self,
        target: str,
        headers: list[tuple[str, str]],
        body: bytes,
        fake_tokens: list[str],
    ) -> tuple[str, list[tuple[str, str]], bytes, list[str]]:
        """Swap authorized `ag_fake_...` tokens to real values and collect exact sent header values."""
        new_target = target
        for fake in fake_tokens:
            real = self.vault.fake_to_real[fake]
            new_target = new_target.replace(fake, real)

        extra_scrub_values: list[str] = []
        new_headers: list[tuple[str, str]] = []
        for name, value in headers:
            new_val = value
            changed = False
            for fake in fake_tokens:
                if fake in new_val:
                    new_val = new_val.replace(fake, self.vault.fake_to_real[fake])
                    changed = True

            if name.lower() == "authorization":
                decoded = _decode_basic_credentials(new_val)
                if decoded is not None:
                    prefix, creds = decoded
                    swapped_creds = creds
                    creds_changed = False
                    for fake in fake_tokens:
                        if fake in swapped_creds:
                            swapped_creds = swapped_creds.replace(fake, self.vault.fake_to_real[fake])
                            creds_changed = True
                    if creds_changed:
                        b64_real = base64.b64encode(swapped_creds.encode("utf-8")).decode("ascii")
                        new_val = f"{prefix}{b64_real}"
                        changed = True
                        extra_scrub_values.append(b64_real)

            if changed:
                extra_scrub_values.append(new_val)
                if " " in new_val:
                    # Also add value portion (e.g., token without scheme) for extra safety.
                    extra_scrub_values.append(new_val.split(" ", 1)[1])
            new_headers.append((name, new_val))

        new_body = body
        if body:
            for fake in fake_tokens:
                fake_b = fake.encode("utf-8")
                if fake_b in new_body:
                    new_body = new_body.replace(fake_b, self.vault.fake_to_real[fake].encode("utf-8"))

        return new_target, new_headers, new_body, extra_scrub_values

    def _build_upstream_headers(
        self, headers: list[tuple[str, str]], body_len: int, *, default_host: str | None = None
    ) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        has_host = False
        for name, value in headers:
            lower = name.lower()
            if lower in _HOP_BY_HOP_REQUEST_HEADERS or lower == "accept-encoding":
                continue
            if lower == "host":
                has_host = True
            out.append((name, value))
        if not has_host and default_host:
            out.append(("Host", default_host))
        out.append(("Accept-Encoding", "identity"))
        if body_len > 0:
            out.append(("Content-Length", str(body_len)))
        out.append(("Connection", "close"))
        return out

    def _handle_plain_http(
        self,
        conn: socket.socket,
        reader,
        method: str,
        target: str,
        headers: list[tuple[str, str]],
    ) -> None:
        body = _read_request_body(reader, headers)
        _, found_any = self._find_fake_tokens_in_request(target, headers, body)
        if found_any:
            self._log("blocked_plaintext_http_secret", method=method, target=target)
            _write_http_error(
                conn,
                403,
                "Forbidden",
                "Refusing to send Agent Guard fake token over unencrypted HTTP.",
            )
            return

        if target.startswith(("http://", "https://")):
            parsed = urllib.parse.urlsplit(target)
            host = _normalize_host(parsed.hostname or "")
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
            path = parsed.path or "/"
            if parsed.query:
                path = f"{path}?{parsed.query}"
        else:
            host_hdr = _get_header(headers, "host")
            if not host_hdr:
                _write_http_error(conn, 400, "Bad Request", "Missing Host header.")
                return
            host, port = _parse_host_port(host_hdr, 80)
            path = target

        if not host:
            _write_http_error(conn, 400, "Bad Request", "Unable to determine target host.")
            return

        upstream_headers = self._build_upstream_headers(headers, len(body), default_host=host)
        scrubber = self.vault.make_scrubber()
        self._forward_and_relay(
            conn,
            host,
            port,
            use_tls=False,
            method=method,
            path=path,
            headers=upstream_headers,
            body=body,
            scrubber=scrubber,
            client_wants_close=True,
        )

    def _handle_connect(self, conn: socket.socket, reader, authority: str) -> None:
        try:
            target_host, target_port = _parse_host_port(authority, 443)
        except ValueError as exc:
            _write_http_error(conn, 400, "Bad Request", str(exc))
            return

        if not target_host:
            _write_http_error(conn, 400, "Bad Request", "Empty CONNECT host.")
            return

        try:
            leaf_cert, leaf_key = self.ca.get_or_create_leaf_cert(target_host)
        except Exception as exc:
            self._log("cert_generation_failed", host=target_host, error=str(exc))
            _write_http_error(conn, 502, "Bad Gateway", f"Failed to mint certificate for {target_host}.")
            return

        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")

        tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_ctx.load_cert_chain(certfile=str(leaf_cert), keyfile=str(leaf_key))
        tls_ctx.set_alpn_protocols(["http/1.1"])

        tls_conn = tls_ctx.wrap_socket(conn, server_side=True)
        tls_conn.settimeout(30)
        tls_reader = tls_conn.makefile("rb")
        try:
            while True:
                head = _read_http_head(tls_reader)
                if head is None:
                    break
                start_line, headers = head
                parts = start_line.split(" ", 2)
                if len(parts) < 2:
                    _write_http_error(tls_conn, 400, "Bad Request", "Malformed HTTP request line.")
                    break
                method, target = parts[0], parts[1]

                # Validate Host header matches CONNECT target host.
                host_hdr = _get_header(headers, "host")
                if not host_hdr:
                    self._log("blocked_missing_host", connect_host=target_host, target=target)
                    _write_http_error(tls_conn, 403, "Forbidden", "Missing Host header inside TLS tunnel.")
                    break
                try:
                    hdr_host, _ = _parse_host_port(host_hdr, target_port)
                except ValueError:
                    _write_http_error(tls_conn, 403, "Forbidden", "Invalid Host header.")
                    break
                if hdr_host != target_host:
                    self._log(
                        "blocked_host_mismatch",
                        connect_host=target_host,
                        host_header=hdr_host,
                        target=target,
                    )
                    _write_http_error(
                        tls_conn,
                        403,
                        "Forbidden",
                        f"Host header `{hdr_host}` does not match CONNECT target `{target_host}`.",
                    )
                    break

                # Reject absolute-form target pointing to a different host.
                req_path = target
                if target.startswith(("http://", "https://")):
                    parsed = urllib.parse.urlsplit(target)
                    abs_host = _normalize_host(parsed.hostname or "")
                    if abs_host != target_host:
                        self._log(
                            "blocked_authority_mismatch",
                            connect_host=target_host,
                            target_host=abs_host,
                        )
                        _write_http_error(
                            tls_conn,
                            403,
                            "Forbidden",
                            "Request target host does not match CONNECT target.",
                        )
                        break
                    req_path = parsed.path or "/"
                    if parsed.query:
                        req_path = f"{req_path}?{parsed.query}"

                body = _read_request_body(tls_reader, headers)
                client_conn_hdr = (_get_header(headers, "connection") or "").lower()
                client_wants_close = "close" in client_conn_hdr

                fake_tokens, _ = self._find_fake_tokens_in_request(req_path, headers, body)
                extra_scrub: list[str] = []
                if fake_tokens:
                    ok, err_msg = self._authorize_tokens(fake_tokens, target_host, method, req_path)
                    if not ok:
                        _write_http_error(tls_conn, 403, "Forbidden", err_msg or "Forbidden.")
                        break
                    req_path, headers, body, extra_scrub = self._swap_request(
                        req_path, headers, body, fake_tokens
                    )

                upstream_headers = self._build_upstream_headers(headers, len(body))
                scrubber = self.vault.make_scrubber(extra_values=extra_scrub)
                keep_alive = self._forward_and_relay(
                    tls_conn,
                    target_host,
                    target_port,
                    use_tls=True,
                    method=method,
                    path=req_path,
                    headers=upstream_headers,
                    body=body,
                    scrubber=scrubber,
                    client_wants_close=client_wants_close,
                )
                if not keep_alive:
                    break
        finally:
            try:
                tls_reader.close()
            except OSError:
                pass
            try:
                tls_conn.close()
            except OSError:
                pass

    def _forward_and_relay(
        self,
        client_sock: socket.socket,
        host: str,
        port: int,
        *,
        use_tls: bool,
        method: str,
        path: str,
        headers: list[tuple[str, str]],
        body: bytes,
        scrubber: SecretScrubber,
        client_wants_close: bool,
    ) -> bool:
        raw_up = None
        up_sock = None
        up_reader = None
        try:
            raw_up = socket.create_connection((host, port), timeout=30)
            if use_tls:
                up_sock = self.upstream_ssl_context.wrap_socket(raw_up, server_hostname=host)
            else:
                up_sock = raw_up
            up_sock.settimeout(30)

            req_lines = [f"{method} {path} HTTP/1.1"]
            for k, v in headers:
                req_lines.append(f"{k}: {v}")
            raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + body
            up_sock.sendall(raw_req)

            up_reader = up_sock.makefile("rb")
            resp_head = _read_http_head(up_reader)
            if resp_head is None:
                _write_http_error(client_sock, 502, "Bad Gateway", "Empty response from upstream.")
                return False
            status_line, resp_headers = resp_head
            status_parts = status_line.split(" ", 2)
            status_code = int(status_parts[1]) if len(status_parts) >= 2 and status_parts[1].isdigit() else 502

            content_encoding = _get_header(resp_headers, "content-encoding") or ""
            transfer_encoding = (_get_header(resp_headers, "transfer-encoding") or "").lower()
            content_type = (_get_header(resp_headers, "content-type") or "").lower()
            content_length_str = _get_header(resp_headers, "content-length")

            is_chunked = "chunked" in transfer_encoding
            is_sse = "text/event-stream" in content_type
            is_streaming = is_chunked or is_sse

            decomp_kind, decomp = _make_decompressor(content_encoding)

            # Scrub all response headers (skipping hop-by-hop + Content-Encoding if decompressing).
            scrubbed_headers: list[tuple[str, str]] = []
            for k, v in resp_headers:
                kl = k.lower()
                if kl in _HOP_BY_HOP_RESPONSE_HEADERS:
                    continue
                if kl == "content-encoding" and decomp_kind is not None:
                    continue
                scrubbed_headers.append((k, scrubber.scrub_text(v)))

            if _status_has_no_body(method, status_code):
                scrubbed_headers.append(("Connection", "close" if client_wants_close else "keep-alive"))
                head_bytes = (
                    status_line + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in scrubbed_headers) + "\r\n\r\n"
                ).encode("latin-1")
                client_sock.sendall(head_bytes)
                return not client_wants_close

            rolling = RollingScrubber(scrubber)

            if is_streaming:
                scrubbed_headers.append(("Transfer-Encoding", "chunked"))
                scrubbed_headers.append(("Connection", "close" if client_wants_close else "keep-alive"))
                head_bytes = (
                    status_line + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in scrubbed_headers) + "\r\n\r\n"
                ).encode("latin-1")
                client_sock.sendall(head_bytes)

                def _emit_chunk(data: bytes) -> None:
                    if data:
                        client_sock.sendall(f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n")

                if is_chunked:
                    for raw_chunk in _iter_chunked_body(up_reader):
                        plain_chunk, decomp = _decompress_chunk(decomp_kind, decomp, raw_chunk)
                        _emit_chunk(rolling.feed(plain_chunk))
                else:
                    while True:
                        raw_chunk = up_reader.read1(_READ_CHUNK_SIZE)
                        if not raw_chunk:
                            break
                        plain_chunk, decomp = _decompress_chunk(decomp_kind, decomp, raw_chunk)
                        _emit_chunk(rolling.feed(plain_chunk))

                if decomp is not None:
                    _emit_chunk(rolling.feed(decomp.flush()))
                _emit_chunk(rolling.flush())
                client_sock.sendall(b"0\r\n\r\n")
                return not client_wants_close

            # Non-streaming response: read body, decompress if needed, scrub, emit exact Content-Length.
            if content_length_str is not None:
                try:
                    cl = int(content_length_str.strip())
                except ValueError:
                    cl = -1
            else:
                cl = -1

            if cl >= 0:
                raw_body = up_reader.read(cl) if cl > 0 else b""
            else:
                raw_body = up_reader.read()

            plain_body, decomp = _decompress_chunk(decomp_kind, decomp, raw_body)
            if decomp is not None:
                plain_body += decomp.flush()
            scrubbed_body = rolling.feed(plain_body) + rolling.flush()

            scrubbed_headers.append(("Content-Length", str(len(scrubbed_body))))
            scrubbed_headers.append(("Connection", "close" if client_wants_close else "keep-alive"))
            head_bytes = (
                status_line + "\r\n" + "\r\n".join(f"{k}: {v}" for k, v in scrubbed_headers) + "\r\n\r\n"
            ).encode("latin-1")
            client_sock.sendall(head_bytes + scrubbed_body)
            return not client_wants_close
        except (BrokenPipeError, ConnectionResetError, TimeoutError, ssl.SSLError, OSError) as exc:
            self._log("upstream_error", host=host, error=str(exc))
            _write_http_error(client_sock, 502, "Bad Gateway", f"Upstream connection failed: {exc}")
            return False
        finally:
            if up_reader is not None:
                try:
                    up_reader.close()
                except OSError:
                    pass
            if up_sock is not None:
                try:
                    up_sock.close()
                except OSError:
                    pass
            elif raw_up is not None:
                try:
                    raw_up.close()
                except OSError:
                    pass
