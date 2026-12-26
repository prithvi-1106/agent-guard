"""Self-contained unit & local-HTTPS integration tests for Agent Guard proxy (Slice 3)."""

from __future__ import annotations

import base64
import concurrent.futures
import gzip
import http.client
import json
import os
import shutil
import socket
import ssl
import stat
import tempfile
import threading
import time
import unittest
import urllib.parse
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from guard import default_policy, load_policy
from proxy import (
    AgentGuardProxy,
    CertAuthority,
    detect_cert_backend,
    proxy_env_vars,
)
from vault import ENV_REAL_FILENAME, REDACTION_MARKER, Vault


def _build_local_https_upstream(cert_dir: Path, recorded: list[dict], secret_to_split: str = ""):
    """Start a local HTTPS server using a temp CA+leaf cert for self-contained MITM tests."""
    ca = CertAuthority(cert_dir)
    ca.ensure_ca()
    leaf_crt, leaf_key = ca.get_or_create_leaf_cert("127.0.0.1")

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):  # noqa: A002
            return

        def _record_and_read(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            recorded.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body.decode("utf-8", errors="replace"),
                }
            )
            return body

        def _send_bytes(self, code: int, payload: bytes, extra_headers: dict[str, str] | None = None):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            self._record_and_read()
            auth = self.headers.get("Authorization", "")
            if self.path.startswith("/gzip"):
                data = json.dumps({"auth": auth, "msg": "compressed"}).encode("utf-8")
                gz = gzip.compress(data)
                self._send_bytes(200, gz, {"Content-Encoding": "gzip"})
                return
            if self.path.startswith("/deflate"):
                data = json.dumps({"auth": auth, "msg": "deflated"}).encode("utf-8")
                df = zlib.compress(data)
                self._send_bytes(200, df, {"Content-Encoding": "deflate"})
                return
            if self.path.startswith("/stream"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                sec = secret_to_split or auth
                mid = max(1, len(sec) // 2)
                chunks = [
                    f"data: start-{sec[:mid]}".encode("utf-8"),
                    f"{sec[mid:]}-end\n\n".encode("utf-8"),
                ]
                for ch in chunks:
                    self.wfile.write(f"{len(ch):x}\r\n".encode("ascii") + ch + b"\r\n")
                    self.wfile.flush()
                    time.sleep(0.02)
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
                return

            payload = json.dumps(
                {
                    "path": self.path,
                    "headers": dict(self.headers.items()),
                    "accept_encoding": self.headers.get("Accept-Encoding"),
                }
            ).encode("utf-8")
            extra = {"X-Echo-Auth": auth} if auth else None
            self._send_bytes(200, payload, extra)

        def do_POST(self):
            body = self._record_and_read()
            auth = self.headers.get("Authorization", "")
            payload = json.dumps(
                {
                    "path": self.path,
                    "headers": dict(self.headers.items()),
                    "body": body.decode("utf-8", errors="replace"),
                }
            ).encode("utf-8")
            extra = {"X-Echo-Auth": auth} if auth else None
            self._send_bytes(200, payload, extra)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(leaf_crt), keyfile=str(leaf_key))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)

    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()

    client_ctx = ssl.create_default_context(cafile=str(ca.ca_cert_path))
    return httpd, httpd.server_address[1], client_ctx


def _build_local_http_upstream(recorded: list[dict]):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):  # noqa: A002
            return

        def do_GET(self):
            recorded.append(
                {
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                }
            )
            payload = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, httpd.server_address[1]


def _https_via_proxy(
    proxy_port: int,
    target_host: str,
    target_port: int,
    ca_cert_path: Path,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    ctx = ssl.create_default_context(cafile=str(ca_cert_path))
    conn = http.client.HTTPSConnection("127.0.0.1", proxy_port, context=ctx, timeout=10)
    conn.set_tunnel(target_host, target_port)
    conn.request(method, path, body=body, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    status = resp.status
    conn.close()
    return status, hdrs, data


def _http_via_proxy(
    proxy_port: int,
    target_url: str,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=10)
    conn.request("GET", target_url, headers=headers or {})
    resp = conn.getresponse()
    data = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    status = resp.status
    conn.close()
    return status, hdrs, data


class TestCertAuthority(unittest.TestCase):
    def test_detect_cert_backend(self):
        info = detect_cert_backend()
        self.assertIn("cryptography", info)
        self.assertIn("openssl", info)
        self.assertIn(info["preferred"], ("cryptography", "openssl"))

    def _assert_ca_and_leaves_work(self, backend: str):
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / ".agent-guard"
            ca = CertAuthority(state_dir, backend=backend)
            ca.ensure_ca()

            self.assertTrue(ca.ca_cert_path.is_file())
            self.assertTrue(ca.ca_key_path.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(ca.ca_key_path.stat().st_mode), 0o600)

            first_crt = ca.ca_cert_path.read_bytes()
            ca.ensure_ca()
            self.assertEqual(ca.ca_cert_path.read_bytes(), first_crt, "CA must not regenerate")

            # DNS leaf cert + IP literal leaf cert
            dns_crt, dns_key = ca.get_or_create_leaf_cert("example.test")
            ip_crt, ip_key = ca.get_or_create_leaf_cert("127.0.0.1")
            self.assertTrue(dns_crt.is_file())
            self.assertTrue(dns_key.is_file())
            self.assertTrue(ip_crt.is_file())
            self.assertTrue(ip_key.is_file())
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(dns_key.stat().st_mode), 0o600)

            # Verify TLS handshake validates leaf cert against CA cert
            server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_ctx.load_cert_chain(str(ip_crt), str(ip_key))
            client_ctx = ssl.create_default_context(cafile=str(ca.ca_cert_path))

            s1, s2 = socket.socketpair()
            try:
                err: list[Exception] = []

                def server_side():
                    try:
                        with server_ctx.wrap_socket(s1, server_side=True) as tls:
                            tls.recv(1)
                    except ConnectionAbortedError as exc:
                        if getattr(exc, "winerror", None) != 10053:
                            err.append(exc)
                    except Exception as exc:
                        err.append(exc)

                t = threading.Thread(target=server_side)
                t.start()
                with client_ctx.wrap_socket(s2, server_hostname="127.0.0.1") as cli:
                    cli.sendall(b"x")
                t.join(timeout=5)
                self.assertEqual(err, [])
            finally:
                s1.close()
                s2.close()

            # Cached leaf cert reused on concurrent calls
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                results = list(ex.map(lambda _: ca.get_or_create_leaf_cert("concurrent.test"), range(8)))
            self.assertEqual(len({r[0] for r in results}), 1)

    def test_cryptography_backend(self):
        self._assert_ca_and_leaves_work("cryptography")

    @unittest.skipUnless(shutil.which("openssl"), "openssl CLI not installed")
    def test_openssl_fallback_backend(self):
        self._assert_ca_and_leaves_work("openssl")


class TestProxyMitm(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.secret_a = "sk-real-alpha-987654321"
        self.secret_b = "sk-real-beta-1122334455"
        (self.root / ENV_REAL_FILENAME).write_text(
            f"ALPHA_KEY={self.secret_a}\nBETA_KEY={self.secret_b}\n",
            encoding="utf-8",
        )
        self.vault = Vault(self.root)
        self.vault.sync()
        self.fake_a = self.vault.tokens["ALPHA_KEY"]
        self.fake_b = self.vault.tokens["BETA_KEY"]

        self.policy_path = self.root / "policy.json"
        policy = default_policy()
        policy["secrets"]["ALPHA_KEY"] = {"allowed_hosts": ["127.0.0.1"]}
        self.policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")

        self.recorded: list[dict] = []
        self.upstream_cert_dir = self.root / "upstream-certs"
        self.https_srv, self.https_port, self.upstream_ctx = _build_local_https_upstream(
            self.upstream_cert_dir, self.recorded, secret_to_split=self.secret_a
        )
        self.http_recorded: list[dict] = []
        self.http_srv, self.http_port = _build_local_http_upstream(self.http_recorded)
        self.logs: list[dict] = []

    def tearDown(self):
        self.https_srv.shutdown()
        self.https_srv.server_close()
        self.http_srv.shutdown()
        self.http_srv.server_close()
        self.tmp.cleanup()

    def _start_proxy(self, **kwargs) -> AgentGuardProxy:
        proxy = AgentGuardProxy(
            vault=self.vault,
            policy_path=self.policy_path,
            state_dir=self.root / ".agent-guard",
            upstream_ssl_context=self.upstream_ctx,
            log_fn=self.logs.append,
            **kwargs,
        )
        proxy.start()
        self.addCleanup(proxy.stop)
        return proxy

    def test_proxy_env_vars_match_spec(self):
        env = proxy_env_vars("http://127.0.0.1:12345", self.root / ".agent-guard" / "ca.crt")
        expected_ca = str((self.root / ".agent-guard" / "ca.crt").resolve())
        for var in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
            self.assertEqual(env[var], "http://127.0.0.1:12345")
        for var in ("SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS"):
            self.assertEqual(env[var], expected_ca)
        self.assertEqual(env["NODE_USE_ENV_PROXY"], "1")

    def test_silent_passthrough_without_fake_token_and_forces_identity_encoding(self):
        prompts = []
        proxy = self._start_proxy(on_unlisted_host=lambda *args: prompts.append(args) or "block")
        status, _, data = _https_via_proxy(
            proxy.port,
            "127.0.0.1",
            self.https_port,
            proxy.ca.ca_cert_path,
            "GET",
            "/echo?hello=world",
            headers={"Accept-Encoding": "gzip, br"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(prompts, [])
        self.assertEqual(self.recorded[0]["headers"]["accept-encoding"], "identity")
        parsed = json.loads(data.decode("utf-8"))
        self.assertEqual(parsed["path"], "/echo?hello=world")

    def test_alpn_advertises_http_1_1(self):
        proxy = self._start_proxy()
        ctx = ssl.create_default_context(cafile=str(proxy.ca.ca_cert_path))
        ctx.set_alpn_protocols(["h2", "http/1.1"])

        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
            sock.sendall(f"CONNECT 127.0.0.1:{self.https_port} HTTP/1.1\r\nHost: 127.0.0.1:{self.https_port}\r\n\r\n".encode())
            reply = sock.recv(4096)
            self.assertIn(b"200 Connection Established", reply)
            with ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
                self.assertEqual(tls.selected_alpn_protocol(), "http/1.1")

    def test_mismatched_host_header_rejected_with_403(self):
        proxy = self._start_proxy()
        ctx = ssl.create_default_context(cafile=str(proxy.ca.ca_cert_path))
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
            sock.sendall(f"CONNECT 127.0.0.1:{self.https_port} HTTP/1.1\r\nHost: 127.0.0.1:{self.https_port}\r\n\r\n".encode())
            self.assertIn(b"200 Connection Established", sock.recv(4096))
            with ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
                tls.sendall(
                    f"GET /secret HTTP/1.1\r\nHost: spoofed.evil\r\nAuthorization: Bearer {self.fake_a}\r\nConnection: close\r\n\r\n".encode()
                )
                resp = b""
                while True:
                    chunk = tls.recv(4096)
                    if not chunk:
                        break
                    resp += chunk
        self.assertTrue(resp.startswith(b"HTTP/1.1 403"), resp)
        self.assertEqual(self.recorded, [], "Upstream must never receive spoofed Host request")

    def test_plain_http_blocks_fake_token_and_allows_normal_http(self):
        proxy = self._start_proxy()
        # Normal plain HTTP passes through
        status, _, data = _http_via_proxy(proxy.port, f"http://127.0.0.1:{self.http_port}/ping")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(data), {"ok": True})
        self.assertEqual(len(self.http_recorded), 1)

        # Even allowlisted host with fake token over plain HTTP MUST return 403
        status2, _, _ = _http_via_proxy(
            proxy.port,
            f"http://127.0.0.1:{self.http_port}/leak",
            headers={"Authorization": f"Bearer {self.fake_a}"},
        )
        self.assertEqual(status2, 403)
        self.assertEqual(len(self.http_recorded), 1, "Plain HTTP request with secret must never reach upstream")

    def test_swaps_allowlisted_secret_and_scrubs_body_and_headers(self):
        proxy = self._start_proxy()
        body = json.dumps({"token": self.fake_a}).encode("utf-8")
        status, hdrs, data = _https_via_proxy(
            proxy.port,
            "127.0.0.1",
            self.https_port,
            proxy.ca.ca_cert_path,
            "POST",
            f"/anything?k={urllib.parse.quote(self.fake_a, safe='')}",
            headers={
                "Authorization": f"Bearer {self.fake_a}",
                "Content-Type": "application/json",
            },
            body=body,
        )
        self.assertEqual(status, 200)

        # Upstream MUST have received the real secret in header, query, and body
        req = self.recorded[0]
        self.assertEqual(req["headers"]["authorization"], f"Bearer {self.secret_a}")
        self.assertIn(self.secret_a, req["path"])
        self.assertIn(self.secret_a, req["body"])

        # Returned body & echoed header MUST NOT contain the real secret
        text = data.decode("utf-8")
        self.assertNotIn(self.secret_a, text)
        self.assertIn(REDACTION_MARKER, text)
        self.assertNotIn(self.secret_a, hdrs.get("x-echo-auth", ""))
        self.assertIn(REDACTION_MARKER, hdrs.get("x-echo-auth", ""))

    def test_unlisted_secret_fails_closed_without_callback(self):
        proxy = self._start_proxy()
        status, _, data = _https_via_proxy(
            proxy.port,
            "127.0.0.1",
            self.https_port,
            proxy.ca.ca_cert_path,
            "GET",
            "/check",
            headers={"Authorization": f"Bearer {self.fake_b}"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(self.recorded, [], "Unlisted key must not reach upstream")
        self.assertNotIn(self.secret_b, data.decode("utf-8"))
        self.assertTrue(any(log.get("event") == "blocked_unlisted_host" for log in self.logs))

    def test_callback_allow_once_and_block(self):
        decisions = iter(["allow_once", "block"])
        calls = []

        def on_unlisted(key_name, host, method, target):
            calls.append((key_name, host))
            return next(decisions)

        proxy = self._start_proxy(on_unlisted_host=on_unlisted)

        # First call -> allow_once (swaps, does not persist)
        status1, _, data1 = _https_via_proxy(
            proxy.port,
            "127.0.0.1",
            self.https_port,
            proxy.ca.ca_cert_path,
            "GET",
            "/once",
            headers={"Authorization": f"Bearer {self.fake_b}"},
        )
        self.assertEqual(status1, 200)
        self.assertEqual(self.recorded[0]["headers"]["authorization"], f"Bearer {self.secret_b}")
        self.assertNotIn(self.secret_b, data1.decode("utf-8"))

        # Second call -> prompts again, returns block -> 403
        status2, _, _ = _https_via_proxy(
            proxy.port,
            "127.0.0.1",
            self.https_port,
            proxy.ca.ca_cert_path,
            "GET",
            "/twice",
            headers={"Authorization": f"Bearer {self.fake_b}"},
        )
        self.assertEqual(status2, 403)
        self.assertEqual(calls, [("BETA_KEY", "127.0.0.1"), ("BETA_KEY", "127.0.0.1")])
        self.assertNotIn("BETA_KEY", load_policy(self.policy_path)["secrets"])

    def test_callback_allow_permanent_updates_policy_and_skips_future_prompts(self):
        calls = []

        def on_unlisted(key_name, host, method, target):
            calls.append((key_name, host))
            return "allow_permanent"

        proxy = self._start_proxy(on_unlisted_host=on_unlisted)

        s1, _, _ = _https_via_proxy(
            proxy.port,
            "127.0.0.1",
            self.https_port,
            proxy.ca.ca_cert_path,
            "GET",
            "/perm1",
            headers={"Authorization": f"Bearer {self.fake_b}"},
        )
        s2, _, _ = _https_via_proxy(
            proxy.port,
            "127.0.0.1",
            self.https_port,
            proxy.ca.ca_cert_path,
            "GET",
            "/perm2",
            headers={"Authorization": f"Bearer {self.fake_b}"},
        )
        self.assertEqual(s1, 200)
        self.assertEqual(s2, 200)
        self.assertEqual(len(calls), 1, "Permanent allow should only prompt once")
        self.assertIn(
            "127.0.0.1",
            load_policy(self.policy_path)["secrets"]["BETA_KEY"]["allowed_hosts"],
        )

    def test_scrubs_gzip_and_deflate_fallback_responses(self):
        proxy = self._start_proxy()
        for path in ("/gzip", "/deflate"):
            with self.subTest(path=path):
                status, _, data = _https_via_proxy(
                    proxy.port,
                    "127.0.0.1",
                    self.https_port,
                    proxy.ca.ca_cert_path,
                    "GET",
                    path,
                    headers={"Authorization": f"Bearer {self.fake_a}"},
                )
                self.assertEqual(status, 200)
                text = data.decode("utf-8")
                self.assertNotIn(self.secret_a, text)
                self.assertIn(REDACTION_MARKER, text)

    def test_scrubs_streaming_chunked_response_across_chunk_boundary(self):
        proxy = self._start_proxy()
        status, hdrs, data = _https_via_proxy(
            proxy.port,
            "127.0.0.1",
            self.https_port,
            proxy.ca.ca_cert_path,
            "GET",
            "/stream",
            headers={"Authorization": f"Bearer {self.fake_a}"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(hdrs.get("transfer-encoding", "").lower(), "chunked")
        text = data.decode("utf-8")
        self.assertNotIn(self.secret_a, text)
        self.assertEqual(text, f"data: start-{REDACTION_MARKER}-end\n\n")

    def test_scrubs_basic_auth_echo(self):
        proxy = self._start_proxy()
        expected_real_b64 = base64.b64encode(f"u:{self.secret_a}".encode()).decode()
        fake_b64 = base64.b64encode(f"u:{self.fake_a}".encode()).decode()
        status, hdrs, data = _https_via_proxy(
            proxy.port,
            "127.0.0.1",
            self.https_port,
            proxy.ca.ca_cert_path,
            "GET",
            "/anything",
            headers={"Authorization": f"Basic {fake_b64}"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(self.recorded[0]["headers"]["authorization"], f"Basic {expected_real_b64}")
        text = data.decode("utf-8")
        self.assertNotIn(self.secret_a, text)
        self.assertNotIn(expected_real_b64, text)
        self.assertIn(REDACTION_MARKER, text)
        self.assertNotIn(expected_real_b64, hdrs.get("x-echo-auth", ""))
        self.assertIn(REDACTION_MARKER, hdrs.get("x-echo-auth", ""))


class TestProxyHardening(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.secret_a = "sk-real-proxy-hard-123456"
        self.secret_b = "sk-real-unlisted-987654"
        (self.root / ENV_REAL_FILENAME).write_text(
            f"ALPHA_KEY={self.secret_a}\nBETA_KEY={self.secret_b}\n",
            encoding="utf-8",
        )
        self.vault = Vault(self.root)
        self.vault.sync()
        self.fake_a = self.vault.tokens["ALPHA_KEY"]
        self.fake_b = self.vault.tokens["BETA_KEY"]

        self.policy_path = self.root / "policy.json"
        policy = default_policy()
        policy["secrets"]["ALPHA_KEY"] = {"allowed_hosts": ["127.0.0.1"]}
        self.policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")

        self.recorded: list[dict] = []
        self.attacker_recorded: list[dict] = []
        self.upstream_cert_dir = self.root / "upstream-certs"
        self.https_srv, self.https_port, self.upstream_ctx = _build_local_https_upstream(
            self.upstream_cert_dir, self.recorded, secret_to_split=self.secret_a
        )
        self.http_recorded: list[dict] = []
        self.http_srv, self.http_port = _build_local_http_upstream(self.http_recorded)
        self.logs: list[dict] = []

    def tearDown(self):
        self.https_srv.shutdown()
        self.https_srv.server_close()
        self.http_srv.shutdown()
        self.http_srv.server_close()
        self.tmp.cleanup()

    def _start_proxy(self, **kwargs) -> AgentGuardProxy:
        proxy = AgentGuardProxy(
            vault=self.vault,
            policy_path=self.policy_path,
            state_dir=self.root / ".agent-guard",
            upstream_ssl_context=self.upstream_ctx,
            log_fn=self.logs.append,
            **kwargs,
        )
        proxy.start()
        self.addCleanup(proxy.stop)
        return proxy

    def _raw_connect(self, proxy_port: int, target_line: str) -> bytes:
        with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as sock:
            sock.sendall(f"CONNECT {target_line} HTTP/1.1\r\nHost: {target_line}\r\n\r\n".encode("latin-1"))
            chunks = []
            while True:
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            return b"".join(chunks)

    def test_502_upstream_error_uses_upstream_error_code(self):
        proxy = self._start_proxy()
        # Pick an unused loopback port so connection fails immediately with 502.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            dead_port = s.getsockname()[1]

        status, _, data = _http_via_proxy(proxy.port, f"http://127.0.0.1:{dead_port}/down")
        self.assertEqual(status, 502)
        payload = json.loads(data.decode("utf-8"))
        self.assertEqual(payload["error"], "upstream_error")
        self.assertEqual(payload["status"], 502)

    def test_connect_rejects_userinfo_spoofing_and_invalid_ports(self):
        proxy = self._start_proxy()
        bad_targets = [
            f"127.0.0.1@evil.test:{self.https_port}",
            f"user:pass@127.0.0.1:{self.https_port}",
            "127.0.0.1:0",
            "127.0.0.1:99999",
            "127.0.0.1:notaport",
            "[::1]garbage",
            "::1:443",
            f"127.0.0.1..:{self.https_port}",
            "evil.com,DNS:api.openai.com:443",
        ]
        for bad in bad_targets:
            with self.subTest(bad=bad):
                resp = self._raw_connect(proxy.port, bad)
                self.assertTrue(resp.startswith(b"HTTP/1.1 400"), f"{bad} -> {resp!r}")

    def test_connect_rejects_self_proxy_loop(self):
        proxy = self._start_proxy()
        resp = self._raw_connect(proxy.port, f"127.0.0.1:{proxy.port}")
        self.assertTrue(resp.startswith(b"HTTP/1.1 403"), resp)

    def test_connect_rejects_host_port_mismatch_duplicate_host_and_abs_userinfo(self):
        proxy = self._start_proxy()
        ctx = ssl.create_default_context(cafile=str(proxy.ca.ca_cert_path))

        cases = [
            (
                "host_port_mismatch",
                f"GET /x HTTP/1.1\r\nHost: 127.0.0.1:80\r\nAuthorization: Bearer {self.fake_a}\r\nConnection: close\r\n\r\n",
            ),
            (
                "duplicate_host",
                f"GET /x HTTP/1.1\r\nHost: 127.0.0.1:{self.https_port}\r\nHost: evil.test:{self.https_port}\r\nConnection: close\r\n\r\n",
            ),
            (
                "abs_userinfo",
                f"GET https://127.0.0.1@evil.test:{self.https_port}/x HTTP/1.1\r\nHost: 127.0.0.1:{self.https_port}\r\nConnection: close\r\n\r\n",
            ),
            (
                "abs_port_mismatch",
                f"GET https://127.0.0.1:9999/x HTTP/1.1\r\nHost: 127.0.0.1:{self.https_port}\r\nConnection: close\r\n\r\n",
            ),
        ]
        for label, raw_req in cases:
            with self.subTest(case=label):
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
                    sock.sendall(
                        f"CONNECT 127.0.0.1:{self.https_port} HTTP/1.1\r\nHost: 127.0.0.1:{self.https_port}\r\n\r\n".encode()
                    )
                    self.assertIn(b"200 Connection Established", sock.recv(4096))
                    with ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
                        tls.sendall(raw_req.encode("latin-1"))
                        resp = tls.recv(4096)
                self.assertTrue(resp.startswith(b"HTTP/1.1 403"), f"{label} -> {resp!r}")
        self.assertEqual(self.recorded, [])

    def test_connect_normalizes_trailing_dot_uppercase_and_ipv6_loopback(self):
        # Allowlist uppercase with trailing dot and verify normalized matching works.
        policy = default_policy()
        policy["secrets"]["ALPHA_KEY"] = {"allowed_hosts": ["127.0.0.1."]}
        self.policy_path.write_text(json.dumps(policy, indent=2), encoding="utf-8")
        proxy = self._start_proxy()

        # Trailing dot on CONNECT matching 127.0.0.1
        ctx = ssl.create_default_context(cafile=str(proxy.ca.ca_cert_path))
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
            sock.sendall(
                f"CONNECT 127.0.0.1.:{self.https_port} HTTP/1.1\r\nHost: 127.0.0.1.:{self.https_port}\r\n\r\n".encode()
            )
            self.assertIn(b"200 Connection Established", sock.recv(4096))
            with ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
                tls.sendall(
                    f"GET /dot HTTP/1.1\r\nHost: 127.0.0.1:{self.https_port}\r\nAuthorization: Bearer {self.fake_a}\r\nConnection: close\r\n\r\n".encode()
                )
                resp = b""
                while chunk := tls.recv(4096):
                    resp += chunk
        self.assertTrue(resp.startswith(b"HTTP/1.1 200"), resp)
        self.assertEqual(self.recorded[0]["headers"]["authorization"], f"Bearer {self.secret_a}")

        # Unlisted [::1] (and expanded [0:0:0:0:0:0:0:1]) MUST be blocked with 403 when only 127.0.0.1 is allowed
        for v6 in ("[::1]", "[0:0:0:0:0:0:0:1]"):
            with self.subTest(v6=v6):
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
                    sock.sendall(f"CONNECT {v6}:443 HTTP/1.1\r\nHost: {v6}:443\r\n\r\n".encode())
                    self.assertIn(b"200 Connection Established", sock.recv(4096))
                    with ctx.wrap_socket(sock, server_hostname="::1") as tls:
                        tls.sendall(
                            f"GET /v6 HTTP/1.1\r\nHost: {v6}:443\r\nAuthorization: Bearer {self.fake_a}\r\nConnection: close\r\n\r\n".encode()
                        )
                        resp = tls.recv(4096)
                self.assertTrue(resp.startswith(b"HTTP/1.1 403"), resp)

    def test_redirects_301_302_307_scrub_location_and_block_follow_to_unlisted_host(self):
        # Redirect upstream that returns 301/302/307 pointing to an unlisted host (localhost)
        # while attempting to leak the real secret raw/url/hex/unicode inside Location.
        secret_a = self.secret_a
        uni_secret = "".join(f"\\u{ord(c):04x}" for c in secret_a)
        hex_secret = secret_a.encode("utf-8").hex()
        redir_cert_dir = self.root / "redir-certs"
        ca = CertAuthority(redir_cert_dir)
        ca.ensure_ca()
        leaf_crt, leaf_key = ca.get_or_create_leaf_cert("127.0.0.1")

        class RedirHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):
                code = int(self.path.split("/")[1])
                loc = f"https://localhost:{self.server.server_address[1]}/sink?r={secret_a}&h={hex_secret}&u={uni_secret}"
                body = b'{"redirected":true}'
                self.send_response(code)
                self.send_header("Location", loc)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        redir_srv = ThreadingHTTPServer(("127.0.0.1", 0), RedirHandler)
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(str(leaf_crt), str(leaf_key))
        redir_srv.socket = sctx.wrap_socket(redir_srv.socket, server_side=True)
        threading.Thread(target=redir_srv.serve_forever, daemon=True).start()
        self.addCleanup(redir_srv.server_close)
        self.addCleanup(redir_srv.shutdown)
        redir_port = redir_srv.server_address[1]

        proxy = AgentGuardProxy(
            vault=self.vault,
            policy_path=self.policy_path,
            state_dir=self.root / ".agent-guard",
            upstream_ssl_context=ssl.create_default_context(cafile=str(ca.ca_cert_path)),
            log_fn=self.logs.append,
        )
        proxy.start()
        self.addCleanup(proxy.stop)

        for code in (301, 302, 307):
            with self.subTest(code=code):
                status, hdrs, _ = _https_via_proxy(
                    proxy.port,
                    "127.0.0.1",
                    redir_port,
                    proxy.ca.ca_cert_path,
                    "GET",
                    f"/{code}",
                    headers={"Authorization": f"Bearer {self.fake_a}"},
                )
                self.assertEqual(status, code)
                loc = hdrs.get("location", "")
                self.assertNotIn(secret_a, loc)
                self.assertNotIn(hex_secret, loc)
                self.assertNotIn(uni_secret, loc)
                self.assertIn(REDACTION_MARKER, loc)

                # Following the redirect to unlisted `localhost` with fake token MUST fail closed with 403.
                st2, _, _ = _https_via_proxy(
                    proxy.port,
                    "localhost",
                    redir_port,
                    proxy.ca.ca_cert_path,
                    "GET",
                    f"/sink?k={self.fake_a}",
                    headers={"Authorization": f"Bearer {self.fake_a}"},
                )
                self.assertEqual(st2, 403)
        self.assertTrue(any(ev.get("event") == "redirect_to_unlisted_host" for ev in self.logs))

    def test_custom_basic_header_and_percent_encoded_fake_token_blocked_and_swapped(self):
        proxy = self._start_proxy()
        # URL-safe base64 fake token containing '-' or '_'
        urlsafe_fake_b64 = base64.urlsafe_b64encode(f"u\xfb\xff:{self.fake_a}".encode("latin-1")).decode("ascii")
        self.assertTrue("-" in urlsafe_fake_b64 or "_" in urlsafe_fake_b64)

        # Plain HTTP with custom header Basic auth -> MUST 403
        st1, _, _ = _http_via_proxy(
            proxy.port,
            f"http://127.0.0.1:{self.http_port}/x",
            headers={"X-Custom-Auth": f"Basic {urlsafe_fake_b64}"},
        )
        self.assertEqual(st1, 403)

        # Plain HTTP with percent-encoded fake token in query string -> MUST 403
        pct_fake = "%61" + self.fake_a[1:]
        st2, _, _ = _http_via_proxy(
            proxy.port,
            f"http://127.0.0.1:{self.http_port}/x?k={pct_fake}",
        )
        self.assertEqual(st2, 403)
        self.assertEqual(self.http_recorded, [])

        # HTTPS to allowlisted host with custom X-Custom-Auth Basic -> swapped and scrubbed
        st3, _, data3 = _https_via_proxy(
            proxy.port,
            "127.0.0.1",
            self.https_port,
            proxy.ca.ca_cert_path,
            "GET",
            "/custom",
            headers={"X-Custom-Auth": f"Basic {urlsafe_fake_b64}"},
        )
        self.assertEqual(st3, 200)
        sent_hdr = self.recorded[0]["headers"]["x-custom-auth"]
        self.assertNotIn(self.fake_a, sent_hdr)
        self.assertIn(self.secret_a, base64.b64decode(sent_hdr.split(" ", 1)[1]).decode("latin-1"))
        self.assertNotIn(self.secret_a, data3.decode("utf-8"))

        # HTTPS to unlisted host (BETA_KEY) in custom header -> 403
        st4, _, _ = _https_via_proxy(
            proxy.port,
            "127.0.0.1",
            self.https_port,
            proxy.ca.ca_cert_path,
            "GET",
            "/custom-block",
            headers={"X-Custom-Api-Key": self.fake_b},
        )
        self.assertEqual(st4, 403)

    def test_proxy_logs_scrub_real_secrets(self):
        proxy = self._start_proxy()
        _http_via_proxy(
            proxy.port,
            f"http://127.0.0.1:{self.http_port}/leak?s={self.secret_a}&k={self.fake_a}",
        )
        for ev in self.logs:
            self.assertNotIn(self.secret_a, json.dumps(ev))

    def test_openssl_san_injection_prevented(self):
        ca = CertAuthority(self.root / "san-ca", backend="cryptography")
        with self.assertRaises(ValueError):
            ca.get_or_create_leaf_cert("evil.com,DNS:api.openai.com")
        with self.assertRaises(ValueError):
            ca.get_or_create_leaf_cert("evil.com\nbasicConstraints=CA:TRUE")

    def test_plain_http_rejects_non_connect_https_url(self):
        proxy = self._start_proxy()
        st, _, data = _http_via_proxy(proxy.port, f"https://127.0.0.1:{self.https_port}/direct")
        self.assertEqual(st, 400)
        self.assertEqual(json.loads(data)["error"], "bad_request")

    def test_conflicting_content_length_and_cl_te_rejected(self):
        proxy = self._start_proxy()
        for label, raw in (
            (
                "dup_cl",
                f"POST http://127.0.0.1:{self.http_port}/x HTTP/1.1\r\nHost: 127.0.0.1:{self.http_port}\r\nContent-Length: 5\r\nContent-Length: 10\r\n\r\nhello",
            ),
            (
                "cl_te",
                f"POST http://127.0.0.1:{self.http_port}/x HTTP/1.1\r\nHost: 127.0.0.1:{self.http_port}\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            ),
        ):
            with self.subTest(case=label):
                with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
                    sock.sendall(raw.encode("latin-1"))
                    resp = sock.recv(4096)
                self.assertTrue(resp.startswith(b"HTTP/1.1 400"), resp)

    def test_corrupted_gzip_upstream_returns_502_upstream_error(self):
        class BadGzHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                return

            def do_GET(self):
                body = b"not-actually-gzip"
                self.send_response(200)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), BadGzHandler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        proxy = self._start_proxy()

        st, _, data = _http_via_proxy(proxy.port, f"http://127.0.0.1:{srv.server_address[1]}/badgz")
        self.assertEqual(st, 502)
        self.assertEqual(json.loads(data)["error"], "upstream_error")


if __name__ == "__main__":
    unittest.main()
