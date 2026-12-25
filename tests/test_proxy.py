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


if __name__ == "__main__":
    unittest.main()
