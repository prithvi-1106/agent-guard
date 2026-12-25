"""Unit tests for Agent Guard vault (Slice 1)."""

import base64
import json
import os
import stat
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from vault import (
    ENV_FAKE_FILENAME,
    ENV_REAL_FILENAME,
    GITIGNORE_FILENAME,
    REDACTION_MARKER,
    STATE_DIR_NAME,
    TOKENS_FILENAME,
    RollingScrubber,
    SecretScrubber,
    Vault,
    ensure_gitignore,
    generate_fake_token,
    parse_env_file,
    parse_env_lines,
)


class TestEnvParsing(unittest.TestCase):
    def test_parses_key_value_comments_blanks_and_quotes(self):
        content = (
            "# Header comment\n"
            "\n"
            "OPENAI_API_KEY=sk-live-abc123\n"
            'DOUBLE_QUOTED="val with spaces and # hash"\n'
            "SINGLE_QUOTED='single quoted value'\n"
            "WITH_EQUALS=a=b=c==\n"
            "MISMATCHED=\"unclosed\n"
            "EMPTY_VAL=\n"
            "  INDENTED_KEY = spaced_val  \n"
        )
        parsed = parse_env_lines(content)
        self.assertEqual(parsed["OPENAI_API_KEY"], "sk-live-abc123")
        self.assertEqual(parsed["DOUBLE_QUOTED"], "val with spaces and # hash")
        self.assertEqual(parsed["SINGLE_QUOTED"], "single quoted value")
        self.assertEqual(parsed["WITH_EQUALS"], "a=b=c==")
        self.assertEqual(parsed["MISMATCHED"], '"unclosed')
        self.assertEqual(parsed["EMPTY_VAL"], "")
        self.assertEqual(parsed["INDENTED_KEY"], "spaced_val")
        self.assertNotIn("# Header comment", parsed)

    def test_supports_export_prefix(self):
        content = "export GITHUB_TOKEN='ghp_secret_123456'\n"
        parsed = parse_env_lines(content)
        self.assertEqual(parsed, {"GITHUB_TOKEN": "ghp_secret_123456"})

    def test_parse_env_file_missing_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(parse_env_file(Path(tmp) / ENV_REAL_FILENAME), {})


class TestFakeTokens(unittest.TestCase):
    def test_fake_token_format(self):
        tok = generate_fake_token("OPENAI_API_KEY")
        self.assertTrue(tok.startswith("ag_fake_openai_api_key_"), tok)
        suffix = tok.removeprefix("ag_fake_openai_api_key_")
        self.assertEqual(len(suffix), 12)
        int(suffix, 16)  # valid hex

    def test_fake_token_uniqueness_and_slug_normalization(self):
        tok1 = generate_fake_token("my--API.Key!")
        tok2 = generate_fake_token("my--API.Key!")
        self.assertTrue(tok1.startswith("ag_fake_my_api_key_"), tok1)
        self.assertNotEqual(tok1, tok2)


class TestVaultSyncAndPersistence(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_init_sync_creates_env_tokens_and_gitignore_without_leaking_secrets(self):
        real_openai = "sk-real-openai-999888777"
        real_db = "postgres://admin:supersecretpw@localhost/db"
        env_real = self.root / ENV_REAL_FILENAME
        env_real.write_text(
            "# App secrets\n"
            f"OPENAI_API_KEY={real_openai}\n"
            "\n"
            f'DATABASE_URL="{real_db}"\n',
            encoding="utf-8",
        )

        vault = Vault(self.root)
        synced = vault.sync()
        self.assertTrue(synced)

        tokens_path = self.root / STATE_DIR_NAME / TOKENS_FILENAME
        env_fake_path = self.root / ENV_FAKE_FILENAME
        gitignore_path = self.root / GITIGNORE_FILENAME

        self.assertTrue(tokens_path.exists())
        self.assertTrue(env_fake_path.exists())
        self.assertTrue(gitignore_path.exists())

        # Check POSIX permissions on tokens.json
        if os.name == "posix":
            mode = stat.S_IMODE(tokens_path.stat().st_mode)
            self.assertEqual(mode, 0o600)

        tokens_raw = tokens_path.read_text(encoding="utf-8")
        env_fake_raw = env_fake_path.read_text(encoding="utf-8")

        # Real secrets must NEVER appear in .env or tokens.json
        self.assertNotIn(real_openai, tokens_raw)
        self.assertNotIn(real_db, tokens_raw)
        self.assertNotIn(real_openai, env_fake_raw)
        self.assertNotIn(real_db, env_fake_raw)

        # Comments preserved in .env
        self.assertIn("# App secrets", env_fake_raw)

        # Token format and mappings
        tokens_data = json.loads(tokens_raw)
        self.assertIn("tokens", tokens_data)
        self.assertIn("meta", tokens_data)
        openai_tok = tokens_data["tokens"]["OPENAI_API_KEY"]
        db_tok = tokens_data["tokens"]["DATABASE_URL"]
        self.assertTrue(openai_tok.startswith("ag_fake_openai_api_key_"))
        self.assertTrue(db_tok.startswith("ag_fake_database_url_"))
        self.assertIn(f"OPENAI_API_KEY={openai_tok}", env_fake_raw)
        self.assertIn(f"DATABASE_URL={db_tok}", env_fake_raw)

        # .gitignore contains .env.real and .agent-guard/
        gi_lines = [ln.strip() for ln in gitignore_path.read_text(encoding="utf-8").splitlines()]
        self.assertIn(".env.real", gi_lines)
        self.assertIn(".agent-guard/", gi_lines)

        # In-memory vault mappings
        self.assertEqual(vault.real_secrets["OPENAI_API_KEY"], real_openai)
        self.assertEqual(vault.tokens["OPENAI_API_KEY"], openai_tok)
        self.assertEqual(vault.fake_to_real[openai_tok], real_openai)
        self.assertEqual(vault.fake_to_key[openai_tok], "OPENAI_API_KEY")

    def test_tokens_remain_stable_across_runs_and_value_rotation(self):
        env_real = self.root / ENV_REAL_FILENAME
        env_real.write_text("API_KEY=first_secret_1234\n", encoding="utf-8")

        v1 = Vault(self.root)
        v1.sync()
        tok1 = v1.tokens["API_KEY"]

        # Unchanged -> auto_sync reports no rewrite needed
        v2 = Vault(self.root)
        self.assertFalse(v2.auto_sync())
        self.assertEqual(v2.tokens["API_KEY"], tok1)

        # Rotate value + add new key -> auto_sync re-syncs, keeps API_KEY token
        env_real.write_text(
            "API_KEY=rotated_secret_5678\nNEW_KEY=brand_new_secret_99\n",
            encoding="utf-8",
        )
        v3 = Vault(self.root)
        self.assertTrue(v3.auto_sync())
        self.assertEqual(v3.tokens["API_KEY"], tok1)
        self.assertEqual(v3.real_secrets["API_KEY"], "rotated_secret_5678")
        self.assertIn("NEW_KEY", v3.tokens)
        self.assertTrue(v3.tokens["NEW_KEY"].startswith("ag_fake_new_key_"))

        # .env reflects rotated sync without leaking real values
        env_fake_raw = (self.root / ENV_FAKE_FILENAME).read_text(encoding="utf-8")
        self.assertIn(f"API_KEY={tok1}", env_fake_raw)
        self.assertNotIn("rotated_secret_5678", env_fake_raw)
        self.assertNotIn("brand_new_secret_99", env_fake_raw)

    def test_removed_key_is_pruned_from_tokens_and_env(self):
        env_real = self.root / ENV_REAL_FILENAME
        env_real.write_text("KEEP=secret_keep_123\nDROP=secret_drop_456\n", encoding="utf-8")
        vault = Vault(self.root)
        vault.sync()
        keep_tok = vault.tokens["KEEP"]

        env_real.write_text("KEEP=secret_keep_123\n", encoding="utf-8")
        self.assertTrue(vault.auto_sync())
        self.assertEqual(vault.tokens, {"KEEP": keep_tok})
        env_fake_raw = (self.root / ENV_FAKE_FILENAME).read_text(encoding="utf-8")
        self.assertNotIn("DROP=", env_fake_raw)

    def test_auto_sync_recreates_deleted_env_file(self):
        env_real = self.root / ENV_REAL_FILENAME
        env_real.write_text("MY_SECRET=val_123456\n", encoding="utf-8")
        vault = Vault(self.root)
        vault.sync()
        tok = vault.tokens["MY_SECRET"]

        (self.root / ENV_FAKE_FILENAME).unlink()
        self.assertTrue(vault.auto_sync())
        self.assertTrue((self.root / ENV_FAKE_FILENAME).exists())
        self.assertIn(tok, (self.root / ENV_FAKE_FILENAME).read_text(encoding="utf-8"))

    def test_build_child_env_overrides_real_value_with_fake_token(self):
        (self.root / ENV_REAL_FILENAME).write_text("API_KEY=real_val_abc\n", encoding="utf-8")
        vault = Vault(self.root)
        vault.sync()

        parent = {"PATH": "/usr/bin", "API_KEY": "real_val_abc", "OTHER": "keep"}
        child = vault.build_child_env(parent)
        self.assertEqual(child["API_KEY"], vault.tokens["API_KEY"])
        self.assertEqual(child["OTHER"], "keep")
        # Parent dict is not mutated
        self.assertEqual(parent["API_KEY"], "real_val_abc")

    def test_loads_flat_tokens_json_format_gracefully(self):
        (self.root / ENV_REAL_FILENAME).write_text("FLAT_KEY=secret_flat_999\n", encoding="utf-8")
        state_dir = self.root / STATE_DIR_NAME
        state_dir.mkdir()
        flat_tok = "ag_fake_flat_key_0123456789ab"
        (state_dir / TOKENS_FILENAME).write_text(
            json.dumps({"FLAT_KEY": flat_tok}), encoding="utf-8"
        )

        vault = Vault(self.root)
        vault.auto_sync()
        self.assertEqual(vault.tokens["FLAT_KEY"], flat_tok)

    def test_ensure_gitignore_is_idempotent(self):
        gi = self.root / GITIGNORE_FILENAME
        gi.write_text("node_modules/", encoding="utf-8")  # no trailing newline
        self.assertTrue(ensure_gitignore(self.root))
        self.assertFalse(ensure_gitignore(self.root))
        lines = gi.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines, ["node_modules/", ".env.real", ".agent-guard/"])

    def test_ensure_gitignore_recognizes_agent_guard_without_slash(self):
        gi = self.root / GITIGNORE_FILENAME
        gi.write_text(".env.real\n.agent-guard\n", encoding="utf-8")
        self.assertFalse(ensure_gitignore(self.root))

    def test_missing_env_real_handled_cleanly(self):
        vault = Vault(self.root)
        self.assertFalse(vault.auto_sync())
        self.assertEqual(vault.real_secrets, {})
        self.assertEqual(vault.tokens, {})
        self.assertFalse(vault.env_real_exists)

    def test_corrupt_tokens_json_recovers_on_sync(self):
        (self.root / ENV_REAL_FILENAME).write_text("RECOVER=secret_rec_1234\n", encoding="utf-8")
        state_dir = self.root / STATE_DIR_NAME
        state_dir.mkdir()
        (state_dir / TOKENS_FILENAME).write_text("{not valid json", encoding="utf-8")

        vault = Vault(self.root)
        self.assertTrue(vault.auto_sync())
        self.assertTrue(vault.tokens["RECOVER"].startswith("ag_fake_recover_"))


class TestSecretScrubber(unittest.TestCase):
    def setUp(self):
        # Contains chars needing URL encoding (+, /, =) and non-divisible-by-3 length for b64 padding
        self.secret = "sk+live/secret=1234?"
        self.scrubber = SecretScrubber([self.secret])

    def test_scrubs_raw_secret(self):
        text = f"Token is {self.secret}!"
        self.assertEqual(self.scrubber.scrub_text(text), f"Token is {REDACTION_MARKER}!")

    def test_scrubs_url_encoded_variants(self):
        quoted = urllib.parse.quote(self.secret, safe="")
        quoted_plus = urllib.parse.quote_plus(self.secret)
        self.assertEqual(self.scrubber.scrub_text(f"q={quoted}"), f"q={REDACTION_MARKER}")
        self.assertEqual(self.scrubber.scrub_text(f"qp={quoted_plus}"), f"qp={REDACTION_MARKER}")

        # Secret with space specifically differentiates quote vs quote_plus
        space_secret = "my secret value!"
        sc = SecretScrubber([space_secret])
        self.assertEqual(
            sc.scrub_text(urllib.parse.quote(space_secret, safe="")), REDACTION_MARKER
        )
        self.assertEqual(
            sc.scrub_text(urllib.parse.quote_plus(space_secret)), REDACTION_MARKER
        )

    def test_scrubs_base64_and_urlsafe_base64_padded_and_unpadded(self):
        # Pick secret whose standard and urlsafe base64 differ and have '=' padding
        # 0xfb, 0xff => "+/8=" vs "-_8="
        s = "ab??>>1"  # ensure padding + check both variants explicitly
        sc = SecretScrubber([s])
        std_padded = base64.b64encode(s.encode("utf-8")).decode("ascii")
        std_unpadded = std_padded.rstrip("=")
        url_padded = base64.urlsafe_b64encode(s.encode("utf-8")).decode("ascii")
        url_unpadded = url_padded.rstrip("=")

        self.assertTrue(std_padded.endswith("="))
        for variant in (std_padded, std_unpadded, url_padded, url_unpadded):
            self.assertEqual(
                sc.scrub_text(f"enc={variant}&ok=1"),
                f"enc={REDACTION_MARKER}&ok=1",
                f"Failed to scrub {variant}",
            )

        # Explicitly verify '+' vs '-' and '/' vs '_' differences
        s_diff = ">>>???>?"
        sc_diff = SecretScrubber([s_diff])
        std_b64 = base64.b64encode(s_diff.encode("utf-8")).decode("ascii")
        url_b64 = base64.urlsafe_b64encode(s_diff.encode("utf-8")).decode("ascii")
        self.assertNotEqual(std_b64, url_b64)
        self.assertEqual(sc_diff.scrub_text(std_b64), REDACTION_MARKER)
        self.assertEqual(sc_diff.scrub_text(url_b64), REDACTION_MARKER)

    def test_scrubs_basic_auth_header_containing_secret(self):
        creds = f"api_user:{self.secret}"
        b64 = base64.b64encode(creds.encode("utf-8")).decode("ascii")
        b64_unpadded = b64.rstrip("=")

        out1 = self.scrubber.scrub_text(f"Authorization: Basic {b64}")
        self.assertNotIn(b64, out1)
        self.assertNotIn(self.secret, out1)
        self.assertIn(REDACTION_MARKER, out1)

        out2 = self.scrubber.scrub_text(f"authorization: basic {b64_unpadded}")
        self.assertNotIn(b64_unpadded, out2)
        self.assertIn(REDACTION_MARKER, out2)

    def test_basic_auth_non_secret_is_untouched(self):
        normal = base64.b64encode(b"user:publicpassword").decode("ascii")
        text = f"Authorization: Basic {normal} — Basic information"
        self.assertEqual(self.scrubber.scrub_text(text), text)

    def test_scrubs_extra_header_values_longest_first(self):
        header_val = f"Bearer {self.secret}"
        sc = self.scrubber.with_extra_values([header_val])
        self.assertEqual(
            sc.scrub_text(f'{{"Authorization": "{header_val}"}}'),
            f'{{"Authorization": "{REDACTION_MARKER}"}}',
        )
        # Original scrubber unchanged
        self.assertEqual(
            self.scrubber.scrub_text(header_val),
            f"Bearer {REDACTION_MARKER}",
        )

    def test_skips_short_and_empty_secrets(self):
        sc = SecretScrubber(["", "a", "ab", "abc", "valid_secret"])
        self.assertEqual(sc.scrub_text("a ab abc valid_secret"), f"a ab abc {REDACTION_MARKER}")

    def test_empty_scrubber_passthrough(self):
        sc = SecretScrubber(["", "x"])
        self.assertEqual(sc.scrub_text("hello world"), "hello world")
        self.assertEqual(sc.scrub_bytes(b"hello world"), b"hello world")

    def test_scrub_bytes_handles_binary_and_secrets(self):
        raw = b"\x00\xff" + self.secret.encode("utf-8") + b"\xfe\x01"
        scrubbed = self.scrubber.scrub_bytes(raw)
        self.assertEqual(scrubbed, b"\x00\xff" + REDACTION_MARKER.encode("utf-8") + b"\xfe\x01")


class TestRollingScrubber(unittest.TestCase):
    def test_catches_raw_and_base64_split_across_1_byte_chunks(self):
        secret = "sk-live-stream-secret-98765"
        b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
        scrubber = SecretScrubber([secret])
        rolling = RollingScrubber(scrubber)

        payload = f"start|{secret}|mid|{b64}|end".encode("utf-8")
        chunks = []
        for i in range(len(payload)):
            out = rolling.feed(payload[i : i + 1])
            self.assertNotIn(secret.encode("utf-8"), out)
            chunks.append(out)
        chunks.append(rolling.flush())

        result = b"".join(chunks).decode("utf-8")
        self.assertEqual(result, f"start|{REDACTION_MARKER}|mid|{REDACTION_MARKER}|end")

    def test_catches_basic_auth_split_across_chunks(self):
        secret = "super-secret-token-xyz"
        b64 = base64.b64encode(f"very_long_username_prefix_1234567890:{secret}".encode()).decode(
            "ascii"
        )
        scrubber = SecretScrubber([secret])
        rolling = RollingScrubber(scrubber)

        payload = f"hdr: Basic {b64}\r\nnext: ok".encode("utf-8")
        split_at = len("hdr: Basic ") + 10
        out = rolling.feed(payload[:split_at])
        out += rolling.feed(payload[split_at:])
        out += rolling.flush()

        text = out.decode("utf-8")
        self.assertNotIn(b64, text)
        self.assertNotIn(secret, text)
        self.assertIn(REDACTION_MARKER, text)
        self.assertTrue(text.endswith("\r\nnext: ok"))

    def test_streams_safe_data_before_flush(self):
        secret = "sk-stream-test-12345"
        scrubber = SecretScrubber([secret])
        rolling = RollingScrubber(scrubber)

        big_safe = b"A" * 500
        emitted = rolling.feed(big_safe)
        self.assertGreater(len(emitted), 300)
        rest = rolling.flush()
        self.assertEqual(emitted + rest, big_safe)

    def test_rolling_empty_scrubber_streams_immediately(self):
        rolling = RollingScrubber(SecretScrubber([]))
        self.assertEqual(rolling.feed(b"abc"), b"abc")
        self.assertEqual(rolling.flush(), b"")

    def test_scrub_preserves_json_rpc_line_validity(self):
        secret = 'quote"and\\slash\nline'
        scrubber = SecretScrubber([secret])
        msg = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"data": secret}})
        scrubbed = scrubber.scrub_text(msg)
        parsed = json.loads(scrubbed)
        self.assertEqual(parsed["result"]["data"], REDACTION_MARKER)


class TestSecretScrubberHardening(unittest.TestCase):
    def test_scrubs_json_unicode_escapes_full_partial_upper_and_surrogates(self):
        secret = "sk-live/uni=1234"
        scrubber = SecretScrubber([secret])

        full_lower = "".join(f"\\u{ord(c):04x}" for c in secret)
        full_upper = "".join(f"\\u{ord(c):04X}" for c in secret)
        partial = f"sk-\\u006cive\\/uni\\u003d1234"
        hex_esc = "".join(f"\\x{ord(c):02x}" for c in secret)

        for variant in (full_lower, full_upper, partial, hex_esc):
            with self.subTest(variant=variant):
                payload = f'{{"token": "{variant}"}}'
                out = scrubber.scrub_text(payload)
                self.assertEqual(out, f'{{"token": "{REDACTION_MARKER}"}}')
                parsed = json.loads(out)
                self.assertEqual(parsed["token"], REDACTION_MARKER)

        # Non-ASCII secret escaped with ensure_ascii=True
        non_ascii = "cl\u00e9-s\u00e9cret-\U0001f511"
        sc_na = SecretScrubber([non_ascii])
        dumped = json.dumps({"k": non_ascii}, ensure_ascii=True)
        out_na = sc_na.scrub_text(dumped)
        self.assertEqual(json.loads(out_na)["k"], REDACTION_MARKER)

        # Raw bytes path with \u00XX and \xXX
        out_b = scrubber.scrub_bytes(f'{{"token": "{full_lower}"}}'.encode("utf-8"))
        self.assertEqual(out_b, f'{{"token": "{REDACTION_MARKER}"}}'.encode("utf-8"))

    def test_scrubs_hex_encoded_secret_lower_upper_and_mixed(self):
        secret = "sk-hex-secret-99"
        scrubber = SecretScrubber([secret])
        hx_lower = secret.encode("utf-8").hex()
        hx_upper = hx_lower.upper()
        hx_mixed = "".join(c.upper() if i % 2 else c.lower() for i, c in enumerate(hx_lower))

        for variant in (hx_lower, hx_upper, hx_mixed):
            with self.subTest(variant=variant):
                self.assertEqual(
                    scrubber.scrub_text(f"hex={variant}&ok=1"),
                    f"hex={REDACTION_MARKER}&ok=1",
                )
                self.assertEqual(
                    scrubber.scrub_bytes(f"hex={variant}".encode("ascii")),
                    f"hex={REDACTION_MARKER}".encode("ascii"),
                )

    def test_rolling_scrubber_catches_unicode_escaped_and_hex_split_across_1_byte_chunks(self):
        secret = "sk-split-esc-42!"
        uni = "".join(f"\\u{ord(c):04x}" for c in secret)
        hx = secret.encode("utf-8").hex()
        scrubber = SecretScrubber([secret])
        rolling = RollingScrubber(scrubber)

        payload = f"a|{uni}|b|{hx}|c".encode("utf-8")
        out_chunks = []
        for i in range(len(payload)):
            out_chunks.append(rolling.feed(payload[i : i + 1]))
        out_chunks.append(rolling.flush())
        result = b"".join(out_chunks).decode("utf-8")
        self.assertEqual(result, f"a|{REDACTION_MARKER}|b|{REDACTION_MARKER}|c")

    def test_rolling_scrubber_catches_large_basic_auth_over_1024_bytes_split_across_chunks(self):
        secret = "super-secret-long-basic-999"
        creds = ("u" * 1200) + ":" + secret
        b64 = base64.b64encode(creds.encode("utf-8")).decode("ascii")
        self.assertGreater(len(b64), 1500)

        rolling = RollingScrubber(SecretScrubber([secret]))
        payload = f"Authorization: Basic {b64}\r\ndone".encode("utf-8")
        split_at = len("Authorization: Basic ") + 200
        out = rolling.feed(payload[:split_at])
        out += rolling.feed(payload[split_at:])
        out += rolling.flush()
        text = out.decode("utf-8")
        self.assertNotIn(b64, text)
        self.assertNotIn(secret, text)
        self.assertIn(REDACTION_MARKER, text)
        self.assertTrue(text.endswith("\r\ndone"))

    def test_rolling_scrubber_does_not_recursively_expand_marker_when_secret_in_marker(self):
        rolling = RollingScrubber(SecretScrubber(["AGENT"]))
        out = rolling.feed(b"x AGENT y" * 5) + rolling.flush()
        self.assertEqual(out.decode("utf-8"), f"x {REDACTION_MARKER} y" * 5)

    def test_scrubs_urlsafe_basic_auth_containing_dash_and_underscore(self):
        secret = ">>>???>?secret"
        creds = f"user:{secret}".encode("utf-8")
        urlsafe_b64 = base64.urlsafe_b64encode(creds).decode("ascii")
        self.assertTrue("-" in urlsafe_b64 or "_" in urlsafe_b64)
        scrubber = SecretScrubber([secret])
        out = scrubber.scrub_text(f"Authorization: Basic {urlsafe_b64}")
        self.assertNotIn(urlsafe_b64, out)
        self.assertIn(REDACTION_MARKER, out)

    def test_scrubs_json_escaped_slash_in_basic_auth(self):
        secret = "???>>>secret"
        b64 = base64.b64encode(f"u:{secret}".encode("utf-8")).decode("ascii")
        self.assertIn("/", b64)
        escaped_b64 = b64.replace("/", r"\/")
        scrubber = SecretScrubber([secret])
        out = scrubber.scrub_text(f'{{"h": "Basic {escaped_b64}"}}')
        self.assertNotIn(escaped_b64, out)
        self.assertNotIn(b64, out)
        self.assertIn(REDACTION_MARKER, out)


if __name__ == "__main__":
    unittest.main()
