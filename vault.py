"""Agent Guard secret vault, fake token mapping, .gitignore helper, and scrubbers.

Design invariant: real secret values live only in `.env.real` and in memory inside
Agent Guard processes. They are never written to `.env`, `.agent-guard/tokens.json`,
`policy.json`, stdout, or stderr.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import tempfile
import urllib.parse
from pathlib import Path
from typing import Iterable, Mapping

REDACTION_MARKER = "[REDACTED_BY_AGENT_GUARD]"
REDACTION_MARKER_BYTES = REDACTION_MARKER.encode("ascii")

STATE_DIR_NAME = ".agent-guard"
TOKENS_FILENAME = "tokens.json"
ENV_REAL_FILENAME = ".env.real"
ENV_FAKE_FILENAME = ".env"
GITIGNORE_FILENAME = ".gitignore"

DEFAULT_MIN_SECRET_LEN = 4
FAKE_TOKEN_PREFIX = "ag_fake_"

_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BASIC_AUTH_BYTES_RE = re.compile(rb"(?i)(basic\s+)([A-Za-z0-9+/=_-]{4,})")
_BASIC_AUTH_STR_RE = re.compile(r"(?i)(basic\s+)([A-Za-z0-9+/=_-]{4,})")
_TRAILING_BASIC_BYTES_RE = re.compile(rb"(?i)basic\s+[A-Za-z0-9+/=_-]*$")
_MAX_BASIC_HOLD_BYTES = 8192
_MAX_ESCAPED_HOLD_CAP = 8192
_SIMPLE_ESCAPES = {
    '"': '"',
    "\\": "\\",
    "/": "/",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
}
_HEX_DIGIT_SET = frozenset("0123456789abcdefABCDEF")


def _strip_matching_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _iter_env_entries(text: str) -> list[tuple[str, str | None, str | None]]:
    """Return list of (raw_line, key, value) preserving comments and blank lines."""
    entries: list[tuple[str, str | None, str | None]] = []
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#") or "=" not in raw_line:
            entries.append((raw_line, None, None))
            continue

        lhs, rhs = raw_line.split("=", 1)
        lhs_clean = lhs.strip()
        if lhs_clean.startswith("export ") or lhs_clean.startswith("export\t"):
            candidate_key = lhs_clean.split(None, 1)[1].strip()
        else:
            candidate_key = lhs_clean

        if not _KEY_RE.match(candidate_key):
            entries.append((raw_line, None, None))
            continue

        value = _strip_matching_quotes(rhs.strip())
        entries.append((raw_line, candidate_key, value))
    return entries


def parse_env_lines(text: str) -> dict[str, str]:
    """Parse KEY=VALUE pairs from dotenv text content."""
    parsed: dict[str, str] = {}
    for _, key, value in _iter_env_entries(text):
        if key is not None and value is not None:
            parsed[key] = value
    return parsed


def parse_env_file(path: Path | str) -> dict[str, str]:
    """Parse KEY=VALUE pairs from a dotenv file, returning {} if missing."""
    env_path = Path(path)
    if not env_path.is_file():
        return {}
    return parse_env_lines(env_path.read_text(encoding="utf-8"))


def generate_fake_token(key_name: str) -> str:
    """Generate a stable-format fake token: ag_fake_<key_slug>_<random_hex_12>."""
    slug = re.sub(r"[^a-z0-9]+", "_", key_name.lower()).strip("_") or "secret"
    return f"{FAKE_TOKEN_PREFIX}{slug}_{secrets.token_hex(6)}"


def _atomic_write_text(path: Path, content: str, mode: int | None = None) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        if mode is not None and os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _file_meta(path: Path) -> tuple[str, int]:
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    mtime_ns = path.stat().st_mtime_ns
    return digest, mtime_ns


def ensure_gitignore(root_dir: Path | str) -> bool:
    """Append `.env.real` and `.agent-guard/` to `.gitignore` if missing.

    Returns True if `.gitignore` was created or modified, False otherwise.
    """
    gitignore_path = Path(root_dir) / GITIGNORE_FILENAME
    existing_text = gitignore_path.read_text(encoding="utf-8") if gitignore_path.exists() else ""
    existing_lines = {line.strip() for line in existing_text.splitlines()}

    to_add: list[str] = []
    if ".env.real" not in existing_lines:
        to_add.append(".env.real")
    if ".agent-guard/" not in existing_lines and ".agent-guard" not in existing_lines:
        to_add.append(".agent-guard/")

    if not to_add:
        return False

    parts: list[str] = []
    if existing_text:
        parts.append(existing_text)
        if not existing_text.endswith("\n"):
            parts.append("\n")
    parts.append("\n".join(to_add) + "\n")
    _atomic_write_text(gitignore_path, "".join(parts))
    return True


def decode_basic_token(token: bytes) -> bytes | None:
    """Strictly decode standard or URL-safe Base64 (padded or unpadded)."""
    if not token:
        return None
    stripped = token.rstrip(b"=")
    if not stripped or len(stripped) % 4 == 1:
        return None
    padded = stripped + (b"=" * (-len(stripped) % 4))
    # Reject mixed standard+urlsafe alphabets, and normalize urlsafe to standard
    # so validate=True catches invalid characters instead of silently dropping '-' and '_'.
    has_std = b"+" in padded or b"/" in padded
    has_url = b"-" in padded or b"_" in padded
    if has_std and has_url:
        return None
    normalized = padded.replace(b"-", b"+").replace(b"_", b"/") if has_url else padded
    try:
        return base64.b64decode(normalized, validate=True)
    except Exception:
        return None


def _decode_basic_candidate(token: bytes) -> bytes | None:
    return decode_basic_token(token)


def unescape_with_spans(text: str) -> tuple[str, list[tuple[int, int]]]:
    """Decode JSON/JS/hex escape sequences while tracking original (start, end) spans."""
    chars: list[str] = []
    spans: list[tuple[int, int]] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt in _SIMPLE_ESCAPES:
                chars.append(_SIMPLE_ESCAPES[nxt])
                spans.append((i, i + 2))
                i += 2
                continue
            if nxt == "u" and i + 6 <= n:
                hx = text[i + 2 : i + 6]
                if all(c in _HEX_DIGIT_SET for c in hx):
                    code = int(hx, 16)
                    # Combine UTF-16 surrogate pairs when present.
                    if 0xD800 <= code <= 0xDBFF and i + 12 <= n and text[i + 6 : i + 8] == "\\u":
                        hx2 = text[i + 8 : i + 12]
                        if all(c in _HEX_DIGIT_SET for c in hx2):
                            low = int(hx2, 16)
                            if 0xDC00 <= low <= 0xDFFF:
                                full = 0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)
                                chars.append(chr(full))
                                spans.append((i, i + 12))
                                i += 12
                                continue
                    chars.append(chr(code))
                    spans.append((i, i + 6))
                    i += 6
                    continue
            if nxt == "x" and i + 4 <= n:
                hx = text[i + 2 : i + 4]
                if all(c in _HEX_DIGIT_SET for c in hx):
                    chars.append(chr(int(hx, 16)))
                    spans.append((i, i + 4))
                    i += 4
                    continue
        chars.append(ch)
        spans.append((i, i + 1))
        i += 1
    return "".join(chars), spans


def _build_variants(secret: str) -> set[str]:
    variants: set[str] = {secret}

    json_escaped = json.dumps(secret, ensure_ascii=False)[1:-1]
    if json_escaped != secret:
        variants.add(json_escaped)
    json_ascii = json.dumps(secret, ensure_ascii=True)[1:-1]
    if json_ascii != secret:
        variants.add(json_ascii)
    if "/" in json_escaped:
        variants.add(json_escaped.replace("/", r"\/"))
    if "/" in json_ascii:
        variants.add(json_ascii.replace("/", r"\/"))

    variants.add(urllib.parse.quote(secret, safe=""))
    variants.add(urllib.parse.quote_plus(secret))

    raw_bytes = secret.encode("utf-8")
    for encoder in (base64.b64encode, base64.urlsafe_b64encode):
        encoded = encoder(raw_bytes).decode("ascii")
        variants.add(encoded)
        variants.add(encoded.rstrip("="))

    return {v for v in variants if v}


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    if not spans:
        return []
    ordered = sorted(spans)
    merged: list[tuple[int, int]] = [ordered[0]]
    for start, end in ordered[1:]:
        prev_start, prev_end = merged[-1]
        if start <= prev_end:
            if end > prev_end:
                merged[-1] = (prev_start, end)
        else:
            merged.append((start, end))
    return merged


def _marker_spans_str(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    start = 0
    mlen = len(REDACTION_MARKER)
    while True:
        idx = text.find(REDACTION_MARKER, start)
        if idx == -1:
            break
        spans.append((idx, idx + mlen))
        start = idx + mlen
    return spans


def _overlaps_any(start: int, end: int, ranges: list[tuple[int, int]]) -> bool:
    for r_start, r_end in ranges:
        if start < r_end and end > r_start:
            return True
    return False


class SecretScrubber:
    """Scrubs real secrets across raw, JSON-escaped, unicode/hex-escaped, URL, Base64, hex, and Basic-auth forms."""

    def __init__(
        self,
        secret_values: Iterable[str],
        *,
        extra_values: Iterable[str] = (),
        min_secret_len: int = DEFAULT_MIN_SECRET_LEN,
    ) -> None:
        self.min_secret_len = min_secret_len
        self._raw_secrets: tuple[str, ...] = tuple(
            dict.fromkeys(s for s in secret_values if s and len(s) >= min_secret_len)
        )
        self._raw_secret_bytes: tuple[bytes, ...] = tuple(
            s.encode("utf-8") for s in self._raw_secrets
        )
        self._extra_values: tuple[str, ...] = tuple(
            dict.fromkeys(v for v in extra_values if v and len(v) >= min_secret_len)
        )
        self.max_secret_len: int = max((len(b) for b in self._raw_secret_bytes), default=0)

        str_patterns: set[str] = set()
        hex_patterns: set[str] = set()
        for secret, raw_b in zip(self._raw_secrets, self._raw_secret_bytes):
            str_patterns.update(_build_variants(secret))
            hex_patterns.add(raw_b.hex())
        for extra in self._extra_values:
            str_patterns.add(extra)

        ordered_str = sorted(str_patterns, key=len, reverse=True)
        ordered_bytes = sorted({p.encode("utf-8") for p in str_patterns}, key=len, reverse=True)
        ordered_hex_str = sorted(hex_patterns, key=len, reverse=True)
        ordered_hex_bytes = [h.encode("ascii") for h in ordered_hex_str]

        self._marker_in_secrets: bool = any(s in REDACTION_MARKER for s in self._raw_secrets) or any(
            e in REDACTION_MARKER for e in self._extra_values
        )

        str_parts: list[str] = []
        bytes_parts: list[bytes] = []
        if self._marker_in_secrets:
            str_parts.append(re.escape(REDACTION_MARKER))
            bytes_parts.append(re.escape(REDACTION_MARKER_BYTES))
        str_parts.extend(f"(?i:{re.escape(h)})" for h in ordered_hex_str)
        str_parts.extend(re.escape(p) for p in ordered_str)
        bytes_parts.extend(rb"(?i:" + re.escape(h) + rb")" for h in ordered_hex_bytes)
        bytes_parts.extend(re.escape(p) for p in ordered_bytes)

        self._str_regex: re.Pattern[str] | None = re.compile("|".join(str_parts)) if (ordered_str or ordered_hex_str) else None
        self._bytes_regex: re.Pattern[bytes] | None = (
            re.compile(b"|".join(bytes_parts)) if (ordered_bytes or ordered_hex_bytes) else None
        )
        max_plain = len(ordered_bytes[0]) if ordered_bytes else 0
        max_hex = len(ordered_hex_bytes[0]) if ordered_hex_bytes else 0
        self.max_pattern_len: int = max(max_plain, max_hex)
        self._raw_str_regex: re.Pattern[str] | None = (
            re.compile(
                "|".join(
                    sorted(
                        [*(re.escape(s) for s in self._raw_secrets), *(f"(?i:{re.escape(h)})" for h in ordered_hex_str)],
                        key=len,
                        reverse=True,
                    )
                )
            )
            if self._raw_secrets
            else None
        )
        self._raw_latin1_regex: re.Pattern[str] | None = (
            re.compile(
                "|".join(
                    sorted(
                        [
                            *(re.escape(b.decode("latin-1")) for b in self._raw_secret_bytes),
                            *(f"(?i:{re.escape(h)})" for h in ordered_hex_str),
                        ],
                        key=len,
                        reverse=True,
                    )
                )
            )
            if self._raw_secret_bytes
            else None
        )

    @property
    def has_secrets(self) -> bool:
        return self._bytes_regex is not None or bool(self._raw_secret_bytes)

    def with_extra_values(self, extra_values: Iterable[str]) -> "SecretScrubber":
        """Return a new SecretScrubber including additional exact values to redact."""
        combined = (*self._extra_values, *extra_values)
        return SecretScrubber(
            self._raw_secrets,
            extra_values=combined,
            min_secret_len=self.min_secret_len,
        )

    def _scrub_basic_bytes_match(self, match: re.Match[bytes]) -> bytes:
        token = match.group(2)
        if token == REDACTION_MARKER_BYTES:
            return match.group(0)
        decoded = _decode_basic_candidate(token)
        if decoded is not None and any(sec in decoded for sec in self._raw_secret_bytes):
            return match.group(1) + REDACTION_MARKER_BYTES
        return match.group(0)

    def _scrub_basic_str_match(self, match: re.Match[str]) -> str:
        token = match.group(2)
        if token == REDACTION_MARKER:
            return match.group(0)
        decoded = _decode_basic_candidate(token.encode("ascii", errors="ignore"))
        if decoded is not None and any(sec in decoded for sec in self._raw_secret_bytes):
            return match.group(1) + REDACTION_MARKER
        return match.group(0)

    def _find_escaped_replacement_spans(
        self, text: str, pattern: re.Pattern[str] | None, *, encode_decoded: str
    ) -> list[tuple[int, int]]:
        if "\\" not in text or not self._raw_secret_bytes:
            return []
        decoded, spans = unescape_with_spans(text)
        if not spans:
            return []
        marker_ranges = _marker_spans_str(text)
        hits: list[tuple[int, int]] = []
        if pattern is not None:
            for match in pattern.finditer(decoded):
                m_start, m_end = match.span()
                orig_start = spans[m_start][0]
                orig_end = spans[m_end - 1][1]
                if not _overlaps_any(orig_start, orig_end, marker_ranges):
                    hits.append((orig_start, orig_end))
        for match in _BASIC_AUTH_STR_RE.finditer(decoded):
            tok = match.group(2)
            if tok == REDACTION_MARKER:
                continue
            decoded_tok = _decode_basic_candidate(tok.encode(encode_decoded, errors="ignore"))
            if decoded_tok is not None and any(sec in decoded_tok for sec in self._raw_secret_bytes):
                m_start, m_end = match.span(2)
                orig_start = spans[m_start][0]
                orig_end = spans[m_end - 1][1]
                if not _overlaps_any(orig_start, orig_end, marker_ranges):
                    hits.append((orig_start, orig_end))
        return _merge_spans(hits)

    def _apply_str_spans(self, text: str, spans: list[tuple[int, int]]) -> str:
        if not spans:
            return text
        parts: list[str] = []
        pos = 0
        for start, end in spans:
            parts.append(text[pos:start])
            parts.append(REDACTION_MARKER)
            pos = end
        parts.append(text[pos:])
        return "".join(parts)

    def _apply_bytes_spans(self, data: bytes, spans: list[tuple[int, int]]) -> bytes:
        if not spans:
            return data
        parts: list[bytes] = []
        pos = 0
        for start, end in spans:
            parts.append(data[pos:start])
            parts.append(REDACTION_MARKER_BYTES)
            pos = end
        parts.append(data[pos:])
        return b"".join(parts)

    def scrub_bytes(self, data: bytes) -> bytes:
        """Scrub secrets from arbitrary bytes without decoding the whole payload."""
        if not data or not self.has_secrets:
            return data
        out = data
        if self._bytes_regex is not None:
            out = self._bytes_regex.sub(REDACTION_MARKER_BYTES, out)
        if b"\\" in out and self._raw_secret_bytes:
            try:
                text = out.decode("utf-8")
            except UnicodeDecodeError:
                spans = self._find_escaped_replacement_spans(
                    out.decode("latin-1"), self._raw_latin1_regex, encode_decoded="latin-1"
                )
                out = self._apply_bytes_spans(out, spans)
            else:
                spans = self._find_escaped_replacement_spans(
                    text, self._raw_str_regex, encode_decoded="utf-8"
                )
                if spans:
                    out = self._apply_str_spans(text, spans).encode("utf-8")
        if self._raw_secret_bytes:
            out = _BASIC_AUTH_BYTES_RE.sub(self._scrub_basic_bytes_match, out)
        return out

    def scrub_text(self, text: str) -> str:
        """Scrub secrets from UTF-8 text (preserves JSON-RPC line framing)."""
        if not text or not self.has_secrets:
            return text
        out = text
        if self._str_regex is not None:
            out = self._str_regex.sub(REDACTION_MARKER, out)
        if "\\" in out and self._raw_secret_bytes:
            spans = self._find_escaped_replacement_spans(
                out, self._raw_str_regex, encode_decoded="utf-8"
            )
            out = self._apply_str_spans(out, spans)
        if self._raw_secret_bytes:
            out = _BASIC_AUTH_STR_RE.sub(self._scrub_basic_str_match, out)
        return out


class RollingScrubber:
    """Streaming byte scrubber with a rolling tail window across chunk boundaries."""

    def __init__(self, scrubber: SecretScrubber) -> None:
        self.scrubber = scrubber
        base_tail = max(0, scrubber.max_pattern_len - 1)
        if scrubber._marker_in_secrets:
            base_tail = max(base_tail, len(REDACTION_MARKER_BYTES))
        self._tail_len = base_tail
        self._max_escaped_hold = min(_MAX_ESCAPED_HOLD_CAP, max(64, scrubber.max_secret_len * 12))
        self._buf = b""

    def feed(self, chunk: bytes) -> bytes:
        """Feed a chunk of bytes and emit the safely scrubbed prefix."""
        if not chunk:
            return b""
        if not self.scrubber.has_secrets:
            return chunk

        combined = self._buf + chunk
        scrubbed = self.scrubber.scrub_bytes(combined)

        if self._tail_len == 0:
            cutoff = len(scrubbed)
        else:
            cutoff = max(0, len(scrubbed) - self._tail_len)

        # Hold back an incomplete trailing "Basic <token>" so split Basic auth headers
        # longer than max_pattern_len are decoded and scrubbed cleanly.
        basic_match = _TRAILING_BASIC_BYTES_RE.search(scrubbed)
        if basic_match is not None:
            match_len = len(scrubbed) - basic_match.start()
            if match_len <= _MAX_BASIC_HOLD_BYTES:
                cutoff = min(cutoff, basic_match.start())

        # Hold back when a backslash escape sequence (\uXXXX, \xXX, \/) is active in the
        # trailing escaped-secret window so chunk-split escaped secrets are caught intact.
        if self.scrubber.max_secret_len > 0:
            win_start = max(0, len(scrubbed) - self._max_escaped_hold)
            if b"\\" in scrubbed[win_start:]:
                cutoff = min(cutoff, win_start)

        # Never split an emitted REDACTION_MARKER across buffer boundaries when a secret
        # is a substring of the marker itself.
        if self.scrubber._marker_in_secrets and 0 < cutoff < len(scrubbed):
            mlen = len(REDACTION_MARKER_BYTES)
            search_from = max(0, cutoff - mlen + 1)
            idx = scrubbed.find(REDACTION_MARKER_BYTES, search_from, cutoff + mlen - 1)
            if idx != -1 and idx < cutoff < idx + mlen:
                cutoff = idx

        self._buf = scrubbed[cutoff:]
        return scrubbed[:cutoff]

    def flush(self) -> bytes:
        """Scrub and emit any buffered tail bytes at EOF."""
        if not self._buf:
            return b""
        out = self.scrubber.scrub_bytes(self._buf)
        self._buf = b""
        return out


class Vault:
    """Manages `.env.real` <-> `.env` sync and `.agent-guard/tokens.json`."""

    def __init__(self, root_dir: Path | str = ".") -> None:
        self.root_dir = Path(root_dir)
        self.env_real_path = self.root_dir / ENV_REAL_FILENAME
        self.env_fake_path = self.root_dir / ENV_FAKE_FILENAME
        self.state_dir = self.root_dir / STATE_DIR_NAME
        self.tokens_path = self.state_dir / TOKENS_FILENAME

        self.real_secrets: dict[str, str] = {}
        self.tokens: dict[str, str] = {}
        self.fake_to_real: dict[str, str] = {}
        self.fake_to_key: dict[str, str] = {}
        self.env_real_exists: bool = self.env_real_path.is_file()

    def _load_tokens_file(self) -> tuple[dict[str, str], dict[str, object]]:
        if not self.tokens_path.is_file():
            return {}, {}
        try:
            raw = json.loads(self.tokens_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}, {}

        if not isinstance(raw, dict):
            return {}, {}

        if "tokens" in raw and isinstance(raw["tokens"], dict):
            tokens = {
                str(k): str(v)
                for k, v in raw["tokens"].items()
                if isinstance(k, str) and isinstance(v, str)
            }
            meta = raw.get("meta") if isinstance(raw.get("meta"), dict) else {}
            return tokens, dict(meta)

        # Support flat {"KEY_NAME": "ag_fake_..."} representation.
        tokens = {
            str(k): str(v)
            for k, v in raw.items()
            if isinstance(k, str) and isinstance(v, str)
        }
        return tokens, {}

    def _rebuild_reverse_maps(self) -> None:
        self.fake_to_real = {}
        self.fake_to_key = {}
        for key, fake in self.tokens.items():
            self.fake_to_key[fake] = key
            if key in self.real_secrets:
                self.fake_to_real[fake] = self.real_secrets[key]

    def _render_fake_env(self, entries: list[tuple[str, str | None, str | None]]) -> str:
        lines: list[str] = []
        for raw_line, key, _ in entries:
            if key is not None and key in self.tokens:
                lines.append(f"{key}={self.tokens[key]}")
            else:
                lines.append(raw_line)
        return ("\n".join(lines) + "\n") if lines else ""

    def sync(self) -> bool:
        """Synchronize `.agent-guard/tokens.json` and `.env` from `.env.real`.

        Returns True if `.env.real` existed and was synced, False if missing.
        """
        self.env_real_exists = self.env_real_path.is_file()
        self.state_dir.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            os.chmod(self.state_dir, 0o700)
        ensure_gitignore(self.root_dir)

        if not self.env_real_exists:
            self.real_secrets = {}
            self.tokens = {}
            self._rebuild_reverse_maps()
            return False

        raw_text = self.env_real_path.read_text(encoding="utf-8")
        entries = _iter_env_entries(raw_text)
        real_secrets = {
            key: value for _, key, value in entries if key is not None and value is not None
        }
        existing_tokens, _ = self._load_tokens_file()

        new_tokens: dict[str, str] = {}
        for key in real_secrets:
            existing = existing_tokens.get(key)
            if existing and existing.startswith(FAKE_TOKEN_PREFIX):
                new_tokens[key] = existing
            else:
                new_tokens[key] = generate_fake_token(key)

        digest, mtime_ns = _file_meta(self.env_real_path)
        payload = {
            "tokens": new_tokens,
            "meta": {
                "env_real_sha256": digest,
                "env_real_mtime_ns": mtime_ns,
            },
        }
        _atomic_write_text(self.tokens_path, json.dumps(payload, indent=2) + "\n", mode=0o600)

        self.real_secrets = real_secrets
        self.tokens = new_tokens
        self._rebuild_reverse_maps()

        fake_env_content = self._render_fake_env(entries)
        _atomic_write_text(self.env_fake_path, fake_env_content)
        return True

    def auto_sync(self) -> bool:
        """Re-sync only if `.env.real`, `tokens.json`, or `.env` are out of sync.

        Returns True if a rewrite/sync occurred, False otherwise.
        """
        self.env_real_exists = self.env_real_path.is_file()
        if not self.env_real_exists:
            self.real_secrets = {}
            self.tokens = {}
            self._rebuild_reverse_maps()
            return False

        existing_tokens, meta = self._load_tokens_file()
        digest, mtime_ns = _file_meta(self.env_real_path)

        meta_matches = (
            bool(existing_tokens) or not parse_env_file(self.env_real_path)
        ) and (
            meta.get("env_real_sha256") == digest
            and meta.get("env_real_mtime_ns") == mtime_ns
        )

        if meta_matches and self.env_fake_path.is_file():
            self.real_secrets = parse_env_file(self.env_real_path)
            if set(existing_tokens.keys()) == set(self.real_secrets.keys()):
                self.tokens = existing_tokens
                self._rebuild_reverse_maps()
                return False

        return self.sync()

    def build_child_env(self, base_env: Mapping[str, str] | None = None) -> dict[str, str]:
        """Return an env dict with every KEY_NAME mapped to its `ag_fake_...` token."""
        child = dict(os.environ if base_env is None else base_env)
        for key, fake in self.tokens.items():
            child[key] = fake
        return child

    def make_scrubber(
        self,
        *,
        extra_values: Iterable[str] = (),
        min_secret_len: int = DEFAULT_MIN_SECRET_LEN,
    ) -> SecretScrubber:
        """Create a SecretScrubber populated with current real secret values."""
        return SecretScrubber(
            self.real_secrets.values(),
            extra_values=extra_values,
            min_secret_len=min_secret_len,
        )
