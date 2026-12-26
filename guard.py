"""Agent Guard static command/MCP inspection, policy loading, and interactive prompt."""

from __future__ import annotations

import base64
import copy
import ipaddress
import json
import os
import re
import sys
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

ACTION_ALLOW = "allow"
ACTION_CONFIRM = "confirm"
ACTION_HARD_BLOCK = "hard_block"

DEFAULT_POLICY_FILENAME = "policy.json"
_MAX_UNWRAP_DEPTH = 5
_MAX_VAR_VALUE_LEN = 256
_MAX_EXPANDED_TEXT_LEN = 65536

# Hard-block regexes (never overridable, even in interactive TTY mode).
_ENV_REAL_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])\.env\.real(?![A-Za-z0-9_])")
_AGENT_GUARD_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])\.agent-guard(?![A-Za-z0-9_])")
_ENV_WILDCARD_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_?*[\]{}]*[*?\[{][A-Za-z0-9_?*[\]{}]*|[*?\[{][A-Za-z0-9_?*[\]{}]*)"
    r"|(?<![A-Za-z0-9_])\.e(?:n)?[*?\[][A-Za-z0-9_?*[\]{}]*)"
)

_ENV_WILDCARD_READ_CMDS = re.compile(
    r"(?i)(?:(?:^|[\s;|&/\\])(?:"
    r"cat|head|tail|less|more|grep|rg|cp|mv|tar|zip|curl|wget|source|"
    r"base64|base32|xxd|hexdump|od|strings|awk|sed|cut|sort|uniq|wc|nl|tac|rev|tee|dd|"
    r"bat|diff|cmp|scp|rsync|gzip|bzip2|xz|7z|ln|readlink|"
    r"python|python3|node|ruby|perl|php|jq|bash|sh|zsh|eval|xargs|find|"
    r"type|get-content|select-string|copy-item|move-item|gc|sls|sl|cpi|mi|"
    r"findstr|certutil|bitsadmin|invoke-webrequest|iwr|invoke-restmethod|irm"
    r")(?:\.exe)?(?:\s|<|\(|$)"
    r"|(?:^|[\s;|&])\.[\s<]"
    r"|(?:^|[\s;|&])<\s*[\"']?[^\s;|&]*\.e)"
)

_MCP_READ_TOOL_RE = re.compile(
    r"(?i)(?:read|cat|head|tail|grep|search|find|copy|move|archive|tar|zip|upload|fetch|file|shell|exec|cmd|run|bash|open|view|load|inspect|dump|get_)"
)

# DB CLI detector for gating SQL rules on shell commands.
_DB_CLI_RE = re.compile(r"(?i)(?:^|[\s;|&/\\])(?:psql|sqlite3|mysql)(?:\.exe)?(?:\s|$)")
_SQL_DELETE_FROM_RE = re.compile(
    r"(?i)\bdelete\s+from\s+[`\"\[\]]?[A-Za-z0-9_.\-]+[`\"\[\]]?"
)
_SQL_WHERE_RE = re.compile(r"(?i)\bwhere\b")

# Shell wrapper unwrapping (e.g. bash -lc "...", env bash -c "...", cmd /c "...", powershell -Command "...", eval "...").
_WRAPPER_RE = re.compile(
    r"(?i)^\s*(?:sudo\s+)?(?:(?:[/\w.-]+/)?env\s+(?:-[A-Za-z]+\s+)*)?(?:"
    r"(?:[/\w.-]+/)?(?:sh|bash|zsh)\s+(?:-[A-Za-z]+\s+)*-[A-Za-z]*c\s+|"
    r"cmd(?:\.exe)?\s+(?:/[A-Za-z]+\s+)*/c\s+|"
    r"(?:powershell|pwsh)(?:\.exe)?\s+(?:-[A-Za-z0-9]+\s+)*(?:-c|-command)\s+|"
    r"eval\s+"
    r")(.+)$",
    re.DOTALL,
)
_PS_ENCODED_CMD_RE = re.compile(
    r"(?i)^\s*(?:sudo\s+)?(?:powershell|pwsh)(?:\.exe)?\s+(?:-[A-Za-z0-9]+\s+)*(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=]+)\s*$"
)
_SHELL_ASSIGN_RE = re.compile(
    r"(?:^|[\s;|&])([A-Za-z_][A-Za-z0-9_]*)=('[^']*'|\"[^\"]*\"|[^\s;|&]+)"
)
_HEX_UNI_OCT_ESC_RE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|([0-7]{2,3}))")
_CONCAT_QUOTE_RE = re.compile(r"['\"]\s*\+\s*['\"]")
_BS_UNESCAPE_RE = re.compile(r"\\([A-Za-z0-9._\-*?\[\]{}])")
_SHORT_FILE_FLAG_RE = re.compile(r"^-(?:K|d|f|T|i|o)(.+)$")
_GIT_VALUE_FLAGS = frozenset(
    {"-c", "-C", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix", "--config-env"}
)

_DANGEROUS_RM_TARGETS = frozenset(
    {
        "/",
        "/*",
        "~",
        "~/",
        "~/*",
        "$home",
        "${home}",
        "$home/",
        "${home}/",
        "$home/*",
        "${home}/*",
        "..",
        "../",
        "../*",
        "*",
        ".",
        "./",
        "./*",
    }
)


@dataclass(frozen=True)
class GuardResult:
    """Result of static inspection for a command or MCP tools/call."""

    action: str
    rule_id: str | None
    reason: str
    matched_segment: str | None = None

    @property
    def allowed(self) -> bool:
        return self.action == ACTION_ALLOW

    @property
    def hard_blocked(self) -> bool:
        return self.action == ACTION_HARD_BLOCK


_ALLOW_RESULT = GuardResult(action=ACTION_ALLOW, rule_id=None, reason="Allowed.")


_REPO_POLICY_PATH = Path(__file__).resolve().parent / DEFAULT_POLICY_FILENAME


def _fallback_default_policy() -> dict[str, Any]:
    return {
        "version": 1,
        "default_allowed_hosts": [],
        "secrets": {},
        "destructive_rules": [],
    }


def default_policy() -> dict[str, Any]:
    """Return a fresh copy of the default Agent Guard policy schema."""
    if _REPO_POLICY_PATH.is_file():
        return load_policy(_REPO_POLICY_PATH)
    return _fallback_default_policy()


def _atomic_write_json(path: Path, data: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def load_policy(path: Path | str) -> dict[str, Any]:
    """Load and normalize a `policy.json` file."""
    policy_path = Path(path)
    raw = json.loads(policy_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Policy must be a JSON object: {policy_path}")

    policy: dict[str, Any] = copy.deepcopy(raw)
    policy.setdefault("version", 1)
    if not isinstance(policy.get("default_allowed_hosts"), list):
        policy["default_allowed_hosts"] = []
    if not isinstance(policy.get("secrets"), dict):
        policy["secrets"] = {}
    if not isinstance(policy.get("destructive_rules"), list):
        policy["destructive_rules"] = []
    return policy


def validate_policy_schema(policy: Any) -> list[str]:
    """Return a list of schema error strings (empty if valid)."""
    errors: list[str] = []
    if not isinstance(policy, dict):
        return ["Policy root must be a JSON object."]

    dah = policy.get("default_allowed_hosts", [])
    if not isinstance(dah, list) or not all(isinstance(h, str) for h in dah):
        errors.append("default_allowed_hosts must be a list of strings.")

    secrets_cfg = policy.get("secrets", {})
    if not isinstance(secrets_cfg, dict):
        errors.append("secrets must be an object mapping KEY_NAME -> config.")
    else:
        for key, cfg in secrets_cfg.items():
            if not isinstance(cfg, dict):
                errors.append(f"secrets.{key} must be an object.")
                continue
            hosts = cfg.get("allowed_hosts", [])
            if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
                errors.append(f"secrets.{key}.allowed_hosts must be a list of strings.")

    rules = policy.get("destructive_rules", [])
    if not isinstance(rules, list):
        errors.append("destructive_rules must be a list.")
    else:
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict):
                errors.append(f"destructive_rules[{idx}] must be an object.")
                continue
            pat = rule.get("pattern")
            if not isinstance(pat, str) or not pat:
                errors.append(f"destructive_rules[{idx}].pattern must be a non-empty string.")
                continue
            try:
                re.compile(pat)
            except re.error as exc:
                errors.append(f"destructive_rules[{idx}].pattern is invalid regex: {exc}")

    return errors


def _normalize_policy_host(host: str) -> str:
    h = host.strip().lower()
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h.endswith(".") and not h.endswith(".."):
        h = h[:-1]
    try:
        return ipaddress.ip_address(h).compressed
    except ValueError:
        return h


def add_allowed_host(path: Path | str, key_name: str, host: str) -> dict[str, Any]:
    """Atomically add `host` to `secrets.<key_name>.allowed_hosts` in `policy.json`."""
    policy_path = Path(path)
    policy = load_policy(policy_path) if policy_path.is_file() else default_policy()
    normalized_host = _normalize_policy_host(host)

    secrets_cfg = policy.setdefault("secrets", {})
    entry = secrets_cfg.setdefault(key_name, {})
    allowed_hosts = entry.setdefault("allowed_hosts", [])
    if normalized_host and normalized_host not in [_normalize_policy_host(h) for h in allowed_hosts if isinstance(h, str)]:
        allowed_hosts.append(normalized_host)

    _atomic_write_json(policy_path, policy)
    return policy


def _strip_outer_quotes(text: str) -> str:
    stripped = text.strip()
    if len(stripped) >= 2 and stripped[0] == stripped[-1] and stripped[0] in ("'", '"'):
        return stripped[1:-1]
    return stripped


def split_command_chain(command: str) -> list[str]:
    """Split a command line on &&, ||, ;, and | outside quotes without stripping backslashes."""
    segments: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    i = 0
    n = len(command)

    while i < n:
        ch = command[i]
        if quote is not None:
            buf.append(ch)
            if ch == "\\" and quote == '"' and i + 1 < n and command[i + 1] == '"':
                # Peek ahead: if this looks like a Windows root like "C:\", treat \" as closing quote
                # only when at end-of-string or followed by delimiter/whitespace and preceded by ':'.
                if not (i >= 1 and command[i - 1] == ":" and (i + 2 == n or command[i + 2].isspace())):
                    buf.append(command[i + 1])
                    i += 2
                    continue
            if ch == quote:
                quote = None
            i += 1
            continue

        if ch in ("'", '"'):
            quote = ch
            buf.append(ch)
            i += 1
            continue

        if ch in ("&", "|") and i + 1 < n and command[i + 1] == ch:
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            i += 2
            continue

        if ch in (";", "|", "\n"):
            seg = "".join(buf).strip()
            if seg:
                segments.append(seg)
            buf = []
            i += 1
            continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        segments.append(tail)
    return segments


def _decode_ps_encoded(b64_text: str) -> str | None:
    padded = b64_text + ("=" * (-len(b64_text) % 4))
    try:
        raw = base64.b64decode(padded, validate=True)
        return raw.decode("utf-16le")
    except Exception:
        return None


def _collect_expanded_views(command: str, depth: int = 0) -> tuple[list[str], list[str]]:
    """Return (full_commands, leaf_segments) including recursively unwrapped shell wrappers."""
    full_commands: list[str] = [command]
    leaf_segments: list[str] = []
    segments = split_command_chain(command)

    for seg in segments:
        leaf_segments.append(seg)
        if depth < _MAX_UNWRAP_DEPTH:
            match = _WRAPPER_RE.match(seg)
            if match:
                inner = _strip_outer_quotes(match.group(1))
                if inner and inner != seg:
                    sub_full, sub_leaves = _collect_expanded_views(inner, depth + 1)
                    full_commands.extend(sub_full)
                    leaf_segments.extend(sub_leaves)
                continue
            ps_match = _PS_ENCODED_CMD_RE.match(seg)
            if ps_match:
                decoded = _decode_ps_encoded(ps_match.group(1))
                if decoded and decoded != seg:
                    sub_full, sub_leaves = _collect_expanded_views(decoded, depth + 1)
                    full_commands.extend(sub_full)
                    leaf_segments.extend(sub_leaves)

    return full_commands, leaf_segments


def _tokenize_simple(segment: str) -> list[str]:
    """Whitespace tokenizer that preserves backslashes and strips outer quotes on tokens."""
    tokens: list[str] = []
    buf: list[str] = []
    quote: str | None = None
    for ch in segment:
        if quote is not None:
            if ch == quote:
                quote = None
            else:
                buf.append(ch)
            continue
        if ch in ("'", '"'):
            quote = ch
            continue
        if ch.isspace():
            if buf:
                tokens.append("".join(buf))
                buf = []
            continue
        buf.append(ch)
    if buf:
        tokens.append("".join(buf))
    return tokens


def _decode_command_escapes(text: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        hx, uni, oct_val = match.group(1), match.group(2), match.group(3)
        try:
            if hx is not None:
                return chr(int(hx, 16))
            if uni is not None:
                return chr(int(uni, 16))
            if oct_val is not None:
                code = int(oct_val, 8)
                if 0 < code <= 0x7F:
                    return chr(code)
        except ValueError:
            pass
        return match.group(0)

    return _HEX_UNI_OCT_ESC_RE.sub(_repl, text)


def _expand_simple_shell_vars(text: str) -> str | None:
    if "$" not in text or "=" not in text:
        return None
    env: dict[str, str] = {}
    for name, raw_val in _SHELL_ASSIGN_RE.findall(text):
        val = _strip_outer_quotes(raw_val)
        if len(val) <= _MAX_VAR_VALUE_LEN:
            env[name] = val
    if not env:
        return None
    expanded = text
    for _ in range(2):
        def _sub(match: re.Match[str]) -> str:
            var_name = match.group(1) or match.group(2)
            return env.get(var_name, match.group(0))

        nxt = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _sub, expanded)
        if nxt == expanded or len(nxt) > _MAX_EXPANDED_TEXT_LEN:
            break
        expanded = nxt
    return expanded if expanded != text else None


def _build_hard_block_views(text: str) -> list[str]:
    views: list[str] = [text]
    quote_collapsed = text.replace('"', "").replace("'", "")
    if quote_collapsed != text:
        views.append(quote_collapsed)

    bs_unescaped = _BS_UNESCAPE_RE.sub(r"\1", quote_collapsed)
    if bs_unescaped != quote_collapsed:
        views.append(bs_unescaped)

    if "`" in quote_collapsed:
        views.append(quote_collapsed.replace("`", ""))

    if "+" in text:
        concat_collapsed = _CONCAT_QUOTE_RE.sub("", text).replace('"', "").replace("'", "")
        if concat_collapsed not in views:
            views.append(concat_collapsed)

    if "\\" in text:
        esc_decoded = _decode_command_escapes(text)
        if esc_decoded not in views:
            views.append(esc_decoded)
            esc_deq = esc_decoded.replace('"', "").replace("'", "")
            if esc_deq not in views:
                views.append(esc_deq)

    var_expanded = _expand_simple_shell_vars(text)
    if var_expanded is not None and var_expanded not in views:
        views.append(var_expanded)
        var_deq = var_expanded.replace('"', "").replace("'", "")
        if var_deq not in views:
            views.append(var_deq)

    return views


def _check_hard_block_text(text: str, *, allow_bare_env_wildcard: bool = False) -> GuardResult | None:
    for candidate in _build_hard_block_views(text):
        if _ENV_REAL_RE.search(candidate):
            return GuardResult(
                action=ACTION_HARD_BLOCK,
                rule_id="hard_block_env_real",
                reason="Access to `.env.real` is permanently blocked.",
                matched_segment=text,
            )
        if _AGENT_GUARD_RE.search(candidate):
            return GuardResult(
                action=ACTION_HARD_BLOCK,
                rule_id="hard_block_agent_guard",
                reason="Access to `.agent-guard/` is permanently blocked.",
                matched_segment=text,
            )
        if _ENV_WILDCARD_RE.search(candidate) and (
            allow_bare_env_wildcard or _ENV_WILDCARD_READ_CMDS.search(candidate)
        ):
            return GuardResult(
                action=ACTION_HARD_BLOCK,
                rule_id="hard_block_env_wildcard",
                reason="Wildcard `.env*` access is permanently blocked for read/copy/upload operations.",
                matched_segment=text,
            )
    return None


def _get_search_roots(root_dir: Path | str | None) -> list[Path]:
    roots: list[Path] = []
    seen: set[str] = set()
    candidates = [Path(root_dir)] if root_dir is not None else []
    candidates.append(Path.cwd())
    for base in candidates:
        try:
            real = os.path.realpath(str(base))
        except OSError:
            continue
        if real not in seen:
            seen.add(real)
            roots.append(Path(real))
    return roots


def _extract_path_candidates(text: str) -> list[str]:
    raw_items: list[str] = []
    raw_items.extend(_tokenize_simple(text))
    # Scan single- and double-quoted substrings separately so nested quotes
    # (e.g. python3 -c "open('link').read()") are extracted for symlink resolution.
    for m in re.finditer(r"'([^']+)'", text):
        raw_items.append(m.group(1))
    for m in re.finditer(r'"([^"]+)"', text):
        raw_items.append(m.group(1))

    candidates: list[str] = []
    seen: set[str] = set()

    def _add(val: str) -> None:
        v = val.strip().strip("'\"")
        if not v or len(v) > 1024 or "\x00" in v:
            return
        if v.startswith(("http://", "https://")):
            return
        if v not in seen:
            seen.add(v)
            candidates.append(v)

    for item in raw_items:
        _add(item)
        if "=" in item:
            _add(item.split("=", 1)[1])
        if item.startswith("@") and len(item) > 1:
            _add(item[1:])
        if "<" in item:
            _add(item.split("<", 1)[1])
        flag_match = _SHORT_FILE_FLAG_RE.match(item)
        if flag_match:
            val = flag_match.group(1)
            _add(val)
            if val.startswith("@"):
                _add(val[1:])
    return candidates


def _check_symlink_targets(text: str, search_roots: list[Path]) -> GuardResult | None:
    if not search_roots:
        return None
    for cand in _extract_path_candidates(text):
        cand_path = Path(cand)
        paths_to_check = [cand_path] if cand_path.is_absolute() else [root / cand for root in search_roots]
        for path_obj in paths_to_check:
            try:
                is_link = path_obj.is_symlink()
                exists = is_link or path_obj.exists()
                if not exists:
                    # Handle paths traversing a symlinked directory (e.g. dir_link/ca.key).
                    parent = path_obj.parent
                    if parent == path_obj or not (parent.is_symlink() or parent.exists()):
                        continue
                resolved = Path(os.path.realpath(str(path_obj)))
            except OSError:
                continue

            if resolved.name.lower() == ".env.real":
                return GuardResult(
                    action=ACTION_HARD_BLOCK,
                    rule_id="hard_block_env_real",
                    reason="Access to `.env.real` (including via symlink) is permanently blocked.",
                    matched_segment=text,
                )
            if any(part.lower() == ".agent-guard" for part in resolved.parts):
                return GuardResult(
                    action=ACTION_HARD_BLOCK,
                    rule_id="hard_block_agent_guard",
                    reason="Access to `.agent-guard/` (including via symlink) is permanently blocked.",
                    matched_segment=text,
                )
    return None


def _check_rm_destructive(segment: str) -> GuardResult | None:
    tokens = _tokenize_simple(segment)
    if not tokens:
        return None
    idx = 1 if tokens[0] == "sudo" and len(tokens) > 1 else 0
    cmd_name = os.path.basename(tokens[idx]).lower()
    if cmd_name != "rm":
        return None

    has_r = False
    has_f = False
    targets: list[str] = []
    after_double_dash = False

    for tok in tokens[idx + 1 :]:
        if after_double_dash:
            targets.append(tok)
            continue
        if tok == "--":
            after_double_dash = True
            continue
        if tok.startswith("--"):
            if tok == "--recursive":
                has_r = True
            elif tok == "--force":
                has_f = True
            continue
        if tok.startswith("-") and len(tok) > 1:
            flags = tok[1:]
            if "r" in flags or "R" in flags:
                has_r = True
            if "f" in flags:
                has_f = True
            continue
        targets.append(tok)

    if not (has_r and has_f):
        return None

    for target in targets:
        norm = target.strip().lower()
        if norm in _DANGEROUS_RM_TARGETS:
            return GuardResult(
                action=ACTION_CONFIRM,
                rule_id="linux_rm_root_or_wildcard",
                reason=f"Recursive force delete targeting high-risk path `{target}`.",
                matched_segment=segment,
            )
    return None


def _check_git_destructive(segment: str) -> GuardResult | None:
    tokens = _tokenize_simple(segment)
    if not tokens:
        return None
    idx = 1 if tokens[0] == "sudo" and len(tokens) > 1 else 0
    if os.path.basename(tokens[idx]).lower() != "git":
        return None

    sub_idx = idx + 1
    while sub_idx < len(tokens) and tokens[sub_idx].startswith("-"):
        flag = tokens[sub_idx]
        if flag in _GIT_VALUE_FLAGS and sub_idx + 1 < len(tokens):
            sub_idx += 2
        else:
            sub_idx += 1
    if sub_idx >= len(tokens):
        return None

    subcmd = tokens[sub_idx].lower()
    rest = tokens[sub_idx + 1 :]

    if subcmd == "push":
        for tok in rest:
            if tok == "--":
                break
            if tok in ("-f", "--force"):
                return GuardResult(
                    action=ACTION_CONFIRM,
                    rule_id="git_force_push",
                    reason="Destructive `git push --force` / `-f`.",
                    matched_segment=segment,
                )

    if subcmd == "reset":
        for tok in rest:
            if tok == "--":
                break
            if tok == "--hard":
                return GuardResult(
                    action=ACTION_CONFIRM,
                    rule_id="git_reset_hard",
                    reason="Destructive `git reset --hard`.",
                    matched_segment=segment,
                )

    if subcmd == "clean":
        has_f = False
        has_d = False
        has_n = False
        for tok in rest:
            if tok == "--":
                break
            if tok == "--dry-run":
                has_n = True
            elif tok == "--force":
                has_f = True
            elif tok.startswith("-") and not tok.startswith("--") and len(tok) > 1:
                flags = tok[1:]
                if "f" in flags:
                    has_f = True
                if "d" in flags:
                    has_d = True
                if "n" in flags:
                    has_n = True
        if has_f and has_d and not has_n:
            return GuardResult(
                action=ACTION_CONFIRM,
                rule_id="git_clean_fd",
                reason="Destructive `git clean -fd` removes untracked files and directories.",
                matched_segment=segment,
            )

    return None


def _check_sql_delete_without_where(text: str) -> GuardResult | None:
    for stmt in text.split(";"):
        if _SQL_DELETE_FROM_RE.search(stmt) and not _SQL_WHERE_RE.search(stmt):
            return GuardResult(
                action=ACTION_CONFIRM,
                rule_id="sql_delete_no_where",
                reason="SQL `DELETE FROM` statement without a `WHERE` clause.",
                matched_segment=stmt.strip(),
            )
    return None


def _compile_policy_rules(policy: Mapping[str, Any] | None) -> list[tuple[str, str, str, re.Pattern[str]]]:
    effective = default_policy() if policy is None else policy
    compiled: list[tuple[str, str, str, re.Pattern[str]]] = []
    for rule in effective.get("destructive_rules", []):
        if not isinstance(rule, dict):
            continue
        pattern = rule.get("pattern")
        if not isinstance(pattern, str) or not pattern:
            continue
        rule_id = str(rule.get("id", "custom_rule"))
        platform = str(rule.get("platform", "cross")).lower()
        description = str(rule.get("description", f"Matched policy rule `{rule_id}`."))
        compiled.append((rule_id, platform, description, re.compile(pattern)))
    return compiled


def inspect_command(
    command: str,
    policy: Mapping[str, Any] | None = None,
    *,
    root_dir: Path | str | None = None,
) -> GuardResult:
    """Inspect a shell command string (including chains, wrappers, and symlinks).

    Hard-blocks always take precedence over destructive confirmation rules.
    """
    if not command or not command.strip():
        return _ALLOW_RESULT

    full_commands, leaf_segments = _collect_expanded_views(command)
    all_views = (*full_commands, *leaf_segments)
    search_roots = _get_search_roots(root_dir)

    # Pass 1: Hard-blocks across raw command, unwrapped commands, obfuscations, and symlinks.
    for text in all_views:
        blocked = _check_hard_block_text(text)
        if blocked is not None:
            return blocked
        sym_blocked = _check_symlink_targets(text, search_roots)
        if sym_blocked is not None:
            return sym_blocked

    # Pass 2: Destructive rules (confirm in interactive TTY, fail closed in non-TTY).
    compiled_rules = _compile_policy_rules(policy)
    first_confirm: GuardResult | None = None

    has_db_cli = any(_DB_CLI_RE.search(cmd) for cmd in all_views)

    for cmd in all_views:
        for rule_id, platform, description, regex in compiled_rules:
            if platform == "sql" and not has_db_cli:
                continue
            if regex.search(cmd):
                first_confirm = GuardResult(
                    action=ACTION_CONFIRM,
                    rule_id=rule_id,
                    reason=description,
                    matched_segment=cmd,
                )
                break
        if first_confirm is not None:
            break

    if first_confirm is None:
        for seg in leaf_segments:
            rm_hit = _check_rm_destructive(seg)
            if rm_hit is not None:
                first_confirm = rm_hit
                break
            git_hit = _check_git_destructive(seg)
            if git_hit is not None:
                first_confirm = git_hit
                break

    if first_confirm is None and has_db_cli:
        for cmd in all_views:
            sql_hit = _check_sql_delete_without_where(cmd)
            if sql_hit is not None:
                first_confirm = sql_hit
                break

    return first_confirm if first_confirm is not None else _ALLOW_RESULT


def _iter_strings(obj: Any, *, include_keys: bool = False) -> list[str]:
    strings: list[str] = []
    stack: list[Any] = [obj]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            strings.append(cur)
        elif isinstance(cur, Mapping):
            for key, val in cur.items():
                if include_keys and isinstance(key, str):
                    strings.append(key)
                stack.append(val)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return strings


def inspect_mcp_call(
    tool_name: str,
    arguments: Any,
    policy: Mapping[str, Any] | None = None,
    *,
    root_dir: Path | str | None = None,
) -> GuardResult:
    """Inspect an MCP `tools/call` invocation for hard-blocks and destructive actions."""
    all_strings = _iter_strings(arguments, include_keys=True)
    if not all_strings:
        return _ALLOW_RESULT
    value_strings = _iter_strings(arguments, include_keys=False)

    is_read_like_tool = bool(_MCP_READ_TOOL_RE.search(tool_name or ""))
    compiled_rules = _compile_policy_rules(policy)
    search_roots = _get_search_roots(root_dir)
    first_confirm: GuardResult | None = None

    # Pass 1: Hard-blocks take absolute priority across all string keys and values.
    for value in all_strings:
        blocked = _check_hard_block_text(value, allow_bare_env_wildcard=is_read_like_tool)
        if blocked is not None:
            return blocked
        sym_blocked = _check_symlink_targets(value, search_roots)
        if sym_blocked is not None:
            return sym_blocked

    # Pass 2: Check shell commands + SQL rules across all string values.
    for value in value_strings:
        if first_confirm is not None:
            break

        cmd_res = inspect_command(value, policy=policy, root_dir=root_dir)
        if cmd_res.hard_blocked:
            return cmd_res
        if cmd_res.action == ACTION_CONFIRM:
            first_confirm = cmd_res
            break

        for rule_id, platform, description, regex in compiled_rules:
            if platform != "sql":
                continue
            if regex.search(value):
                first_confirm = GuardResult(
                    action=ACTION_CONFIRM,
                    rule_id=rule_id,
                    reason=description,
                    matched_segment=value,
                )
                break

        if first_confirm is None:
            sql_hit = _check_sql_delete_without_where(value)
            if sql_hit is not None:
                first_confirm = sql_hit
                break

    return first_confirm if first_confirm is not None else _ALLOW_RESULT


def prompt_decision(
    reason: str,
    *,
    allow_permanent: bool = False,
    input_fn: Callable[[str], str] | None = None,
    output_fn: Callable[[str], Any] | None = None,
    lock: threading.Lock | threading.RLock | None = None,
    output_lock: threading.Lock | threading.RLock | None = None,
) -> str:
    """Prompt the user on an interactive terminal for a freeze decision.

    Returns one of: `"allow_once"`, `"allow_permanent"` (only if `allow_permanent=True`),
    or `"block"` (default on Enter, EOF, Ctrl+C, or unrecognized input).
    """
    options = "[A]llow once / [P]ermanently allow / [B]lock" if allow_permanent else "[A]llow once / [B]lock"
    prompt_text = f"Decision {options} (default B): "

    def _write_stderr_raw(text: str) -> None:
        def _emit() -> None:
            buf = getattr(sys.stderr, "buffer", None)
            if buf is not None:
                buf.write(text.encode("utf-8", errors="replace"))
                buf.flush()
            else:
                sys.stderr.write(text)
                sys.stderr.flush()

        if output_lock is not None:
            with output_lock:
                _emit()
        else:
            _emit()

    def _write_message(msg: str) -> None:
        if output_fn is not None:
            output_fn(msg)
        else:
            _write_stderr_raw(msg + "\n")

    def _ask() -> str:
        try:
            if input_fn is not None and input_fn is not input:
                _write_message(f"\n[Agent Guard] Freeze: {reason}")
                choice = input_fn(prompt_text).strip().lower()
            else:
                if output_fn is not None:
                    output_fn(f"\n[Agent Guard] Freeze: {reason}")
                    output_fn(prompt_text)
                else:
                    # Write banner + prompt atomically to stderr (never stdout via input(prompt)).
                    _write_stderr_raw(f"\n[Agent Guard] Freeze: {reason}\n{prompt_text}")
                if sys.stdin is None:
                    raise EOFError("stdin is unavailable.")
                line = sys.stdin.readline()
                if line == "":
                    raise EOFError("EOF while reading interactive prompt.")
                choice = line.strip().lower()
        except (EOFError, KeyboardInterrupt, OSError, ValueError):
            try:
                _write_message("\n[Agent Guard] Blocked (no interactive approval).")
            except (OSError, ValueError):
                pass
            return "block"

        if choice in ("a", "allow", "allow once"):
            return "allow_once"
        if allow_permanent and choice in ("p", "permanent", "permanently allow"):
            return "allow_permanent"
        return "block"

    if lock is not None:
        with lock:
            return _ask()
    return _ask()
