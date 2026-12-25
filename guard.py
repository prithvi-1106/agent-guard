"""Agent Guard static command/MCP inspection, policy loading, and interactive prompt."""

from __future__ import annotations

import copy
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

# Hard-block regexes (never overridable, even in interactive TTY mode).
_ENV_REAL_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])\.env\.real(?![A-Za-z0-9_])")
_AGENT_GUARD_RE = re.compile(r"(?i)(?<![A-Za-z0-9_])\.agent-guard(?![A-Za-z0-9_])")
_ENV_WILDCARD_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_])\.env(?:\.[A-Za-z0-9_?*[\]]*[*?\[][A-Za-z0-9_?*[\]]*|[*?\[][A-Za-z0-9_?*[\]]*)"
)

_ENV_WILDCARD_READ_CMDS = re.compile(
    r"(?i)(?:^|\s|[/\\])(?:"
    r"cat|head|tail|less|more|grep|rg|cp|mv|tar|zip|curl|wget|type|"
    r"get-content|select-string|copy-item"
    r")(?:\.exe)?(?:\s|$)"
)

_MCP_READ_TOOL_RE = re.compile(
    r"(?i)(?:read|cat|head|tail|grep|search|find|copy|move|archive|tar|zip|upload|fetch|file|shell|exec|cmd|run|bash)"
)

# DB CLI detector for gating SQL rules on shell commands.
_DB_CLI_RE = re.compile(r"(?i)(?:^|[\s;|&/\\])(?:psql|sqlite3|mysql)(?:\.exe)?(?:\s|$)")
_SQL_DELETE_FROM_RE = re.compile(
    r"(?i)\bdelete\s+from\s+[`\"\[\]]?[A-Za-z0-9_.\-]+[`\"\[\]]?"
)
_SQL_WHERE_RE = re.compile(r"(?i)\bwhere\b")

# Shell wrapper unwrapping (e.g. bash -c "...", cmd /c "...", powershell -Command "...").
_WRAPPER_RE = re.compile(
    r"(?i)^\s*(?:sudo\s+)?(?:"
    r"(?:[/\w.-]+/)?(?:sh|bash|zsh)\s+(?:-[A-Za-z]+\s+)*-c\s+|"
    r"cmd(?:\.exe)?\s+(?:/[A-Za-z]+\s+)*/c\s+|"
    r"(?:powershell|pwsh)(?:\.exe)?\s+(?:-[A-Za-z0-9]+\s+)*(?:-c|-command)\s+"
    r")(.+)$",
    re.DOTALL,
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


def add_allowed_host(path: Path | str, key_name: str, host: str) -> dict[str, Any]:
    """Atomically add `host` to `secrets.<key_name>.allowed_hosts` in `policy.json`."""
    policy_path = Path(path)
    policy = load_policy(policy_path) if policy_path.is_file() else default_policy()
    normalized_host = host.strip().lower()

    secrets_cfg = policy.setdefault("secrets", {})
    entry = secrets_cfg.setdefault(key_name, {})
    allowed_hosts = entry.setdefault("allowed_hosts", [])
    if normalized_host and normalized_host not in [h.lower() for h in allowed_hosts]:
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


def _check_hard_block_text(text: str, *, allow_bare_env_wildcard: bool = False) -> GuardResult | None:
    if _ENV_REAL_RE.search(text):
        return GuardResult(
            action=ACTION_HARD_BLOCK,
            rule_id="hard_block_env_real",
            reason="Access to `.env.real` is permanently blocked.",
            matched_segment=text,
        )
    if _AGENT_GUARD_RE.search(text):
        return GuardResult(
            action=ACTION_HARD_BLOCK,
            rule_id="hard_block_agent_guard",
            reason="Access to `.agent-guard/` is permanently blocked.",
            matched_segment=text,
        )
    if _ENV_WILDCARD_RE.search(text) and (
        allow_bare_env_wildcard or _ENV_WILDCARD_READ_CMDS.search(text)
    ):
        return GuardResult(
            action=ACTION_HARD_BLOCK,
            rule_id="hard_block_env_wildcard",
            reason="Wildcard `.env*` access is permanently blocked for read/copy/upload operations.",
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


def inspect_command(command: str, policy: Mapping[str, Any] | None = None) -> GuardResult:
    """Inspect a shell command string (including chains and wrappers).

    Hard-blocks always take precedence over destructive confirmation rules.
    """
    if not command or not command.strip():
        return _ALLOW_RESULT

    full_commands, leaf_segments = _collect_expanded_views(command)

    # Pass 1: Hard-blocks across raw command, unwrapped commands, and leaf segments.
    for text in (*full_commands, *leaf_segments):
        blocked = _check_hard_block_text(text)
        if blocked is not None:
            return blocked

    # Pass 2: Destructive rules (confirm in interactive TTY, fail closed in non-TTY).
    compiled_rules = _compile_policy_rules(policy)
    first_confirm: GuardResult | None = None

    has_db_cli = any(_DB_CLI_RE.search(cmd) for cmd in full_commands)

    for cmd in full_commands:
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
        for cmd in full_commands:
            sql_hit = _check_sql_delete_without_where(cmd)
            if sql_hit is not None:
                first_confirm = sql_hit
                break

    return first_confirm if first_confirm is not None else _ALLOW_RESULT


def _iter_strings(obj: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(obj, str):
        strings.append(obj)
    elif isinstance(obj, Mapping):
        for val in obj.values():
            strings.extend(_iter_strings(val))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            strings.extend(_iter_strings(item))
    return strings


def inspect_mcp_call(
    tool_name: str,
    arguments: Any,
    policy: Mapping[str, Any] | None = None,
) -> GuardResult:
    """Inspect an MCP `tools/call` invocation for hard-blocks and destructive actions."""
    strings = _iter_strings(arguments)
    if not strings:
        return _ALLOW_RESULT

    is_read_like_tool = bool(_MCP_READ_TOOL_RE.search(tool_name or ""))
    compiled_rules = _compile_policy_rules(policy)
    first_confirm: GuardResult | None = None

    # Pass 1: Hard-blocks take absolute priority across all string arguments.
    for value in strings:
        blocked = _check_hard_block_text(value, allow_bare_env_wildcard=is_read_like_tool)
        if blocked is not None:
            return blocked

    # Pass 2: Check shell commands + SQL rules across all string arguments.
    for value in strings:
        if first_confirm is not None:
            break

        cmd_res = inspect_command(value, policy=policy)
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
    input_fn: Callable[[str], str] = input,
    output_fn: Callable[[str], Any] | None = None,
    lock: threading.Lock | None = None,
) -> str:
    """Prompt the user on an interactive terminal for a freeze decision.

    Returns one of: `"allow_once"`, `"allow_permanent"` (only if `allow_permanent=True`),
    or `"block"` (default on Enter, EOF, Ctrl+C, or unrecognized input).
    """
    writer = output_fn if output_fn is not None else (lambda msg: print(msg, file=sys.stderr))
    options = "[A]llow once / [P]ermanently allow / [B]lock" if allow_permanent else "[A]llow once / [B]lock"
    prompt_text = f"Decision {options} (default B): "

    def _ask() -> str:
        writer(f"\n[Agent Guard] Freeze: {reason}")
        try:
            choice = input_fn(prompt_text).strip().lower()
        except (EOFError, KeyboardInterrupt):
            writer("\n[Agent Guard] Blocked (no interactive approval).")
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
