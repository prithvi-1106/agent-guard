#!/usr/bin/env python3
"""Agent Guard CLI: init, doctor, wrap-cmd, wrap-mcp."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

# Allow running cli.py directly from any working directory.
_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from guard import (  # noqa: E402
    ACTION_ALLOW,
    ACTION_HARD_BLOCK,
    DEFAULT_POLICY_FILENAME,
    default_policy,
    inspect_command,
    inspect_mcp_call,
    load_policy,
    prompt_decision,
    validate_policy_schema,
)
from proxy import (  # noqa: E402
    AgentGuardProxy,
    CertAuthority,
    detect_cert_backend,
    inspect_ca_status,
    proxy_env_vars,
)
from vault import (  # noqa: E402
    GITIGNORE_FILENAME,
    RollingScrubber,
    SecretScrubber,
    Vault,
    ensure_gitignore,
    parse_env_file,
)

MCP_BLOCK_ERROR_CODE = -32001
MCP_PARSE_ERROR_CODE = -32700
MCP_INVALID_REQUEST_CODE = -32600
MCP_INVALID_PARAMS_CODE = -32602
MCP_INTERNAL_ERROR_CODE = -32603
MAX_MCP_FRAME_BYTES = 4 * 1024 * 1024
_READ_CHUNK_SIZE = 4096


def _log_stderr_event(
    event: str,
    lock: threading.Lock | None = None,
    scrubber: SecretScrubber | None = None,
    **fields: Any,
) -> None:
    payload = json.dumps({"event": event, **fields}) + "\n"
    if scrubber is not None:
        payload = scrubber.scrub_text(payload)
    data = payload.encode("utf-8")
    if lock is not None:
        with lock:
            sys.stderr.buffer.write(data)
            sys.stderr.buffer.flush()
    else:
        sys.stderr.buffer.write(data)
        sys.stderr.buffer.flush()


def _read_bounded_line(stream, max_bytes: int = MAX_MCP_FRAME_BYTES) -> tuple[bytes, bool]:
    """Read a single newline-delimited frame bounded by `max_bytes`.

    Returns `(line_bytes, too_large)`. If oversized, drains the remainder of the line.
    """
    chunk = stream.readline(max_bytes + 1)
    if not chunk:
        return b"", False
    if len(chunk) > max_bytes and not chunk.endswith(b"\n"):
        while True:
            discard = stream.readline(65536)
            if not discard or discard.endswith(b"\n"):
                break
        return b"", True
    return chunk, False


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Invalid JSON constant: {token}")


def _parse_mcp_frame(raw_line: bytes) -> tuple[dict[str, Any] | None, int | None, str | None]:
    """Strictly parse and validate one MCP JSON-RPC frame from stdin."""
    try:
        text = raw_line.decode("utf-8", errors="strict")
        msg = json.loads(
            text,
            object_pairs_hook=_no_duplicate_keys_hook,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        return None, MCP_PARSE_ERROR_CODE, f"Malformed JSON-RPC frame: {exc}"

    if isinstance(msg, list):
        return None, MCP_INVALID_REQUEST_CODE, "JSON-RPC batching is not permitted."
    if not isinstance(msg, dict):
        return None, MCP_INVALID_REQUEST_CODE, "JSON-RPC frame must be an object."

    if "id" in msg:
        msg_id = msg["id"]
        if msg_id is not None and (isinstance(msg_id, bool) or not isinstance(msg_id, (str, int))):
            return None, MCP_INVALID_REQUEST_CODE, "Invalid JSON-RPC id."

    if msg.get("method") == "tools/call":
        params = msg.get("params")
        if not isinstance(params, dict):
            return None, MCP_INVALID_PARAMS_CODE, "`tools/call` params must be an object."

    return msg, None, None


def _strip_double_dash(args: list[str]) -> list[str]:
    if args and args[0] == "--":
        return args[1:]
    return args


def _load_or_default_policy(policy_path: Path) -> dict[str, Any]:
    if policy_path.is_file():
        return load_policy(policy_path)
    return default_policy()


def _is_interactive_tty() -> bool:
    if sys.stdin is None or sys.stderr is None:
        return False
    try:
        return bool(sys.stdin.isatty() and sys.stderr.isatty())
    except (OSError, ValueError):
        return False


def _cmd_init(root_dir: Path) -> int:
    vault = Vault(root_dir)
    policy_path = root_dir / DEFAULT_POLICY_FILENAME

    ca = CertAuthority(vault.state_dir)
    ca_cert, ca_key = ca.ensure_ca()

    synced = vault.sync()
    ensure_gitignore(root_dir)

    created_policy = False
    if not policy_path.is_file():
        policy_path.write_text(json.dumps(default_policy(), indent=2) + "\n", encoding="utf-8")
        created_policy = True

    print(f"[Agent Guard] Initialized in {root_dir.resolve()}")
    print(f"  CA cert:    {ca_cert} (backend: {ca.backend})")
    print(f"  CA key:     {ca_key}")
    print(f"  policy:     {policy_path} ({'created' if created_policy else 'kept existing'})")
    if synced:
        print(f"  vault sync: {len(vault.tokens)} key(s) synced to {vault.env_fake_path}")
    else:
        print(f"  vault sync: warning — {vault.env_real_path} not found (create it and re-run init or wrap-*)")
    print(f"  gitignore:  ensured .env.real and .agent-guard/ in {root_dir / GITIGNORE_FILENAME}")
    return 0


def _check_vault_sync_readonly(vault: Vault) -> tuple[bool, str]:
    if not vault.env_real_path.is_file():
        return True, f"WARN  .env.real missing ({vault.env_real_path})"
    if not vault.tokens_path.is_file():
        return False, "FAIL  .agent-guard/tokens.json missing (out of sync)"
    if not vault.env_fake_path.is_file():
        return False, "FAIL  .env missing (out of sync)"

    try:
        raw_tokens = json.loads(vault.tokens_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"FAIL  tokens.json unreadable: {exc}"

    meta = raw_tokens.get("meta", {}) if isinstance(raw_tokens, dict) else {}
    tokens_map = raw_tokens.get("tokens", raw_tokens) if isinstance(raw_tokens, dict) else {}
    digest = hashlib.sha256(vault.env_real_path.read_bytes()).hexdigest()
    mtime_ns = vault.env_real_path.stat().st_mtime_ns
    real_keys = set(parse_env_file(vault.env_real_path).keys())
    token_keys = set(tokens_map.keys()) if isinstance(tokens_map, dict) else set()

    if meta.get("env_real_sha256") != digest or meta.get("env_real_mtime_ns") != mtime_ns or real_keys != token_keys:
        return False, "FAIL  .env.real <-> .env out of sync (run `agent-guard init` or `wrap-*`)"
    return True, f"OK    .env.real <-> .env in sync ({len(real_keys)} key(s))"


def _cmd_doctor(root_dir: Path) -> int:
    vault = Vault(root_dir)
    policy_path = root_dir / DEFAULT_POLICY_FILENAME
    gitignore_path = root_dir / GITIGNORE_FILENAME

    ok_all = True
    lines: list[str] = []

    # 1. Cert backend
    backend_info = detect_cert_backend()
    if backend_info["preferred"] is not None:
        lines.append(
            f"OK    cert backend: preferred={backend_info['preferred']} "
            f"(cryptography={backend_info['cryptography']}, openssl={bool(backend_info['openssl'])})"
        )
    else:
        ok_all = False
        lines.append("FAIL  cert backend: neither `cryptography` nor `openssl` is available")

    # 2. Root CA validity & permissions
    ca_status = inspect_ca_status(vault.state_dir)
    if not ca_status["exists"]:
        ok_all = False
        lines.append(f"FAIL  root CA missing in {vault.state_dir}")
    elif not ca_status["valid"]:
        ok_all = False
        lines.append(f"FAIL  root CA expired or invalid: {ca_status['ca_cert_path']}")
    elif os.name == "posix" and ca_status["ca_key_mode"] != "0o600":
        ok_all = False
        lines.append(f"FAIL  root CA key permissions should be 0o600 (found {ca_status['ca_key_mode']})")
    else:
        if ca_status["ca_key_mode"]:
            mode_note = f", key mode {ca_status['ca_key_mode']}"
        elif os.name != "posix":
            mode_note = " (POSIX mode check skipped on non-POSIX OS)"
        else:
            mode_note = ""
        lines.append(f"OK    root CA valid{mode_note}")

    # 3. policy.json schema
    if not policy_path.is_file():
        ok_all = False
        lines.append(f"FAIL  policy.json missing at {policy_path}")
    else:
        try:
            policy = load_policy(policy_path)
            schema_errors = validate_policy_schema(policy)
            if schema_errors:
                ok_all = False
                lines.append(f"FAIL  policy.json schema invalid: {'; '.join(schema_errors)}")
            else:
                lines.append(
                    f"OK    policy.json valid ({len(policy['secrets'])} secret rule(s), "
                    f"{len(policy['destructive_rules'])} destructive rule(s))"
                )
        except Exception as exc:
            ok_all = False
            lines.append(f"FAIL  policy.json unreadable: {exc}")

    # 4. .env.real <-> .env sync status
    sync_ok, sync_msg = _check_vault_sync_readonly(vault)
    if not sync_ok:
        ok_all = False
    lines.append(sync_msg)

    # 5. .gitignore entries
    if not gitignore_path.is_file():
        ok_all = False
        lines.append("FAIL  .gitignore missing (.env.real and .agent-guard/ not ignored)")
    else:
        gi_lines = {ln.strip() for ln in gitignore_path.read_text(encoding="utf-8").splitlines()}
        missing = []
        if ".env.real" not in gi_lines:
            missing.append(".env.real")
        if ".agent-guard/" not in gi_lines and ".agent-guard" not in gi_lines:
            missing.append(".agent-guard/")
        if missing:
            ok_all = False
            lines.append(f"FAIL  .gitignore missing entries: {', '.join(missing)}")
        else:
            lines.append("OK    .gitignore protects .env.real and .agent-guard/")

    for line in lines:
        print(line, flush=True)
    return 0 if ok_all else 1


def _pump_bytes_rolling(src, dst, scrubber: SecretScrubber, lock: threading.Lock | None = None) -> None:
    rolling = RollingScrubber(scrubber)
    try:
        while True:
            chunk = src.read1(_READ_CHUNK_SIZE) if hasattr(src, "read1") else src.read(_READ_CHUNK_SIZE)
            if not chunk:
                break
            emitted = rolling.feed(chunk)
            if emitted:
                if lock is not None:
                    with lock:
                        dst.write(emitted)
                        dst.flush()
                else:
                    dst.write(emitted)
                    dst.flush()
        tail = rolling.flush()
        if tail:
            if lock is not None:
                with lock:
                    dst.write(tail)
                    dst.flush()
            else:
                dst.write(tail)
                dst.flush()
    except (BrokenPipeError, OSError):
        pass
    finally:
        try:
            src.close()
        except OSError:
            pass


def _pump_lines_scrubbed(
    src,
    dst,
    scrubber: SecretScrubber,
    lock: threading.Lock,
    *,
    stderr_lock: threading.Lock | None = None,
) -> None:
    try:
        while True:
            raw_line, too_large = _read_bounded_line(src, MAX_MCP_FRAME_BYTES)
            if too_large:
                _log_stderr_event(
                    "mcp_stdout_frame_too_large",
                    lock=stderr_lock,
                    scrubber=scrubber,
                    max_bytes=MAX_MCP_FRAME_BYTES,
                )
                err_resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {
                        "code": MCP_INTERNAL_ERROR_CODE,
                        "message": "Blocked by Agent Guard: MCP server response frame exceeded maximum allowed size.",
                    },
                }
                encoded = (json.dumps(err_resp) + "\n").encode("utf-8")
                with lock:
                    dst.write(encoded)
                    dst.flush()
                continue
            if not raw_line:
                break
            text = raw_line.decode("utf-8", errors="replace")
            scrubbed = scrubber.scrub_text(text).encode("utf-8")
            with lock:
                dst.write(scrubbed)
                dst.flush()
    except (BrokenPipeError, OSError):
        pass
    finally:
        try:
            src.close()
        except OSError:
            pass


def _write_mcp_error(
    stdout_lock: threading.Lock,
    msg_id: Any,
    code: int,
    message: str,
    *,
    data: dict[str, Any] | None = None,
    scrubber: SecretScrubber | None = None,
) -> None:
    err_obj: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err_obj["data"] = data
    err_resp = {"jsonrpc": "2.0", "id": msg_id, "error": err_obj}
    encoded_str = json.dumps(err_resp) + "\n"
    if scrubber is not None:
        encoded_str = scrubber.scrub_text(encoded_str)
    encoded = encoded_str.encode("utf-8")
    with stdout_lock:
        sys.stdout.buffer.write(encoded)
        sys.stdout.buffer.flush()


def _cmd_wrap_cmd(root_dir: Path, raw_args: list[str]) -> int:
    cmd_args = _strip_double_dash(raw_args)
    if not cmd_args:
        _log_stderr_event("invalid_args", message="wrap-cmd requires a command after `--`.")
        return 2

    vault = Vault(root_dir)
    vault.auto_sync()
    policy_path = root_dir / DEFAULT_POLICY_FILENAME
    policy = _load_or_default_policy(policy_path)
    scrubber = vault.make_scrubber()
    interactive = _is_interactive_tty()
    prompt_lock = threading.RLock()
    stderr_lock = threading.Lock()

    cmd_str = shlex.join(cmd_args)
    guard_res = inspect_command(cmd_str, policy=policy, root_dir=root_dir)
    if guard_res.action != ACTION_HARD_BLOCK:
        for arg in cmd_args:
            arg_res = inspect_command(arg, policy=policy, root_dir=root_dir)
            if arg_res.action == ACTION_HARD_BLOCK:
                guard_res = arg_res
                break
    if guard_res.action == ACTION_HARD_BLOCK:
        _log_stderr_event(
            "command_hard_blocked",
            lock=stderr_lock,
            scrubber=scrubber,
            rule_id=guard_res.rule_id,
            reason=guard_res.reason,
        )
        return 126

    if guard_res.action != ACTION_ALLOW:
        if not interactive:
            _log_stderr_event(
                "command_blocked",
                lock=stderr_lock,
                scrubber=scrubber,
                rule_id=guard_res.rule_id,
                reason=guard_res.reason,
            )
            return 126
        safe_reason = scrubber.scrub_text(f"{guard_res.reason} (command: {cmd_str})")
        decision = prompt_decision(
            safe_reason,
            allow_permanent=False,
            lock=prompt_lock,
            output_lock=stderr_lock,
        )
        if decision != "allow_once":
            _log_stderr_event(
                "command_blocked",
                lock=stderr_lock,
                scrubber=scrubber,
                rule_id=guard_res.rule_id,
                reason=guard_res.reason,
            )
            return 126

    def _on_unlisted_host(key_name: str, host: str, method: str, target: str) -> str:
        safe_target = scrubber.scrub_text(target)
        # AgentGuardProxy._authorize_tokens already holds prompt_lock when calling this.
        return prompt_decision(
            f"Allow secret `{key_name}` to be sent over HTTPS to `{host}` ({method} {safe_target})?",
            allow_permanent=True,
            output_lock=stderr_lock,
        )

    proxy = AgentGuardProxy(
        vault=vault,
        policy_path=policy_path,
        policy=policy,
        state_dir=vault.state_dir,
        on_unlisted_host=_on_unlisted_host if interactive else None,
        prompt_lock=prompt_lock,
        log_fn=lambda ev: _log_stderr_event(
            str(ev.get("event", "proxy")),
            lock=stderr_lock,
            scrubber=scrubber,
            **{k: v for k, v in ev.items() if k != "event"},
        ),
    )

    try:
        proxy.start()
        child_env = vault.build_child_env(os.environ)
        child_env.update(proxy_env_vars(proxy.url, proxy.ca.ca_cert_path))

        try:
            proc = subprocess.Popen(
                cmd_args,
                env=child_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError as exc:
            _log_stderr_event(
                "spawn_failed",
                lock=stderr_lock,
                scrubber=scrubber,
                command=cmd_args[0],
                error=str(exc),
            )
            return 127

        assert proc.stdout is not None and proc.stderr is not None
        stdout_lock = threading.Lock()
        t_out = threading.Thread(
            target=_pump_bytes_rolling,
            args=(proc.stdout, sys.stdout.buffer, scrubber, stdout_lock),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_pump_bytes_rolling,
            args=(proc.stderr, sys.stderr.buffer, scrubber, stderr_lock),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        returncode = proc.wait()
        t_out.join(timeout=5)
        t_err.join(timeout=5)
        return returncode
    finally:
        proxy.stop()


def _cmd_wrap_mcp(root_dir: Path, raw_args: list[str]) -> int:
    cmd_args = _strip_double_dash(raw_args)
    if not cmd_args:
        _log_stderr_event("invalid_args", message="wrap-mcp requires an MCP server command after `--`.")
        return 2

    vault = Vault(root_dir)
    vault.auto_sync()
    policy_path = root_dir / DEFAULT_POLICY_FILENAME
    policy = _load_or_default_policy(policy_path)
    scrubber = vault.make_scrubber()

    stdout_lock = threading.Lock()
    stderr_lock = threading.Lock()

    proxy = AgentGuardProxy(
        vault=vault,
        policy_path=policy_path,
        policy=policy,
        state_dir=vault.state_dir,
        on_unlisted_host=None,  # Strictly fail closed (HTTP 403) in MCP mode.
        log_fn=lambda ev: _log_stderr_event(
            str(ev.get("event", "proxy")),
            lock=stderr_lock,
            scrubber=scrubber,
            **{k: v for k, v in ev.items() if k != "event"},
        ),
    )

    try:
        proxy.start()
        child_env = vault.build_child_env(os.environ)
        child_env.update(proxy_env_vars(proxy.url, proxy.ca.ca_cert_path))

        try:
            proc = subprocess.Popen(
                cmd_args,
                env=child_env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except OSError as exc:
            _log_stderr_event(
                "spawn_failed",
                lock=stderr_lock,
                scrubber=scrubber,
                command=cmd_args[0],
                error=str(exc),
            )
            return 127

        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        def _pump_stdin() -> None:
            try:
                while True:
                    raw_line, too_large = _read_bounded_line(sys.stdin.buffer, MAX_MCP_FRAME_BYTES)
                    if too_large:
                        _log_stderr_event(
                            "mcp_frame_too_large",
                            lock=stderr_lock,
                            scrubber=scrubber,
                            max_bytes=MAX_MCP_FRAME_BYTES,
                        )
                        _write_mcp_error(
                            stdout_lock,
                            None,
                            MCP_INVALID_REQUEST_CODE,
                            "Blocked by Agent Guard: MCP frame exceeds maximum allowed size.",
                            scrubber=scrubber,
                        )
                        continue
                    if not raw_line:
                        break
                    if not raw_line.strip():
                        continue

                    msg, parse_code, parse_err = _parse_mcp_frame(raw_line)
                    if msg is None:
                        _log_stderr_event(
                            "mcp_frame_rejected",
                            lock=stderr_lock,
                            scrubber=scrubber,
                            code=parse_code,
                            reason=parse_err,
                        )
                        _write_mcp_error(
                            stdout_lock,
                            None,
                            parse_code or MCP_PARSE_ERROR_CODE,
                            f"Blocked by Agent Guard: {parse_err}",
                            scrubber=scrubber,
                        )
                        continue

                    blocked = False
                    if msg.get("method") == "tools/call":
                        params = msg["params"]
                        tool_name = str(params.get("name", ""))
                        arguments = params.get("arguments", {})
                        res = inspect_mcp_call(tool_name, arguments, policy=policy, root_dir=root_dir)
                        if not res.allowed:
                            blocked = True
                            _log_stderr_event(
                                "mcp_tool_blocked",
                                lock=stderr_lock,
                                scrubber=scrubber,
                                tool=tool_name,
                                action=res.action,
                                rule_id=res.rule_id,
                                reason=res.reason,
                            )
                            if "id" in msg and msg["id"] is not None:
                                _write_mcp_error(
                                    stdout_lock,
                                    msg["id"],
                                    MCP_BLOCK_ERROR_CODE,
                                    f"Blocked by Agent Guard: {res.reason}",
                                    data={"action": res.action, "rule_id": res.rule_id},
                                    scrubber=scrubber,
                                )

                    if not blocked:
                        proc.stdin.write(raw_line)
                        proc.stdin.flush()
            except (BrokenPipeError, OSError):
                pass
            finally:
                try:
                    proc.stdin.close()
                except OSError:
                    pass

        t_in = threading.Thread(target=_pump_stdin, daemon=True)
        t_out = threading.Thread(
            target=_pump_lines_scrubbed,
            args=(proc.stdout, sys.stdout.buffer, scrubber, stdout_lock),
            kwargs={"stderr_lock": stderr_lock},
            daemon=True,
        )
        t_err = threading.Thread(
            target=_pump_bytes_rolling,
            args=(proc.stderr, sys.stderr.buffer, scrubber, stderr_lock),
            daemon=True,
        )
        t_in.start()
        t_out.start()
        t_err.start()

        returncode = proc.wait()
        t_out.join(timeout=5)
        t_err.join(timeout=5)
        return returncode
    finally:
        proxy.stop()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="agent-guard", description="Zero-Docker local secret & command guard.")
    parser.add_argument("--root", default=".", help="Project root directory (default: current directory).")
    sub = parser.add_subparsers(dest="subcommand", required=True)

    sub.add_parser("init", help="Initialize .agent-guard/ CA, .env fake tokens, policy.json, and .gitignore.")
    sub.add_parser("doctor", help="Verify crypto backend, CA cert/key, policy.json, sync status, and .gitignore.")

    p_cmd = sub.add_parser("wrap-cmd", help="Run a shell command inside Agent Guard.")
    p_cmd.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute after `--`.")

    p_mcp = sub.add_parser("wrap-mcp", help="Run a stdio MCP server inside Agent Guard.")
    p_mcp.add_argument("cmd", nargs=argparse.REMAINDER, help="MCP server command to execute after `--`.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    root_dir = Path(args.root)

    if args.subcommand == "init":
        return _cmd_init(root_dir)
    if args.subcommand == "doctor":
        return _cmd_doctor(root_dir)
    if args.subcommand == "wrap-cmd":
        return _cmd_wrap_cmd(root_dir, list(args.cmd))
    if args.subcommand == "wrap-mcp":
        return _cmd_wrap_mcp(root_dir, list(args.cmd))
    parser.error(f"Unknown subcommand: {args.subcommand}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
