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
_READ_CHUNK_SIZE = 4096


def _log_stderr_event(event: str, lock: threading.Lock | None = None, **fields: Any) -> None:
    payload = json.dumps({"event": event, **fields}) + "\n"
    data = payload.encode("utf-8")
    if lock is not None:
        with lock:
            sys.stderr.buffer.write(data)
            sys.stderr.buffer.flush()
    else:
        sys.stderr.buffer.write(data)
        sys.stderr.buffer.flush()


def _strip_double_dash(args: list[str]) -> list[str]:
    if args and args[0] == "--":
        return args[1:]
    return args


def _load_or_default_policy(policy_path: Path) -> dict[str, Any]:
    if policy_path.is_file():
        return load_policy(policy_path)
    return default_policy()


def _is_interactive_tty() -> bool:
    return sys.stdin.isatty() and sys.stderr.isatty()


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
        mode_note = f", key mode {ca_status['ca_key_mode']}" if ca_status["ca_key_mode"] else ""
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
        print(line)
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


def _pump_lines_scrubbed(src, dst, scrubber: SecretScrubber, lock: threading.Lock) -> None:
    try:
        while True:
            raw_line = src.readline()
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


def _cmd_wrap_cmd(root_dir: Path, raw_args: list[str]) -> int:
    cmd_args = _strip_double_dash(raw_args)
    if not cmd_args:
        _log_stderr_event("invalid_args", message="wrap-cmd requires a command after `--`.")
        return 2

    vault = Vault(root_dir)
    vault.auto_sync()
    policy_path = root_dir / DEFAULT_POLICY_FILENAME
    policy = _load_or_default_policy(policy_path)
    interactive = _is_interactive_tty()
    prompt_lock = threading.Lock()
    stderr_lock = threading.Lock()

    cmd_str = shlex.join(cmd_args)
    guard_res = inspect_command(cmd_str, policy=policy)
    if guard_res.action == ACTION_HARD_BLOCK:
        _log_stderr_event(
            "command_hard_blocked",
            lock=stderr_lock,
            rule_id=guard_res.rule_id,
            reason=guard_res.reason,
        )
        return 126

    if guard_res.action != ACTION_ALLOW:
        if not interactive:
            _log_stderr_event(
                "command_blocked",
                lock=stderr_lock,
                rule_id=guard_res.rule_id,
                reason=guard_res.reason,
            )
            return 126
        decision = prompt_decision(
            f"{guard_res.reason} (command: {cmd_str})",
            allow_permanent=False,
            lock=prompt_lock,
        )
        if decision != "allow_once":
            _log_stderr_event(
                "command_blocked",
                lock=stderr_lock,
                rule_id=guard_res.rule_id,
                reason=guard_res.reason,
            )
            return 126

    def _on_unlisted_host(key_name: str, host: str, method: str, target: str) -> str:
        return prompt_decision(
            f"Allow secret `{key_name}` to be sent over HTTPS to `{host}` ({method} {target})?",
            allow_permanent=True,
            lock=prompt_lock,
        )

    scrubber = vault.make_scrubber()
    proxy = AgentGuardProxy(
        vault=vault,
        policy_path=policy_path,
        policy=policy,
        state_dir=vault.state_dir,
        on_unlisted_host=_on_unlisted_host if interactive else None,
        prompt_lock=prompt_lock,
        log_fn=lambda ev: _log_stderr_event(str(ev.get("event", "proxy")), lock=stderr_lock, **{k: v for k, v in ev.items() if k != "event"}),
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
            _log_stderr_event("spawn_failed", lock=stderr_lock, command=cmd_args[0], error=str(exc))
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
        log_fn=lambda ev: _log_stderr_event(str(ev.get("event", "proxy")), lock=stderr_lock, **{k: v for k, v in ev.items() if k != "event"}),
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
            _log_stderr_event("spawn_failed", lock=stderr_lock, command=cmd_args[0], error=str(exc))
            return 127

        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None

        def _pump_stdin() -> None:
            try:
                while True:
                    raw_line = sys.stdin.buffer.readline()
                    if not raw_line:
                        break
                    blocked = False
                    try:
                        msg = json.loads(raw_line.decode("utf-8"))
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        msg = None

                    if isinstance(msg, dict) and msg.get("method") == "tools/call":
                        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                        tool_name = str(params.get("name", ""))
                        arguments = params.get("arguments", {})
                        res = inspect_mcp_call(tool_name, arguments, policy=policy)
                        if not res.allowed:
                            blocked = True
                            _log_stderr_event(
                                "mcp_tool_blocked",
                                lock=stderr_lock,
                                tool=tool_name,
                                action=res.action,
                                rule_id=res.rule_id,
                                reason=res.reason,
                            )
                            if "id" in msg and msg["id"] is not None:
                                err_resp = {
                                    "jsonrpc": "2.0",
                                    "id": msg["id"],
                                    "error": {
                                        "code": MCP_BLOCK_ERROR_CODE,
                                        "message": f"Blocked by Agent Guard: {res.reason}",
                                        "data": {"action": res.action, "rule_id": res.rule_id},
                                    },
                                }
                                encoded = (json.dumps(err_resp) + "\n").encode("utf-8")
                                with stdout_lock:
                                    sys.stdout.buffer.write(encoded)
                                    sys.stdout.buffer.flush()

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
            daemon=True,
        )
        t_err = threading.Thread(
            target=_pump_lines_scrubbed,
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
