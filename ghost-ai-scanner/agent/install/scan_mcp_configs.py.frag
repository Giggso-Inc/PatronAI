# =============================================================
# FRAGMENT: scan_mcp_configs.py.frag
# PROJECT: PatronAI — Phase 1A
# VERSION: 3.0.1
# UPDATED: 2026-12-08
# OWNER: Giggso Inc (Ravi Venugopal)
# PURPOSE: Real MCP-server inventory from the config files AI clients keep
#          on disk. One `mcp_server` finding per server, with redacted
#          metadata (server name + command basename + arg FLAGS only — no
#          values) and a SHA-256 for change detection. Parsing lives in
#          scan_mcp_config_parse.py.frag; tool enumeration in
#          scan_mcp_enumerate.py.frag — both precede this in FRAGMENT_ORDER.
#          Privacy: every finding passes through the shared redactor; any
#          finding still carrying a secret after redaction is dropped.
# AUDIT LOG:
#   v1.0.0  2026-04-26  Initial. Phase 1A.
#   v2.0.0  2026-11-10  D1: add ~/.claude/settings.json (Claude Code).
#                       D2: delegates to scan_mcp_enumerate.py.frag.
#   v3.0.0  2026-12-07  D1: ~/.claude.json (+ per-project), Codex TOML,
#                       Windsurf, VS Code mcp.json ("servers"), real Cline path.
#                       ~/.claude.json digest covers server definitions only.
#                       Unreadable Codex config reported, not skipped.
#   v3.0.1  2026-12-08  Unreadable report only when the Codex file declares
#                       mcp_servers.
# =============================================================

# Files that also hold the client's own state; their whole-file hash changes
# on every run, so their digest covers only the server definitions.
_MIXED_STATE_CONFIGS = {".claude.json"}


def _mcp_config_paths() -> list:
    """Per-OS list of (host_label, config_path) candidates. Order is only
    for deterministic output; it is not security-relevant."""
    h = Path.home()
    common = [
        ("claude_code",        h / ".claude.json"),
        ("claude_code",        h / ".claude/settings.json"),
        ("claude_code_local",  h / ".claude/settings.local.json"),
        ("codex",              h / ".codex/config.toml"),
        ("cursor",             h / ".cursor/mcp.json"),
        ("continue",           h / ".continue/config.json"),
        ("windsurf",           h / ".codeium/windsurf/mcp_config.json"),
    ]
    if OS_NAME == "darwin":
        app = h / "Library/Application Support"
        desktop = app / "Claude/claude_desktop_config.json"
    elif OS_NAME == "windows":
        app = Path(os.environ.get("APPDATA", h / "AppData/Roaming"))
        desktop = app / "Claude/claude_desktop_config.json"
    else:
        app = h / ".config"
        desktop = app / "Claude/claude_desktop_config.json"
    vscode_users = [app / "Code/User", app / "Code - Insiders/User", app / "Cursor/User"]
    editor = []
    for user_dir in vscode_users:
        editor.append(("vscode", user_dir / "mcp.json"))
        editor.append(("cline", user_dir /
                       "globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"))
    return [("claude_desktop", desktop)] + common + editor


def _hash_file_bytes(p: Path) -> str:
    """Compute SHA-256 of a file's raw bytes, or '' on read error."""
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()
    except Exception:
        return ""


def _arg_flags_only(args) -> list:
    """Keep only flag-shaped MCP server args (start with '-'); drop values,
    paths and URLs that could leak. Capped at 12 flags per server."""
    if not isinstance(args, list):
        return []
    flags = [a for a in args if isinstance(a, str) and a.startswith("-")]
    return flags[:12]


def _env_keys_only(env) -> list:
    """Take a dict of env vars; return only the KEYS, never values."""
    if not isinstance(env, dict):
        return []
    return sorted(env.keys())[:24]


def _command_basename(cmd) -> str:
    """Reduce a full command path to its leaf executable name."""
    if not isinstance(cmd, str) or not cmd:
        return ""
    return Path(cmd).name


def _parse_one_config(host: str, path: Path) -> list:
    """Read one MCP config file; emit a finding per server.

    Any parse failure returns [] (never crashes the scan). A Codex TOML file
    that this Python cannot read (no tomllib before 3.11) is reported as an
    `mcp_config_unreadable` finding so the gap is visible."""
    if not path.exists():
        return []
    if path.suffix == ".toml" and not _toml_available():
        if not _toml_declares_mcp(path):
            return []                     # nothing to read: not a coverage gap
        return [{"type": "mcp_config_unreadable", "mcp_host": host,
                 "config_basename": path.name, "reason": "tomllib_unavailable"}]
    servers = _load_mcp_servers(path)
    if not servers:
        return []
    if path.name in _MIXED_STATE_CONFIGS:
        config_sha = _mcp_servers_digest(servers)
    else:
        config_sha = _hash_file_bytes(path)
    out: list = []
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        tools = _enumerate_within_budget(spec)
        finding = {
            "type":             "mcp_server",
            "mcp_host":         host,
            "config_basename":  path.name,
            "config_sha256":    config_sha,
            "server_name":      str(name)[:120],
            "command_basename": _command_basename(spec.get("command")),
            "arg_flags":        _arg_flags_only(spec.get("args")),
            "env_keys_present": _env_keys_only(spec.get("env")),
            "transport":        str(spec.get("transport") or spec.get("type") or "stdio")[:24],
            "tools":            tools,
        }
        safe = _safe_finding(finding)
        if _has_unredacted_secret(safe):
            continue                                  # privacy gate — drop
        out.append(safe)
    return out


def scan_mcp_configs() -> list:
    """Walk every known MCP config path; emit `mcp_server` findings."""
    findings: list = []
    _start_enum_budget()
    for host, path in _mcp_config_paths():
        try:
            findings.extend(_parse_one_config(host, path))
        except Exception:
            continue                                  # never crash a scan
    return findings
