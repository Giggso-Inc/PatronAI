# =============================================================
# FRAGMENT: scan_mcp_configs.py.frag
# PROJECT: PatronAI — Phase 1A
# VERSION: 2.0.0
# UPDATED: 2026-11-10
# OWNER: Giggso Inc (Ravi Venugopal)
# AUDIT LOG:
#   v1.0.0  2026-04-26  Initial. Phase 1A.
#   v2.0.0  2026-11-10  D1: add ~/.claude/settings.json (Claude Code).
#                       D2: delegates to scan_mcp_enumerate.py.frag.
#   v3.0.0  2026-12-07  D1: ~/.claude.json (+ per-project), Codex TOML,
#                       Windsurf, VS Code mcp.json ("servers"), real Cline path.
# =============================================================

import hashlib

def _mcp_config_paths() -> list:
    """Per-OS list of (host_label, config_path) candidates."""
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
    """Take a list of MCP server args; keep only flag-shaped tokens"""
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

def _load_mcp_servers(path: Path) -> dict:
    """Return {server_name: spec} from one config file, whatever its shape."""
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        return {}
    if path.suffix == ".toml":
        try:
            import tomllib
            data = tomllib.loads(text)
        except Exception:
            return {}
        servers = data.get("mcp_servers") or {}
        return servers if isinstance(servers, dict) else {}
    try:
        data = json.loads(text)
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    merged: dict = {}
    for key in ("mcpServers", "servers"):
        block = data.get(key)
        if isinstance(block, dict):
            merged.update(block)
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj in projects.values():
            block = proj.get("mcpServers") if isinstance(proj, dict) else None
            if isinstance(block, dict):
                for name, spec in block.items():
                    merged.setdefault(name, spec)
    return merged

def _parse_one_config(host: str, path: Path) -> list:
    """Read one MCP config JSON; emit a finding per server. On any"""
    if not path.exists():
        return []
    servers = _load_mcp_servers(path)
    if not servers:
        return []
    config_sha = _hash_file_bytes(path)
    out: list = []
    for name, spec in servers.items():
        if not isinstance(spec, dict):
            continue
        tools = _enumerate_mcp_tools(spec)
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
    for host, path in _mcp_config_paths():
        try:
            findings.extend(_parse_one_config(host, path))
        except Exception:
            continue                                  # never crash a scan
    return findings
