# =============================================================
# FRAGMENT: scan_mcp_config_parse.py.frag
# PROJECT: PatronAI — Phase 1A
# VERSION: 1.1.0
# UPDATED: 2026-12-08
# OWNER: Giggso Inc (Ravi Venugopal)
# PURPOSE: Read MCP server definitions out of a client config file, whatever
#          its shape, and produce a stable digest of just those definitions.
#          Used by scan_mcp_configs.py.frag, which must come after this one
#          in FRAGMENT_ORDER.
# AUDIT LOG:
#   v1.0.0  2026-12-07  Split from scan_mcp_configs.py.frag. Adds:
#                       - per-project servers kept apart when names collide
#                       - _mcp_servers_digest: hash of server definitions only,
#                         so files that also hold app state (~/.claude.json)
#                         do not change the D7 fingerprint on every run
#                       - _toml_available: lets the caller report a Codex
#                         config it cannot read instead of skipping it silently
#   v1.1.0  2026-12-08  Colliding project servers are tagged with a hash of the
#                       project path, not its folder name (privacy; two same-named
#                       folders no longer overwrite each other).
#                       _toml_declares_mcp: unreadable-Codex report only when the
#                       file actually declares MCP servers.
#                       Scan-wide 30 s budget for MCP tools/list enumeration.
# =============================================================

import hashlib
import time


_ENUM_BUDGET_S = 30.0                    # whole-scan cap on spawning servers for tools/list
_enum_deadline = [float("inf")]          # set per scan by _start_enum_budget()


def _start_enum_budget() -> None:
    """Start the scan-wide clock; every later enumeration shares this budget."""
    _enum_deadline[0] = time.monotonic() + _ENUM_BUDGET_S


def _enumerate_within_budget(spec: dict) -> list:
    """tools/list for one server, or [] once the scan-wide budget is spent
    (each server alone is capped at 4 s, but many servers would add up)."""
    if time.monotonic() >= _enum_deadline[0]:
        return []
    return _enumerate_mcp_tools(spec)


def _toml_available() -> bool:
    """True when the stdlib TOML reader exists (Python 3.11+)."""
    try:
        import tomllib  # noqa: F401
        return True
    except Exception:
        return False


def _toml_declares_mcp(path: Path) -> bool:
    """True when a TOML config has an `mcp_servers` table (a cheap text check,
    so an interpreter without tomllib only flags files that matter)."""
    try:
        return "mcp_servers" in path.read_text(encoding="utf-8")
    except Exception:
        return False


def _project_tag(proj_path) -> str:
    """Short, stable label for a project path: 8 hex chars of its SHA-256.

    Folder names can carry client or project names and must not leave the
    device; the hash keeps same-named folders apart without revealing them."""
    return hashlib.sha256(str(proj_path).encode("utf-8")).hexdigest()[:8]


def _merge_project_servers(merged: dict, projects) -> None:
    """Add ~/.claude.json per-project servers into `merged`.

    A name already taken by a different definition is kept as
    "<name> (<hash of project path>)" so neither definition is lost, even
    when two projects share a folder name."""
    if not isinstance(projects, dict):
        return
    for proj_path, proj in projects.items():
        block = proj.get("mcpServers") if isinstance(proj, dict) else None
        if not isinstance(block, dict):
            continue
        for name, spec in block.items():
            if name not in merged:
                merged[name] = spec
            elif merged[name] != spec:
                merged[f"{name} ({_project_tag(proj_path)})"] = spec


def _load_mcp_servers(path: Path) -> dict:
    """Return {server_name: spec} from one config file, whatever its shape.

    JSON: top-level "mcpServers" (Claude/Cursor/Windsurf/Cline) or "servers"
    (VS Code), plus ~/.claude.json's per-project "projects.*.mcpServers".
    TOML: Codex's [mcp_servers.<name>] tables (Python 3.11+ only; the caller
    reports the file as unreadable on older interpreters). Any read or parse
    failure returns {} so one bad file never crashes the scan."""
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        return {}
    if path.suffix == ".toml":
        try:
            import tomllib
            servers = tomllib.loads(text).get("mcp_servers") or {}
        except Exception:
            return {}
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
    _merge_project_servers(merged, data.get("projects"))
    return merged


def _mcp_servers_digest(servers: dict) -> str:
    """SHA-256 of the server definitions alone, in canonical JSON.

    Unlike hashing the whole file, this does not change when the client
    rewrites unrelated state in the same file (Claude Code updates
    ~/.claude.json counters and caches on every run)."""
    try:
        canon = json.dumps(servers, sort_keys=True, separators=(",", ":"), default=str)
        return hashlib.sha256(canon.encode("utf-8")).hexdigest()
    except Exception:
        return ""
