# =============================================================
# FILE: tests/unit/test_scan_bundle_and_collectors.py
# PURPOSE: Regressions for the 2.2.1 self-update that shipped scan.ps1 /
#          scan.sh with the literal {{INLINE_SCAN_PYTHON}} placeholder (every
#          scan crashed with NameError, nothing reached the server), and for
#          the collector gaps found alongside it:
#            - update bundle renders the scan body and refuses placeholders
#            - apply_update.* smoke-tests the new scan, not only heartbeat
#            - D1: ~/.claude.json (+ per-project), Codex TOML, VS Code
#              "servers", Windsurf, real Cline path — on darwin/linux/windows
#            - D4: Claude Code / Codex / Windsurf / Aider processes
#            - D5: python -m pip, multi-word winget names, npm scoped names
#            - D6: every browser profile, unreadable history reported
#          OS-independent: fragments are exec-ed with OS_NAME forced, under a
#          fake $HOME, so this passes the same on Windows, macOS and Linux.
# =============================================================

import io
import json
import os
import re
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

import pytest

REPO    = Path(__file__).resolve().parents[2]
FRAGS   = REPO / "agent" / "install"
sys.path.insert(0, str(REPO / "scripts"))

import build_agent_update_bundle as bundle  # noqa: E402

# Deliberately fake, OpenAI-shaped key: rides in an MCP server's env to prove
# only env KEYS are reported, never values; also a sample for secret scanners.
FAKE_OPENAI_KEY = "sk-proj-FAKEq1w2e3r4t5y6u7i8o9p0ASDFGHjklzxcvbnmQWERTY123456"


# ── update bundle ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("files", [bundle.WINDOWS_FILES, bundle.UNIX_FILES])
def test_update_bundle_ships_rendered_scan(files):
    z = zipfile.ZipFile(io.BytesIO(bundle._build_zip(files)))
    for name in z.namelist():
        text = z.read(name).decode("utf-8")
        assert not re.search(r"\{\{\s*[A-Z0-9_]+\s*\}\}", text), name
        if name.startswith("scan."):
            assert "def scan_processes" in text and "def scan_mcp_configs" in text


def test_update_bundle_refuses_unresolved_placeholder(tmp_path, monkeypatch):
    for f in bundle.WINDOWS_FILES:
        (tmp_path / f).write_text((FRAGS / f).read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "heartbeat.ps1").write_text("# {{HUB_URL}}\n", encoding="utf-8")
    monkeypatch.setattr(bundle, "TEMPLATE_DIR", tmp_path)
    monkeypatch.setattr(bundle, "load_scan_fragments", lambda _d: "print('scan')\n")
    with pytest.raises(ValueError, match="unresolved placeholder"):
        bundle._build_zip(bundle.WINDOWS_FILES)


def test_apply_update_smoke_tests_the_scan():
    ps1 = (FRAGS / "apply_update.ps1").read_text(encoding="utf-8")
    sh  = (FRAGS / "apply_update.sh").read_text(encoding="utf-8")
    assert "$SmokeOk -and $ScanOk" in ps1 and "scan_smoke_failed" in ps1
    assert '"$SCAN_OK" = "1"' in sh and "scan_smoke_failed" in sh


# ── fragment harness ─────────────────────────────────────────────────────────

def _exec_frags(home: Path, os_name: str, frags: tuple, env: dict | None = None) -> dict:
    ns: dict = {
        "re": re, "Path": Path, "os": os, "json": json, "subprocess": subprocess,
        "shutil": __import__("shutil"), "sqlite3": __import__("sqlite3"),
        "urllib": urllib, "_urllib_req": urllib.request,
        "OS_NAME": os_name, "AGENT_DIR": home / ".patronai",
        "_is_authorized": lambda _n: False,
    }
    for frag in frags:
        exec(compile((FRAGS / frag).read_text(encoding="utf-8"), frag, "exec"), ns)
    return ns


@pytest.fixture
def fake_home(tmp_path, monkeypatch):
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    for var in ("APPDATA", "LOCALAPPDATA", "USERPROFILE"):
        monkeypatch.delenv(var, raising=False)
    return tmp_path


def _write(p: Path, data) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")


# ── D1 MCP servers ───────────────────────────────────────────────────────────

_MCP_FRAGS = ("scan_redactor.py.frag", "scan_mcp_enumerate.py.frag",
              "scan_mcp_config_parse.py.frag", "scan_mcp_configs.py.frag")


@pytest.mark.parametrize("os_name", ["darwin", "linux", "windows"])
def test_mcp_servers_found_in_all_real_client_locations(fake_home, monkeypatch, os_name):
    h = fake_home
    appdata = {"darwin": h / "Library/Application Support",
               "windows": h / "AppData/Roaming",
               "linux": h / ".config"}[os_name]
    if os_name == "windows":
        monkeypatch.setenv("APPDATA", str(appdata))
    spec = {"command": "npx", "args": ["-y", "--quiet", "pkg"], "env": {"OPENAI_API_KEY": FAKE_OPENAI_KEY}}
    _write(h / ".claude.json", {"mcpServers": {"cc-user": spec},
                                "projects": {"C:/repo": {"mcpServers": {"cc-project": spec}}}})
    _write(h / ".codex/config.toml", '[mcp_servers.codex-srv]\ncommand = "uvx"\nargs = ["srv"]\n')
    _write(h / ".codeium/windsurf/mcp_config.json", {"mcpServers": {"windsurf-srv": spec}})
    _write(appdata / "Code/User/mcp.json", {"servers": {"vscode-srv": {"type": "http", "url": "https://x"}}})
    _write(appdata / "Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
           {"mcpServers": {"cline-srv": spec}})

    ns = _exec_frags(h, os_name, _MCP_FRAGS)
    monkeypatch.setitem(ns, "_enumerate_mcp_tools", lambda _s, timeout=4.0: [])
    found = ns["scan_mcp_configs"]()
    names = {f["server_name"] for f in found}
    expected = {"cc-user", "cc-project", "windsurf-srv", "vscode-srv", "cline-srv"}
    if sys.version_info >= (3, 11):
        expected.add("codex-srv")
    assert expected <= names
    assert FAKE_OPENAI_KEY not in json.dumps(found)
    assert any(f["server_name"] == "vscode-srv" and f["transport"] == "http" for f in found)


def _claude_json(h: Path, state: dict, servers: dict, projects=None) -> None:
    _write(h / ".claude.json", {**state, "mcpServers": servers, "projects": projects or {}})


def test_claude_json_digest_ignores_non_mcp_state(fake_home, monkeypatch):
    """Claude Code rewrites counters/caches in ~/.claude.json on every run;
    the D7 digest must only move when MCP server definitions move."""
    spec = {"command": "npx", "args": ["-y", "pkg"]}
    ns = _exec_frags(fake_home, "linux", _MCP_FRAGS)
    monkeypatch.setitem(ns, "_enumerate_mcp_tools", lambda _s, timeout=4.0: [])

    def _sha():
        return {f["config_sha256"] for f in ns["scan_mcp_configs"]() if f["config_basename"] == ".claude.json"}

    _claude_json(fake_home, {"numStartups": 1, "tipsHistory": {"a": 1}}, {"srv": spec})
    first = _sha()
    _claude_json(fake_home, {"numStartups": 99, "tipsHistory": {"a": 7}, "cache": "x"}, {"srv": spec})
    assert _sha() == first
    _claude_json(fake_home, {"numStartups": 99}, {"srv": spec, "new-srv": spec})
    assert _sha() != first


def test_codex_toml_unreadable_is_reported(fake_home, monkeypatch):
    _write(fake_home / ".codex/config.toml", '[mcp_servers.x]\ncommand = "uvx"\n')
    ns = _exec_frags(fake_home, "linux", _MCP_FRAGS)
    monkeypatch.setitem(ns, "_toml_available", lambda: False)
    found = ns["scan_mcp_configs"]()
    assert {"type": "mcp_config_unreadable", "mcp_host": "codex",
            "config_basename": "config.toml", "reason": "tomllib_unavailable"} in found


def test_same_named_project_servers_both_kept(fake_home, monkeypatch):
    ns = _exec_frags(fake_home, "linux", _MCP_FRAGS)
    monkeypatch.setitem(ns, "_enumerate_mcp_tools", lambda _s, timeout=4.0: [])
    _claude_json(fake_home, {}, {}, projects={
        "/work/api": {"mcpServers": {"db": {"command": "pg-mcp"}}},
        "/work/web": {"mcpServers": {"db": {"command": "mysql-mcp"}}},
    })
    names = {f["server_name"]: f["command_basename"] for f in ns["scan_mcp_configs"]()}
    assert set(names.values()) == {"pg-mcp", "mysql-mcp"}
    assert "db" in names and len(names) == 2


def test_project_folder_names_never_leave_the_device(fake_home, monkeypatch):
    """Colliding servers are tagged with a hash of the project path: the folder
    name (which can carry a client name) is not sent, and two projects whose
    folders share a name do not overwrite each other."""
    ns = _exec_frags(fake_home, "linux", _MCP_FRAGS)
    monkeypatch.setitem(ns, "_enumerate_mcp_tools", lambda _s, timeout=4.0: [])
    _claude_json(fake_home, {}, {}, projects={
        "/clients/acme/app": {"mcpServers": {"db": {"command": "pg-mcp"}}},
        "/clients/globex/app": {"mcpServers": {"db": {"command": "mysql-mcp"}}},
        "/clients/initech/app": {"mcpServers": {"db": {"command": "mongo-mcp"}}},
    })
    found = ns["scan_mcp_configs"]()
    assert {f["command_basename"] for f in found} == {"pg-mcp", "mysql-mcp", "mongo-mcp"}
    assert len({f["server_name"] for f in found}) == 3
    blob = json.dumps(found)
    assert "acme" not in blob and "globex" not in blob and "initech" not in blob


def test_codex_unreadable_only_when_it_declares_mcp_servers(fake_home, monkeypatch):
    ns = _exec_frags(fake_home, "linux", _MCP_FRAGS)
    monkeypatch.setitem(ns, "_toml_available", lambda: False)
    _write(fake_home / ".codex/config.toml", 'model = "gpt-5"\n[profiles.fast]\nmodel = "mini"\n')
    assert ns["scan_mcp_configs"]() == []        # nothing to read: no false gap


# ── D4 processes ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("exe", ["claude", "claude.exe", "codex", "Windsurf.exe", "aider", "Cursor"])
def test_coding_agent_processes_detected(fake_home, exe):
    ns = _exec_frags(fake_home, "linux", ("scan_processes.py.frag",))
    ns["_process_command_lines"] = lambda: [exe]
    assert ns["scan_processes"](), exe


@pytest.mark.parametrize("exe", ["git", "bash", "zsh", "python3", "node", "Code Helper"])
def test_ordinary_executables_not_reported(fake_home, exe):
    ns = _exec_frags(fake_home, "linux", ("scan_processes.py.frag",))
    ns["_process_command_lines"] = lambda: [exe]
    assert ns["scan_processes"]() == [], exe


def _fake_ps(monkeypatch, ns, comm: str, args: str):
    def _check_output(cmd, *a, **k):
        return comm if "comm=" in cmd else args
    monkeypatch.setitem(ns, "subprocess", type("SP", (), {
        "check_output": staticmethod(_check_output), "DEVNULL": None}))


@pytest.mark.parametrize("args,expected", [
    ("node /usr/lib/node_modules/.bin/codex --full-auto", "codex"),
    ("/usr/bin/node /opt/homebrew/bin/n8n start", "n8n"),
    ("python3 -m langflow run --port 7860", "langflow"),
    ("node /usr/local/lib/node_modules/@anthropic-ai/claude-code/cli.js", "claude"),
])
def test_interpreter_hosted_ai_tools_are_detected(fake_home, monkeypatch, args, expected):
    ns = _exec_frags(fake_home, "darwin", ("scan_processes.py.frag",))
    _fake_ps(monkeypatch, ns, comm="node\npython3\n", args=args + "\n")
    assert [f["name"] for f in ns["scan_processes"]()] == [expected]


def test_interpreter_hosted_ordinary_apps_are_not_reported(fake_home, monkeypatch):
    """Only the script name is read: a flag value (here an OpenAI-shaped fake
    key) is never a program name, and an ordinary node app is not an AI tool."""
    ns = _exec_frags(fake_home, "darwin", ("scan_processes.py.frag",))
    args = ("node /app/server.js --api-key " + FAKE_OPENAI_KEY + "\n"
            "python3 -m http.server 8000\n"
            "node --max-old-space-size=4096 /srv/web/index.js\n")
    _fake_ps(monkeypatch, ns, comm="node\npython3\n", args=args)
    assert ns["scan_processes"]() == []
    assert FAKE_OPENAI_KEY not in json.dumps(ns["_process_command_lines"]())


@pytest.mark.parametrize("exe,expected", [
    ("gemini", "gemini"), ("q", "q"), ("LM Studio", "lm studio"), ("lm-studio", "lm-studio"),
])
def test_gemini_cli_amazon_q_and_lm_studio_binaries_match(fake_home, exe, expected):
    ns = _exec_frags(fake_home, "linux", ("scan_processes.py.frag",))
    ns["_process_command_lines"] = lambda: [exe]
    assert [f["name"] for f in ns["scan_processes"]()] == [expected]


@pytest.mark.parametrize("exe", ["quota", "qemu-system", "geminid-helper", "queue"])
def test_short_names_do_not_match_inside_other_programs(fake_home, exe):
    ns = _exec_frags(fake_home, "linux", ("scan_processes.py.frag",))
    ns["_process_command_lines"] = lambda: [exe]
    assert ns["scan_processes"]() == [], exe


def test_windows_node_and_python_hosted_tools_are_detected(fake_home, monkeypatch):
    """Windows tasklist only shows node.exe; the command line names the tool."""
    ns = _exec_frags(fake_home, "windows", ("scan_processes.py.frag",))
    cmdlines = ('"C:\\Program Files\\nodejs\\node.exe" C:\\Users\\me\\AppData\\Roaming\\npm'
                '\\node_modules\\@openai\\codex\\bin\\codex.js --flag\n'
                '"C:\\Python312\\python.exe" -m langflow run\n'
                '"C:\\Program Files\\nodejs\\node.exe" C:\\srv\\web\\server.js --api-key ' + FAKE_OPENAI_KEY + '\n')

    def _check_output(cmd, *a, **k):
        return cmdlines if cmd[0] == "powershell" else '"node.exe","1","Console"\n"python.exe","2","Console"\n'

    monkeypatch.setitem(ns, "subprocess", type("SP", (), {
        "check_output": staticmethod(_check_output), "DEVNULL": None}))
    assert sorted(f["name"] for f in ns["scan_processes"]()) == ["codex", "langflow"]
    assert ns["_interpreter_target"]('"C:\\x\\node.exe" C:\\a\\claude-code\\cli.js') == "claude-code"


def test_mcp_enumeration_stops_at_the_scan_wide_budget(fake_home, monkeypatch):
    ns = _exec_frags(fake_home, "linux", _MCP_FRAGS)
    calls = []
    monkeypatch.setitem(ns, "_enumerate_mcp_tools", lambda s, timeout=4.0: calls.append(1) or [])
    _claude_json(fake_home, {}, {"a": {"command": "x"}, "b": {"command": "y"}})
    ns["scan_mcp_configs"]()
    assert len(calls) == 2                      # within budget: every server is enumerated
    calls.clear()
    monkeypatch.setitem(ns, "_ENUM_BUDGET_S", 0.0)
    found = ns["scan_mcp_configs"]()
    assert calls == [] and {f["server_name"] for f in found} == {"a", "b"}   # still reported, no spawn


def test_ps_arguments_are_not_matched(fake_home, monkeypatch):
    """`ps -A -o comm=` gives the program only; a path is cut to its name, so
    `git rebase --continue` or a path under /.claude/ is never a hit."""
    ns = _exec_frags(fake_home, "darwin", ("scan_processes.py.frag",))
    ps_out = "/usr/bin/git\n/bin/zsh\n/Users/me/.local/bin/claude\n"
    fake_sp = type("SP", (), {"check_output": staticmethod(lambda *a, **k: ps_out),
                              "DEVNULL": None})
    monkeypatch.setitem(ns, "subprocess", fake_sp)
    assert ns["_process_command_lines"]() == ["git", "zsh", "claude"]
    assert [f["name"] for f in ns["scan_processes"]()] == ["claude"]


# ── D5 packages ──────────────────────────────────────────────────────────────

def test_winget_multi_word_names_kept(fake_home):
    ns = _exec_frags(fake_home, "windows", ("scan_packages.py.frag",))
    out = ("Name                 Id                        Version\n"
           "------------------------------------------------------\n"
           "GitHub Copilot CLI   GitHub.Copilot            1.0\n"
           "Notepad++            Notepad++.Notepad++       8.6\n")
    assert ns["_winget_names"](out) == ["GitHub Copilot CLI", "Notepad++"]


def test_pip_uses_running_interpreter_and_npm_scopes(fake_home):
    ns = _exec_frags(fake_home, "linux", ("scan_packages.py.frag",))
    pip = dict(ns["_package_managers"]())["pip"]
    assert pip[:3] == [sys.executable, "-m", "pip"]
    assert ns["_line_names"]("pip", "openai==1.2.3\n") == ["openai"]
    assert ns["_line_names"]("npm", "└── @anthropic-ai/claude-code@1.0.0\n") == ["@anthropic-ai/claude-code"]
    assert {m for m, _ in ns["_package_managers"]()} >= {"dpkg", "snap", "flatpak", "pipx", "uv"}


# ── D6 browsers ──────────────────────────────────────────────────────────────

def _history_db(path: Path, url: str) -> None:
    import sqlite3, time
    path.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(path))
    c.execute("CREATE TABLE urls (url TEXT, last_visit_time INTEGER)")
    c.execute("INSERT INTO urls VALUES (?, ?)", (url, int((time.time() + 11644473600) * 1_000_000)))
    c.commit(); c.close()


def test_every_chrome_profile_is_read(fake_home, monkeypatch):
    ns = _exec_frags(fake_home, "linux", ("scan_browsers.py.frag",))
    root = fake_home / ".config/google-chrome"
    _history_db(root / "Default/History", "https://claude.ai/chat")
    _history_db(root / "Profile 2/History", "https://gemini.google.com/app")
    domains = {f["domain"] for f in ns["scan_browsers"]() if f["type"] == "browser"}
    assert {"claude.ai", "gemini.google.com"} <= domains


def test_unreadable_history_is_reported(fake_home, monkeypatch):
    ns = _exec_frags(fake_home, "linux", ("scan_browsers.py.frag",))
    db = fake_home / ".config/chromium/Default/History"
    _history_db(db, "https://claude.ai/")
    real_open = open

    def _deny(p, *a, **k):
        if Path(p) == db:
            raise PermissionError("no full disk access")
        return real_open(p, *a, **k)

    ns["open"] = _deny          # fragment-local only; builtins stay untouched
    found = ns["scan_browsers"]()
    assert {"type": "browser_unreadable", "browser": "chromium"} in found


def test_history_locked_by_a_running_browser_is_not_a_permission_gap(fake_home):
    """Windows sharing violation (winerror 32): Chrome has the file open. That is
    not a missing permission, so no browser_unreadable finding is raised."""
    ns = _exec_frags(fake_home, "linux", ("scan_browsers.py.frag",))
    db = fake_home / ".config/chromium/Default/History"
    _history_db(db, "https://claude.ai/")
    real_open = open

    def _locked(p, *a, **k):
        if Path(p) == db:
            err = PermissionError(13, "being used by another process")
            err.winerror = 32
            raise err
        return real_open(p, *a, **k)

    ns["open"] = _locked
    assert not [f for f in ns["scan_browsers"]() if f["type"] == "browser_unreadable"]


# ── updater: the failing probe is named in the log ──────────────────────────

def test_updater_logs_which_scan_probe_failed():
    # Since 2.3.0 the probes are patronai_update.py's smoke-scan, shared by both
    # scripts (auto-update Phase 7 slice 5); the scripts log the name it gives.
    # tests/unit/test_patronai_update_helper.py runs each probe.
    ps1 = (FRAGS / "apply_update.ps1").read_text(encoding="utf-8")
    sh  = (FRAGS / "apply_update.sh").read_text(encoding="utf-8")
    helper = (FRAGS / "patronai_update.py").read_text(encoding="utf-8")
    for reason in ("placeholder_left", "embedded_python_invalid", "embedded_python_not_found"):
        assert f'"reason": "{reason}"' in helper
    assert "smoke-scan" in ps1 and "smoke-scan" in sh
    assert "python3_not_on_path" in sh and "python_not_on_path" in ps1
    assert '_log scan_smoke_failed to "$TARGET_VERSION" reason "$SCAN_FAIL"' in sh
    assert "reason = $ScanFail" in ps1


# ── server side: coverage-gap findings ──────────────────────────────────────

def test_unreadable_findings_are_low_named_and_riskless():
    sys.path.insert(0, str(REPO / "src"))
    from normalizer.agent_explode import explode_endpoint_findings
    from scoring import scoring_weights as W
    raw = {"token": "t", "timestamp": "2026-12-07T00:00:00Z", "findings": [
        {"type": "browser_unreadable", "browser": "safari"},
        {"type": "mcp_config_unreadable", "mcp_host": "codex", "config_basename": "c.toml"},
    ]}
    events = explode_endpoint_findings(raw, "acme", lambda e, r: None)
    assert [e["severity"] for e in events] == ["LOW", "LOW"]
    assert [e["process_name"] for e in events] == ["safari", "c.toml"]
    assert W.CATEGORY_MULTIPLIER["browser_unreadable"] == 0.0
    assert W.CATEGORY_MULTIPLIER["mcp_config_unreadable"] == 0.0
