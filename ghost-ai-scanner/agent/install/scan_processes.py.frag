# =============================================================
# FRAGMENT: scan_processes.py.frag
# VERSION: 1.2.0
# UPDATED: 2026-12-08
# OWNER: Giggso Inc (Ravi Venugopal)
# PURPOSE: Enumerate running AI-tool processes by executable name (and, for
#          interpreter hosts such as node/python, by script name).
#          Filtered through AUTH_LIST. Returns finding dicts.
# AUDIT LOG:
#   v1.0.0  2026-04-25  Initial. Extracted from setup_agent.sh.template.
#   v1.1.0  2026-12-07  Detect coding agents (Claude Code, Codex, Windsurf,
#                       Aider, Gemini CLI, Amazon Q). Match the executable
#                       name only, not the whole command line, so arguments
#                       such as `git rebase --continue` or a path containing
#                       /.claude/ are not reported as running AI tools.
#   v1.2.0  2026-12-08  Interpreter hosts (node, python, deno, bun, ...) also
#                       match their script or `-m` module name, so npm/pip
#                       installed tools (codex, n8n, langflow) are still seen.
#                       Real binary names `gemini` and `q` match exactly.
#                       `LM Studio` (with a space) matches. Windows: the same
#                       script-name match via the process command line.
# =============================================================

_AI_PROCS_RE = re.compile(
    r"\b(n8n|ollama|lm[ ._-]?studio|gpt4all|jan|cursor|copilot|"
    r"codeium|tabnine|msty|chatbox|typing-mind|flowise|langflow|"
    r"claude|codex|windsurf|aider|gemini-cli|amazon-q|q-developer)\b",
    re.IGNORECASE,
)
# Real binaries too short or generic to search for inside a longer name.
_AI_EXACT_NAMES = {"gemini", "q"}
# Entry-point names that say nothing about the tool: use the folder name instead.
_GENERIC_ENTRYPOINTS = {"cli", "index", "main", "bin", "cli.mjs"}
_INTERPRETER_RE =re.compile(r"^(node|nodejs|deno|bun|python[\d.]*|pythonw|ruby)$", re.IGNORECASE)


def _path_parts(p: str) -> list:
    """Split a POSIX or Windows path on either separator."""
    return [x for x in re.split(r"[\\/]", str(p).strip().strip('"')) if x]


def _exe_stem(name: str) -> str:
    """File name of a path without a launcher extension (.exe, .js, .py ...)."""
    leaf = (_path_parts(name) or [""])[-1]
    return re.sub(r"\.(exe|js|mjs|cjs|py|sh|cmd|bat)$", "", leaf, flags=re.IGNORECASE)


def _interpreter_target(args_line: str) -> str:
    """Script (or `-m` module) an interpreter process runs, else ''.

    `node /usr/lib/node_modules/.bin/codex --flag` -> `codex`;
    `python3 -m langflow run` -> `langflow`. Only the program name is read:
    no argument other than the script/module name is kept."""
    line = args_line.strip()
    if line.startswith('"') and '"' in line[1:]:   # Windows: "C:\Program Files\node.exe" ...
        end = line.index('"', 1)
        toks = [line[1:end]] + line[end + 1:].split()
    else:
        toks = line.split()
    if not toks or not _INTERPRETER_RE.match(_exe_stem(toks[0])):
        return ""
    rest = [t.strip('"') for t in toks[1:]]
    for i, tok in enumerate(rest):
        if tok == "-m" and i + 1 < len(rest):
            return rest[i + 1]
        if not tok.startswith("-"):
            stem = _exe_stem(tok)
            parts = _path_parts(tok)
            if stem in _GENERIC_ENTRYPOINTS and len(parts) > 1:   # .../claude-code/cli.js
                return parts[-2]
            return stem
    return ""


def _process_command_lines() -> list:
    """Names of running programs, OS-aware (never their arguments).

    Windows: tasklist image names plus, for node/python/deno/bun, the script
    name from the process command line. macOS/Linux: `ps -A -o comm=` reduced to
    the file name, plus the script name of interpreter-hosted processes from
    `ps -A -o args=`."""
    if OS_NAME == "windows":
        try:
            out = subprocess.check_output(
                ["tasklist", "/FO", "CSV", "/NH"],
                stderr=subprocess.DEVNULL, text=True, timeout=10,
            )
        except Exception:
            return []
        names = [ln.split(",", 1)[0].strip('"') for ln in out.splitlines() if ln]
        try:   # command lines of interpreter hosts, to see node/python hosted tools
            out = subprocess.check_output(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 "Get-CimInstance Win32_Process | Where-Object { $_.Name -match "
                 "'^(node|nodejs|python|pythonw|deno|bun)' } | ForEach-Object { $_.CommandLine }"],
                stderr=subprocess.DEVNULL, text=True, timeout=10)
            names += [t for t in (_interpreter_target(ln) for ln in out.splitlines()) if t]
        except Exception:
            pass
        return names
    names = []
    try:
        out = subprocess.check_output(["ps", "-A", "-o", "comm="],
                                      stderr=subprocess.DEVNULL, text=True, timeout=10)
        names = [Path(ln.strip()).name for ln in out.splitlines() if ln.strip()]
        out = subprocess.check_output(["ps", "-A", "-o", "args="],
                                      stderr=subprocess.DEVNULL, text=True, timeout=10)
        names += [t for t in (_interpreter_target(ln) for ln in out.splitlines()) if t]
    except Exception:
        pass
    return names


def _ai_proc_name(name: str) -> str:
    """Canonical AI-tool name for a program name, or '' when it is not one."""
    stem = _exe_stem(name)
    m = _AI_PROCS_RE.search(stem)
    if m:
        return m.group(0).lower()
    return stem.lower() if stem.lower() in _AI_EXACT_NAMES else ""


def scan_processes() -> list:
    """OS-aware process enumeration → match against AI tool program names."""
    findings: list = []
    seen: set = set()
    for name in _process_command_lines():
        proc = _ai_proc_name(name)
        if proc and proc not in seen and not _is_authorized(proc):
            findings.append({"type": "process", "name": proc})
            seen.add(proc)
    return findings
