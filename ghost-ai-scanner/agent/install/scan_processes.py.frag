# =============================================================
# FRAGMENT: scan_processes.py.frag
# VERSION: 1.1.0
# UPDATED: 2026-12-07
# OWNER: Giggso Inc (Ravi Venugopal)
# PURPOSE: Enumerate running AI-tool processes by executable name.
#          Filtered through AUTH_LIST. Returns finding dicts.
# AUDIT LOG:
#   v1.0.0  2026-04-25  Initial. Extracted from setup_agent.sh.template.
#   v1.1.0  2026-12-07  Detect coding agents (Claude Code, Codex, Windsurf,
#                       Aider, Gemini CLI, Amazon Q). Match the executable
#                       name only, not the whole command line, so arguments
#                       such as `git rebase --continue` or a path containing
#                       /.claude/ are not reported as running AI tools.
# =============================================================

_AI_PROCS_RE = re.compile(
    r"\b(n8n|ollama|lm[._-]studio|lmstudio|gpt4all|jan|cursor|copilot|"
    r"codeium|tabnine|msty|chatbox|typing-mind|flowise|langflow|"
    r"claude|codex|windsurf|aider|gemini-cli|amazon-q|q-developer)\b",
    re.IGNORECASE,
)


def _process_command_lines() -> list:
    """Executable names of running processes, OS-aware.

    Windows: tasklist image names. macOS/Linux: `ps -A -o comm=` (the program,
    not its arguments), reduced to the file name."""
    if OS_NAME == "windows":
        try:
            out = subprocess.check_output(
                ["tasklist", "/FO", "CSV", "/NH"],
                stderr=subprocess.DEVNULL, text=True, timeout=10,
            )
        except Exception:
            return []
        return [ln.split(",", 1)[0].strip('"') for ln in out.splitlines() if ln]
    try:
        out = subprocess.check_output(["ps", "-A", "-o", "comm="],
                                      stderr=subprocess.DEVNULL, text=True, timeout=10)
    except Exception:
        return []
    return [Path(ln.strip()).name for ln in out.splitlines() if ln.strip()]


def scan_processes() -> list:
    """OS-aware process enumeration → regex match against AI process names."""
    findings: list = []
    seen: set = set()
    for cmd_col in _process_command_lines():
        m = _AI_PROCS_RE.search(cmd_col)
        if not m:
            continue
        proc = m.group(0).lower()
        if proc not in seen and not _is_authorized(proc):
            findings.append({"type": "process", "name": proc})
            seen.add(proc)
    return findings
