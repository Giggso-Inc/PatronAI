# =============================================================
# FRAGMENT: scan_packages.py.frag
# VERSION: 1.1.0
# UPDATED: 2026-12-07
# OWNER: Giggso Inc (Ravi Venugopal)
# PURPOSE: Enumerate AI packages installed via pip / npm / brew.
#          Filtered through AUTH_LIST so per-user whitelisted
#          packages are suppressed. Returns finding dicts.
# AUDIT LOG:
#   v1.0.0  2026-04-25  Initial. Extracted from setup_agent.sh.template.
#   v1.1.0  2026-12-07  python -m pip, pipx, uv, column-aware winget,
#                       dpkg/snap/flatpak; npm scoped names kept.
# =============================================================

_AI_PKGS_RE = re.compile(
    r"\b(openai|anthropic|langchain|langgraph|llama[-_.]index|haystack|autogen|"
    r"crewai|pydantic[-_.]ai|smolagents|transformers|huggingface[-_.]hub|"
    r"diffusers|cohere|mistralai|together|groq|replicate|instructor|marvin|"
    r"dspy|outlines|aisuite|agno|phidata|n8n|@n8n|cursor|copilot|codeium|"
    r"tabnine|github-copilot|ollama|lm-studio|gpt4all|jan-app|flowise|"
    r"langflow|buildship|stack-ai)\b",
    re.IGNORECASE,
)


import sys as _pkg_sys


def _package_managers() -> list:
    """Return (manager_label, command) pairs for the current OS.

    v1.1.0: pip goes through the running interpreter (`python -m pip`), which
    works when no `pip`/`pip3` shim is on PATH; adds pipx and uv tools on all
    OS, and dpkg/snap/flatpak on Linux. winget is parsed by column (see
    _winget_names) so multi-word names are no longer cut to the first word."""
    common = [
        ("pip",  [_pkg_sys.executable, "-m", "pip", "list", "--format=freeze"]),
        ("npm",  ["npm", "list", "-g", "--depth=0"]),
        ("pipx", ["pipx", "list", "--short"]),
        ("uv",   ["uv", "tool", "list"]),
    ]
    if OS_NAME == "windows":
        return common + [
            ("choco",  ["choco", "list", "-lo"]),
            ("winget", ["winget", "list", "--accept-source-agreements"]),
        ]
    if OS_NAME == "darwin":
        return common + [("brew", ["brew", "list", "-1"])]
    return common + [
        ("brew",    ["brew", "list", "-1"]),
        ("dpkg",    ["dpkg-query", "-W", "-f=${Package}\n"]),
        ("snap",    ["snap", "list"]),
        ("flatpak", ["flatpak", "list", "--columns=application"]),
    ]


def _winget_names(out: str) -> list:
    """winget prints a fixed-width table; cut the Name column at the header's
    'Id' offset so 'GitHub Copilot' survives intact."""
    lines = out.splitlines()
    for i, line in enumerate(lines):
        if line.lstrip().startswith("Name") and " Id " in line:
            id_col = line.index(" Id ") + 1
            return [l[:id_col].strip() for l in lines[i + 2:] if l.strip()]
    return []


def _line_names(mgr: str, out: str) -> list:
    """Package names from one manager's listing."""
    if mgr == "winget":
        return _winget_names(out)
    names: list = []
    for line in out.splitlines():
        parts = line.split()
        if not parts:
            continue
        name = parts[-1] if mgr == "npm" else parts[0]
        name = name.strip(" ├─└│")
        if mgr == "pip":
            name = name.split("==", 1)[0]
        elif mgr == "npm" and "@" in name[1:]:
            name = name[: name.rindex("@")]      # "@scope/pkg@1.2.3" -> "@scope/pkg"
        names.append(name)
    return names


def scan_packages() -> list:
    """Run package-manager listings, regex match against AI package patterns."""
    findings: list = []
    seen: set = set()
    for mgr, cmd in _package_managers():
        try:
            out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, text=True,
                                          errors="replace", timeout=20)
        except Exception:
            continue
        for name in _line_names(mgr, out):
            if not name or not _AI_PKGS_RE.search(name) or _is_authorized(name):
                continue
            if (mgr, name.lower()) in seen:
                continue
            seen.add((mgr, name.lower()))
            findings.append({"type": "package", "manager": mgr, "name": name})
    return findings
