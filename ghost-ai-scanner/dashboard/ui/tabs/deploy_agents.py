# =============================================================
# FILE: dashboard/ui/tabs/deploy_agents.py
# VERSION: 1.5.0
# UPDATED: 2026-12-29
# OWNER: Giggso Inc
# PURPOSE: Streamlit admin tab for generating OTP-locked agent
#          installer packages. Shows live status table from S3.
#          Admin-only. Each submit generates one package + sends email.
#          All S3 paths delegate to AgentStore (config/HOOK_AGENTS/ prefix).
# DEPENDS: streamlit, agent_store, agent_renderer, render_agent_package
# AUDIT LOG:
#   v1.0.0  2026-04-19  Initial — agent delivery system
#   v1.1.0  2026-04-19  S3 prefix update — paths now via AgentStore constant
#   v1.3.0  2026-04-20  authorized_domains field in generate form (per-user whitelist)
#   v1.4.0  2026-12-28  Publish button disabled in signed mode (PATRONAI_SIGNED_MODE).
#   v1.5.0  2026-12-29  With Raven Hub settings the Hub's update settings show read-only
#                       and the org toggle is off-limits (auto-update Phase 8, D10).
# =============================================================

import os
import sys
import streamlit as st

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "src"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "..", "scripts"))


def render(email: str) -> None:
    """Deploy Agents tab — generate packages and view install status."""
    st.subheader("Deploy Agents")
    st.caption(
        "Generate a personalised, OTP-locked installer for each employee. "
        "The installer sets up the PatronAI git hook agent on their device."
    )
    st.markdown("<hr>", unsafe_allow_html=True)

    _render_generate_form(email)
    st.markdown("<hr>", unsafe_allow_html=True)
    from ui.tabs.deploy_agents_table import render_status_table
    render_status_table()
    st.markdown("<hr>", unsafe_allow_html=True)
    _render_auto_update_section()


def _render_generate_form(admin_email: str) -> None:
    """Form to generate a new agent package."""
    st.markdown("**Generate Installation Package**")

    with st.form("deploy_agent_form", clear_on_submit=True):
        c1, c2 = st.columns(2)
        with c1:
            name = st.text_input("Recipient name", placeholder="Jane Smith")
        with c2:
            recipient_email = st.text_input(
                "Recipient email", placeholder="jane@company.com"
            )
        os_type = st.selectbox(
            "Target platform",
            options=["mac", "linux", "windows"],
            format_func=lambda x: {"mac": "Mac (bash)", "linux": "Linux (bash)",
                                    "windows": "Windows (PowerShell)"}[x],
        )
        auth_raw = st.text_area(
            "Authorised tools for this user (one domain per line)",
            placeholder="canva.com\nfigma.com\nnotion.so",
            height=90,
            help=(
                "Scan findings matching these domains or package names are suppressed. "
                "Leave empty to apply no exceptions. Editable later without reinstalling."
            ),
        )
        send_email = st.toggle("Send OTP via email", value=True,
                               help="Uses SES. Disable to copy OTP from the result below.")
        submitted = st.form_submit_button("Generate Package", type="primary")

    if submitted:
        if not name.strip() or not recipient_email.strip():
            st.warning("Recipient name and email are required.")
            return
        auth_domains = [d.strip() for d in auth_raw.splitlines() if d.strip()]
        _generate(name.strip(), recipient_email.strip(), os_type,
                  send_email, admin_email, auth_domains)


def _generate(name: str, email: str, os_type: str,
              send_email: bool, admin_email: str,
              authorized_domains: list | None = None) -> None:
    """Run package generation and display the result."""
    from store.agent_store import AgentStore
    from store import agent_renderer
    from render_agent_package import render_agent_package

    bucket = os.environ.get("MARAUDER_SCAN_BUCKET", "")
    region = os.environ.get("AWS_REGION", "us-east-1")

    if not bucket:
        st.error("Tenant storage not configured.")
        return

    try:
        store    = AgentStore(bucket, region)
        renderer = agent_renderer
    except Exception as e:
        st.error(f"Cannot initialise agent store: {e}")
        return

    with st.spinner(f"Generating package for {name}…"):
        try:
            result = render_agent_package(
                recipient_name     = name,
                recipient_email    = email,
                os_type            = os_type,
                store              = store,
                renderer           = renderer,
                send_email         = send_email,
                authorized_domains = authorized_domains or [],
            )
        except Exception as e:
            st.error(f"Generation failed: {e}")
            return

    if not result.get("success"):
        st.error(f"Failed: {result.get('error', 'unknown error')}")
        return

    otp     = result["otp"]
    token   = result["token"]
    dl_url  = result["installer_url"]
    emailed = result.get("email_sent", False)

    st.success(f"Package generated for **{name}** (`{email}`)")

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("**One-Time Password (OTP)**")
        st.text_input("OTP", value=otp, key="otp_out", label_visibility="collapsed")
        if send_email and emailed:
            st.caption("OTP sent via email.")
        elif send_email and not emailed:
            st.warning("Email failed — share OTP manually.")
    with c2:
        st.markdown("**Download Link** (48 hours)")
        st.text_input("URL", value=dl_url, key="url_out", label_visibility="collapsed")
        curl_cmd = (
            f'curl -fsSL "{dl_url}" -o setup_agent.sh '
            f'&& echo "Downloaded: $(pwd)/setup_agent.sh"'
        )
        st.code(curl_cmd, language="bash")
        st.caption("Run in Terminal — saves to your current directory and prints the path.")

    # One-click artifact link — only show the one matching the chosen
    # target platform. Both DMG and EXE are still BUILT (negligible cost,
    # ~10s) so the cross-platform link can be surfaced on demand below.
    show_dmg = os_type in ("mac", "linux") and result.get("dmg_url")
    show_exe = os_type == "windows" and result.get("exe_url")

    if show_dmg:
        st.markdown("**macOS one-click installer (DMG)** (auto-built on EC2)")
        st.markdown(f"[Download DMG]({result['dmg_url']})")
    elif show_exe:
        st.markdown("**Windows one-click installer (EXE)** (auto-built on EC2)")
        st.markdown(f"[Download EXE]({result['exe_url']})")

    # Cross-platform fallback — collapsed by default so the primary
    # surface stays clean. Still useful when a recipient asks for the
    # other format after the package is generated.
    other_dmg = os_type == "windows" and result.get("dmg_url")
    other_exe = os_type in ("mac", "linux") and result.get("exe_url")
    if other_dmg or other_exe:
        with st.expander("Need the other platform?", expanded=False):
            if other_dmg:
                st.markdown(f"[Download DMG (Mac)]({result['dmg_url']})")
            if other_exe:
                st.markdown(f"[Download EXE (Windows)]({result['exe_url']})")


def _get_store():
    """Same AgentStore construction as _generate() above - shared here so
    the auto-update section doesn't need its own bucket/region resolution."""
    from store.agent_store import AgentStore
    bucket = os.environ.get("MARAUDER_SCAN_BUCKET", "")
    region = os.environ.get("AWS_REGION", "us-east-1")
    if not bucket:
        return None
    try:
        return AgentStore(bucket, region)
    except Exception:
        return None


def _render_auto_update_section() -> None:
    """Agent Auto-Update — org-wide toggle + "publish current build" action.

    Reads/writes AgentStore.get_update_settings()/set_update_settings()
    (config/HOOK_AGENTS/_updates/settings.json). Publishing never flips
    auto_update_enabled itself - an admin explicitly opts in with the
    toggle below, matching Raven's own default-off auto_update_agents.
    """
    st.markdown("**Agent Auto-Update**")
    st.caption(
        "Devices already have apply_update.ps1/.sh installed (hourly check). "
        "Enable below to let them actually download and apply a published "
        "build; leave off to only let admins see what's available."
    )

    store = _get_store()
    if store is None:
        st.info("Tenant storage not configured.")
        return

    settings = store.get_update_settings()
    current_version = settings.get("latest_agent_version") or "(none published yet)"
    # Auto-update Phase 8 (D10): with Raven Hub settings the Hub decides for every agent, so its
    # settings show read-only here and this org's own toggle no longer drives anything.
    import agent_update_relay
    hub_managed = agent_update_relay.hub_configured()

    c1, c2 = st.columns([2, 1])
    with c1:
        st.markdown(f"Latest published version: **{current_version}**")
        if hub_managed:
            from ui.tabs.hub_update_settings import render as render_hub_settings
            render_hub_settings(agent_update_relay.hub_settings())
        enabled = st.toggle(
            "Auto-update enabled for this org",
            value=bool(settings.get("auto_update_enabled")),
            key="auto_update_enabled_toggle",
            disabled=hub_managed,
            help=("Managed in the Raven Hub: this switch no longer changes anything." if hub_managed
                  else "Off = visibility only (devices log 'update available' but never apply it)."),
        )
        if not hub_managed and enabled != bool(settings.get("auto_update_enabled")):
            settings["auto_update_enabled"] = enabled
            if store.set_update_settings(settings):
                st.success("Updated.")
                st.rerun()
            else:
                st.error("Failed to save auto-update setting.")

    with c2:
        # Signed mode (auto-update Phase 7): releases come only from the Raven Hub, so publishing
        # here is refused; build_and_publish() refuses too, for the CLI and any other caller.
        from build_agent_update_bundle import signed_mode
        signed = signed_mode()
        if st.button("Publish current agent scripts as latest version", disabled=signed):
            from build_agent_update_bundle import build_and_publish
            with st.spinner("Building and publishing update bundle..."):
                result = build_and_publish(store)
            if result["success"]:
                st.success(f"Published version {result['version']}.")
                st.rerun()
            else:
                st.error(f"Publish failed: {result['error']}")
        if signed:
            st.caption("Signed mode is on: agent releases come from the Raven Hub, signed by CI, and "
                       "can't be published from here.")

        if st.button("Publish common installer bundle (catalog)"):
            from build_agent_installer_bundle import build_and_publish as build_installer_bundle
            with st.spinner("Building and registering the common installer bundle..."):
                result = build_installer_bundle(store)
            if result["success"]:
                st.success(f"Installer bundle v{result['version']} published -> {result['key']}")
            else:
                st.error(f"Publish failed: {result['error']}")
    st.caption(
        "The installer bundle is a single, versioned, checksum-tracked zip of "
        "everything under agent/install/ - Patron's counterpart to Cowork's "
        "coworkdlp_v<version>.zip - registered with the super-admin catalog when "
        "SUPERADMIN_URL/SUPERADMIN_JWT are set. It does not change how recipients "
        "receive their personalized OTP-based installer; it gives that payload a "
        "tracked, common artifact the way Cowork and Raven already have."
    )


