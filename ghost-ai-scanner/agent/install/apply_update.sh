#!/usr/bin/env bash
# PatronAI agent self-update - Mac/Linux. Signed releases only (auto-update Phase 7, Odoo task 20138).
#
# Runs hourly via cron/launchd (PatronAI-Update). Each run:
#   1. takes the update lock, reads this machine's device ID (product_update_core.py keeps it in ~/.patronai);
#   2. undoes a switch a crash or power cut left half done (the journal), then resends results the server
#      didn't take, then watches a release still in probation (24 hours: heartbeats and a scan, DEC-49);
#   3. asks this customer's PatronAI server GET <hub_base_url>/agent/update-check?api=1&... with the install
#      token in the X-PatronAI-Token header, given to curl on standard input: never in a URL or on a command
#      line, where `ps` and proxy logs would show it;
#   4. takes an offer only with its signed release.json: the signature by an installed key, this product, a
#      build above every one installed before, not blocked, at or above min_from, then the bundle's size and
#      SHA-256 (product_update_core.py check). It never falls back to an unsigned bundle;
#   5. switches only inside the update window (or past the deadline), with a backup and a journal first, each
#      file renamed into place, so this script, a heartbeat starting meanwhile or a crash sees either the old
#      file or the new one; then checks the new updater, heartbeat and scan, and puts the backup back if any
#      check fails (the release is then blocked on this machine);
#   6. reports switched, failed or rolled_back through the server, which relays it to the Raven Hub.
#
# THE BOOTSTRAP (auto-update Phase 8, raven-enterprise design.md slice 6). On a machine that came from today's updater,
# heartbeat.sh installed this updater and left bootstrap.json naming the pre-bootstrap copy (today's apply_update.sh
# and the scripts before the bootstrap). With no signed release in its state, this updater checks the installed files
# against the release the server passes on as `current` (adopt): if they match it keeps the release in probation as
# the bootstrap; if not, it puts the pre-bootstrap copy back and reports rolled_back bootstrap:selfcheck. A failed
# probation puts that copy back too (bootstrap:health:<signal>); a passed one deletes it. While the bootstrap is in
# probation no other release is taken. A fresh install with no copy is only checked, and a mismatch reported once.
#
# The bundle carries this script, patronai_update.py and the module too, so the updater updates itself.
# config.json, the *_url files, hub_base_url, authorized_domains, agent.log, the key file and the state files
# are never switched or rolled back. pending_update.json (written by heartbeat.sh for old updaters) is ignored.
# Logs carry no link and no token (AC-9).
AGENT_DIR="$HOME/.patronai"
CONFIG="$AGENT_DIR/config.json"
VERSION_FILE="$AGENT_DIR/agent_version.txt"
LOCK_FILE="$AGENT_DIR/update.lock"
LOG="$AGENT_DIR/agent.log"
STATE_DIR="$AGENT_DIR"
CORE="$AGENT_DIR/product_update_core.py"
HELPER="$AGENT_DIR/patronai_update.py"
PY="python3"
BACKUP_PREFIX="_backup_"
KEEP_BACKUPS=3
LOCK_STALE_S=7200
KEYS_NAME="agent-trusted-keys.json"   # merged, never switched: left out of adopt's comparison
HEARTBEAT_RETRIES=3
HEARTBEAT_RETRY_S="${PATRONAI_HEARTBEAT_RETRY_S:-60}"

[ -f "$CONFIG" ] || exit 0

_ts() { date -u +%Y-%m-%dT%H:%M:%SZ; }
_clean() { printf '%s' "$1" | tr -d '"\\' | tr -d '\000-\037' | cut -c1-160; }
# _log TYPE [KEY VALUE ...]: one JSON line in agent.log, as today's updater writes them.
_log() {
  local type="$1" extra=""
  shift
  while [ $# -ge 2 ]; do
    extra="$extra,\"$1\":\"$(_clean "$2")\""
    shift 2
  done
  echo "{\"ts\":\"$(_ts)\",\"type\":\"$type\"$extra}" >> "$LOG"
}

core() {     # $1 command, then its options; prints one JSON line
  local cmd="$1"
  shift
  "$PY" "$CORE" "$cmd" --state-dir "$STATE_DIR" --product patronai "$@" 2>/dev/null
}
helper() {   # prints one JSON line (get: one line per path)
  "$PY" "$HELPER" "$@" 2>/dev/null
}
# jfields JSON VAR PATH [VAR PATH ...]: each VAR gets the value at its dotted PATH ("" when there is none; true/false as 1/0)
jfields() {
  local _jf_json="$1" _jf_i=0 _jf_line
  local -a _jf_names=() _jf_paths=()
  shift
  while [ $# -ge 2 ]; do
    _jf_names+=("$1"); _jf_paths+=("$2"); printf -v "$1" '%s' ""
    shift 2
  done
  while IFS= read -r _jf_line; do
    [ $_jf_i -lt ${#_jf_names[@]} ] && printf -v "${_jf_names[$_jf_i]}" '%s' "$_jf_line"
    _jf_i=$((_jf_i + 1))
  done < <(printf '%s' "$_jf_json" | helper get ${_jf_paths[@]+"${_jf_paths[@]}"})
}
platform_name() {
  if [ "$(uname)" = "Darwin" ]; then echo "macos"; else echo "linux"; fi
}
installed_version() {
  [ -f "$VERSION_FILE" ] && tr -d '[:space:]' < "$VERSION_FILE"
}

# --- The lock: crash-safety, one run at a time. A lock older than 2 hours is from a run that died. -----------
acquire_lock() {
  local started
  if [ -f "$LOCK_FILE" ]; then
    started="$("$PY" -c "import json,sys; print(int(float(json.load(open(sys.argv[1])).get('started_at', 0))))" \
      "$LOCK_FILE" 2>/dev/null)"
    case "$started" in ''|*[!0-9]*) started=0 ;; esac
    [ $(( $(date +%s) - started )) -lt $LOCK_STALE_S ] && return 1
    rm -f "$LOCK_FILE"
  fi
  ( set -o noclobber; printf '{"pid": %s, "started_at": %s}\n' "$$" "$(date +%s)" > "$LOCK_FILE" ) 2>/dev/null
}

# --- The server. The token and the links go to curl on standard input (-K -), never on its command line. ------
load_server() {
  SERVER="$(tr -d '[:space:]' < "$AGENT_DIR/hub_base_url" 2>/dev/null)"
  SERVER="${SERVER%/}"
  case "$SERVER" in
    http://*|https://*) ;;
    *) SERVER="" ;;
  esac
  case "$SERVER" in *\"*|*\\*) SERVER="" ;; esac
  TOKEN=""
  jfields "$(cat "$CONFIG" 2>/dev/null)" TOKEN token
  # A UUID, so it can't break out of curl's config line.
  if [ ${#TOKEN} -ne 36 ]; then TOKEN=""; fi
  case "$TOKEN" in *[!0-9A-Fa-f-]*) TOKEN="" ;; esac
}
server_get() {    # $1 path and query; the answer on standard output
  printf 'url = "%s%s"\nheader = "X-PatronAI-Token: %s"\n' "$SERVER" "$1" "$TOKEN" \
    | curl -fsS --max-time 30 -K - 2>/dev/null
}
server_post() {   # $1 path, $2 file holding the JSON body
  printf 'url = "%s%s"\nheader = "X-PatronAI-Token: %s"\nheader = "Content-Type: application/json"\n' \
    "$SERVER" "$1" "$TOKEN" | curl -fsS --max-time 30 -X POST --data-binary "@$2" -K - 2>/dev/null
}
fetch() {         # $1 a 15-minute link, $2 where to save it; errors go nowhere (a link never reaches a log)
  printf 'url = "%s"\n' "$1" | curl -fsSL --max-time 120 -o "$2" -K - 2>/dev/null
}

# --- Results for the server ----------------------------------------------------------------------------------
# Kept in update-reports.json until the server says it passed them on (relayed: true), then sent again each run.
# report STATUS RELEASE FROM TO REASON [once]: `once` keeps a refused check from being reported again every hour.
report() {
  local made last="" once="${6:-}"
  made="$(core report --status "$1" --release "$2" --from "$3" --to "$4" --reason "$5")"
  jfields "$made" last last_update
  if [ -z "$last" ] || [ -z "${DEVICE_ID:-}" ]; then
    return 0
  fi
  if [ -n "$once" ]; then
    printf '%s' "$last" | helper queue-report --state-dir "$STATE_DIR" --device-id "$DEVICE_ID" --once >/dev/null
  else
    printf '%s' "$last" | helper queue-report --state-dir "$STATE_DIR" --device-id "$DEVICE_ID" >/dev/null
  fi
}
send_reports() {
  local next id="" body="" answer relayed="" n=0 body_file
  [ -n "${SERVER:-}" ] && [ -n "${TOKEN:-}" ] && [ -n "${TMP_DIR:-}" ] || return 0
  body_file="$TMP_DIR/report.json"
  while [ $n -lt 25 ]; do
    n=$((n + 1))
    next="$(helper next-report --state-dir "$STATE_DIR")"
    jfields "$next" id id body body
    [ -n "$id" ] && [ -n "$body" ] || return 0
    printf '%s' "$body" > "$body_file"
    answer="$(server_post "/agent/update-report" "$body_file")" || answer=""
    jfields "$answer" relayed relayed
    [ "$relayed" = "1" ] || return 0      # kept, and sent again next run
    helper drop-report --state-dir "$STATE_DIR" --id "$id" >/dev/null
  done
}

# --- Files ---------------------------------------------------------------------------------------------------
# install_file SRC DST: copy beside DST, then rename over it. A running bash keeps reading the file it opened,
# and anything starting now reads the whole old file or the whole new one.
install_file() {
  local tmp="$2.new.$$"
  [ -d "$2" ] && return 1     # mv would put the file inside the folder and say it worked
  cp "$1" "$tmp" 2>/dev/null || { rm -f "$tmp"; return 1; }
  case "$2" in *.sh) chmod 755 "$tmp" ;; *) chmod 644 "$tmp" ;; esac
  mv -f "$tmp" "$2" 2>/dev/null || { rm -f "$tmp"; return 1; }
}
write_version() {   # $1 version
  printf '%s\n' "$1" > "$VERSION_FILE.new.$$" && mv -f "$VERSION_FILE.new.$$" "$VERSION_FILE"
}
# put_back BACKUP: every file in a backup goes back into place. 0 when all of them did.
put_back() {
  local backup="$1" f failed=0
  if [ -z "$backup" ] || [ ! -d "$backup" ]; then
    _log update_restore_failed reason no_backup
    return 1
  fi
  for f in "$backup"/*; do
    [ -f "$f" ] || continue
    install_file "$f" "$AGENT_DIR/$(basename "$f")" || failed=1
  done
  [ "$failed" = "0" ] || _log update_restore_failed reason copy_failed
  return $failed
}

# --- Checks right after the switch ---------------------------------------------------------------------------
# heartbeat_ok: run the NEW heartbeat once; the line it appends must say 2xx.
heartbeat_ok() {
  local before line
  before="$(wc -c < "$LOG" 2>/dev/null | tr -d ' ')"
  case "$before" in ''|*[!0-9]*) before=0 ;; esac
  bash "$AGENT_DIR/heartbeat.sh" </dev/null >/dev/null 2>&1 || true
  line="$(tail -c +"$((before + 1))" "$LOG" 2>/dev/null | grep '"type":"heartbeat"' | tail -n 1)"
  printf '%s' "$line" | grep -qE '"http_status":2[0-9][0-9]'
}
# The NEW scan.sh must still carry its Python, with no render placeholder left, and the Python must compile: a full scan
# takes minutes and uploads, so it isn't run. SCAN_FAIL names the probe that failed.
scan_ok() {
  local result="" ok=""
  SCAN_OK=0
  SCAN_FAIL=""
  if ! command -v python3 >/dev/null 2>&1; then
    SCAN_FAIL="python3_not_on_path"      # the scan itself needs python3 too
  else
    result="$(helper smoke-scan --script "$AGENT_DIR/scan.sh")"
    jfields "$result" ok ok SCAN_FAIL reason
    [ "$ok" = "1" ] && SCAN_OK=1
    [ -n "$SCAN_FAIL" ] || SCAN_FAIL="scan_script_missing"
  fi
  if [ "$SCAN_OK" = "1" ]; then
    return 0
  fi
  _log scan_smoke_failed to "$TARGET_VERSION" reason "$SCAN_FAIL"
  return 1
}
# The new module and helper must answer from ~/.patronai: without them no later run could roll anything back.
updater_ok() {
  local ok="" got=""
  jfields "$(core state)" ok ok
  got="$(printf '{"a":1}' | helper get a)"
  [ "$ok" = "1" ] && [ "$got" = "1" ]
}

# --- Step 1: a switch that never finished is undone. Returns 1 when there was none. ---------------------------
finish_interrupted_switch() {
  local pending="" journal="" release="" from="" to="" backup=""
  jfields "$(core journal-pending)" pending pending journal journal
  [ "$pending" = "1" ] || return 1
  if [ -z "$journal" ]; then
    _log update_failed reason switch_interrupted:journal_unreadable
    report failed "" "" "" "switch_interrupted:journal_unreadable"
    core journal-end >/dev/null
    return 0
  fi
  jfields "$journal" release release from from to to backup backup
  if put_back "$backup"; then
    _log update_rolled_back from "$to" to "$from" reason switch_interrupted
    report rolled_back "$release" "$to" "$from" "switch_interrupted"
  else
    report failed "$release" "$to" "$from" "switch_interrupted"
  fi
  core journal-end >/dev/null
  return 0
}

# --- Step 3: probation. Returns 0 when it rolled a release back (the run then stops). -------------------------
watch_probation() {
  local state since="" result healthy="" signal="" counts heartbeats="" scans="" verdict="" release="" version=""
  local restore="" reason="" back="" spare="" was_bootstrap=""
  state="$(core state)"
  jfields "$state" since state.probation.since
  [ -n "$since" ] || return 1
  result="$(helper health --log "$LOG" --since "$since")"
  jfields "$result" healthy healthy signal signal
  if [ "$healthy" = "0" ]; then healthy=0; else healthy=1; signal=""; fi
  counts="$(core count-log --log "$LOG" --since "$since")"
  jfields "$counts" heartbeats heartbeats_ok scans scans
  case "$heartbeats" in ''|*[!0-9]*) heartbeats=0 ;; esac
  case "$scans" in ''|*[!0-9]*) scans=0 ;; esac
  jfields "$(core probation --healthy "$healthy" --signal "$signal" --heartbeats-ok "$heartbeats" --scans "$scans")" \
    verdict verdict release release version version restore restore reason reason spare spare was_bootstrap bootstrap
  if [ "$verdict" = "pass" ] && [ "$was_bootstrap" = "1" ]; then
    # Known-good: the pre-bootstrap copy goes. Below the bootstrap is a reinstall (E6).
    helper drop-copy --state-dir "$STATE_DIR" --path "$spare" >/dev/null
    _log bootstrap_known_good release "$release"
  fi
  [ "$verdict" = "fail" ] || return 1
  back="$(tr -d '[:space:]' < "$restore/agent_version.txt" 2>/dev/null)"
  if put_back "$restore"; then
    _log update_rolled_back from "$version" to "$back" reason "$reason"
    report rolled_back "$release" "$version" "$back" "$reason"
    # A failed bootstrap: today's updater and scripts are back, so its copy has done its job.
    case "$reason" in bootstrap:*) helper drop-copy --state-dir "$STATE_DIR" --path "$restore" >/dev/null ;; esac
  else
    report failed "$release" "$version" "$back" "$reason"
  fi
  return 0
}

# --- Step 4a: the self-check of an install with no signed release yet (Phase 8 D6, D7). -------------------------
# $1 is the plan. Sets UNDONE when it put the pre-bootstrap copy back (today's updater is then installed again).
adopt_current() {
  local cur_release="" cur_version="" cur_json="" cur_sig="" cur_zip="" marker="" backup="" since="" from="" skip=""
  local stale="" verdict="" reason="" in_prob="" dir zip_name="bundle-unix.zip" back=""
  local -a args=()
  UNDONE=""
  jfields "$1" cur_release current.release cur_version current.version cur_json current.release_json_url \
    cur_sig current.release_json_sig_url cur_zip current.download_url
  [ -n "$cur_release" ] && [ "$cur_version" = "$LOCAL_VERSION" ] || return 0
  jfields "$(helper bootstrap-state --state-dir "$STATE_DIR" --version "$LOCAL_VERSION")" \
    marker marker backup backup since since from from skip skip stale stale
  if [ "$stale" = "1" ]; then      # the install that marker named didn't stay
    helper bootstrap-end --state-dir "$STATE_DIR" --drop-copy >/dev/null
    backup=""; since=""; from=""
  fi
  [ "$skip" = "$cur_release" ] && return 0
  dir="$TMP_DIR/adopt"
  mkdir -p "$dir" || return 0
  if ! fetch "$cur_json" "$dir/release.json" || ! fetch "$cur_sig" "$dir/release.json.sig" \
      || ! fetch "$cur_zip" "$dir/$zip_name"; then
    _log update_failed reason download_failed target "$LOCAL_VERSION"
    report failed "$cur_release" "$LOCAL_VERSION" "$LOCAL_VERSION" "download_failed" once
    return 0
  fi
  args=(--release-json "$dir/release.json" --sig "$dir/release.json.sig" --version "$LOCAL_VERSION"
        --file "$zip_name=$dir/$zip_name" --root "$AGENT_DIR" --skip "$KEYS_NAME")
  if [ -n "$backup" ] && [ -n "$since" ]; then
    args+=(--backup "$backup" --since "$since")
  fi
  jfields "$(core adopt ${args[@]+"${args[@]}"})" verdict verdict reason reason in_prob in_probation
  rm -rf "$dir"
  case "$verdict" in
    adopted)
      helper bootstrap-end --state-dir "$STATE_DIR" >/dev/null      # the copy stays: probation's way back
      _log update_adopted release "$cur_release" version "$LOCAL_VERSION" probation "$in_prob"
      report switched "$cur_release" "${from:-$LOCAL_VERSION}" "$LOCAL_VERSION" "" ;;
    already)
      helper bootstrap-end --state-dir "$STATE_DIR" >/dev/null ;;
    unverified|refused)
      [ -n "$reason" ] || reason="check_failed"
      if [ -n "$backup" ]; then
        # D7: what failed includes this updater, so the files from before the bootstrap go back.
        back="$(tr -d '[:space:]' < "$backup/agent_version.txt" 2>/dev/null)"
        [ -n "$back" ] || back="$from"
        core block --release "$cur_release" >/dev/null
        if put_back "$backup"; then
          _log update_rolled_back from "$LOCAL_VERSION" to "$back" reason "bootstrap:selfcheck" detail "$reason"
          report rolled_back "$cur_release" "$LOCAL_VERSION" "$back" "bootstrap:selfcheck"
          helper bootstrap-end --state-dir "$STATE_DIR" --drop-copy >/dev/null
        else
          report failed "$cur_release" "$LOCAL_VERSION" "$back" "bootstrap:selfcheck"
        fi
        UNDONE=1
      else
        _log update_failed reason "$reason" target "$LOCAL_VERSION"
        helper bootstrap-end --state-dir "$STATE_DIR" --skip "$cur_release" >/dev/null
        report failed "$cur_release" "$LOCAL_VERSION" "$LOCAL_VERSION" "$reason" once
      fi ;;
  esac
  return 0
}

# --- Step 6: the switch. Sets REASON and CUTOVER_STARTED; 0 when the new release is healthy. ------------------
do_switch() {
  local f begun="" tries
  BACKUP_DIR="$AGENT_DIR/${BACKUP_PREFIX}${LOCAL_VERSION:-unknown}_$(date +%s)"
  if ! mkdir "$BACKUP_DIR" 2>/dev/null; then
    REASON="backup_failed"; BACKUP_DIR=""
    return 1
  fi
  for f in $FILES agent_version.txt; do
    if [ -f "$AGENT_DIR/$f" ] && ! cp -p "$AGENT_DIR/$f" "$BACKUP_DIR/$f" 2>/dev/null; then
      REASON="backup_failed"
      rm -rf "$BACKUP_DIR"; BACKUP_DIR=""
      return 1
    fi
  done
  jfields "$(core journal-begin --release "$RELEASE" --from "$LOCAL_VERSION" --to "$TARGET_VERSION" \
    --backup "$BACKUP_DIR")" begun ok
  if [ "$begun" != "1" ]; then
    REASON="backup_failed"
    rm -rf "$BACKUP_DIR"; BACKUP_DIR=""
    return 1
  fi
  CUTOVER_STARTED=1
  SWITCHED_AT="$(_ts)"   # probation counts from here, before the new heartbeat's first line
  for f in $FILES; do
    if ! install_file "$EXTRACT_DIR/$f" "$AGENT_DIR/$f"; then
      REASON="install_failed"
      return 1
    fi
  done
  if ! write_version "$TARGET_VERSION"; then
    REASON="install_failed"
    return 1
  fi
  if ! updater_ok; then
    REASON="verify:updater"
    return 1
  fi
  # A rollback blocks this release on this machine, so a few minutes without a network, as on a laptop that just
  # woke up, shouldn't cost it (S5-4).
  tries=0
  until heartbeat_ok; do
    if [ $tries -ge $HEARTBEAT_RETRIES ]; then
      REASON="health:heartbeat"
      return 1
    fi
    tries=$((tries + 1))
    sleep "$HEARTBEAT_RETRY_S"
  done
  if ! scan_ok; then
    REASON="health:scan"
    return 1
  fi
  return 0
}

# The release that was just switched to is rolled back and never taken again on this machine.
undo_switch() {
  if put_back "$BACKUP_DIR"; then
    STATUS="rolled_back"
  else
    STATUS="failed"
  fi
  core block --release "$RELEASE" >/dev/null
  core journal-end >/dev/null
}

TMP_DIR=""
cleanup() {
  [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ] && rm -rf "$TMP_DIR"
  rm -f "$LOCK_FILE"
}

main() {
  command -v "$PY" >/dev/null 2>&1 || exit 0
  if [ ! -f "$CORE" ] || [ ! -f "$HELPER" ]; then
    _log update_failed reason updater_files_missing
    exit 0
  fi
  acquire_lock || exit 0
  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/patronai-update.XXXXXX")" || { rm -f "$LOCK_FILE"; exit 0; }
  trap cleanup EXIT

  DEVICE_ID=""
  jfields "$(core device-id)" DEVICE_ID device_id
  [ -n "$DEVICE_ID" ] || exit 0
  load_server

  # 1. A switch that never finished. 2. Results the server didn't take. 3. Probation.
  if finish_interrupted_switch; then send_reports; exit 0; fi
  send_reports
  if watch_probation; then send_reports; exit 0; fi

  LOCAL_VERSION="$(installed_version)"
  case "$LOCAL_VERSION" in *[!0-9.]*) LOCAL_VERSION="" ;; esac   # it goes into a query and curl's config line
  [ -n "$SERVER" ] && [ -n "$TOKEN" ] || exit 0

  # 4. The check, relayed to the Hub by the server.
  local installed_release="" query answer plan act="" window="" deadline="" past="" json_url="" sig_url="" zip_url=""
  local bootstrap_in_probation=""
  local offered_release="" offered_version="" verdict ok="" why_not="" switch_now=""
  jfields "$(core state)" installed_release state.release
  query="api=1&device_id=$DEVICE_ID&current_version=$LOCAL_VERSION&os=$(platform_name)"
  case "$installed_release" in patronai-*) query="$query&release=$installed_release" ;; esac
  answer="$(server_get "/agent/update-check?$query")" || exit 0      # an old server answers 404
  plan="$(printf '%s' "$answer" | helper offer)"
  # 4a. No signed release yet: check this install against the server's `current`, offer or not.
  if [ -z "$installed_release" ]; then
    adopt_current "$plan"
    send_reports
    [ -n "$UNDONE" ] && exit 0
  fi
  # While the bootstrap is in probation no other release is taken: one failing later would restore the bootstrap,
  # not today's updater, and the Hub would not see the bootstrap undone (D-790).
  jfields "$(core state)" bootstrap_in_probation state.probation.bootstrap
  [ "$bootstrap_in_probation" = "1" ] && exit 0
  jfields "$plan" act act window window deadline deadline past past_deadline json_url release_json_url \
    sig_url release_json_sig_url zip_url download_url offered_release release offered_version version
  [ "$act" = "1" ] || exit 0

  if ! fetch "$json_url" "$TMP_DIR/release.json" || ! fetch "$sig_url" "$TMP_DIR/release.json.sig"; then
    _log update_failed reason download_failed target "$offered_version"
    report failed "$offered_release" "$LOCAL_VERSION" "$offered_version" "download_failed" once
    send_reports; exit 0
  fi
  verdict="$(core check --release-json "$TMP_DIR/release.json" --sig "$TMP_DIR/release.json.sig" \
    --version "$LOCAL_VERSION")"
  jfields "$verdict" ok ok why_not report_reason RELEASE release TARGET_VERSION version BUILD build
  if [ "$ok" != "1" ]; then
    case "$why_not" in
      release_blocked|build_not_newer) ;;      # settled already: not reported again
      *)
        _log update_failed reason "${why_not:-check_failed}" target "$offered_version"
        report failed "$offered_release" "$LOCAL_VERSION" "$offered_version" "${why_not:-check_failed}" once
        send_reports ;;
    esac
    exit 0
  fi

  # 5. The window, after the signature (a bad release is reported at once) and before the bundle (D6).
  if [ "$past" = "1" ]; then
    jfields "$(core window --window "$window" --deadline "$deadline" --past-deadline)" switch_now switch
  else
    jfields "$(core window --window "$window" --deadline "$deadline")" switch_now switch
  fi
  [ "$switch_now" = "1" ] || exit 0

  ZIP_NAME="bundle-unix.zip"
  ZIP_PATH="$TMP_DIR/$ZIP_NAME"
  if ! fetch "$zip_url" "$ZIP_PATH"; then
    _log update_failed reason download_failed target "$TARGET_VERSION"
    report failed "$RELEASE" "$LOCAL_VERSION" "$TARGET_VERSION" "download_failed" once
    send_reports; exit 0
  fi
  jfields "$(core check --release-json "$TMP_DIR/release.json" --sig "$TMP_DIR/release.json.sig" \
    --version "$LOCAL_VERSION" --file "$ZIP_NAME=$ZIP_PATH")" ok ok why_not report_reason
  if [ "$ok" != "1" ]; then
    _log update_failed reason "${why_not:-check_failed}" target "$TARGET_VERSION"
    report failed "$RELEASE" "$LOCAL_VERSION" "$TARGET_VERSION" "${why_not:-check_failed}" once
    send_reports; exit 0
  fi

  # Before the cutover: the zip opens, the bundle is complete, and every file passes its syntax check.
  EXTRACT_DIR="$TMP_DIR/bundle"
  REASON=""
  FILES=""
  if ! unzip -tq "$ZIP_PATH" >/dev/null 2>&1 || ! unzip -q "$ZIP_PATH" -d "$EXTRACT_DIR" >/dev/null 2>&1; then
    REASON="zip_invalid"
  else
    local bundle ready="" f
    bundle="$(helper check-bundle --dir "$EXTRACT_DIR" --os unix)"
    jfields "$bundle" ready ok REASON reason FILES files
    if [ "$ready" = "1" ]; then
      REASON=""
      for f in $FILES; do
        case "$f" in *.sh) bash -n "$EXTRACT_DIR/$f" 2>/dev/null || REASON="syntax_check_failed" ;; esac
      done
    else
      [ -n "$REASON" ] || REASON="bundle_incomplete"
    fi
  fi
  if [ -n "$REASON" ]; then
    _log update_failed reason "$REASON" target "$TARGET_VERSION"
    report failed "$RELEASE" "$LOCAL_VERSION" "$TARGET_VERSION" "$REASON" once
    send_reports; exit 0
  fi

  # 6. The switch. A release still in probation keeps its own backup as the one to go back to: that backup holds
  # the last release known to work.
  local keep_copy=""
  CUTOVER_STARTED=""
  STATUS="failed"
  jfields "$(core state)" keep_copy state.probation.restore
  if do_switch; then
    [ -n "$keep_copy" ] && [ -d "$keep_copy" ] || keep_copy="$BACKUP_DIR"
    core journal-end >/dev/null
    core switched --release "$RELEASE" --build "$BUILD" --version "$TARGET_VERSION" --backup "$keep_copy" \
      --now "$SWITCHED_AT" >/dev/null
    core merge-keys --incoming "$EXTRACT_DIR/agent-trusted-keys.json" >/dev/null     # never removes a key (V6)
    _log update_success from "$LOCAL_VERSION" to "$TARGET_VERSION" release "$RELEASE"
    report switched "$RELEASE" "$LOCAL_VERSION" "$TARGET_VERSION" ""
    helper prune --parent "$AGENT_DIR" --prefix "$BACKUP_PREFIX" --keep "$KEEP_BACKUPS" --protect "$keep_copy" \
      >/dev/null
  elif [ -n "$CUTOVER_STARTED" ]; then
    undo_switch
    _log update_rolled_back from "$TARGET_VERSION" to "$LOCAL_VERSION" reason "$REASON"
    report "$STATUS" "$RELEASE" "$TARGET_VERSION" "$LOCAL_VERSION" "$REASON"
  else
    _log update_failed reason "$REASON" target "$TARGET_VERSION"
    report failed "$RELEASE" "$LOCAL_VERSION" "$TARGET_VERSION" "$REASON" once      # nothing was changed
  fi
  send_reports
  exit 0
}

main "$@"; exit $?
