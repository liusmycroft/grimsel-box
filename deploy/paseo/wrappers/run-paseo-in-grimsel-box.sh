#!/usr/bin/env bash
# Launch Wrap adapter for running Paseo agents, terminals, and commands inside Grimsel Box.
#
# CLI Contract:
#   run-paseo-in-grimsel-box.sh \
#     --provider <provider-id> \
#     --cwd <request.cwd> \
#     --agent-id <request.agentId> \
#     [--workspace-id <workspaceId>] \
#     [--kind <agent|terminal|command>] \
#     -- <original-command> [original-args...]
#
# Invariants:
#   - NEVER write any non-business output to stdout (pure ACP JSON-RPC / PTY passthrough).
#   - Fail closed on invalid arguments, missing binary/template, or boundary overlaps.
#   - Keep runtime config dir, agent HOME, and agent TMPDIR strictly outside GRIMSEL_BOX_DIR.
#   - Never grant raw workspace direct read/write or wholesale /usr/share or whole /tmp.
#   - Replace this shell process via `exec strands-box run ...`.

set -euo pipefail

die() {
  local code="$1"
  shift
  printf 'run-paseo-in-grimsel-box: error: %s\n' "$*" >&2
  exit "${code}"
}

usage() {
  printf 'usage: %s --provider <provider-id> --cwd <abs-dir> --agent-id <id> [--workspace-id <id>] [--kind <agent|terminal|command>] -- <command> [args...]\n' "$0" >&2
}

has_non_empty_value() {
  local val="${1-}"
  val="${val//[[:space:]]/}"
  [[ -n "${val}" ]]
}

# Portable canonical path resolution for existing paths (Linux + macOS).
canon_path() {
  local target="$1"
  if command -v readlink >/dev/null 2>&1; then
    local out=""
    if out="$(readlink -f "${target}" 2>/dev/null)" && [[ -n "${out}" ]]; then
      printf '%s\n' "${out}"
      return 0
    fi
  fi
  if [[ -d "${target}" ]]; then
    (cd -P "${target}" 2>/dev/null && pwd -P) && return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "${target}" && return 0
  fi
  return 1
}

sanitize_component() {
  local raw="$1"
  local max_len="${2:-128}"
  local safe
  safe="$(LC_ALL=C printf '%s' "${raw}" | LC_ALL=C tr -c 'A-Za-z0-9._-' '_')"
  while [[ "${safe}" == *".."* ]]; do
    safe="${safe//../_}"
  done
  while [[ "${safe}" == .* ]]; do
    safe="${safe#.}"
  done
  safe="${safe:0:${max_len}}"
  if [[ ! "${safe}" =~ [A-Za-z0-9] ]]; then
    safe=""
  fi
  printf '%s' "${safe}"
}

to_lower_ascii() {
  LC_ALL=C printf '%s' "$1" | LC_ALL=C tr '[:upper:]' '[:lower:]'
}

has_parent_traversal() {
  local p="$1"
  case "/${p}/" in
    *"/../"*) return 0 ;;
    *) return 1 ;;
  esac
}

paths_overlap() {
  local a="${1%/}"
  local b="${2%/}"
  [[ -z "${a}" ]] && a="/"
  [[ -z "${b}" ]] && b="/"
  if [[ "${a}" == "/" || "${b}" == "/" ]]; then
    return 0
  fi
  if [[ "${a}" == "${b}" || "${a}" == "${b}/"* || "${b}" == "${a}/"* ]]; then
    return 0
  fi
  return 1
}

# Encode a string as a TOML basic string ("..."), escaping backslashes, quotes, and controls.
toml_quote() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\b'/\\b}"
  s="${s//$'\f'/\\f}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  if [[ "${s}" == *[[:cntrl:]]* ]]; then
    local out="" i ch ord
    local len="${#s}"
    for ((i = 0; i < len; i++)); do
      ch="${s:i:1}"
      LC_ALL=C printf -v ord '%d' "'${ch}"
      if (( ord < 32 || ord == 127 )); then
        local hex
        printf -v hex '\\u%04x' "${ord}"
        out+="${hex}"
      else
        out+="${ch}"
      fi
    done
    s="${out}"
  fi
  printf '"%s"' "${s}"
}

# Unquote a simple TOML basic ("...") or literal ('...') string used in base templates.
toml_unquote_simple() {
  local raw="$1"
  # Strip leading/trailing whitespace.
  raw="${raw#"${raw%%[![:space:]]*}"}"
  raw="${raw%"${raw##*[![:space:]]}"}"
  if [[ "${raw}" == \'*\' && "${#raw}" -ge 2 ]]; then
    raw="${raw:1:${#raw}-2}"
    printf '%s' "${raw}"
    return 0
  fi
  if [[ "${raw}" == \"*\" && "${#raw}" -ge 2 ]]; then
    raw="${raw:1:${#raw}-2}"
    local out="" i=0 len="${#raw}" ch nxt
    while (( i < len )); do
      ch="${raw:i:1}"
      if [[ "${ch}" == "\\" && $((i + 1)) -lt len ]]; then
        nxt="${raw:i+1:1}"
        case "${nxt}" in
          "\\") out+="\\"; i=$((i + 2)) ;;
          '"')  out+='"';  i=$((i + 2)) ;;
          n)    out+=$'\n'; i=$((i + 2)) ;;
          r)    out+=$'\r'; i=$((i + 2)) ;;
          t)    out+=$'\t'; i=$((i + 2)) ;;
          b)    out+=$'\b'; i=$((i + 2)) ;;
          f)    out+=$'\f'; i=$((i + 2)) ;;
          *)    out+="\\${nxt}"; i=$((i + 2)) ;;
        esac
      else
        out+="${ch}"
        i=$((i + 1))
      fi
    done
    printf '%s' "${out}"
    return 0
  fi
  printf '%s' "${raw}"
}

validate_http_url() {
  local url="$1"
  local label="$2"
  case "${url}" in
    http://*|https://*) ;;
    *) die 2 "${label} must use http:// or https://: ${url}" ;;
  esac
  if [[ "${url}" == *[[:space:]]* || "${url}" == *"?"* || "${url}" == *"#"* ]]; then
    die 2 "${label} must not contain whitespace, query, or fragment: ${url}"
  fi
  local rest="${url#*://}"
  if [[ -z "${rest}" || "${rest}" == /* ]]; then
    die 2 "${label} must include a host: ${url}"
  fi
}

# ---- 1. Parse CLI arguments (fail closed; never write to stdout) ----

PROVIDER=""
CWD_ARG=""
AGENT_ID_ARG=""
WORKSPACE_ID_ARG=""
KIND="agent"
SAW_SEPARATOR=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --provider)
      [[ $# -ge 2 ]] || { usage; die 2 "missing value for --provider"; }
      PROVIDER="$2"
      shift 2
      ;;
    --provider=*)
      PROVIDER="${1#*=}"
      shift
      ;;
    --cwd)
      [[ $# -ge 2 ]] || { usage; die 2 "missing value for --cwd"; }
      CWD_ARG="$2"
      shift 2
      ;;
    --cwd=*)
      CWD_ARG="${1#*=}"
      shift
      ;;
    --agent-id)
      [[ $# -ge 2 ]] || { usage; die 2 "missing value for --agent-id"; }
      AGENT_ID_ARG="$2"
      shift 2
      ;;
    --agent-id=*)
      AGENT_ID_ARG="${1#*=}"
      shift
      ;;
    --workspace-id)
      [[ $# -ge 2 ]] || { usage; die 2 "missing value for --workspace-id"; }
      WORKSPACE_ID_ARG="$2"
      shift 2
      ;;
    --workspace-id=*)
      WORKSPACE_ID_ARG="${1#*=}"
      shift
      ;;
    --kind)
      [[ $# -ge 2 ]] || { usage; die 2 "missing value for --kind"; }
      KIND="$2"
      shift 2
      ;;
    --kind=*)
      KIND="${1#*=}"
      shift
      ;;
    --)
      SAW_SEPARATOR=1
      shift
      break
      ;;
    *)
      usage
      die 2 "unknown argument before '--': $1"
      ;;
  esac
done

[[ "${SAW_SEPARATOR}" -eq 1 ]] || { usage; die 2 "missing '--' separator before target command"; }
[[ $# -ge 1 ]] || { usage; die 2 "missing <original-command> after '--'"; }

TARGET_CMD="$1"
shift
TARGET_ARGS=("$@")

has_non_empty_value "${TARGET_CMD}" || die 2 "target command after '--' must not be empty"
has_non_empty_value "${PROVIDER}" || { usage; die 2 "--provider is required and must be non-empty"; }
has_non_empty_value "${CWD_ARG}" || { usage; die 2 "--cwd is required and must be non-empty"; }
has_non_empty_value "${AGENT_ID_ARG}" || { usage; die 2 "--agent-id is required and must be non-empty"; }

case "${KIND}" in
  agent|terminal|command) ;;
  *) die 2 "invalid --kind '${KIND}' (expected: agent, terminal, or command)" ;;
esac

case "${CWD_ARG}" in
  /*) ;;
  *) die 2 "--cwd must be an absolute path: ${CWD_ARG}" ;;
esac
[[ -d "${CWD_ARG}" ]] || die 2 "--cwd does not exist or is not a directory: ${CWD_ARG}"
CANON_CWD="$(canon_path "${CWD_ARG}")" || die 2 "failed to canonicalize --cwd: ${CWD_ARG}"
[[ "${CANON_CWD}" != "/" ]] || die 2 "--cwd must not be '/'"

# Determine operator home from passwd/HOME for safety checks.
OPERATOR_HOME="${HOME-}"
if [[ -n "${OPERATOR_HOME}" && -d "${OPERATOR_HOME}" ]]; then
  CANON_OPERATOR_HOME="$(canon_path "${OPERATOR_HOME}" 2>/dev/null || printf '%s' "${OPERATOR_HOME}")"
else
  CANON_OPERATOR_HOME=""
fi
if [[ -n "${CANON_OPERATOR_HOME}" && "${CANON_CWD}" == "${CANON_OPERATOR_HOME}" ]]; then
  die 2 "--cwd must not be the operator home directory: ${CANON_CWD}"
fi

# ---- 2. Sanitize identifiers and establish Grimsel identity env vars ----

RAW_PROVIDER_LOWER="$(to_lower_ascii "${PROVIDER}")"
SAFE_PROVIDER="$(sanitize_component "${RAW_PROVIDER_LOWER}" 32)"
SAFE_AGENT_ID="$(sanitize_component "${AGENT_ID_ARG}" 96)"
SAFE_WORKSPACE_ID=""
if has_non_empty_value "${WORKSPACE_ID_ARG}"; then
  SAFE_WORKSPACE_ID="$(sanitize_component "${WORKSPACE_ID_ARG}" 96)"
fi

[[ -n "${SAFE_PROVIDER}" ]] || die 2 "--provider '${PROVIDER}' sanitized to empty"
[[ -n "${SAFE_AGENT_ID}" ]] || die 2 "--agent-id '${AGENT_ID_ARG}' sanitized to empty"

if has_non_empty_value "${GRIMSEL_URL-}"; then
  validate_http_url "${GRIMSEL_URL}" "GRIMSEL_URL"
elif has_non_empty_value "${DBOX_URL-}"; then
  validate_http_url "${DBOX_URL}" "DBOX_URL"
elif has_non_empty_value "${DBOX_PDP_URL-}"; then
  validate_http_url "${DBOX_PDP_URL}" "DBOX_PDP_URL"
fi

if has_non_empty_value "${GRIMSEL_HEARTBEAT_INTERVAL_SECS-}"; then
  case "${GRIMSEL_HEARTBEAT_INTERVAL_SECS}" in
    ''|*[!0-9]*|0)
      die 2 "GRIMSEL_HEARTBEAT_INTERVAL_SECS must be a positive integer: ${GRIMSEL_HEARTBEAT_INTERVAL_SECS}"
      ;;
  esac
fi

if ! has_non_empty_value "${GRIMSEL_AGENT_ID-}"; then
  DEFAULT_GRIMSEL_AGENT_ID="$(sanitize_component "paseo-${SAFE_PROVIDER}-${SAFE_AGENT_ID}" 128)"
  export GRIMSEL_AGENT_ID="${DEFAULT_GRIMSEL_AGENT_ID}"
fi
if ! has_non_empty_value "${GRIMSEL_CONVERSATION_ID-}"; then
  if [[ -n "${SAFE_WORKSPACE_ID}" ]]; then
    export GRIMSEL_CONVERSATION_ID="${SAFE_WORKSPACE_ID}"
  else
    export GRIMSEL_CONVERSATION_ID="${SAFE_AGENT_ID}"
  fi
fi
if ! has_non_empty_value "${GRIMSEL_GROUP_ID-}"; then
  if [[ -n "${SAFE_WORKSPACE_ID}" ]]; then
    export GRIMSEL_GROUP_ID="$(sanitize_component "paseo-ws-${SAFE_WORKSPACE_ID}" 128)"
  else
    export GRIMSEL_GROUP_ID="paseo"
  fi
fi

# ---- 3. Resolve runtime-manifest.json, strands-box binary & template paths ----

SCRIPT_DIR="$(cd -P "$(dirname "$0")" && pwd -P)"
REPO_ROOT="$(cd -P "${SCRIPT_DIR}/../../.." 2>/dev/null && pwd -P || true)"

MANIFEST_FILE=""
MANIFEST_EXPLICIT=0
MANIFEST_BOX_BIN=""
MANIFEST_CONFIG_DIR=""
MANIFEST_MAPPED_TEMPLATE=""

if has_non_empty_value "${GRIMSEL_BOX_RUNTIME_MANIFEST-}"; then
  MANIFEST_EXPLICIT=1
  MANIFEST_FILE="${GRIMSEL_BOX_RUNTIME_MANIFEST}"
  [[ -f "${MANIFEST_FILE}" && -r "${MANIFEST_FILE}" ]] || die 66 "GRIMSEL_BOX_RUNTIME_MANIFEST not found or unreadable: ${MANIFEST_FILE}"
elif [[ -f "${SCRIPT_DIR}/../runtime-manifest.json" && -r "${SCRIPT_DIR}/../runtime-manifest.json" ]]; then
  MANIFEST_FILE="${SCRIPT_DIR}/../runtime-manifest.json"
elif [[ -n "${OPERATOR_HOME}" && -f "${OPERATOR_HOME}/.grimsel/runtimes/current/runtime-manifest.json" && -r "${OPERATOR_HOME}/.grimsel/runtimes/current/runtime-manifest.json" ]]; then
  MANIFEST_FILE="${OPERATOR_HOME}/.grimsel/runtimes/current/runtime-manifest.json"
fi

parse_runtime_manifest() {
  local manifest_path="$1"
  local provider_key="$2"
  local manifest_dir
  manifest_dir="$(cd -P "$(dirname "${manifest_path}")" && pwd -P)" || return 1
  local parsed_output=""
  if command -v python3 >/dev/null 2>&1; then
    parsed_output="$(python3 - "${manifest_path}" "${manifest_dir}" "${provider_key}" <<'PY' 2>/dev/null
import json, os, sys
manifest_path, manifest_dir, provider_key = sys.argv[1:4]
with open(manifest_path, "r", encoding="utf-8") as f:
    data = json.load(f)
if not isinstance(data, dict) or data.get("schema_version") != 1:
    sys.exit(2)
def resolve_rel(val):
    if not isinstance(val, str) or not val.strip():
        return ""
    p = val.strip()
    return p if os.path.isabs(p) else os.path.normpath(os.path.join(manifest_dir, p))
box_bin = resolve_rel(data.get("strands_box_bin"))
cfg_dir = resolve_rel(data.get("config_dir"))
pmap = data.get("provider_template_map")
mapped = ""
if isinstance(pmap, dict):
    raw = pmap.get(provider_key)
    if isinstance(raw, str):
        mapped = raw.strip()
print(box_bin)
print(cfg_dir)
print(mapped)
PY
)" || return 1
  elif command -v node >/dev/null 2>&1; then
    parsed_output="$(node -e '
const fs = require("fs");
const path = require("path");
const [manifestPath, manifestDir, providerKey] = process.argv.slice(1);
const data = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
if (!data || typeof data !== "object" || data.schema_version !== 1) process.exit(2);
const resolveRel = (v) => (typeof v === "string" && v.trim()) ? (path.isAbsolute(v.trim()) ? v.trim() : path.resolve(manifestDir, v.trim())) : "";
const pmap = data.provider_template_map && typeof data.provider_template_map === "object" ? data.provider_template_map : {};
const mapped = typeof pmap[providerKey] === "string" ? pmap[providerKey].trim() : "";
process.stdout.write([resolveRel(data.strands_box_bin), resolveRel(data.config_dir), mapped].join("\n") + "\n");
' "${manifest_path}" "${manifest_dir}" "${provider_key}" 2>/dev/null)" || return 1
  else
    return 1
  fi

  local line1="" line2="" line3=""
  {
    IFS= read -r line1 || true
    IFS= read -r line2 || true
    IFS= read -r line3 || true
  } <<< "${parsed_output}"
  MANIFEST_BOX_BIN="${line1}"
  MANIFEST_CONFIG_DIR="${line2}"
  MANIFEST_MAPPED_TEMPLATE="${line3}"
  return 0
}

if [[ -n "${MANIFEST_FILE}" ]]; then
  if ! parse_runtime_manifest "${MANIFEST_FILE}" "${SAFE_PROVIDER}"; then
    if [[ "${MANIFEST_EXPLICIT}" -eq 1 ]]; then
      die 66 "invalid GRIMSEL_BOX_RUNTIME_MANIFEST (expected schema_version=1 JSON): ${MANIFEST_FILE}"
    fi
    MANIFEST_BOX_BIN=""
    MANIFEST_CONFIG_DIR=""
    MANIFEST_MAPPED_TEMPLATE=""
  fi
fi

if [[ -n "${GRIMSEL_BOX_BIN-}" ]]; then
  if [[ ! -x "${GRIMSEL_BOX_BIN}" ]]; then
    die 127 "GRIMSEL_BOX_BIN is not executable: ${GRIMSEL_BOX_BIN}"
  fi
  RESOLVED_BOX_BIN="${GRIMSEL_BOX_BIN}"
elif [[ -n "${MANIFEST_BOX_BIN}" && -x "${MANIFEST_BOX_BIN}" ]]; then
  RESOLVED_BOX_BIN="${MANIFEST_BOX_BIN}"
elif [[ "${MANIFEST_EXPLICIT}" -eq 1 && -n "${MANIFEST_BOX_BIN}" ]]; then
  die 127 "strands_box_bin from GRIMSEL_BOX_RUNTIME_MANIFEST is not executable: ${MANIFEST_BOX_BIN}"
else
  RESOLVED_BOX_BIN=""
  if CANDIDATE_BIN="$(command -v strands-box 2>/dev/null)" && [[ -x "${CANDIDATE_BIN}" ]]; then
    RESOLVED_BOX_BIN="${CANDIDATE_BIN}"
  elif [[ -x "/usr/local/lib/grimsel-box/strands-box" ]]; then
    RESOLVED_BOX_BIN="/usr/local/lib/grimsel-box/strands-box"
  elif [[ -n "${REPO_ROOT}" && -x "${REPO_ROOT}/target/release/strands-box" ]]; then
    RESOLVED_BOX_BIN="${REPO_ROOT}/target/release/strands-box"
  elif [[ -n "${REPO_ROOT}" && -x "${REPO_ROOT}/target/debug/strands-box" ]]; then
    RESOLVED_BOX_BIN="${REPO_ROOT}/target/debug/strands-box"
  else
    die 127 "strands-box binary not found (checked GRIMSEL_BOX_BIN, runtime-manifest.json, PATH, /usr/local/lib/grimsel-box/strands-box, target/release, target/debug)"
  fi
fi

if has_non_empty_value "${GRIMSEL_BOX_TEMPLATE_DIR-}"; then
  TEMPLATE_DIR="${GRIMSEL_BOX_TEMPLATE_DIR}"
elif [[ -n "${MANIFEST_CONFIG_DIR}" ]]; then
  TEMPLATE_DIR="${MANIFEST_CONFIG_DIR}"
else
  TEMPLATE_DIR="${SCRIPT_DIR}/../configs"
fi

if [[ "${KIND}" == "terminal" || "${KIND}" == "command" ]]; then
  TEMPLATE_KEY="acp"
else
  TEMPLATE_KEY=""
  if [[ -n "${MANIFEST_MAPPED_TEMPLATE}" ]]; then
    case "${MANIFEST_MAPPED_TEMPLATE}" in
      claude|codex|opencode|pi|acp) TEMPLATE_KEY="${MANIFEST_MAPPED_TEMPLATE}" ;;
    esac
  fi
  if [[ -z "${TEMPLATE_KEY}" ]]; then
    case "${SAFE_PROVIDER}" in
      grimsel-claude|claude) TEMPLATE_KEY="claude" ;;
      grimsel-codex|codex) TEMPLATE_KEY="codex" ;;
      grimsel-opencode|opencode) TEMPLATE_KEY="opencode" ;;
      pi) TEMPLATE_KEY="pi" ;;
      *) TEMPLATE_KEY="acp" ;;
    esac
  fi
fi
BASE_CONFIG_PATH="${TEMPLATE_DIR}/${TEMPLATE_KEY}.toml"
if [[ ! -f "${BASE_CONFIG_PATH}" || ! -r "${BASE_CONFIG_PATH}" ]]; then
  die 66 "base template config not found or unreadable: ${BASE_CONFIG_PATH}"
fi

# ---- 4. Validate and create isolated BOX_DIR, CONFIG_DIR, AGENT_HOME, AGENT_TMP_DIR ----

STATE_ROOT="${GRIMSEL_BOX_STATE_ROOT:-/tmp/grimsel-box-paseo-state}"
BOX_DIR="${GRIMSEL_BOX_DIR:-${STATE_ROOT}/${SAFE_AGENT_ID}}"
case "${BOX_DIR}" in
  /*) ;;
  *) die 2 "GRIMSEL_BOX_DIR must be an absolute path: ${BOX_DIR}" ;;
esac
has_parent_traversal "${BOX_DIR}" && die 2 "GRIMSEL_BOX_DIR must not contain '..': ${BOX_DIR}"
[[ "${BOX_DIR%/}" != "" && "${BOX_DIR%/}" != "/tmp" ]] || die 2 "GRIMSEL_BOX_DIR must not be '/' or '/tmp': ${BOX_DIR}"

mkdir -p "${BOX_DIR}"
chmod 700 "${BOX_DIR}"
CANON_BOX_DIR="$(canon_path "${BOX_DIR}")" || die 2 "failed to canonicalize GRIMSEL_BOX_DIR: ${BOX_DIR}"
[[ "${CANON_BOX_DIR}" != "/" && "${CANON_BOX_DIR}" != "/tmp" ]] || die 2 "GRIMSEL_BOX_DIR resolved to forbidden root: ${CANON_BOX_DIR}"
if paths_overlap "${CANON_BOX_DIR}" "${CANON_CWD}"; then
  die 2 "GRIMSEL_BOX_DIR (${CANON_BOX_DIR}) must not overlap --cwd (${CANON_CWD})"
fi
export GRIMSEL_BOX_DIR="${CANON_BOX_DIR}"

RUNTIME_CONFIG_DIR="${GRIMSEL_BOX_CONFIG_DIR:-/tmp/grimsel-box-paseo-configs}"
case "${RUNTIME_CONFIG_DIR}" in
  /*) ;;
  *) die 2 "GRIMSEL_BOX_CONFIG_DIR must be an absolute path: ${RUNTIME_CONFIG_DIR}" ;;
esac
has_parent_traversal "${RUNTIME_CONFIG_DIR}" && die 2 "GRIMSEL_BOX_CONFIG_DIR must not contain '..': ${RUNTIME_CONFIG_DIR}"
[[ "${RUNTIME_CONFIG_DIR%/}" != "" && "${RUNTIME_CONFIG_DIR%/}" != "/tmp" ]] || die 2 "GRIMSEL_BOX_CONFIG_DIR must not be '/' or '/tmp': ${RUNTIME_CONFIG_DIR}"

mkdir -p "${RUNTIME_CONFIG_DIR}"
chmod 700 "${RUNTIME_CONFIG_DIR}" 2>/dev/null || true
CANON_CFG_DIR="$(canon_path "${RUNTIME_CONFIG_DIR}")" || die 2 "failed to canonicalize GRIMSEL_BOX_CONFIG_DIR: ${RUNTIME_CONFIG_DIR}"
[[ "${CANON_CFG_DIR}" != "/" && "${CANON_CFG_DIR}" != "/tmp" ]] || die 2 "GRIMSEL_BOX_CONFIG_DIR resolved to forbidden root: ${CANON_CFG_DIR}"
if paths_overlap "${CANON_CFG_DIR}" "${CANON_BOX_DIR}"; then
  die 2 "runtime config dir (${CANON_CFG_DIR}) must be strictly outside GRIMSEL_BOX_DIR (${CANON_BOX_DIR})"
fi

AGENT_HOME_ROOT="${GRIMSEL_BOX_AGENT_HOME_ROOT:-/tmp/grimsel-box-paseo-home}"
AGENT_HOME="${GRIMSEL_BOX_AGENT_HOME:-${AGENT_HOME_ROOT}/${SAFE_AGENT_ID}}"
case "${AGENT_HOME}" in
  /*) ;;
  *) die 2 "agent HOME must be an absolute path: ${AGENT_HOME}" ;;
esac
has_parent_traversal "${AGENT_HOME}" && die 2 "agent HOME must not contain '..': ${AGENT_HOME}"
[[ "${AGENT_HOME%/}" != "" && "${AGENT_HOME%/}" != "/tmp" ]] || die 2 "agent HOME must not be '/' or '/tmp': ${AGENT_HOME}"

mkdir -p "${AGENT_HOME}"
chmod 700 "${AGENT_HOME}"
CANON_AGENT_HOME="$(canon_path "${AGENT_HOME}")" || die 2 "failed to canonicalize agent HOME: ${AGENT_HOME}"
[[ "${CANON_AGENT_HOME}" != "/" && "${CANON_AGENT_HOME}" != "/tmp" ]] || die 2 "agent HOME resolved to forbidden root: ${CANON_AGENT_HOME}"
if paths_overlap "${CANON_AGENT_HOME}" "${CANON_BOX_DIR}"; then
  die 2 "agent HOME (${CANON_AGENT_HOME}) must be strictly outside GRIMSEL_BOX_DIR (${CANON_BOX_DIR})"
fi
if paths_overlap "${CANON_AGENT_HOME}" "${CANON_CFG_DIR}"; then
  die 2 "agent HOME (${CANON_AGENT_HOME}) must not overlap runtime config dir (${CANON_CFG_DIR})"
fi
if paths_overlap "${CANON_AGENT_HOME}" "${CANON_CWD}"; then
  die 2 "agent HOME (${CANON_AGENT_HOME}) must not overlap --cwd (${CANON_CWD})"
fi
if [[ -n "${CANON_OPERATOR_HOME}" && "${CANON_AGENT_HOME}" == "${CANON_OPERATOR_HOME}" ]]; then
  die 2 "agent HOME must not equal the operator's host HOME (${CANON_OPERATOR_HOME})"
fi

AGENT_TMP_ROOT="${GRIMSEL_BOX_TMP_ROOT:-/tmp/grimsel-box-paseo-tmp}"
AGENT_TMP_DIR="${GRIMSEL_BOX_TMP_DIR:-${AGENT_TMP_ROOT}/${SAFE_AGENT_ID}}"
case "${AGENT_TMP_DIR}" in
  /*) ;;
  *) die 2 "agent TMPDIR must be an absolute path: ${AGENT_TMP_DIR}" ;;
esac
has_parent_traversal "${AGENT_TMP_DIR}" && die 2 "agent TMPDIR must not contain '..': ${AGENT_TMP_DIR}"
[[ "${AGENT_TMP_DIR%/}" != "" && "${AGENT_TMP_DIR%/}" != "/tmp" ]] || die 2 "agent TMPDIR must not be '/' or '/tmp': ${AGENT_TMP_DIR}"

mkdir -p "${AGENT_TMP_DIR}"
chmod 700 "${AGENT_TMP_DIR}"
CANON_AGENT_TMP_DIR="$(canon_path "${AGENT_TMP_DIR}")" || die 2 "failed to canonicalize agent TMPDIR: ${AGENT_TMP_DIR}"
[[ "${CANON_AGENT_TMP_DIR}" != "/" && "${CANON_AGENT_TMP_DIR}" != "/tmp" ]] || die 2 "agent TMPDIR resolved to forbidden root: ${CANON_AGENT_TMP_DIR}"
if paths_overlap "${CANON_AGENT_TMP_DIR}" "${CANON_BOX_DIR}"; then
  die 2 "agent TMPDIR (${CANON_AGENT_TMP_DIR}) must be strictly outside GRIMSEL_BOX_DIR (${CANON_BOX_DIR})"
fi
if paths_overlap "${CANON_AGENT_TMP_DIR}" "${CANON_CFG_DIR}"; then
  die 2 "agent TMPDIR (${CANON_AGENT_TMP_DIR}) must not overlap runtime config dir (${CANON_CFG_DIR})"
fi
if paths_overlap "${CANON_AGENT_TMP_DIR}" "${CANON_CWD}"; then
  die 2 "agent TMPDIR (${CANON_AGENT_TMP_DIR}) must not overlap --cwd (${CANON_CWD})"
fi

# ---- 5. Clean up stale orphan runtime configs for this agent ----

cleanup_stale_configs() {
  local stale_mins="${GRIMSEL_BOX_CONFIG_STALE_MINS:-5}"
  case "${stale_mins}" in
    ''|*[!0-9]*) stale_mins=5 ;;
  esac
  # Runtime configs strictly follow `<safe_provider>-<safe_agent_id>-<pid>.toml`.
  # Anchor on the exact `<safe_provider>-<safe_agent_id>-` prefix and require a single
  # trailing segment (numeric PID, or non-hyphen legacy tag) so adjacent entity IDs
  # such as `cleanup-agent` vs `cleanup-agent-sub` or `my-cleanup-agent` are NEVER touched.
  local expected_prefix="${SAFE_PROVIDER}-${SAFE_AGENT_ID}-"
  local cfg base suffix
  shopt -s nullglob
  for cfg in "${CANON_CFG_DIR}/${expected_prefix}"*.toml; do
    # Only touch regular files we own; never follow symlinks.
    [[ -f "${cfg}" && ! -L "${cfg}" && -O "${cfg}" ]] || continue
    base="$(basename "${cfg}" .toml)"
    [[ "${base}" == "${expected_prefix}"* ]] || continue
    suffix="${base#"${expected_prefix}"}"
    if [[ "${suffix}" =~ ^[0-9]+$ ]]; then
      if [[ "${suffix}" == "$$" ]]; then
        continue
      fi
      if ! kill -0 "${suffix}" 2>/dev/null; then
        rm -f "${cfg}" 2>/dev/null || true
      fi
    elif [[ -n "${suffix}" && "${suffix}" != *-* ]]; then
      if [[ -n "$(find "${cfg}" -maxdepth 0 -type f -mmin +"${stale_mins}" 2>/dev/null)" ]]; then
        rm -f "${cfg}" 2>/dev/null || true
      fi
    fi
  done
  shopt -u nullglob
}

cleanup_stale_configs

# ---- 6. Safety classifier for auto-granted & extra paths ----

is_forbidden_system_root() {
  local p="${1%/}"
  [[ -z "${p}" ]] && p="/"
  case "${p}" in
    /|/Users|/home|/Library|/System|/bin|/boot|/dev|/etc|/lib|/lib64|/opt|/opt/homebrew|\
    /private|/private/etc|/private/tmp|/private/var|/proc|/root|/run|/sbin|/srv|/sys|\
    /tmp|/usr|/usr/bin|/usr/lib|/usr/lib64|/usr/local|/usr/sbin|/usr/share|/var|\
    /etc/shadow|/etc/gshadow|/etc/master.passwd|/etc/sudoers|/etc/sudoers.d|/etc/sudoers.d/*|\
    /private/etc/master.passwd|/private/etc/sudoers|/private/etc/sudoers.d|/private/etc/sudoers.d/*)
      return 0
      ;;
  esac
  if [[ -n "${CANON_OPERATOR_HOME}" ]]; then
    if [[ "${p}" == "${CANON_OPERATOR_HOME}" ]]; then
      return 0
    fi
    local store
    for store in \
      "${CANON_OPERATOR_HOME}/.aws" \
      "${CANON_OPERATOR_HOME}/.ssh" \
      "${CANON_OPERATOR_HOME}/.gnupg" \
      "${CANON_OPERATOR_HOME}/.netrc" \
      "${CANON_OPERATOR_HOME}/.docker" \
      "${CANON_OPERATOR_HOME}/.kube" \
      "${CANON_OPERATOR_HOME}/.config/gcloud" \
      "${CANON_OPERATOR_HOME}/.config/google-chrome" \
      "${CANON_OPERATOR_HOME}/.mozilla" \
      "${CANON_OPERATOR_HOME}/Library/Keychains" \
      "${CANON_OPERATOR_HOME}/Library/Application Support/Google/Chrome" \
      "${CANON_OPERATOR_HOME}/Library/Application Support/Firefox"; do
      if paths_overlap "${p}" "${store}"; then
        return 0
      fi
    done
  fi
  return 1
}

is_safe_grant_path() {
  local p="$1"
  [[ "${p}" == /* && -e "${p}" ]] || return 1
  local c
  c="$(canon_path "${p}")" || return 1
  is_forbidden_system_root "${c}" && return 1
  paths_overlap "${c}" "${CANON_BOX_DIR}" && return 1
  paths_overlap "${c}" "${CANON_CFG_DIR}" && return 1
  paths_overlap "${c}" "${CANON_CWD}" && return 1
  return 0
}

is_under_temp_root() {
  local p="$1"
  local host_tmp="${TMPDIR:-/tmp}"
  host_tmp="${host_tmp%/}"
  [[ -z "${host_tmp}" ]] && host_tmp="/tmp"
  case "${p}" in
    /tmp/*|/private/tmp/*|/var/tmp/*|/private/var/tmp/*) return 0 ;;
  esac
  if [[ "${host_tmp}" != "/" && "${p}" == "${host_tmp}/"* ]]; then
    return 0
  fi
  return 1
}

# ---- 7. Parse base template TOML into structured arrays (Bash 3.2+ portable) ----

ENV_KEYS=()
ENV_VALS=()
FS_READ=()
FS_WRITE=()
FS_READ_FILE=()
FS_WRITE_FILE=()
FS_EXEC=()
FS_DENY=()
FS_DENY_WRITE=()
FS_LIST=()
FS_METADATA=()
FS_RECEIVE_MOUNTS=()
EXTRA_LINES=()

BASE_GRIMSEL_URL=""
BASE_GRIMSEL_HEARTBEAT=""
HAS_EGRESS_ANTHROPIC=0
HAS_EGRESS_OPENAI=0
HAS_EXP_FEATURES=0
EXP_FEATURES_LINES=()

env_set() {
  local key="$1"
  local val="$2"
  local i
  for ((i = 0; i < ${#ENV_KEYS[@]}; i++)); do
    if [[ "${ENV_KEYS[i]}" == "${key}" ]]; then
      ENV_VALS[i]="${val}"
      return 0
    fi
  done
  ENV_KEYS+=("${key}")
  ENV_VALS+=("${val}")
}

# Validate env var names against strands-box reserved/loader/secret denylists.
is_allowed_passthrough_env_name() {
  local name="$1"
  [[ "${name}" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || return 1
  case "${name}" in
    GRIMSEL_*|DBOX_*|LD_*|DYLD_*|PYTHON*|OTEL_EXPORTER_OTLP_*|AWS_*|\
    HTTP_PROXY|HTTPS_PROXY|http_proxy|https_proxy|NO_PROXY|no_proxy|NODE_USE_ENV_PROXY|\
    SSL_CERT_FILE|NODE_EXTRA_CA_CERTS|CODEX_CA_CERTIFICATE|REQUESTS_CA_BUNDLE|GIT_SSL_CAINFO|\
    PWD|USER|HOME|PATH|TMPDIR|NODE_OPTIONS|BASH_ENV|ENV|RUBYOPT|PERL5LIB|PERL5OPT|\
    GEM_PATH|CLASSPATH|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|\
    ANTHROPIC_API_KEY|OPENAI_API_KEY|OPENROUTER_API_KEY|GEMINI_API_KEY|GOOGLE_API_KEY|\
    GITHUB_TOKEN|GH_TOKEN|NPM_TOKEN|*_API_KEY|*_SECRET|*_TOKEN|*_PRIVATE_KEY)
      return 1
      ;;
  esac
  return 0
}

array_contains() {
  local needle="$1"
  shift
  local item
  for item in "$@"; do
    [[ "${item}" == "${needle}" ]] && return 0
  done
  return 1
}

add_fs_entry() {
  local kind="$1"
  local raw_path="$2"
  local mode="${3:-strict}" # strict | template_optional
  local target="${raw_path}"

  if [[ ! -e "${target}" && ! -L "${target}" ]]; then
    if [[ "${mode}" == "template_optional" ]]; then
      return 0
    fi
    die 2 "filesystem.${kind} path does not exist: ${target}"
  fi

  # For read_file/read on a file symlink inside a canonical parent (e.g. /etc/resolv.conf),
  # strands-box accepts the symlink spelling directly; for exec, write, write_file, and directories,
  # strands-box requires the canonical path.
  local effective="${target}"
  if [[ -L "${target}" ]]; then
    local resolved
    resolved="$(canon_path "${target}")" || {
      [[ "${mode}" == "template_optional" ]] && return 0
      die 2 "cannot resolve symlink for filesystem.${kind}: ${target}"
    }
    if [[ -d "${resolved}" || "${kind}" == "exec" || "${kind}" == "write" || "${kind}" == "write_file" || "${kind}" == "deny_write" ]]; then
      effective="${resolved}"
    fi
  elif [[ -e "${target}" ]]; then
    effective="$(canon_path "${target}")" || effective="${target}"
  fi

  case "${kind}" in
    read)
      [[ "${#FS_READ[@]}" -gt 0 ]] && array_contains "${effective}" "${FS_READ[@]}" && return 0
      FS_READ+=("${effective}")
      ;;
    write)
      [[ "${#FS_WRITE[@]}" -gt 0 ]] && array_contains "${effective}" "${FS_WRITE[@]}" && return 0
      FS_WRITE+=("${effective}")
      ;;
    read_file)
      [[ "${#FS_READ_FILE[@]}" -gt 0 ]] && array_contains "${effective}" "${FS_READ_FILE[@]}" && return 0
      FS_READ_FILE+=("${effective}")
      ;;
    write_file)
      [[ "${#FS_WRITE_FILE[@]}" -gt 0 ]] && array_contains "${effective}" "${FS_WRITE_FILE[@]}" && return 0
      FS_WRITE_FILE+=("${effective}")
      ;;
    exec)
      [[ "${#FS_EXEC[@]}" -gt 0 ]] && array_contains "${effective}" "${FS_EXEC[@]}" && return 0
      FS_EXEC+=("${effective}")
      ;;
    deny)
      [[ "${#FS_DENY[@]}" -gt 0 ]] && array_contains "${effective}" "${FS_DENY[@]}" && return 0
      FS_DENY+=("${effective}")
      ;;
    deny_write)
      [[ "${#FS_DENY_WRITE[@]}" -gt 0 ]] && array_contains "${effective}" "${FS_DENY_WRITE[@]}" && return 0
      FS_DENY_WRITE+=("${effective}")
      ;;
    list)
      [[ "${#FS_LIST[@]}" -gt 0 ]] && array_contains "${effective}" "${FS_LIST[@]}" && return 0
      FS_LIST+=("${effective}")
      ;;
    metadata)
      [[ "${#FS_METADATA[@]}" -gt 0 ]] && array_contains "${effective}" "${FS_METADATA[@]}" && return 0
      FS_METADATA+=("${effective}")
      ;;
    receive_mounts)
      [[ "${#FS_RECEIVE_MOUNTS[@]}" -gt 0 ]] && array_contains "${effective}" "${FS_RECEIVE_MOUNTS[@]}" && return 0
      FS_RECEIVE_MOUNTS+=("${effective}")
      ;;
  esac
}

# Extract all quoted strings from a TOML array fragment line (e.g. `read = ["/a", "/b"]` or `"/a",`).
extract_toml_strings_into_fs() {
  local kind="$1"
  local text="$2"
  local rest="${text}"
  local re='^[^"'\'']*("([^"\\]|\\.)*"|'\''[^'\'']*'\'')(.*)$'
  local token qval
  while [[ "${rest}" =~ ${re} ]]; do
    token="${BASH_REMATCH[1]}"
    rest="${BASH_REMATCH[3]}"
    qval="$(toml_unquote_simple "${token}")"
    add_fs_entry "${kind}" "${qval}" "template_optional"
  done
}

parse_base_template() {
  local file="$1"
  local section="root"
  local in_fs_key=""
  local line trimmed key val

  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%$'\r'}"
    trimmed="${line#"${line%%[![:space:]]*}"}"
    trimmed="${trimmed%"${trimmed##*[![:space:]]}"}"

    # Skip blank lines and comments inside managed sections; preserve inside extra sections.
    if [[ -z "${trimmed}" || "${trimmed}" == \#* ]]; then
      if [[ "${section}" == "extra" ]]; then
        EXTRA_LINES+=("${line}")
      fi
      continue
    fi

    # Section header?
    if [[ "${trimmed}" == \[*\] ]]; then
      in_fs_key=""
      case "${trimmed}" in
        "[grimsel]"|"[pdp]")
          section="grimsel"
          ;;
        "[agent]")
          section="agent"
          ;;
        "[agent.env]")
          section="agent.env"
          ;;
        "[agent.filesystem]")
          section="agent.filesystem"
          ;;
        "[experimental-features]")
          section="experimental-features"
          HAS_EXP_FEATURES=1
          ;;
        *)
          section="extra"
          if [[ "${trimmed}" == "[egress.anthropic]" ]]; then
            HAS_EGRESS_ANTHROPIC=1
          elif [[ "${trimmed}" == "[egress.openai]" ]]; then
            HAS_EGRESS_OPENAI=1
          fi
          EXTRA_LINES+=("${line}")
          ;;
      esac
      continue
    fi

    case "${section}" in
      root|agent)
        # Top-level name/box_dir and [agent] command/workspace are regenerated dynamically.
        ;;
      grimsel)
        if [[ "${trimmed}" =~ ^([A-Za-z0-9_-]+)[[:space:]]*=[[:space:]]*(.+)$ ]]; then
          key="${BASH_REMATCH[1]}"
          val="${BASH_REMATCH[2]}"
          case "${key}" in
            url) BASE_GRIMSEL_URL="$(toml_unquote_simple "${val}")" ;;
            heartbeat_interval_secs) BASE_GRIMSEL_HEARTBEAT="${val%%#*}"; BASE_GRIMSEL_HEARTBEAT="${BASE_GRIMSEL_HEARTBEAT//[[:space:]]/}" ;;
          esac
        fi
        ;;
      agent.env)
        if [[ "${trimmed}" =~ ^([A-Za-z_][A-Za-z0-9_]*)[[:space:]]*=[[:space:]]*(.+)$ ]]; then
          key="${BASH_REMATCH[1]}"
          val="$(toml_unquote_simple "${BASH_REMATCH[2]}")"
          env_set "${key}" "${val}"
        fi
        ;;
      agent.filesystem)
        if [[ -n "${in_fs_key}" ]]; then
          extract_toml_strings_into_fs "${in_fs_key}" "${trimmed%%#*}"
          if [[ "${trimmed}" == *"]"* ]]; then
            in_fs_key=""
          fi
        elif [[ "${trimmed}" =~ ^([a-z_]+)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
          key="${BASH_REMATCH[1]}"
          val="${BASH_REMATCH[2]}"
          extract_toml_strings_into_fs "${key}" "${val}"
          if [[ "${val}" == *"["* && "${val}" != *"]"* ]]; then
            in_fs_key="${key}"
          fi
        fi
        ;;
      experimental-features)
        EXP_FEATURES_LINES+=("${line}")
        ;;
      extra)
        EXTRA_LINES+=("${line}")
        ;;
    esac
  done < "${file}"
}

parse_base_template "${BASE_CONFIG_PATH}"

# ---- 8. Resolve target command, JS/Node symlinks, and auto-detected runtime paths ----

if [[ "${TARGET_CMD}" == /* ]]; then
  [[ -e "${TARGET_CMD}" ]] || die 127 "target command does not exist: ${TARGET_CMD}"
  RESOLVED_CMD="${TARGET_CMD}"
elif [[ "${TARGET_CMD}" == */* ]]; then
  die 2 "target command must be an absolute path or bare command name (got relative path): ${TARGET_CMD}"
else
  RESOLVED_CMD="$(command -v "${TARGET_CMD}" 2>/dev/null || true)"
  [[ -n "${RESOLVED_CMD}" && -e "${RESOLVED_CMD}" ]] || die 127 "target command not found on PATH: ${TARGET_CMD}"
fi

EFFECTIVE_CMD="${RESOLVED_CMD}"
CANON_CMD="$(canon_path "${RESOLVED_CMD}" 2>/dev/null || printf '%s' "${RESOLVED_CMD}")"

# Canonicalize Node/JS symlink entrypoints (e.g. ~/.npm-global/bin/codex -> .../node_modules/@openai/codex/bin/codex.js)
# so ESM/CJS relative imports resolve under node_modules after strands-box bind-mounts command[0].
if [[ -L "${RESOLVED_CMD}" ]]; then
  case "${CANON_CMD}" in
    *.js|*.mjs|*.cjs|*.ts|*.mts|*.cts|*/node_modules/*)
      EFFECTIVE_CMD="${CANON_CMD}"
      ;;
  esac
fi

maybe_grant_node_modules_for() {
  local target_path="$1"
  [[ "${target_path}" == *"/node_modules/"* ]] || return 0
  local nm_root="${target_path%%/node_modules/*}/node_modules"
  if is_safe_grant_path "${nm_root}" && [[ -d "${nm_root}" ]]; then
    local canon_nm
    canon_nm="$(canon_path "${nm_root}")"
    add_fs_entry "read" "${canon_nm}" "strict"
    add_fs_entry "exec" "${canon_nm}" "strict"
  fi
}

maybe_grant_active_node() {
  local node_bin
  node_bin="$(command -v node 2>/dev/null || true)"
  if [[ -n "${node_bin}" && -x "${node_bin}" ]]; then
    local canon_node
    canon_node="$(canon_path "${node_bin}" 2>/dev/null || true)"
    if [[ -n "${canon_node}" ]] && is_safe_grant_path "${canon_node}"; then
      add_fs_entry "exec" "${canon_node}" "strict"
      # If Node lives in a custom isolated prefix (nvm/fnm/volta/mise, not /usr or /usr/local),
      # grant its sibling lib directory if present and not overlapping an existing read grant.
      local node_prefix="${canon_node%/bin/*}"
      if [[ "${node_prefix}" != "${canon_node}" && "${node_prefix}" != "/usr" && "${node_prefix}" != "/usr/local" && -d "${node_prefix}/lib" ]] && is_safe_grant_path "${node_prefix}/lib"; then
        local canon_nlib
        canon_nlib="$(canon_path "${node_prefix}/lib")"
        local overlaps_existing=0 existing_r
        if [[ "${#FS_READ[@]}" -gt 0 ]]; then
          for existing_r in "${FS_READ[@]}"; do
            if paths_overlap "${canon_nlib}" "${existing_r}"; then
              overlaps_existing=1
              break
            fi
          done
        fi
        if [[ "${overlaps_existing}" -eq 0 ]]; then
          add_fs_entry "read" "${canon_nlib}" "strict"
        fi
      fi
    fi
  fi
}

maybe_grant_node_modules_for "${CANON_CMD}"

# Detect Node/script shebang on EFFECTIVE_CMD so the interpreter is authorized.
if [[ -f "${CANON_CMD}" && -r "${CANON_CMD}" ]]; then
  SHEBANG_LINE=""
  IFS= read -r SHEBANG_LINE < "${CANON_CMD}" 2>/dev/null || true
  case "${SHEBANG_LINE}" in
    "#!"*node*|"#!"*env*node*)
      maybe_grant_active_node
      ;;
  esac
fi

CMD_BASENAME="$(basename "${EFFECTIVE_CMD}")"
# When running `node <entrypoint.js> ...`, auto-grant safe non-workspace package/script path.
if [[ "${CMD_BASENAME}" == "node" || "${CMD_BASENAME}" == "bun" ]]; then
  if [[ "${#TARGET_ARGS[@]}" -gt 0 ]]; then
    FIRST_ARG="${TARGET_ARGS[0]}"
    if [[ "${FIRST_ARG}" == /* && -f "${FIRST_ARG}" ]]; then
      CANON_FIRST_ARG="$(canon_path "${FIRST_ARG}" 2>/dev/null || true)"
      if [[ -n "${CANON_FIRST_ARG}" ]] && is_safe_grant_path "${CANON_FIRST_ARG}"; then
        maybe_grant_node_modules_for "${CANON_FIRST_ARG}"
        add_fs_entry "read_file" "${CANON_FIRST_ARG}" "strict"
      fi
    fi
  fi
fi

# ---- 9. Provider-specific runtime setup & temp-path mounting ----

# Read the last effective value assigned to `key` in the base template's
# `[experimental-features]` table (quotes and trailing comments removed).
exp_feature_value() {
  local want="$1"
  local line trimmed val re result=""
  [[ "${#EXP_FEATURES_LINES[@]}" -gt 0 ]] || return 1
  re="^${want}[[:space:]]*=[[:space:]]*(.*)$"
  for line in "${EXP_FEATURES_LINES[@]}"; do
    trimmed="${line#"${line%%[![:space:]]*}"}"
    if [[ "${trimmed}" =~ ${re} ]]; then
      val="${BASH_REMATCH[1]}"
      if [[ "${val}" =~ ^\"([^\"]*)\" ]]; then
        result="${BASH_REMATCH[1]}"
      elif [[ "${val}" =~ ^\'([^\']*)\' ]]; then
        result="${BASH_REMATCH[1]}"
      elif [[ "${val}" =~ ^([^[:space:]#]+) ]]; then
        result="${BASH_REMATCH[1]}"
      else
        result=""
      fi
    fi
  done
  [[ -n "${result}" ]] || return 1
  printf '%s' "${result}"
}

# On Linux with native filesystem policy in `read-write` mode, deletes and renames are served
# without BPF LSM only inside Box's own private `tmpfs` `/tmp`. A host-bound TMPDIR would make
# those operations hard-refuse, so the workload's TMPDIR switches to that private `/tmp` and the
# host-bound per-agent temp directory is not granted. Every other configuration keeps the
# host-bound TMPDIR below.
NATIVE_FS_PRIVATE_TMP=0
if [[ "$(uname -s)" == "Linux" ]]; then
  if [[ "$(exp_feature_value "native-filesystem-policy" || true)" == "true" \
    && "$(exp_feature_value "native-filesystem-mode" || true)" == "read-write" ]]; then
    NATIVE_FS_PRIVATE_TMP=1
  fi
fi

# Always mount isolated per-agent HOME and TMPDIR (read+write, noexec enforced by strands-box).
add_fs_entry "read" "${CANON_AGENT_HOME}" "strict"
add_fs_entry "write" "${CANON_AGENT_HOME}" "strict"
env_set "HOME" "${CANON_AGENT_HOME}"
if [[ "${NATIVE_FS_PRIVATE_TMP}" -eq 1 ]]; then
  WORKLOAD_TMP_DIR="/tmp"
else
  WORKLOAD_TMP_DIR="${CANON_AGENT_TMP_DIR}"
  add_fs_entry "read" "${CANON_AGENT_TMP_DIR}" "strict"
  add_fs_entry "write" "${CANON_AGENT_TMP_DIR}" "strict"
fi
env_set "TMPDIR" "${WORKLOAD_TMP_DIR}"

CMD_ARRAY=("${EFFECTIVE_CMD}")
NEED_INGRESS=0
INGRESS_PORT=""

grant_paseo_temp_path() {
  local raw_path="$1"
  local access="$2" # ro | rw
  local dir_prefix="${3:-}"
  [[ "${raw_path}" == /* && -e "${raw_path}" ]] || return 0
  local canon_p
  canon_p="$(canon_path "${raw_path}" 2>/dev/null || true)"
  [[ -n "${canon_p}" ]] || return 0
  is_under_temp_root "${canon_p}" || return 0
  is_safe_grant_path "${canon_p}" || return 0

  local parent_dir parent_base
  parent_dir="$(dirname "${canon_p}")"
  parent_base="$(basename "${parent_dir}")"

  if [[ -d "${canon_p}" ]]; then
    add_fs_entry "read" "${canon_p}" "strict"
    if [[ "${access}" == "rw" ]]; then
      add_fs_entry "write" "${canon_p}" "strict"
    fi
  elif [[ -n "${dir_prefix}" && "${parent_base}" == "${dir_prefix}"* ]] && is_safe_grant_path "${parent_dir}"; then
    add_fs_entry "read" "${parent_dir}" "strict"
    if [[ "${access}" == "rw" ]]; then
      add_fs_entry "write" "${parent_dir}" "strict"
    fi
  else
    if [[ "${access}" == "rw" ]]; then
      add_fs_entry "read_file" "${canon_p}" "strict"
      add_fs_entry "write_file" "${canon_p}" "strict"
    else
      add_fs_entry "read_file" "${canon_p}" "strict"
    fi
  fi
  return 0
}

if [[ "${KIND}" == "agent" ]]; then
  case "${TEMPLATE_KEY}" in
    claude)
      mkdir -p "${CANON_AGENT_HOME}/.claude"
      chmod 700 "${CANON_AGENT_HOME}/.claude"
      env_set "CLAUDE_CONFIG_DIR" "${CANON_AGENT_HOME}/.claude"
      CLAUDE_TMP_EFFECTIVE="${WORKLOAD_TMP_DIR}"
      if has_non_empty_value "${CLAUDE_CODE_TMPDIR-}" && [[ "${CLAUDE_CODE_TMPDIR}" == /* && -d "${CLAUDE_CODE_TMPDIR}" ]]; then
        if is_safe_grant_path "${CLAUDE_CODE_TMPDIR}"; then
          CLAUDE_TMP_EFFECTIVE="$(canon_path "${CLAUDE_CODE_TMPDIR}")"
          add_fs_entry "read" "${CLAUDE_TMP_EFFECTIVE}" "strict"
          add_fs_entry "write" "${CLAUDE_TMP_EFFECTIVE}" "strict"
        fi
      fi
      env_set "CLAUDE_CODE_TMPDIR" "${CLAUDE_TMP_EFFECTIVE}"
      ;;
    codex)
      CODEX_HOME_DIR="${CANON_AGENT_HOME}/.codex"
      mkdir -p "${CODEX_HOME_DIR}"
      chmod 700 "${CODEX_HOME_DIR}"
      if [[ ! -e "${CODEX_HOME_DIR}/config.toml" ]]; then
        (
          umask 077
          cat > "${CODEX_HOME_DIR}/config.toml" <<'EOF'
# Generated by run-paseo-in-grimsel-box.sh: disable nested sandbox inside Grimsel Box.
sandbox_mode = "danger-full-access"
check_for_update_on_startup = false
EOF
        )
        chmod 600 "${CODEX_HOME_DIR}/config.toml"
      fi
      env_set "CODEX_HOME" "${CODEX_HOME_DIR}"

      # Inject Codex CLI flags only when invoking the Codex binary directly (not a wrapped stdio MCP server).
      case "${CMD_BASENAME}" in
        codex|codex.js|codex-acp|codex-acp.js|codex-acp.mjs|codex-acp.cjs)
          HAS_SANDBOX_FLAG=0
          if [[ "${#TARGET_ARGS[@]}" -gt 0 ]]; then
            local_arg=""
            for local_arg in "${TARGET_ARGS[@]}"; do
              case "${local_arg}" in
                *sandbox_mode*) HAS_SANDBOX_FLAG=1 ;;
              esac
            done
          fi
          if [[ "${HAS_SANDBOX_FLAG}" -eq 0 ]]; then
            CMD_ARRAY+=("-c" 'sandbox_mode="danger-full-access"' "-c" "check_for_update_on_startup=false")
          fi
          ;;
      esac
      ;;
    opencode)
      mkdir -p \
        "${CANON_AGENT_HOME}/.config" \
        "${CANON_AGENT_HOME}/.local/share" \
        "${CANON_AGENT_HOME}/.cache" \
        "${CANON_AGENT_HOME}/.local/state"
      chmod 700 "${CANON_AGENT_HOME}/.config" "${CANON_AGENT_HOME}/.cache"
      env_set "XDG_CONFIG_HOME" "${CANON_AGENT_HOME}/.config"
      env_set "XDG_DATA_HOME" "${CANON_AGENT_HOME}/.local/share"
      env_set "XDG_CACHE_HOME" "${CANON_AGENT_HOME}/.cache"
      env_set "XDG_STATE_HOME" "${CANON_AGENT_HOME}/.local/state"

      # Detect Paseo's managed standalone OpenCode server (`opencode serve --port <N>`)
      # and wire Linux loopback ingress relay so Paseo can reach the server inside netns.
      # Paseo 0.21.4 commonly passes `--port 0` (ephemeral port); inside a private Linux netns,
      # an unknown ephemeral port cannot be forwarded back to the host, so we pre-allocate a free
      # loopback port on the host, rewrite `--port 0` to that concrete port, and wire ingress.
      if [[ "$(uname -s)" == "Linux" && "${#TARGET_ARGS[@]}" -gt 0 ]]; then
        SAW_SERVE=0
        DETECTED_PORT=""
        PORT_ARG_IDX=-1
        PORT_ARG_STYLE=""
        idx=0
        while (( idx < ${#TARGET_ARGS[@]} )); do
          a="${TARGET_ARGS[idx]}"
          if [[ "${a}" == "serve" ]]; then
            SAW_SERVE=1
          elif [[ "${a}" == "--port" && $((idx + 1)) -lt ${#TARGET_ARGS[@]} ]]; then
            DETECTED_PORT="${TARGET_ARGS[idx+1]}"
            PORT_ARG_IDX=$((idx + 1))
            PORT_ARG_STYLE="separate"
            idx=$((idx + 1))
          elif [[ "${a}" == --port=* ]]; then
            DETECTED_PORT="${a#--port=}"
            PORT_ARG_IDX="${idx}"
            PORT_ARG_STYLE="equals"
          fi
          idx=$((idx + 1))
        done
        if [[ "${SAW_SERVE}" -eq 1 ]]; then
          if [[ "${DETECTED_PORT}" == "0" || -z "${DETECTED_PORT}" ]]; then
            ALLOCATED_PORT=""
            if command -v python3 >/dev/null 2>&1; then
              ALLOCATED_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()' 2>/dev/null || true)"
            elif command -v node >/dev/null 2>&1; then
              ALLOCATED_PORT="$(node -e 'const n=require("node:net"); const s=n.createServer(); s.listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close();});' 2>/dev/null || true)"
            fi
            if [[ "${ALLOCATED_PORT}" =~ ^[0-9]+$ ]] && (( ALLOCATED_PORT >= 1 && ALLOCATED_PORT <= 65535 )); then
              DETECTED_PORT="${ALLOCATED_PORT}"
              if [[ "${PORT_ARG_STYLE}" == "separate" && "${PORT_ARG_IDX}" -ge 0 ]]; then
                TARGET_ARGS[PORT_ARG_IDX]="${ALLOCATED_PORT}"
              elif [[ "${PORT_ARG_STYLE}" == "equals" && "${PORT_ARG_IDX}" -ge 0 ]]; then
                TARGET_ARGS[PORT_ARG_IDX]="--port=${ALLOCATED_PORT}"
              else
                TARGET_ARGS+=("--port" "${ALLOCATED_PORT}")
              fi
            fi
          fi
          if [[ "${DETECTED_PORT}" =~ ^[0-9]+$ ]] && (( DETECTED_PORT >= 1 && DETECTED_PORT <= 65535 )); then
            NEED_INGRESS=1
            INGRESS_PORT="${DETECTED_PORT}"
          fi
        fi
      fi

      if has_non_empty_value "${OPENCODE_CONFIG-}" && [[ "${OPENCODE_CONFIG}" == /* && -f "${OPENCODE_CONFIG}" ]]; then
        if is_safe_grant_path "${OPENCODE_CONFIG}"; then
          add_fs_entry "read_file" "${OPENCODE_CONFIG}" "strict"
        fi
      fi
      ;;
    pi)
      mkdir -p "${CANON_AGENT_HOME}/.pi"
      chmod 700 "${CANON_AGENT_HOME}/.pi"
      env_set "PI_CODING_AGENT_DIR" "${CANON_AGENT_HOME}/.pi"

      # Inspect Pi CLI arguments for Paseo pre-created temp helper paths.
      if [[ "${#TARGET_ARGS[@]}" -gt 0 ]]; then
        idx=0
        while (( idx < ${#TARGET_ARGS[@]} )); do
          a="${TARGET_ARGS[idx]}"
          case "${a}" in
            --extension)
              if (( idx + 1 < ${#TARGET_ARGS[@]} )); then
                grant_paseo_temp_path "${TARGET_ARGS[idx+1]}" "ro" "paseo-pi-extension-"
                idx=$((idx + 1))
              fi
              ;;
            --extension=*)
              grant_paseo_temp_path "${a#--extension=}" "ro" "paseo-pi-extension-"
              ;;
            --mcp-config)
              if (( idx + 1 < ${#TARGET_ARGS[@]} )); then
                grant_paseo_temp_path "${TARGET_ARGS[idx+1]}" "ro" "paseo-pi-mcp-"
                idx=$((idx + 1))
              fi
              ;;
            --mcp-config=*)
              grant_paseo_temp_path "${a#--mcp-config=}" "ro" "paseo-pi-mcp-"
              ;;
            --session)
              if (( idx + 1 < ${#TARGET_ARGS[@]} )); then
                grant_paseo_temp_path "${TARGET_ARGS[idx+1]}" "rw" "paseo-pi-session-"
                idx=$((idx + 1))
              fi
              ;;
            --session=*)
              grant_paseo_temp_path "${a#--session=}" "rw" "paseo-pi-session-"
              ;;
          esac
          idx=$((idx + 1))
        done
      fi
      ;;
  esac
elif [[ "${KIND}" == "terminal" && "$(uname -s)" == "Linux" ]]; then
  # Inside strands-box's Linux PID namespace (`CLONE_NEWPID`), an interactive shell running
  # directly as PID 1 inherits the host PTY's controlling session (pgrp=0/tpgid=0 inside the ns).
  # Interactive shells such as bash call setpgid(0, 0) on startup, placing themselves into an
  # orphaned background pgrp on the host ctty, which causes Linux to return EIO on read(0) and
  # makes bash immediately print `exit` and terminate. Launching interactive terminal shells
  # through `setsid -w -- <shell>` detaches from the cross-namespace host ctty while keeping
  # PTY stdin/stdout/stderr intact and propagating the shell's exit code.
  case "${CMD_BASENAME}" in
    bash|sh|dash|zsh|fish|ksh|ash|mksh)
      IS_NON_INTERACTIVE_SHELL=0
      if [[ "${#TARGET_ARGS[@]}" -gt 0 ]]; then
        local_arg=""
        for local_arg in "${TARGET_ARGS[@]}"; do
          if [[ "${local_arg}" == "-c" ]]; then
            IS_NON_INTERACTIVE_SHELL=1
            break
          fi
        done
      fi
      if [[ "${IS_NON_INTERACTIVE_SHELL}" -eq 0 ]]; then
        SETSID_BIN="$(command -v setsid 2>/dev/null || true)"
        if [[ -n "${SETSID_BIN}" && -x "${SETSID_BIN}" ]]; then
          CANON_SETSID="$(canon_path "${SETSID_BIN}" 2>/dev/null || true)"
          if [[ -n "${CANON_SETSID}" && -x "${CANON_SETSID}" ]] && is_safe_grant_path "${CANON_SETSID}" && is_safe_grant_path "${CANON_CMD}"; then
            add_fs_entry "exec" "${CANON_CMD}" "strict"
            CMD_ARRAY=("${CANON_SETSID}" "-w" "--" "${CANON_CMD}")
          fi
        fi
      fi
      ;;
  esac
fi

# ---- 10. Process explicit PASEO_EXTRA_READ_PATHS / PASEO_EXTRA_WRITE_PATHS (fail closed) ----

apply_extra_paths() {
  local raw_list="$1"
  local mode="$2" # ro | rw
  local env_label="$3"
  [[ -n "${raw_list}" ]] || return 0
  local -a entries=()
  IFS=':' read -r -a entries <<< "${raw_list}"
  local entry
  for entry in "${entries[@]}"; do
    [[ -n "${entry}" ]] || continue
    case "${entry}" in
      /*) ;;
      *) die 2 "${env_label} contains relative path: ${entry}" ;;
    esac
    has_parent_traversal "${entry}" && die 2 "${env_label} contains '..': ${entry}"
    [[ -e "${entry}" ]] || die 2 "${env_label} path does not exist: ${entry}"
    local canon_e
    canon_e="$(canon_path "${entry}")" || die 2 "${env_label} failed to canonicalize: ${entry}"
    if is_forbidden_system_root "${canon_e}"; then
      die 2 "${env_label} path is a forbidden system/credential root: ${canon_e}"
    fi
    if paths_overlap "${canon_e}" "${CANON_BOX_DIR}"; then
      die 2 "${env_label} path (${canon_e}) must not overlap GRIMSEL_BOX_DIR (${CANON_BOX_DIR})"
    fi
    if paths_overlap "${canon_e}" "${CANON_CFG_DIR}"; then
      die 2 "${env_label} path (${canon_e}) must not overlap runtime config dir (${CANON_CFG_DIR})"
    fi
    if paths_overlap "${canon_e}" "${CANON_CWD}"; then
      die 2 "${env_label} path (${canon_e}) must not grant raw workspace access (${CANON_CWD})"
    fi
    if [[ -d "${canon_e}" ]]; then
      add_fs_entry "read" "${canon_e}" "strict"
      if [[ "${mode}" == "rw" ]]; then
        add_fs_entry "write" "${canon_e}" "strict"
      fi
    else
      add_fs_entry "read_file" "${canon_e}" "strict"
      if [[ "${mode}" == "rw" ]]; then
        add_fs_entry "write_file" "${canon_e}" "strict"
      fi
    fi
  done
  return 0
}

apply_extra_paths "${PASEO_EXTRA_READ_PATHS-}" "ro" "PASEO_EXTRA_READ_PATHS"
apply_extra_paths "${PASEO_EXTRA_WRITE_PATHS-}" "rw" "PASEO_EXTRA_WRITE_PATHS"

# ---- 11. Forward allowlisted non-secret Paseo & terminal env vars into [agent.env] ----

PASSTHROUGH_CANDIDATES=(
  PASEO_AGENT_ID
  PASEO_WORKSPACE_ID
  PASEO_AGENT_CWD
  PASEO_HOST_URL
  TERM
  COLORTERM
  LANG
  LC_ALL
  LC_CTYPE
  NO_COLOR
  FORCE_COLOR
  COLUMNS
  LINES
)

if [[ "${KIND}" == "agent" ]]; then
  case "${TEMPLATE_KEY}" in
    claude)
      PASSTHROUGH_CANDIDATES+=(
        ANTHROPIC_MODEL
        ANTHROPIC_SMALL_FAST_MODEL
        ANTHROPIC_BASE_URL
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC
        CLAUDE_CODE_DISABLE_TERMINAL_TITLE
        CLAUDE_CODE_EFFORT_LEVEL
        CLAUDE_CODE_MAX_OUTPUT_TOKENS
        DISABLE_AUTOUPDATER
        DISABLE_TELEMETRY
      )
      ;;
    codex)
      PASSTHROUGH_CANDIDATES+=(
        CODEX_MODEL
        OPENAI_BASE_URL
      )
      ;;
    opencode)
      PASSTHROUGH_CANDIDATES+=(
        OPENCODE_CONFIG_CONTENT
        OPENCODE_PASSWORD
        OPENCODE_CONFIG
        OPENCODE_CONFIG_DIR
        OPENCODE_DISABLE_AUTOUPDATE
        OPENCODE_CLIENT
        OPENCODE_SERVER_PASSWORD
        OPENCODE_SERVER_USERNAME
        ANTHROPIC_BASE_URL
        OPENAI_BASE_URL
      )
      ;;
    pi)
      PASSTHROUGH_CANDIDATES+=(
        PI_MODEL
        PI_PROVIDER
        ANTHROPIC_BASE_URL
        OPENAI_BASE_URL
      )
      ;;
  esac
fi

if has_non_empty_value "${GRIMSEL_BOX_PASSTHROUGH_ENV-}"; then
  IFS=',' read -r -a EXTRA_ENV_NAMES <<< "${GRIMSEL_BOX_PASSTHROUGH_ENV}"
  for extra_var in "${EXTRA_ENV_NAMES[@]}"; do
    extra_var="${extra_var//[[:space:]]/}"
    [[ -n "${extra_var}" ]] || continue
    if is_allowed_passthrough_env_name "${extra_var}"; then
      PASSTHROUGH_CANDIDATES+=("${extra_var}")
    fi
  done
fi

for var_name in "${PASSTHROUGH_CANDIDATES[@]}"; do
  if is_allowed_passthrough_env_name "${var_name}"; then
    if [[ -n "${!var_name+x}" && -n "${!var_name}" ]]; then
      env_set "${var_name}" "${!var_name}"
    fi
  fi
done

# ---- 12. Determine conditional phantom-token [egress.*] injection ----

INJECT_ANTHROPIC=0
INJECT_OPENAI=0
if [[ "${KIND}" == "agent" ]]; then
  case "${TEMPLATE_KEY}" in
    claude)
      if has_non_empty_value "${ANTHROPIC_API_KEY-}" && [[ "${HAS_EGRESS_ANTHROPIC}" -eq 0 ]]; then
        INJECT_ANTHROPIC=1
      fi
      ;;
    codex)
      if has_non_empty_value "${OPENAI_API_KEY-}" && [[ "${HAS_EGRESS_OPENAI}" -eq 0 ]]; then
        INJECT_OPENAI=1
      fi
      ;;
    opencode|pi|acp)
      if has_non_empty_value "${ANTHROPIC_API_KEY-}" && [[ "${HAS_EGRESS_ANTHROPIC}" -eq 0 ]]; then
        INJECT_ANTHROPIC=1
      fi
      if has_non_empty_value "${OPENAI_API_KEY-}" && [[ "${HAS_EGRESS_OPENAI}" -eq 0 ]]; then
        INJECT_OPENAI=1
      fi
      ;;
  esac
fi

# ---- 13. Assemble atomic 0600 runtime TOML strictly outside GRIMSEL_BOX_DIR ----

EFFECTIVE_GRIMSEL_URL="${GRIMSEL_URL:-${DBOX_URL:-${DBOX_PDP_URL:-${BASE_GRIMSEL_URL:-http://127.0.0.1:8080}}}}"
validate_http_url "${EFFECTIVE_GRIMSEL_URL}" "effective grimsel URL"
EFFECTIVE_HEARTBEAT="${GRIMSEL_HEARTBEAT_INTERVAL_SECS:-${BASE_GRIMSEL_HEARTBEAT:-15}}"
# strands-box enforces a 32-byte limit on top-level `name`, while `[grimsel].agent_id` supports up to 128 bytes.
BOX_NAME="$(sanitize_component "${GRIMSEL_AGENT_ID}" 32)"
[[ -n "${BOX_NAME}" ]] || BOX_NAME="paseo-${TEMPLATE_KEY}"

emit_toml_array() {
  local key="$1"
  shift
  [[ $# -gt 0 ]] || return 0
  printf '%s = [\n' "${key}"
  local item
  for item in "$@"; do
    printf '  %s,\n' "$(toml_quote "${item}")"
  done
  printf ']\n'
}

emit_runtime_toml() {
  printf '# Auto-generated by run-paseo-in-grimsel-box.sh (PID %s, template %s)\n' "$$" "${TEMPLATE_KEY}"
  printf 'name = %s\n' "$(toml_quote "${BOX_NAME}")"
  printf 'box_dir = %s\n' "$(toml_quote "${CANON_BOX_DIR}")"

  if [[ "${NEED_INGRESS}" -eq 1 || "${HAS_EXP_FEATURES}" -eq 1 ]]; then
    printf '\n[experimental-features]\n'
    local has_ingress_line=0
    if [[ "${#EXP_FEATURES_LINES[@]}" -gt 0 ]]; then
      local eline
      for eline in "${EXP_FEATURES_LINES[@]}"; do
        if [[ "${eline}" =~ ^[[:space:]]*ingress[[:space:]]*= ]]; then
          has_ingress_line=1
          if [[ "${NEED_INGRESS}" -eq 1 ]]; then
            printf 'ingress = true\n'
          else
            printf '%s\n' "${eline}"
          fi
        else
          printf '%s\n' "${eline}"
        fi
      done
    fi
    if [[ "${NEED_INGRESS}" -eq 1 && "${has_ingress_line}" -eq 0 ]]; then
      printf 'ingress = true\n'
    fi
  fi

  printf '\n[grimsel]\n'
  printf 'url = %s\n' "$(toml_quote "${EFFECTIVE_GRIMSEL_URL}")"
  printf 'agent_id = %s\n' "$(toml_quote "${GRIMSEL_AGENT_ID}")"
  printf 'group_id = %s\n' "$(toml_quote "${GRIMSEL_GROUP_ID}")"
  printf 'token_env = "GRIMSEL_SCOPED_TOKEN"\n'
  printf 'delegation_env = "GRIMSEL_DELEGATION_TOKEN"\n'
  printf 'conversation_id_env = "GRIMSEL_CONVERSATION_ID"\n'
  printf 'heartbeat_interval_secs = %s\n' "${EFFECTIVE_HEARTBEAT}"

  printf '\n[agent]\n'
  printf 'command = ['
  local i
  for ((i = 0; i < ${#CMD_ARRAY[@]}; i++)); do
    if (( i > 0 )); then
      printf ', '
    fi
    printf '%s' "$(toml_quote "${CMD_ARRAY[i]}")"
  done
  printf ']\n'
  printf 'workspace = %s\n' "$(toml_quote "${CANON_CWD}")"

  if [[ "${NEED_INGRESS}" -eq 1 ]]; then
    printf '\n[[agent.ingress]]\n'
    printf 'listen = %s\n' "$(toml_quote "127.0.0.1:${INGRESS_PORT}")"
    printf 'workload_port = %s\n' "${INGRESS_PORT}"
  fi

  printf '\n[agent.env]\n'
  for ((i = 0; i < ${#ENV_KEYS[@]}; i++)); do
    printf '%s = %s\n' "${ENV_KEYS[i]}" "$(toml_quote "${ENV_VALS[i]}")"
  done

  printf '\n[agent.filesystem]\n'
  if [[ "${#FS_READ[@]}" -gt 0 ]]; then emit_toml_array "read" "${FS_READ[@]}"; fi
  if [[ "${#FS_WRITE[@]}" -gt 0 ]]; then emit_toml_array "write" "${FS_WRITE[@]}"; fi
  if [[ "${#FS_READ_FILE[@]}" -gt 0 ]]; then emit_toml_array "read_file" "${FS_READ_FILE[@]}"; fi
  if [[ "${#FS_WRITE_FILE[@]}" -gt 0 ]]; then emit_toml_array "write_file" "${FS_WRITE_FILE[@]}"; fi
  if [[ "${#FS_EXEC[@]}" -gt 0 ]]; then emit_toml_array "exec" "${FS_EXEC[@]}"; fi
  if [[ "${#FS_DENY[@]}" -gt 0 ]]; then emit_toml_array "deny" "${FS_DENY[@]}"; fi
  if [[ "${#FS_DENY_WRITE[@]}" -gt 0 ]]; then emit_toml_array "deny_write" "${FS_DENY_WRITE[@]}"; fi
  if [[ "${#FS_LIST[@]}" -gt 0 ]]; then emit_toml_array "list" "${FS_LIST[@]}"; fi
  if [[ "${#FS_METADATA[@]}" -gt 0 ]]; then emit_toml_array "metadata" "${FS_METADATA[@]}"; fi
  if [[ "${#FS_RECEIVE_MOUNTS[@]}" -gt 0 ]]; then emit_toml_array "receive_mounts" "${FS_RECEIVE_MOUNTS[@]}"; fi

  if [[ "${#EXTRA_LINES[@]}" -gt 0 ]]; then
    printf '\n'
    local xline
    for xline in "${EXTRA_LINES[@]}"; do
      printf '%s\n' "${xline}"
    done
  fi

  if [[ "${INJECT_ANTHROPIC}" -eq 1 ]]; then
    cat <<'EOF'

[egress.anthropic]
destinations = ["api.anthropic.com"]
secret.ref = "env://ANTHROPIC_API_KEY"
secret.header = "x-api-key"
secret.phantom_prefix = "sk-ant-"
EOF
  fi

  if [[ "${INJECT_OPENAI}" -eq 1 ]]; then
    cat <<'EOF'

[egress.openai]
destinations = ["api.openai.com"]
secret.ref = "env://OPENAI_API_KEY"
secret.phantom_prefix = "sk-"
EOF
  fi
}

EFFECTIVE_CONFIG="${CANON_CFG_DIR}/${SAFE_PROVIDER}-${SAFE_AGENT_ID}-$$.toml"
rm -f "${EFFECTIVE_CONFIG}"
(
  umask 077
  set -C
  emit_runtime_toml > "${EFFECTIVE_CONFIG}"
)
chmod 600 "${EFFECTIVE_CONFIG}"

# ---- 14. Exec strands-box (replaces PID cleanly, pure stdout/stderr/stdin passthrough) ----

if [[ "${#TARGET_ARGS[@]}" -gt 0 ]]; then
  exec "${RESOLVED_BOX_BIN}" run --config "${EFFECTIVE_CONFIG}" -- "${TARGET_ARGS[@]}"
else
  exec "${RESOLVED_BOX_BIN}" run --config "${EFFECTIVE_CONFIG}"
fi
