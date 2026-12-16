#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 ]]; then
  printf 'usage: %s <claude|codex|opencode> [args...]\n' "$0" >&2
  exit 2
fi

AGENT_KIND="$1"
shift

case "${AGENT_KIND}" in
  claude|codex|opencode)
    ;;
  *)
    printf 'error: unsupported agent kind %q (expected: claude, codex, or opencode)\n' "${AGENT_KIND}" >&2
    exit 2
    ;;
esac

has_non_empty_value() {
  local val="${1-}"
  val="${val//[[:space:]]/}"
  [[ -n "${val}" ]]
}

FALLBACK_HOST="box"
if has_non_empty_value "${HOSTNAME-}"; then
  FALLBACK_HOST="${HOSTNAME}"
fi
FALLBACK_CONV_ID="conv-${FALLBACK_HOST}-$(date +%s)-$$"

if has_non_empty_value "${OPENHANDS_CONVERSATION_ID-}"; then
  RAW_CONV_ID="${OPENHANDS_CONVERSATION_ID}"
  CONV_SOURCE="openhands"
elif has_non_empty_value "${GRIMSEL_CONVERSATION_ID-}"; then
  RAW_CONV_ID="${GRIMSEL_CONVERSATION_ID}"
  CONV_SOURCE="grimsel"
else
  RAW_CONV_ID="${FALLBACK_CONV_ID}"
  CONV_SOURCE="fallback"
fi
# Sanitize conversation ID into a single path-safe component to prevent traversal outside
# /tmp/grimsel-box-state/.
CONV_ID="$(LC_ALL=C printf '%s' "${RAW_CONV_ID}" | LC_ALL=C tr -c 'A-Za-z0-9._-' '_')"
while [[ "${CONV_ID}" == *".."* ]]; do
  CONV_ID="${CONV_ID//../_}"
done
CONV_ID="${CONV_ID#.}"
CONV_ID="${CONV_ID:0:128}"
if [[ -z "${CONV_ID}" ]]; then
  CONV_ID="${FALLBACK_CONV_ID}"
fi
case "${CONV_SOURCE}" in
  openhands)
    export OPENHANDS_CONVERSATION_ID="${OPENHANDS_CONVERSATION_ID}"
    ;;
  grimsel)
    export OPENHANDS_CONVERSATION_ID="${GRIMSEL_CONVERSATION_ID}"
    ;;
  fallback)
    export OPENHANDS_CONVERSATION_ID="${CONV_ID}"
    ;;
esac

export GRIMSEL_AGENT_ID="${GRIMSEL_AGENT_ID:-oh-${AGENT_KIND}-${CONV_ID}}"

BOX_DIR="${GRIMSEL_BOX_DIR:-/tmp/grimsel-box-state/${AGENT_KIND}-${CONV_ID}}"
case "${BOX_DIR}" in
  /*)
    ;;
  *)
    printf 'error: GRIMSEL_BOX_DIR must be an absolute path: %s\n' "${BOX_DIR}" >&2
    exit 2
    ;;
esac

mkdir -p "${BOX_DIR}"
chmod 700 "${BOX_DIR}"
export GRIMSEL_BOX_DIR="${BOX_DIR}"

# Ensure the declared agent HOME exists on the outer container filesystem (even when /tmp is
# mounted as a fresh emptyDir) so strands-box broker setup can canonicalize it.
mkdir -p /tmp/grimsel-agent-home

GRIMSEL_BOX_BIN="${GRIMSEL_BOX_BIN:-/usr/local/lib/grimsel-box/strands-box}"
GRIMSEL_BOX_CONFIG_DIR="${GRIMSEL_BOX_CONFIG_DIR:-/etc/grimsel-box}"
BASE_CONFIG_PATH="${GRIMSEL_BOX_CONFIG_DIR}/${AGENT_KIND}.toml"

if [[ ! -x "${GRIMSEL_BOX_BIN}" ]]; then
  printf 'error: strands-box binary is not executable: %s\n' "${GRIMSEL_BOX_BIN}" >&2
  exit 127
fi

if [[ ! -f "${BASE_CONFIG_PATH}" ]]; then
  printf 'error: config file not found: %s\n' "${BASE_CONFIG_PATH}" >&2
  exit 66
fi

INJECT_ANTHROPIC=0
INJECT_OPENAI=0
case "${AGENT_KIND}" in
  claude)
    if has_non_empty_value "${ANTHROPIC_API_KEY-}"; then
      INJECT_ANTHROPIC=1
    fi
    ;;
  codex)
    if has_non_empty_value "${OPENAI_API_KEY-}"; then
      INJECT_OPENAI=1
    fi
    ;;
  opencode)
    if has_non_empty_value "${ANTHROPIC_API_KEY-}"; then
      INJECT_ANTHROPIC=1
    fi
    if has_non_empty_value "${OPENAI_API_KEY-}"; then
      INJECT_OPENAI=1
    fi
    ;;
esac

EFFECTIVE_CONFIG="${BASE_CONFIG_PATH}"
if [[ "${INJECT_ANTHROPIC}" -eq 1 || "${INJECT_OPENAI}" -eq 1 ]]; then
  RUNTIME_CONFIG_DIR="${GRIMSEL_BOX_RUNTIME_CONFIG_DIR:-/tmp/grimsel-box-configs}"
  case "${RUNTIME_CONFIG_DIR}" in
    /*)
      ;;
    *)
      printf 'error: GRIMSEL_BOX_RUNTIME_CONFIG_DIR must be an absolute path: %s\n' "${RUNTIME_CONFIG_DIR}" >&2
      exit 2
      ;;
  esac
  mkdir -p "${RUNTIME_CONFIG_DIR}"

  # Keep dynamic config strictly outside BOX_DIR so strands-box validate_directory accepts it,
  # and create an independent 0600 regular file (nlink == 1, non-symlink).
  CANON_BOX_DIR="$(readlink -f "${BOX_DIR}")"
  CANON_CFG_DIR="$(readlink -f "${RUNTIME_CONFIG_DIR}")"
  if [[ "${CANON_CFG_DIR}" == "${CANON_BOX_DIR}" || "${CANON_CFG_DIR}" == "${CANON_BOX_DIR}/"* ]]; then
    printf 'error: runtime config dir %s must not lie inside BOX_DIR %s\n' "${CANON_CFG_DIR}" "${CANON_BOX_DIR}" >&2
    exit 2
  fi

  EFFECTIVE_CONFIG="${RUNTIME_CONFIG_DIR}/${AGENT_KIND}-${CONV_ID}-$$.toml"
  rm -f "${EFFECTIVE_CONFIG}"
  (
    umask 077
    set -C
    cat "${BASE_CONFIG_PATH}" > "${EFFECTIVE_CONFIG}"
    if [[ "${INJECT_ANTHROPIC}" -eq 1 ]]; then
      cat >> "${EFFECTIVE_CONFIG}" <<'EOF'

[egress.anthropic]
destinations = ["api.anthropic.com"]
secret.ref = "env://ANTHROPIC_API_KEY"
secret.header = "x-api-key"
secret.phantom_prefix = "sk-ant-"
EOF
    fi
    if [[ "${INJECT_OPENAI}" -eq 1 ]]; then
      cat >> "${EFFECTIVE_CONFIG}" <<'EOF'

[egress.openai]
destinations = ["api.openai.com"]
secret.ref = "env://OPENAI_API_KEY"
secret.phantom_prefix = "sk-"
EOF
    fi
  )
  chmod 600 "${EFFECTIVE_CONFIG}"
fi

# 必须调用无 TUI 的核心二进制 strands-box run，保证 stdout 纯净透传 ACP JSON-RPC
exec "${GRIMSEL_BOX_BIN}" run \
  --config "${EFFECTIVE_CONFIG}" \
  -- "$@"
