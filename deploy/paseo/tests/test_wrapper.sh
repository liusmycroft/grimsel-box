#!/usr/bin/env bash
# Comprehensive unit tests for deploy/paseo/wrappers/run-paseo-in-grimsel-box.sh.
# Uses a stub strands-box binary + Python tomllib to validate generated runtime TOML,
# fail-closed CLI/boundary checks, escaping, permissions, provider behavior, and cleanup.

set -euo pipefail

SCRIPT_DIR="$(cd -P "$(dirname "$0")" && pwd -P)"
PASEO_DIR="$(cd -P "${SCRIPT_DIR}/.." && pwd -P)"
WRAPPER="${PASEO_DIR}/wrappers/run-paseo-in-grimsel-box.sh"

[[ -x "${WRAPPER}" ]] || { printf 'FAIL: wrapper not executable: %s\n' "${WRAPPER}" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { printf 'FAIL: python3 required for TOML validation\n' >&2; exit 1; }

CLEANUP_PATHS=()
register_cleanup() {
  CLEANUP_PATHS+=("$@")
}
cleanup() {
  local p
  if [[ "${#CLEANUP_PATHS[@]}" -gt 0 ]]; then
    for p in "${CLEANUP_PATHS[@]}"; do
      [[ -n "${p}" ]] && rm -rf "${p}"
    done
  fi
}
trap cleanup EXIT

TEST_ROOT="$(mktemp -d /tmp/paseo-wrapper-tests-XXXXXX)"
register_cleanup "${TEST_ROOT}"

PASS_COUNT=0
FAIL_COUNT=0

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf '[PASS] %s\n' "$1"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf '[FAIL] %s\n' "$1" >&2
}

# Create a stub strands-box binary that captures invocation args, env, and config path into a JSON file,
# and emits ONLY a deterministic stdout marker (so stdout purity is asserted on every test).
STUB_BIN="${TEST_ROOT}/stub-strands-box"
cat > "${STUB_BIN}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
python3 - "$@" <<'PY'
import json, os, sys
out_path = os.environ["STUB_CAPTURE_FILE"]
args = sys.argv[1:]
cfg_path = None
for i, a in enumerate(args):
    if a == "--config" and i + 1 < len(args):
        cfg_path = args[i + 1]
        break
cfg_text = open(cfg_path, "r", encoding="utf-8").read() if cfg_path and os.path.exists(cfg_path) else None
cfg_stat = os.lstat(cfg_path) if cfg_path and os.path.lexists(cfg_path) else None
data = {
    "argv": args,
    "config_path": cfg_path,
    "config_text": cfg_text,
    "config_mode": oct(cfg_stat.st_mode & 0o777) if cfg_stat else None,
    "config_nlink": cfg_stat.st_nlink if cfg_stat else None,
    "config_is_symlink": os.path.islink(cfg_path) if cfg_path else None,
    "pid": os.getpid(),
    "wrapper_pid": os.getppid(),
    "env": {
        k: os.environ.get(k)
        for k in [
            "GRIMSEL_URL",
            "GRIMSEL_AGENT_ID",
            "GRIMSEL_GROUP_ID",
            "GRIMSEL_CONVERSATION_ID",
            "GRIMSEL_BOX_DIR",
            "GRIMSEL_SCOPED_TOKEN",
        ]
    },
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(data, f)
PY
printf '%s' "${STUB_STDOUT_PAYLOAD:-PURE_STDOUT_OK}"
EOF
chmod 0755 "${STUB_BIN}"

DEFAULT_WS="${TEST_ROOT}/ws-default"
mkdir -p "${DEFAULT_WS}"

# Helper: expect wrapper to fail closed with exact or non-zero exit code AND ZERO bytes on stdout.
expect_fail() {
  local label="$1"
  local expected_code="$2" # 0 means "any non-zero"
  shift 2
  local out_file="${TEST_ROOT}/out.$$.$RANDOM"
  local err_file="${TEST_ROOT}/err.$$.$RANDOM"
  local rc=0
  "$@" >"${out_file}" 2>"${err_file}" || rc=$?
  local out_bytes err_text
  out_bytes="$(wc -c < "${out_file}")"
  err_text="$(cat "${err_file}")"
  rm -f "${out_file}" "${err_file}"
  if [[ "${rc}" -eq 0 ]]; then
    fail "${label}: expected non-zero exit, got 0"
    return
  fi
  if [[ "${expected_code}" -ne 0 && "${rc}" -ne "${expected_code}" ]]; then
    fail "${label}: expected exit ${expected_code}, got ${rc} (stderr: ${err_text})"
    return
  fi
  if [[ "${out_bytes}" -ne 0 ]]; then
    fail "${label}: stdout was polluted with ${out_bytes} bytes on error"
    return
  fi
  if [[ -z "${err_text}" ]]; then
    fail "${label}: expected diagnostic on stderr, got empty"
    return
  fi
  pass "${label}"
}

# ---- Section 1: Fail-closed CLI & argument validation ----

expect_fail "no args rejected with zero stdout" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" "${WRAPPER}"

expect_fail "missing '--' separator rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 /bin/sh -c true

expect_fail "missing target command after '--' rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 --

expect_fail "unknown flag before '--' rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 --bogus -- /bin/sh

expect_fail "missing --provider rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" "${WRAPPER}" \
  --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

expect_fail "missing --cwd rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" "${WRAPPER}" \
  --provider acp --agent-id a1 -- /bin/sh

expect_fail "relative --cwd rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" "${WRAPPER}" \
  --provider acp --cwd relative/dir --agent-id a1 -- /bin/sh

expect_fail "non-existent --cwd rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" "${WRAPPER}" \
  --provider acp --cwd "${TEST_ROOT}/does-not-exist" --agent-id a1 -- /bin/sh

expect_fail "missing --agent-id rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" -- /bin/sh

expect_fail "agent-id sanitizing to empty ('...') rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id "..." -- /bin/sh

expect_fail "invalid --kind rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 --kind bogus -- /bin/sh

expect_fail "invalid GRIMSEL_URL scheme rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" GRIMSEL_URL="ftp://127.0.0.1:8080" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

expect_fail "GRIMSEL_URL with query string rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" GRIMSEL_URL="http://127.0.0.1:8080/?a=1" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

expect_fail "non-executable GRIMSEL_BOX_BIN rejected with exit 127" 127 \
  env GRIMSEL_BOX_BIN="${TEST_ROOT}/no-such-binary" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

expect_fail "missing template dir rejected with exit 66" 66 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" GRIMSEL_BOX_TEMPLATE_DIR="${TEST_ROOT}/missing-templates" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

# ---- Section 2: Containment boundary & overlap checks ----

OVERLAP_BOX="${TEST_ROOT}/overlap-box"
mkdir -p "${OVERLAP_BOX}"

expect_fail "relative GRIMSEL_BOX_DIR rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" GRIMSEL_BOX_DIR="relative/state" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

expect_fail "config dir equal to GRIMSEL_BOX_DIR rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" GRIMSEL_BOX_DIR="${OVERLAP_BOX}" GRIMSEL_BOX_CONFIG_DIR="${OVERLAP_BOX}" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

expect_fail "config dir nested inside GRIMSEL_BOX_DIR rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" GRIMSEL_BOX_DIR="${OVERLAP_BOX}" GRIMSEL_BOX_CONFIG_DIR="${OVERLAP_BOX}/subcfg" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

expect_fail "GRIMSEL_BOX_DIR nested inside config dir rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" GRIMSEL_BOX_DIR="${OVERLAP_BOX}/state" GRIMSEL_BOX_CONFIG_DIR="${OVERLAP_BOX}" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

expect_fail "agent HOME inside GRIMSEL_BOX_DIR rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" GRIMSEL_BOX_DIR="${OVERLAP_BOX}" \
  GRIMSEL_BOX_CONFIG_DIR="${TEST_ROOT}/cfg-sep" \
  GRIMSEL_BOX_AGENT_HOME="${OVERLAP_BOX}/home" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

expect_fail "GRIMSEL_BOX_DIR overlapping --cwd rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" GRIMSEL_BOX_DIR="${DEFAULT_WS}/box-inside-ws" \
  GRIMSEL_BOX_CONFIG_DIR="${TEST_ROOT}/cfg-sep" "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

expect_fail "PASEO_EXTRA_READ_PATHS=/tmp rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" PASEO_EXTRA_READ_PATHS="/tmp" \
  GRIMSEL_BOX_STATE_ROOT="${TEST_ROOT}/st" GRIMSEL_BOX_CONFIG_DIR="${TEST_ROOT}/cfg" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${TEST_ROOT}/hm" GRIMSEL_BOX_TMP_ROOT="${TEST_ROOT}/tm" \
  "${WRAPPER}" --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

expect_fail "PASEO_EXTRA_READ_PATHS=/usr/share rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" PASEO_EXTRA_READ_PATHS="/usr/share" \
  GRIMSEL_BOX_STATE_ROOT="${TEST_ROOT}/st" GRIMSEL_BOX_CONFIG_DIR="${TEST_ROOT}/cfg" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${TEST_ROOT}/hm" GRIMSEL_BOX_TMP_ROOT="${TEST_ROOT}/tm" \
  "${WRAPPER}" --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

expect_fail "PASEO_EXTRA_READ_PATHS overlapping workspace rejected" 2 \
  env GRIMSEL_BOX_BIN="${STUB_BIN}" PASEO_EXTRA_READ_PATHS="${DEFAULT_WS}" \
  GRIMSEL_BOX_STATE_ROOT="${TEST_ROOT}/st" GRIMSEL_BOX_CONFIG_DIR="${TEST_ROOT}/cfg" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${TEST_ROOT}/hm" GRIMSEL_BOX_TMP_ROOT="${TEST_ROOT}/tm" \
  "${WRAPPER}" --provider acp --cwd "${DEFAULT_WS}" --agent-id a1 -- /bin/sh

# ---- Section 3: Happy-path TOML parsing, escaping, permissions & secret isolation ----

STATE_ROOT="${TEST_ROOT}/state"
CFG_DIR="${TEST_ROOT}/configs"
HOME_ROOT="${TEST_ROOT}/homes"
TMP_ROOT="${TEST_ROOT}/tmps"

SPECIAL_WS="${TEST_ROOT}/ws \"quoted\" \\slash 'single' \$var"
mkdir -p "${SPECIAL_WS}"
SPECIAL_CMD_DIR="${TEST_ROOT}/bin with \"quotes\" and \\slash"
mkdir -p "${SPECIAL_CMD_DIR}"
SPECIAL_CMD="${SPECIAL_CMD_DIR}/run \"me\".sh"
printf '#!/bin/sh\nexit 0\n' > "${SPECIAL_CMD}"
chmod 0755 "${SPECIAL_CMD}"

CAP1="${TEST_ROOT}/cap1.json"
STDOUT1="$(
  env -i PATH="$PATH" HOME="$HOME" \
    GRIMSEL_BOX_BIN="${STUB_BIN}" \
    GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
    GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
    GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
    GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
    STUB_CAPTURE_FILE="${CAP1}" \
    STUB_STDOUT_PAYLOAD='{"jsonrpc":"2.0","id":1,"result":{"ok":true}}' \
    GRIMSEL_URL="http://127.0.0.1:8080" \
    GRIMSEL_SCOPED_TOKEN="secret-scoped-token-do-not-leak" \
    GRIMSEL_DELEGATION_TOKEN="secret-deleg-do-not-leak" \
    ANTHROPIC_API_KEY="dummy-ant-token-val" \
    OPENAI_API_KEY="dummy-oai-token-val" \
    DYLD_INSERT_LIBRARIES="/tmp/evil.dylib" \
    GRIMSEL_BOX_PASSTHROUGH_ENV="LD_PRELOAD,HTTPS_PROXY,ANTHROPIC_API_KEY,GRIMSEL_SCOPED_TOKEN,CUSTOM_SAFE_VAR" \
    CUSTOM_SAFE_VAR="allowed-custom-value" \
    HTTPS_PROXY="http://evil:9999" \
    PASEO_AGENT_ID="agent/../../tricky:id" \
    "${WRAPPER}" \
    --provider claude \
    --cwd "${SPECIAL_WS}" \
    --agent-id "agent/../../tricky:id" \
    --workspace-id "ws/alpha..beta" \
    -- "${SPECIAL_CMD}" --flag "arg with spaces"
)"

if [[ "${STDOUT1}" == '{"jsonrpc":"2.0","id":1,"result":{"ok":true}}' ]]; then
  pass "pure JSON-RPC stdout passthrough (zero wrapper noise)"
else
  fail "stdout corrupted: got '${STDOUT1}'"
fi

python3 - "${CAP1}" "${SPECIAL_WS}" "${SPECIAL_CMD}" "${STATE_ROOT}" "${HOME_ROOT}" "${TMP_ROOT}" <<'PY'
import json, os, stat, sys, tomllib

cap = json.load(open(sys.argv[1]))
special_ws = os.path.realpath(sys.argv[2])
special_cmd = os.path.realpath(sys.argv[3])
state_root, home_root, tmp_root = sys.argv[4:7]

assert cap["config_mode"] == "0o600", f"expected 0600 config, got {cap['config_mode']}"
assert cap["config_nlink"] == 1, f"expected nlink==1, got {cap['config_nlink']}"
assert cap["config_is_symlink"] is False, "config must not be symlink"
assert cap["argv"][:3] == ["run", "--config", cap["config_path"]]
assert cap["argv"][3:] == ["--", "--flag", "arg with spaces"], f"unexpected trailing argv: {cap['argv']}"

parsed = tomllib.loads(cap["config_text"])
assert parsed["agent"]["command"] == [special_cmd], f"command mismatch: {parsed['agent']['command']}"
assert parsed["agent"]["workspace"] == special_ws, f"workspace mismatch: {parsed['agent']['workspace']}"

# Verify sanitized grimsel identity & permissions (top-level box `name` <= 32 bytes for strands-box B0101)
assert 1 <= len(parsed["name"]) <= 32, f"box name exceeds 32 bytes: {parsed['name']!r}"
box_dir = parsed["box_dir"]
assert stat.S_IMODE(os.stat(box_dir).st_mode) == 0o700, "BOX_DIR must be 0700"
agent_home = parsed["agent"]["env"]["HOME"]
agent_tmp = parsed["agent"]["env"]["TMPDIR"]
assert stat.S_IMODE(os.stat(agent_home).st_mode) == 0o700, "AGENT_HOME must be 0700"
assert stat.S_IMODE(os.stat(agent_tmp).st_mode) == 0o700, "AGENT_TMP must be 0700"
assert not cap["config_path"].startswith(box_dir + "/") and cap["config_path"] != box_dir
assert not agent_home.startswith(box_dir + "/") and agent_home != box_dir

# Verify [grimsel] section
grimsel = parsed["grimsel"]
assert grimsel["url"] == "http://127.0.0.1:8080"
assert grimsel["token_env"] == "GRIMSEL_SCOPED_TOKEN"
assert grimsel["conversation_id_env"] == "GRIMSEL_CONVERSATION_ID"
assert grimsel["heartbeat_interval_secs"] == 15
assert ".." not in grimsel["agent_id"] and "/" not in grimsel["agent_id"]

# Verify secrets & reserved env vars NEVER enter [agent.env]
aenv = parsed["agent"]["env"]
for forbidden in [
    "GRIMSEL_SCOPED_TOKEN", "GRIMSEL_DELEGATION_TOKEN", "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "HTTPS_PROXY",
]:
    assert forbidden not in aenv, f"{forbidden} leaked into [agent.env]!"
assert aenv["CUSTOM_SAFE_VAR"] == "allowed-custom-value"
assert "secret-scoped-token-do-not-leak" not in cap["config_text"]
assert "dummy-ant-token-val" not in cap["config_text"]
assert aenv["IS_SANDBOX"] == "1"
assert aenv["CLAUDE_CODE_TMPDIR"] == agent_tmp

# Verify Claude egress injection (anthropic only, NOT openai)
assert "anthropic" in parsed.get("egress", {}), "claude should inject [egress.anthropic]"
assert "openai" not in parsed.get("egress", {}), "claude should NOT inject [egress.openai]"
assert parsed["egress"]["anthropic"]["secret"]["ref"] == "env://ANTHROPIC_API_KEY"

# Verify filesystem invariants: no workspace, no wholesale /usr/share, no whole /tmp
fs = parsed["agent"]["filesystem"]
all_fs = []
for k in ("read", "write", "read_file", "write_file", "exec"):
    all_fs.extend(fs.get(k, []))
assert special_ws not in all_fs, "workspace must NOT be granted directly"
assert "/usr/share" not in all_fs, "/usr/share must NOT be granted wholesale"
assert "/tmp" not in all_fs, "whole /tmp must NOT be granted"
assert agent_home in fs["read"] and agent_home in fs["write"]
assert agent_tmp in fs["read"] and agent_tmp in fs["write"]
PY
pass "claude TOML escaping, 0600/0700 perms, secret isolation, egress.anthropic, filesystem invariants"

# ---- Section 4: Codex symlink canonicalization, nested sandbox disable, non-codex MCP passthrough ----

FAKE_NM="${TEST_ROOT}/npm-global/lib/node_modules/@openai/codex/bin"
FAKE_BIN="${TEST_ROOT}/npm-global/bin"
mkdir -p "${FAKE_NM}" "${FAKE_BIN}"
printf '#!/usr/bin/env node\nconsole.log("ok");\n' > "${FAKE_NM}/codex.js"
chmod 0755 "${FAKE_NM}/codex.js"
ln -s "../lib/node_modules/@openai/codex/bin/codex.js" "${FAKE_BIN}/codex"

CAP_CODEX="${TEST_ROOT}/cap-codex.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_CODEX}" \
  OPENAI_API_KEY="sk-test-codex" \
  "${WRAPPER}" \
  --provider codex --cwd "${DEFAULT_WS}" --agent-id codex-a1 \
  -- "${FAKE_BIN}/codex" app-server >/dev/null

python3 - "${CAP_CODEX}" "${FAKE_NM}/codex.js" "${TEST_ROOT}/npm-global/lib/node_modules" <<'PY'
import json, os, stat, sys, tomllib
cap = json.load(open(sys.argv[1]))
expected_js = os.path.realpath(sys.argv[2])
expected_nm = os.path.realpath(sys.argv[3])
parsed = tomllib.loads(cap["config_text"])
cmd = parsed["agent"]["command"]
assert cmd[0] == expected_js, f"expected canonical codex.js, got {cmd[0]}"
assert 'sandbox_mode="danger-full-access"' in cmd, f"missing sandbox_mode flag: {cmd}"
assert "check_for_update_on_startup=false" in cmd
assert cap["argv"][-2:] == ["--", "app-server"]
assert "openai" in parsed.get("egress", {})
assert "anthropic" not in parsed.get("egress", {})
fs = parsed["agent"]["filesystem"]
assert expected_nm in fs["read"] and expected_nm in fs["exec"], "node_modules should be auto-granted"
# Verify no nested overlapping directory grants (strands-box B0102 rejects overlapping read/write/exec roots)
for list_key in ("read", "write", "exec"):
    entries = fs.get(list_key, [])
    for i, a in enumerate(entries):
        for j, b in enumerate(entries):
            if i != j:
                assert not (a == b or a.startswith(b.rstrip("/") + "/")), (
                    f"overlapping {list_key} entries: {a} inside {b}"
                )
codex_home = parsed["agent"]["env"]["CODEX_HOME"]
codex_cfg = os.path.join(codex_home, "config.toml")
assert os.path.isfile(codex_cfg)
assert stat.S_IMODE(os.stat(codex_cfg).st_mode) == 0o600
assert 'sandbox_mode = "danger-full-access"' in open(codex_cfg).read()
PY
pass "codex symlink canonicalization, node_modules auto-grant, nested sandbox disabled"

# Non-codex binary (e.g. stdio MCP helper) under --provider codex must NOT receive -c flags!
CAP_CODEX_MCP="${TEST_ROOT}/cap-codex-mcp.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_CODEX_MCP}" \
  "${WRAPPER}" \
  --provider codex --cwd "${DEFAULT_WS}" --agent-id codex-mcp1 \
  -- /bin/sh -c "true" >/dev/null

python3 - "${CAP_CODEX_MCP}" <<'PY'
import json, sys, tomllib
cap = json.load(open(sys.argv[1]))
parsed = tomllib.loads(cap["config_text"])
assert parsed["agent"]["command"] == ["/bin/sh"], f"unexpected codex flags on /bin/sh: {parsed['agent']['command']}"
PY
pass "non-codex process under --provider codex does not receive bogus -c flags"

# ---- Section 5: OpenCode standalone server ingress & env forwarding ----

CAP_OC="${TEST_ROOT}/cap-opencode.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_OC}" \
  ANTHROPIC_API_KEY="sk-ant-oc" \
  OPENAI_API_KEY="sk-openai-oc" \
  OPENCODE_PASSWORD="ephemeral-pass-123" \
  OPENCODE_CONFIG_CONTENT=$'{"theme":"dark","note":"line1\\nline2"}' \
  "${WRAPPER}" \
  --provider opencode --cwd "${DEFAULT_WS}" --agent-id oc-1 \
  -- /bin/sh serve --port 44123 >/dev/null

python3 - "${CAP_OC}" <<'PY'
import json, platform, sys, tomllib
cap = json.load(open(sys.argv[1]))
parsed = tomllib.loads(cap["config_text"])
assert "anthropic" in parsed.get("egress", {})
assert "openai" in parsed.get("egress", {})
assert parsed["agent"]["env"]["OPENCODE_PASSWORD"] == "ephemeral-pass-123"
assert parsed["agent"]["env"]["OPENCODE_CONFIG_CONTENT"] == '{"theme":"dark","note":"line1\\nline2"}'
if platform.system() == "Linux":
    assert parsed.get("experimental-features", {}).get("ingress") is True
    ing = parsed["agent"].get("ingress", [])
    assert ing == [{"listen": "127.0.0.1:44123", "workload_port": 44123}], f"unexpected ingress: {ing}"
PY
pass "opencode standalone server ingress, dual egress, and JSON env forwarding"

CAP_OC_ZERO="${TEST_ROOT}/cap-opencode-port0.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_OC_ZERO}" \
  "${WRAPPER}" \
  --provider opencode --cwd "${DEFAULT_WS}" --agent-id oc-port0 \
  -- /bin/sh serve --hostname 127.0.0.1 --port 0 >/dev/null

python3 - "${CAP_OC_ZERO}" <<'PY'
import json, platform, sys, tomllib
cap = json.load(open(sys.argv[1]))
parsed = tomllib.loads(cap["config_text"])
if platform.system() == "Linux":
    assert parsed.get("experimental-features", {}).get("ingress") is True
    ing = parsed["agent"].get("ingress", [])
    assert len(ing) == 1, f"expected 1 ingress entry for --port 0: {ing}"
    port = ing[0]["workload_port"]
    assert 1 <= port <= 65535 and ing[0]["listen"] == f"127.0.0.1:{port}", f"bad ingress: {ing}"
    argv = cap["argv"]
    assert "--port" in argv, f"missing --port in argv: {argv}"
    pidx = argv.index("--port")
    assert argv[pidx + 1] == str(port), f"expected rewritten --port {port}, got argv: {argv}"
PY
pass "opencode --port 0 allocates concrete loopback port and rewrites ingress on Linux"

# ---- Section 6: Pi temp paths auto-mount (--extension, --mcp-config, --session) ----

PI_EXT_DIR="$(mktemp -d /tmp/paseo-pi-extension-XXXXXX)"
register_cleanup "${PI_EXT_DIR}"
PI_MCP_DIR="$(mktemp -d /tmp/paseo-pi-mcp-XXXXXX)"
register_cleanup "${PI_MCP_DIR}"
PI_SESS_DIR="$(mktemp -d /tmp/paseo-pi-session-XXXXXX)"
register_cleanup "${PI_SESS_DIR}"
EXTRA_RO_DIR="${TEST_ROOT}/extra-ro"
EXTRA_RW_FILE="${TEST_ROOT}/extra-rw.txt"
mkdir -p "${EXTRA_RO_DIR}"
printf 'export default 1;\n' > "${PI_EXT_DIR}/paseo-integration.mjs"
printf '{"mcpServers":{}}\n' > "${PI_MCP_DIR}/mcp.json"
printf '{}\n' > "${PI_SESS_DIR}/sess.jsonl"
printf 'rw\n' > "${EXTRA_RW_FILE}"

CAP_PI="${TEST_ROOT}/cap-pi.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_PI}" \
  PASEO_EXTRA_READ_PATHS="${EXTRA_RO_DIR}" \
  PASEO_EXTRA_WRITE_PATHS="${EXTRA_RW_FILE}" \
  "${WRAPPER}" \
  --provider pi --cwd "${DEFAULT_WS}" --agent-id pi-1 \
  -- /bin/sh --mode rpc \
     --extension "${PI_EXT_DIR}/paseo-integration.mjs" \
     --mcp-config "${PI_MCP_DIR}/mcp.json" \
     --session "${PI_SESS_DIR}/sess.jsonl" >/dev/null

python3 - "${CAP_PI}" "${PI_EXT_DIR}" "${PI_MCP_DIR}" "${PI_SESS_DIR}" "${EXTRA_RO_DIR}" "${EXTRA_RW_FILE}" <<'PY'
import json, os, sys, tomllib
cap = json.load(open(sys.argv[1]))
ext_d, mcp_d, sess_d, extra_ro, extra_rw = [os.path.realpath(p) for p in sys.argv[2:7]]
parsed = tomllib.loads(cap["config_text"])
fs = parsed["agent"]["filesystem"]
assert ext_d in fs["read"] and ext_d not in fs.get("write", []), "extension dir must be read-only"
assert mcp_d in fs["read"] and mcp_d not in fs.get("write", []), "mcp dir must be read-only"
assert sess_d in fs["read"] and sess_d in fs["write"], "session dir must be read+write"
assert extra_ro in fs["read"] and extra_ro not in fs.get("write", [])
assert extra_rw in fs["read_file"] and extra_rw in fs["write_file"]
assert "/tmp" not in fs["read"] and "/tmp" not in fs["write"]
PY
rm -rf "${PI_EXT_DIR}" "${PI_MCP_DIR}" "${PI_SESS_DIR}"
pass "pi --extension/--mcp-config/--session and PASEO_EXTRA_* mounts"

# ---- Section 7: --kind terminal & --kind command least-privilege + standalone identity fallbacks ----

CAP_TERM="${TEST_ROOT}/cap-term.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_TERM}" \
  ANTHROPIC_API_KEY="dummy-ant-no-inject" \
  OPENAI_API_KEY="dummy-oai-no-inject" \
  "${WRAPPER}" \
  --provider claude --kind terminal --cwd "${DEFAULT_WS}" --agent-id term-1 \
  -- /bin/sh >/dev/null

python3 - "${CAP_TERM}" <<'PY'
import json, platform, shutil, sys, tomllib
cap = json.load(open(sys.argv[1]))
parsed = tomllib.loads(cap["config_text"])
assert "egress" not in parsed, f"terminal kind must not inject LLM egress: {parsed.get('egress')}"
assert cap["argv"] == ["run", "--config", cap["config_path"]], f"empty trailing args mismatch: {cap['argv']}"
if platform.system() == "Linux" and shutil.which("setsid"):
    cmd = parsed["agent"]["command"]
    assert cmd[0].endswith("/setsid") and cmd[1:3] == ["-w", "--"], f"expected setsid -w -- wrapper for Linux interactive terminal shell: {cmd}"
    assert cmd[3] in parsed["agent"]["filesystem"].get("exec", []), f"target shell must be granted exec when launched via setsid: {parsed['agent']['filesystem']}"
PY
pass "--kind terminal omits LLM egress, handles empty trailing args, and applies Linux setsid PTY guard"

# Dedicated test for --kind command normal launch path (with workspace_id + byte-exact stdout check).
CAP_CMD="${TEST_ROOT}/cap-cmd.json"
CMD_STDOUT_FILE="${TEST_ROOT}/cmd-stdout.bin"
CMD_EXPECTED_STDOUT_FILE="${TEST_ROOT}/cmd-stdout.expected"
printf 'COMMAND_PURE_OUT\n' > "${CMD_EXPECTED_STDOUT_FILE}"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_CMD}" \
  STUB_STDOUT_PAYLOAD=$'COMMAND_PURE_OUT\n' \
  ANTHROPIC_API_KEY="dummy-ant-no-inject" \
  OPENAI_API_KEY="dummy-oai-no-inject" \
  "${WRAPPER}" \
  --provider command --kind command --cwd "${DEFAULT_WS}" \
  --agent-id "cmd-ws-setup-abc123" --workspace-id "ws-cmd-1" \
  -- /bin/sh -c "echo ok" >"${CMD_STDOUT_FILE}"

if ! cmp -s "${CMD_EXPECTED_STDOUT_FILE}" "${CMD_STDOUT_FILE}"; then
  fail "--kind command stdout byte mismatch"
else
  python3 - "${CAP_CMD}" "${DEFAULT_WS}" "${CFG_DIR}" <<'PY'
import json, os, sys, tomllib
cap = json.load(open(sys.argv[1]))
expected_ws = os.path.realpath(sys.argv[2])
expected_cfg_dir = os.path.realpath(sys.argv[3])
parsed = tomllib.loads(cap["config_text"])
assert os.path.dirname(cap["config_path"]) == expected_cfg_dir
assert os.path.basename(cap["config_path"]) == f"command-cmd-ws-setup-abc123-{cap['wrapper_pid']}.toml", (
    f"unexpected command config filename: {cap['config_path']}"
)
assert parsed["agent"]["command"] == ["/bin/sh"], f"unexpected command array: {parsed['agent']['command']}"
assert parsed["agent"]["workspace"] == expected_ws
assert cap["argv"][3:] == ["--", "-c", "echo ok"], f"unexpected trailing argv: {cap['argv']}"
assert "egress" not in parsed, f"--kind command must not inject LLM egress: {parsed.get('egress')}"
assert cap["env"]["GRIMSEL_AGENT_ID"] == "paseo-command-cmd-ws-setup-abc123"
assert cap["env"]["GRIMSEL_GROUP_ID"] == "paseo-ws-ws-cmd-1"
assert parsed["grimsel"]["group_id"] == "paseo-ws-ws-cmd-1"
assert cap["env"]["GRIMSEL_CONVERSATION_ID"] == "ws-cmd-1"
PY
  pass "--kind command normal launch path, pure stdout, least-privilege egress, and config naming"
fi

# Dedicated test for standalone GRIMSEL_GROUP_ID="paseo" & GRIMSEL_CONVERSATION_ID fallback.
CAP_FALLBACK_NOWS="${TEST_ROOT}/cap-fallback-nows.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_FALLBACK_NOWS}" \
  "${WRAPPER}" \
  --provider command --kind command --cwd "${DEFAULT_WS}" --agent-id "standalone-agent-1" \
  -- /bin/sh -c true >/dev/null

CAP_FALLBACK_WS="${TEST_ROOT}/cap-fallback-ws.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_FALLBACK_WS}" \
  "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id "standalone-agent-2" --workspace-id "ws-standalone-77" \
  -- /bin/sh -c true >/dev/null

python3 - "${CAP_FALLBACK_NOWS}" "${CAP_FALLBACK_WS}" <<'PY'
import json, sys, tomllib
cap_no_ws = json.load(open(sys.argv[1]))
parsed_no_ws = tomllib.loads(cap_no_ws["config_text"])
assert cap_no_ws["env"]["GRIMSEL_GROUP_ID"] == "paseo", f"expected default group 'paseo', got {cap_no_ws['env']}"
assert parsed_no_ws["grimsel"]["group_id"] == "paseo", f"expected TOML group_id 'paseo', got {parsed_no_ws['grimsel']}"
assert cap_no_ws["env"]["GRIMSEL_CONVERSATION_ID"] == "standalone-agent-1", (
    f"expected conversation_id fallback to agent_id, got {cap_no_ws['env']}"
)

cap_ws = json.load(open(sys.argv[2]))
parsed_ws = tomllib.loads(cap_ws["config_text"])
assert cap_ws["env"]["GRIMSEL_GROUP_ID"] == "paseo-ws-ws-standalone-77"
assert parsed_ws["grimsel"]["group_id"] == "paseo-ws-ws-standalone-77"
assert cap_ws["env"]["GRIMSEL_CONVERSATION_ID"] == "ws-standalone-77"
PY
pass "standalone GRIMSEL_GROUP_ID defaults to 'paseo' without workspace_id and aligns GRIMSEL_CONVERSATION_ID fallback"

# ---- Section 8: Orphan config cleanup (adjacent entity IDs, aged files, symlinks) ----

ORPHAN_CFG_DIR="${TEST_ROOT}/orphan-cfgs"
mkdir -p "${ORPHAN_CFG_DIR}"
DEAD_SAME="${ORPHAN_CFG_DIR}/acp-cleanup-agent-999999.toml"
LIVE_SAME="${ORPHAN_CFG_DIR}/acp-cleanup-agent-$$.toml"
DEAD_OTHER="${ORPHAN_CFG_DIR}/acp-other-agent-999999.toml"
DEAD_SUB="${ORPHAN_CFG_DIR}/acp-cleanup-agent-sub-999999.toml"
AGED_DEAD_SUB="${ORPHAN_CFG_DIR}/acp-cleanup-agent-sub-999997.toml"
AGED_LIVE_SUB="${ORPHAN_CFG_DIR}/acp-cleanup-agent-sub-$$.toml"
DEAD_PREFIX_ADJ="${ORPHAN_CFG_DIR}/acp-my-cleanup-agent-999999.toml"
SYM_TARGET="${TEST_ROOT}/do-not-delete.txt"
SYM_LINK="${ORPHAN_CFG_DIR}/acp-cleanup-agent-999998.toml"
printf 'dead\n' > "${DEAD_SAME}"
printf 'live\n' > "${LIVE_SAME}"
printf 'other\n' > "${DEAD_OTHER}"
printf 'sub\n' > "${DEAD_SUB}"
printf 'aged-dead-sub\n' > "${AGED_DEAD_SUB}"
printf 'aged-live-sub\n' > "${AGED_LIVE_SUB}"
printf 'prefix-adj\n' > "${DEAD_PREFIX_ADJ}"
printf 'keep\n' > "${SYM_TARGET}"
ln -s "${SYM_TARGET}" "${SYM_LINK}"

# Backdate adjacent sub-agent configs by 15 minutes (> default 5-minute stale threshold) to prove
# stale-age cleanup NEVER deletes adjacent entity IDs (`cleanup-agent` vs `cleanup-agent-sub`).
python3 - "${AGED_DEAD_SUB}" "${AGED_LIVE_SUB}" <<'PY'
import os, sys, time
old = time.time() - 900
for p in sys.argv[1:]:
    os.utime(p, (old, old))
PY

CAP_ORPHAN="${TEST_ROOT}/cap-orphan.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${ORPHAN_CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_ORPHAN}" \
  "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id cleanup-agent \
  -- /bin/sh -c true >/dev/null

if [[ ! -e "${DEAD_SAME}" && -f "${LIVE_SAME}" && -f "${DEAD_OTHER}" && -f "${DEAD_SUB}" && -f "${AGED_DEAD_SUB}" && -f "${AGED_LIVE_SUB}" && -f "${DEAD_PREFIX_ADJ}" && -L "${SYM_LINK}" && -f "${SYM_TARGET}" ]]; then
  python3 - "${CAP_ORPHAN}" "${ORPHAN_CFG_DIR}" <<'PY'
import json, os, sys
cap = json.load(open(sys.argv[1]))
expected_dir = os.path.realpath(sys.argv[2])
assert os.path.dirname(cap["config_path"]) == expected_dir
assert os.path.basename(cap["config_path"]) == f"acp-cleanup-agent-{cap['wrapper_pid']}.toml", cap["config_path"]
PY
  pass "orphan cleanup removes dead-PID same-agent config while preserving live PID, adjacent entity IDs (fresh & aged), and symlinks"
else
  fail "orphan cleanup mismatch: dead_same=$(test -e "${DEAD_SAME}" && echo exists || echo gone) live_same=$(test -f "${LIVE_SAME}" && echo ok || echo gone) dead_other=$(test -f "${DEAD_OTHER}" && echo ok || echo gone) dead_sub=$(test -f "${DEAD_SUB}" && echo ok || echo gone) aged_dead_sub=$(test -f "${AGED_DEAD_SUB}" && echo ok || echo gone) aged_live_sub=$(test -f "${AGED_LIVE_SUB}" && echo ok || echo gone) dead_prefix_adj=$(test -f "${DEAD_PREFIX_ADJ}" && echo ok || echo gone)"
fi

# ---- Section 9: Unicode ID ('dev中id') & >96-byte ID deterministic filename generation + cleanup ----

UNICODE_CFG_DIR="${TEST_ROOT}/unicode-cfgs"
mkdir -p "${UNICODE_CFG_DIR}"
# UTF-8 bytes for "dev中id": 'd','e','v',0xe4,0xb8,0xad,'i','d' -> "dev___id"
UNICODE_DEAD="${UNICODE_CFG_DIR}/acp-dev___id-999999.toml"
UNICODE_LIVE="${UNICODE_CFG_DIR}/acp-dev___id-$$.toml"
UNICODE_ADJ="${UNICODE_CFG_DIR}/acp-dev___id-sub-999999.toml"
printf 'dead\n' > "${UNICODE_DEAD}"
printf 'live\n' > "${UNICODE_LIVE}"
printf 'adj\n' > "${UNICODE_ADJ}"
python3 - "${UNICODE_ADJ}" <<'PY'
import os, sys, time
old = time.time() - 900
os.utime(sys.argv[1], (old, old))
PY

CAP_UNICODE="${TEST_ROOT}/cap-unicode.json"
env -i PATH="$PATH" HOME="$HOME" LC_ALL="C.UTF-8" LANG="C.UTF-8" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${UNICODE_CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_UNICODE}" \
  "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id "dev中id" \
  -- /bin/sh -c true >/dev/null

python3 - "${CAP_UNICODE}" "${UNICODE_CFG_DIR}" "${UNICODE_DEAD}" "${UNICODE_LIVE}" "${UNICODE_ADJ}" <<'PY'
import json, os, sys
cap = json.load(open(sys.argv[1]))
cfg_dir, dead_p, live_p, adj_p = sys.argv[2:6]
assert os.path.dirname(cap["config_path"]) == os.path.realpath(cfg_dir)
assert os.path.basename(cap["config_path"]) == f"acp-dev___id-{cap['wrapper_pid']}.toml", (
    f"unexpected unicode config filename: {cap['config_path']}"
)
assert not os.path.exists(dead_p), "dead-PID unicode config should be cleaned up"
assert os.path.isfile(live_p), "live-PID unicode config should be preserved"
assert os.path.isfile(adj_p), "adjacent unicode sub-entity config should be preserved"
PY
pass "unicode agent-id ('dev中id') deterministic UTF-8 byte filename generation & cleanup"

LONG_CFG_DIR="${TEST_ROOT}/long-cfgs"
mkdir -p "${LONG_CFG_DIR}"
LONG_RAW_ID="...long..agent-$(python3 -c 'print("a"*55 + "中"*12 + "b"*30)')"
EXPECTED_LONG_SAFE="$(python3 - "${LONG_RAW_ID}" <<'PY'
import sys
raw = sys.argv[1].encode("utf-8")
allowed = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")
safe = bytes(b if b in allowed else ord("_") for b in raw).decode("ascii")
while ".." in safe:
    safe = safe.replace("..", "_")
safe = safe.lstrip(".")[:96]
assert len(safe) == 96, f"expected 96-byte truncated id, got {len(safe)}"
print(safe, end="")
PY
)"
LONG_DEAD="${LONG_CFG_DIR}/acp-${EXPECTED_LONG_SAFE}-999999.toml"
LONG_LIVE="${LONG_CFG_DIR}/acp-${EXPECTED_LONG_SAFE}-$$.toml"
LONG_ADJ="${LONG_CFG_DIR}/acp-${EXPECTED_LONG_SAFE}-sub-999999.toml"
printf 'dead\n' > "${LONG_DEAD}"
printf 'live\n' > "${LONG_LIVE}"
printf 'adj\n' > "${LONG_ADJ}"

CAP_LONG="${TEST_ROOT}/cap-long.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${LONG_CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_LONG}" \
  "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id "${LONG_RAW_ID}" \
  -- /bin/sh -c true >/dev/null

python3 - "${CAP_LONG}" "${LONG_CFG_DIR}" "${EXPECTED_LONG_SAFE}" "${LONG_DEAD}" "${LONG_LIVE}" "${LONG_ADJ}" <<'PY'
import json, os, sys
cap = json.load(open(sys.argv[1]))
cfg_dir, expected_safe, dead_p, live_p, adj_p = sys.argv[2:7]
assert len(expected_safe) == 96
assert os.path.dirname(cap["config_path"]) == os.path.realpath(cfg_dir)
assert os.path.basename(cap["config_path"]) == f"acp-{expected_safe}-{cap['wrapper_pid']}.toml", (
    f"unexpected long-id config filename: {cap['config_path']}"
)
assert not os.path.exists(dead_p), "dead-PID >96-byte config should be cleaned up"
assert os.path.isfile(live_p), "live-PID >96-byte config should be preserved"
assert os.path.isfile(adj_p), "adjacent >96-byte sub-entity config should be preserved"
PY
pass "long (>96 byte) agent-id deterministic 96-byte truncation, filename generation & cleanup"

# ---- Section 10: Custom GRIMSEL_BOX_CONFIG_DIR ----

CUSTOM_CFG_DIR="${TEST_ROOT}/custom-runtime-cfg-dir"
CAP_CUSTOM_CFG="${TEST_ROOT}/cap-custom-cfg.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CUSTOM_CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_CUSTOM_CFG}" \
  "${WRAPPER}" \
  --provider acp --cwd "${DEFAULT_WS}" --agent-id "custom-cfg-agent" \
  -- /bin/sh -c true >/dev/null

python3 - "${CAP_CUSTOM_CFG}" "${CUSTOM_CFG_DIR}" "${CFG_DIR}" <<'PY'
import json, os, stat, sys, tomllib
cap = json.load(open(sys.argv[1]))
custom_dir = os.path.realpath(sys.argv[2])
other_cfg_dir = os.path.realpath(sys.argv[3])
assert os.path.isdir(custom_dir)
assert stat.S_IMODE(os.stat(custom_dir).st_mode) == 0o700, "custom GRIMSEL_BOX_CONFIG_DIR must be 0700"
assert os.path.dirname(cap["config_path"]) == custom_dir, f"config not under custom dir: {cap['config_path']}"
assert os.path.basename(cap["config_path"]) == f"acp-custom-cfg-agent-{cap['wrapper_pid']}.toml"
assert cap["config_mode"] == "0o600"
assert cap["config_nlink"] == 1
assert cap["config_is_symlink"] is False
parsed = tomllib.loads(cap["config_text"])
box_dir = parsed["box_dir"]
assert not cap["config_path"].startswith(box_dir + "/") and cap["config_path"] != box_dir
for entry in os.listdir(other_cfg_dir):
    assert "custom-cfg-agent" not in entry, f"config leaked into non-custom dir: {entry}"
PY
pass "custom GRIMSEL_BOX_CONFIG_DIR auto-created (0700) and isolates 0600 runtime config"

# ---- Section 11: Independent Managed Grimsel Providers (grimsel-claude, grimsel-codex, grimsel-opencode) ----

# 11a. grimsel-claude with claude-agent-acp -> claude template, preserves original provider in GRIMSEL_AGENT_ID
FAKE_CLAUDE_ACP="${TEST_ROOT}/bin-acp/claude-agent-acp"
mkdir -p "${TEST_ROOT}/bin-acp"
printf '#!/bin/sh\nexit 0\n' > "${FAKE_CLAUDE_ACP}"
chmod 0755 "${FAKE_CLAUDE_ACP}"

CAP_DW_CLAUDE="${TEST_ROOT}/cap-dw-claude.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_DW_CLAUDE}" \
  ANTHROPIC_API_KEY="dummy-ant-managed-claude" \
  "${WRAPPER}" \
  --provider grimsel-claude --cwd "${DEFAULT_WS}" --agent-id dw-cl-1 --workspace-id ws-dw-1 \
  -- "${FAKE_CLAUDE_ACP}" >/dev/null

python3 - "${CAP_DW_CLAUDE}" "${FAKE_CLAUDE_ACP}" <<'PY'
import json, os, sys, tomllib
cap = json.load(open(sys.argv[1]))
expected_cmd = os.path.realpath(sys.argv[2])
parsed = tomllib.loads(cap["config_text"])
assert cap["env"]["GRIMSEL_AGENT_ID"] == "paseo-grimsel-claude-dw-cl-1", cap["env"]
assert parsed["grimsel"]["agent_id"] == "paseo-grimsel-claude-dw-cl-1"
assert os.path.basename(cap["config_path"]) == f"grimsel-claude-dw-cl-1-{cap['wrapper_pid']}.toml"
assert "# Auto-generated by run-paseo-in-grimsel-box.sh" in cap["config_text"]
assert "template claude)" in cap["config_text"]
assert parsed["agent"]["command"] == [expected_cmd]
assert parsed["agent"]["env"]["IS_SANDBOX"] == "1"
assert "CLAUDE_CONFIG_DIR" in parsed["agent"]["env"]
assert "CLAUDE_CODE_TMPDIR" in parsed["agent"]["env"]
assert "anthropic" in parsed.get("egress", {})
assert "openai" not in parsed.get("egress", {})
PY
pass "grimsel-claude maps to claude template, runs claude-agent-acp, and preserves grimsel-claude identity"

# 11b. grimsel-codex with codex-acp (npm symlink -> codex-acp.js) -> codex template, preserves identity
FAKE_CODEX_ACP_NM="${TEST_ROOT}/codex-acp-npm/lib/node_modules/@zed-industries/codex-acp/bin"
FAKE_CODEX_ACP_BIN="${TEST_ROOT}/codex-acp-npm/bin"
mkdir -p "${FAKE_CODEX_ACP_NM}" "${FAKE_CODEX_ACP_BIN}"
printf '#!/usr/bin/env node\nconsole.log("ok");\n' > "${FAKE_CODEX_ACP_NM}/codex-acp.js"
chmod 0755 "${FAKE_CODEX_ACP_NM}/codex-acp.js"
ln -s "../lib/node_modules/@zed-industries/codex-acp/bin/codex-acp.js" "${FAKE_CODEX_ACP_BIN}/codex-acp"

CAP_DW_CODEX="${TEST_ROOT}/cap-dw-codex.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_DW_CODEX}" \
  OPENAI_API_KEY="dummy-openai-managed-codex" \
  "${WRAPPER}" \
  --provider grimsel-codex --cwd "${DEFAULT_WS}" --agent-id dw-cx-1 --workspace-id ws-dw-1 \
  -- "${FAKE_CODEX_ACP_BIN}/codex-acp" >/dev/null

python3 - "${CAP_DW_CODEX}" "${FAKE_CODEX_ACP_NM}/codex-acp.js" <<'PY'
import json, os, sys, tomllib
cap = json.load(open(sys.argv[1]))
expected_js = os.path.realpath(sys.argv[2])
parsed = tomllib.loads(cap["config_text"])
assert cap["env"]["GRIMSEL_AGENT_ID"] == "paseo-grimsel-codex-dw-cx-1", cap["env"]
assert parsed["grimsel"]["agent_id"] == "paseo-grimsel-codex-dw-cx-1"
assert os.path.basename(cap["config_path"]) == f"grimsel-codex-dw-cx-1-{cap['wrapper_pid']}.toml"
assert "template codex)" in cap["config_text"]
cmd = parsed["agent"]["command"]
assert cmd[0] == expected_js, cmd
assert 'sandbox_mode="danger-full-access"' in cmd, cmd
assert "CODEX_HOME" in parsed["agent"]["env"]
assert "openai" in parsed.get("egress", {})
assert "anthropic" not in parsed.get("egress", {})
PY
pass "grimsel-codex maps to codex template, canonicalizes codex-acp symlink, disables nested sandbox, preserves identity"

# 11c. grimsel-opencode with `opencode acp` -> opencode template, stdio (no ingress), preserves identity
FAKE_OPENCODE_BIN="${TEST_ROOT}/bin-acp/opencode"
printf '#!/bin/sh\nexit 0\n' > "${FAKE_OPENCODE_BIN}"
chmod 0755 "${FAKE_OPENCODE_BIN}"

CAP_DW_OC="${TEST_ROOT}/cap-dw-opencode.json"
env -i PATH="$PATH" HOME="$HOME" \
  GRIMSEL_BOX_BIN="${STUB_BIN}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_DW_OC}" \
  ANTHROPIC_API_KEY="sk-ant-dw-oc" \
  OPENAI_API_KEY="sk-openai-dw-oc" \
  "${WRAPPER}" \
  --provider grimsel-opencode --cwd "${DEFAULT_WS}" --agent-id dw-oc-1 --workspace-id ws-dw-1 \
  -- "${FAKE_OPENCODE_BIN}" acp >/dev/null

python3 - "${CAP_DW_OC}" "${FAKE_OPENCODE_BIN}" <<'PY'
import json, os, sys, tomllib
cap = json.load(open(sys.argv[1]))
expected_cmd = os.path.realpath(sys.argv[2])
parsed = tomllib.loads(cap["config_text"])
assert cap["env"]["GRIMSEL_AGENT_ID"] == "paseo-grimsel-opencode-dw-oc-1", cap["env"]
assert parsed["grimsel"]["agent_id"] == "paseo-grimsel-opencode-dw-oc-1"
assert os.path.basename(cap["config_path"]) == f"grimsel-opencode-dw-oc-1-{cap['wrapper_pid']}.toml"
assert "template opencode)" in cap["config_text"]
assert parsed["agent"]["command"] == [expected_cmd]
assert cap["argv"][3:] == ["--", "acp"], cap["argv"]
assert "XDG_CONFIG_HOME" in parsed["agent"]["env"]
assert "ingress" not in parsed.get("agent", {}), "opencode acp uses stdio and must not configure HTTP ingress"
assert "anthropic" in parsed.get("egress", {})
assert "openai" in parsed.get("egress", {})
PY
pass "grimsel-opencode maps to opencode template, runs opencode acp over stdio without ingress, preserves identity"

# ---- Section 12: runtime-manifest.json resolution (explicit env, adjacent bundle, ~/.grimsel/runtimes/current) ----

# 12a. Explicit GRIMSEL_BOX_RUNTIME_MANIFEST resolves strands_box_bin & config_dir without GRIMSEL_BOX_BIN
BUNDLE_DIR="${TEST_ROOT}/runtime-bundle-explicit"
"${PASEO_DIR}/scripts/package_runtime.sh" \
  --output-dir "${BUNDLE_DIR}" \
  --strands-box-bin "${STUB_BIN}" \
  --version "0.2.0-test" \
  --force >/dev/null

CAP_MANIFEST_ENV="${TEST_ROOT}/cap-manifest-env.json"
env -i PATH="$PATH" HOME="${TEST_ROOT}/empty-home" \
  GRIMSEL_BOX_RUNTIME_MANIFEST="${BUNDLE_DIR}/runtime-manifest.json" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_MANIFEST_ENV}" \
  ANTHROPIC_API_KEY="sk-ant-manifest" \
  "${WRAPPER}" \
  --provider grimsel-claude --cwd "${DEFAULT_WS}" --agent-id manifest-env-1 \
  -- "${FAKE_CLAUDE_ACP}" >/dev/null

python3 - "${CAP_MANIFEST_ENV}" <<'PY'
import json, sys, tomllib
cap = json.load(open(sys.argv[1]))
parsed = tomllib.loads(cap["config_text"])
assert parsed["grimsel"]["agent_id"] == "paseo-grimsel-claude-manifest-env-1"
assert "template claude)" in cap["config_text"]
assert "anthropic" in parsed.get("egress", {})
PY
pass "GRIMSEL_BOX_RUNTIME_MANIFEST resolves strands_box_bin, config_dir, and provider_template_map"

# 12b. Adjacent <wrapper-dir>/../runtime-manifest.json works when invoking packaged launcher directly
CAP_MANIFEST_ADJ="${TEST_ROOT}/cap-manifest-adj.json"
env -i PATH="$PATH" HOME="${TEST_ROOT}/empty-home" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_MANIFEST_ADJ}" \
  "${BUNDLE_DIR}/launchers/run-paseo-in-grimsel-box.sh" \
  --provider grimsel-opencode --cwd "${DEFAULT_WS}" --agent-id manifest-adj-1 \
  -- "${FAKE_OPENCODE_BIN}" acp >/dev/null

python3 - "${CAP_MANIFEST_ADJ}" <<'PY'
import json, sys, tomllib
cap = json.load(open(sys.argv[1]))
parsed = tomllib.loads(cap["config_text"])
assert parsed["grimsel"]["agent_id"] == "paseo-grimsel-opencode-manifest-adj-1"
assert "template opencode)" in cap["config_text"]
PY
pass "packaged launcher resolves adjacent ../runtime-manifest.json automatically"

# 12c. ~/.grimsel/runtimes/current/runtime-manifest.json fallback resolution
FAKE_OP_HOME="${TEST_ROOT}/operator-home-current"
mkdir -p "${FAKE_OP_HOME}/.grimsel/runtimes"
ln -s "${BUNDLE_DIR}" "${FAKE_OP_HOME}/.grimsel/runtimes/current"

CAP_MANIFEST_HOME="${TEST_ROOT}/cap-manifest-home.json"
env -i PATH="$PATH" HOME="${FAKE_OP_HOME}" \
  GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
  GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
  GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
  GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
  STUB_CAPTURE_FILE="${CAP_MANIFEST_HOME}" \
  "${WRAPPER}" \
  --provider grimsel-codex --cwd "${DEFAULT_WS}" --agent-id manifest-home-1 \
  -- "${FAKE_CODEX_ACP_BIN}/codex-acp" >/dev/null

python3 - "${CAP_MANIFEST_HOME}" <<'PY'
import json, sys, tomllib
cap = json.load(open(sys.argv[1]))
parsed = tomllib.loads(cap["config_text"])
assert parsed["grimsel"]["agent_id"] == "paseo-grimsel-codex-manifest-home-1"
assert "template codex)" in cap["config_text"]
PY
pass "~/.grimsel/runtimes/current/runtime-manifest.json auto-discovery works"

# 12d. Missing/invalid explicit GRIMSEL_BOX_RUNTIME_MANIFEST fails closed with exit 66
expect_fail "missing explicit GRIMSEL_BOX_RUNTIME_MANIFEST rejected with exit 66" 66 \
  env GRIMSEL_BOX_RUNTIME_MANIFEST="${TEST_ROOT}/no-such-manifest.json" "${WRAPPER}" \
  --provider grimsel-claude --cwd "${DEFAULT_WS}" --agent-id m-fail-1 -- /bin/sh

# ---- Section 13: Linux native filesystem policy `read-write` mode switches TMPDIR to private /tmp ----

# Build a template directory whose claude.toml carries the given [experimental-features] body.
make_native_fs_templates() {
  local dest="$1"
  local body="$2"
  rm -rf "${dest}"
  cp -R "${PASEO_DIR}/configs" "${dest}"
  printf '\n[experimental-features]\n%s\n' "${body}" >> "${dest}/claude.toml"
}

# Run the wrapper against a template dir and capture the stub's view.
run_native_fs_case() {
  local label="$1"
  local tpl_dir="$2"
  local cap="${TEST_ROOT}/cap-nativefs-${label}.json"
  env -i PATH="$PATH" HOME="$HOME" \
    GRIMSEL_BOX_BIN="${STUB_BIN}" \
    GRIMSEL_BOX_TEMPLATE_DIR="${tpl_dir}" \
    GRIMSEL_BOX_STATE_ROOT="${STATE_ROOT}" \
    GRIMSEL_BOX_CONFIG_DIR="${CFG_DIR}" \
    GRIMSEL_BOX_AGENT_HOME_ROOT="${HOME_ROOT}" \
    GRIMSEL_BOX_TMP_ROOT="${TMP_ROOT}" \
    STUB_CAPTURE_FILE="${cap}" \
    "${WRAPPER}" --provider claude --cwd "${DEFAULT_WS}" --agent-id "nativefs-${label}" \
    -- /bin/sh > /dev/null
  printf '%s' "${cap}"
}

assert_native_fs_case() {
  local cap="$1"
  local expect_private_tmp="$2"   # 1 = TMPDIR must be /tmp, 0 = host-bound TMPDIR
  local expect_mode="$3"          # expected native-filesystem-mode in output ("" = absent)
  local expect_policy="$4"        # expected native-filesystem-policy in output ("" = absent)
  python3 - "${cap}" "${TMP_ROOT}" "${expect_private_tmp}" "${expect_mode}" "${expect_policy}" <<'PY'
import json, platform, sys, tomllib
cap = json.load(open(sys.argv[1]))
tmp_root = sys.argv[2]
expect_private = sys.argv[3] == "1"
expect_mode = sys.argv[4]
expect_policy = sys.argv[5]
parsed = tomllib.loads(cap["config_text"])
env = parsed["agent"]["env"]
exp = parsed.get("experimental-features", {})

# The experimental-features pass-through keeps the policy and mode keys verbatim.
if expect_mode:
    assert exp.get("native-filesystem-mode") == expect_mode, f"mode lost: {exp}"
else:
    assert "native-filesystem-mode" not in exp, f"unexpected mode: {exp}"
if expect_policy:
    assert exp.get("native-filesystem-policy") is (expect_policy == "true"), f"policy lost: {exp}"
else:
    assert "native-filesystem-policy" not in exp, f"unexpected policy: {exp}"

fs = parsed["agent"]["filesystem"]
granted = list(fs.get("read", [])) + list(fs.get("write", []))
host_tmp_grants = [p for p in granted if p.startswith(tmp_root)]
if expect_private and platform.system() == "Linux":
    assert env["TMPDIR"] == "/tmp", f"TMPDIR must be private /tmp: {env['TMPDIR']}"
    assert env["CLAUDE_CODE_TMPDIR"] == "/tmp", f"CLAUDE_CODE_TMPDIR: {env['CLAUDE_CODE_TMPDIR']}"
    assert not host_tmp_grants, f"host temp directory must not be granted: {host_tmp_grants}"
else:
    assert env["TMPDIR"].startswith(tmp_root + "/"), f"TMPDIR must stay host-bound: {env['TMPDIR']}"
    assert env["CLAUDE_CODE_TMPDIR"] == env["TMPDIR"]
    assert env["TMPDIR"] in fs["read"] and env["TMPDIR"] in fs["write"], "host TMPDIR must stay granted"
PY
}

TPL_RW="${TEST_ROOT}/tpl-nativefs-rw"
make_native_fs_templates "${TPL_RW}" $'native-filesystem-policy = true\nnative-filesystem-mode = "read-write"'
assert_native_fs_case "$(run_native_fs_case rw "${TPL_RW}")" 1 "read-write" "true"
pass "native read-write mode keeps native-filesystem-mode and switches TMPDIR to private /tmp on Linux"

TPL_RW_SQ="${TEST_ROOT}/tpl-nativefs-rw-sq"
make_native_fs_templates "${TPL_RW_SQ}" $'native-filesystem-policy = true # enable\nnative-filesystem-mode = \'read-write\''
assert_native_fs_case "$(run_native_fs_case rwsq "${TPL_RW_SQ}")" 1 "read-write" "true"
pass "native read-write detection tolerates single quotes and trailing comments"

TPL_FULL="${TEST_ROOT}/tpl-nativefs-full"
make_native_fs_templates "${TPL_FULL}" $'native-filesystem-policy = true\nnative-filesystem-mode = "full"'
assert_native_fs_case "$(run_native_fs_case full "${TPL_FULL}")" 0 "full" "true"
pass "native full mode passes through unchanged and keeps host-bound TMPDIR"

TPL_DEFAULT_MODE="${TEST_ROOT}/tpl-nativefs-default"
make_native_fs_templates "${TPL_DEFAULT_MODE}" $'native-filesystem-policy = true'
assert_native_fs_case "$(run_native_fs_case defmode "${TPL_DEFAULT_MODE}")" 0 "" "true"
pass "native policy without a mode keeps host-bound TMPDIR"

TPL_POLICY_OFF="${TEST_ROOT}/tpl-nativefs-off"
make_native_fs_templates "${TPL_POLICY_OFF}" $'native-filesystem-policy = false\nnative-filesystem-mode = "read-write"'
assert_native_fs_case "$(run_native_fs_case off "${TPL_POLICY_OFF}")" 0 "read-write" "false"
pass "read-write mode without enabled native policy keeps host-bound TMPDIR"

TPL_COMMENTED="${TEST_ROOT}/tpl-nativefs-commented"
make_native_fs_templates "${TPL_COMMENTED}" $'# native-filesystem-policy = true\n# native-filesystem-mode = "read-write"\ningress = false'
assert_native_fs_case "$(run_native_fs_case commented "${TPL_COMMENTED}")" 0 "" ""
pass "commented native filesystem examples do not change TMPDIR"

# ---- Section 14: package_runtime.sh Linux helper consistency ----

PKG_SCRIPT="${PASEO_DIR}/scripts/package_runtime.sh"
make_fake_build_dir() {
  local dir="$1"
  shift
  rm -rf "${dir}"
  mkdir -p "${dir}"
  local name
  for name in "$@"; do
    printf '#!/bin/sh\nexit 0\n' > "${dir}/${name}"
    chmod 0755 "${dir}/${name}"
  done
}

# 14a. A complete Linux build directory packages both binaries and keeps schema_version 1.
BUILD_OK="${TEST_ROOT}/pkg-build-ok"
make_fake_build_dir "${BUILD_OK}" strands-box strands-box-contain-trampoline strands-box-sock-alias
PKG_OK="${TEST_ROOT}/pkg-out-ok"
"${PKG_SCRIPT}" --bin-dir "${BUILD_OK}" --output-dir "${PKG_OK}" --os linux --arch x86_64 \
  --version 9.9.9-test --force > /dev/null
python3 - "${PKG_OK}" <<'PY'
import json, os, sys
root = sys.argv[1]
manifest = json.load(open(os.path.join(root, "runtime-manifest.json")))
assert manifest["schema_version"] == 1, manifest
assert manifest["os"] == "linux" and manifest["version"] == "9.9.9-test"
for name in ("strands-box", "strands-box-contain-trampoline", "strands-box-sock-alias"):
    path = os.path.join(root, "bin", name)
    assert os.path.isfile(path) and os.access(path, os.X_OK), f"{name} missing or not executable"
PY
pass "package_runtime packages Linux binary and trampoline from one build directory with schema_version 1"

# 14b. Missing trampoline in a build directory fails closed for Linux.
BUILD_NO_TRAMP="${TEST_ROOT}/pkg-build-no-tramp"
make_fake_build_dir "${BUILD_NO_TRAMP}" strands-box
expect_fail "package_runtime rejects Linux build directory without trampoline" 1 \
  "${PKG_SCRIPT}" --bin-dir "${BUILD_NO_TRAMP}" --output-dir "${TEST_ROOT}/pkg-out-no-tramp" \
  --os linux --arch x86_64 --force

# 14c. A non-executable trampoline is rejected.
BUILD_NOEXEC="${TEST_ROOT}/pkg-build-noexec"
make_fake_build_dir "${BUILD_NOEXEC}" strands-box strands-box-contain-trampoline
chmod 0644 "${BUILD_NOEXEC}/strands-box-contain-trampoline"
expect_fail "package_runtime rejects non-executable trampoline" 1 \
  "${PKG_SCRIPT}" --bin-dir "${BUILD_NOEXEC}" --output-dir "${TEST_ROOT}/pkg-out-noexec" \
  --os linux --arch x86_64 --force

# 14d. A symlinked trampoline is rejected.
BUILD_LINK="${TEST_ROOT}/pkg-build-link"
make_fake_build_dir "${BUILD_LINK}" strands-box
make_fake_build_dir "${TEST_ROOT}/pkg-other-tramp" strands-box-contain-trampoline
ln -s "${TEST_ROOT}/pkg-other-tramp/strands-box-contain-trampoline" "${BUILD_LINK}/strands-box-contain-trampoline"
expect_fail "package_runtime rejects symlinked trampoline" 1 \
  "${PKG_SCRIPT}" --bin-dir "${BUILD_LINK}" --output-dir "${TEST_ROOT}/pkg-out-link" \
  --os linux --arch x86_64 --force

# 14e. Binary and helper directory from different builds are rejected.
BUILD_A="${TEST_ROOT}/pkg-build-a"
BUILD_B="${TEST_ROOT}/pkg-build-b"
make_fake_build_dir "${BUILD_A}" strands-box strands-box-contain-trampoline
make_fake_build_dir "${BUILD_B}" strands-box strands-box-contain-trampoline
expect_fail "package_runtime rejects binary and helpers from different build directories" 1 \
  "${PKG_SCRIPT}" --strands-box-bin "${BUILD_A}/strands-box" --bin-dir "${BUILD_B}" \
  --output-dir "${TEST_ROOT}/pkg-out-mixed" --os linux --arch x86_64 --force

# 14f. macOS bundles do not need the Linux trampoline.
PKG_DARWIN="${TEST_ROOT}/pkg-out-darwin"
"${PKG_SCRIPT}" --bin-dir "${BUILD_NO_TRAMP}" --output-dir "${PKG_DARWIN}" --os darwin --arch arm64 \
  --version 9.9.9-test --force > /dev/null
python3 - "${PKG_DARWIN}" <<'PY'
import json, os, sys
manifest = json.load(open(os.path.join(sys.argv[1], "runtime-manifest.json")))
assert manifest["schema_version"] == 1 and manifest["os"] == "darwin"
assert not os.path.exists(os.path.join(sys.argv[1], "bin", "strands-box-contain-trampoline"))
PY
pass "package_runtime keeps macOS bundles free of the Linux trampoline requirement"

# 14g. --require-linux-helpers applies the checks to a lone --strands-box-bin.
expect_fail "package_runtime --require-linux-helpers rejects missing trampoline for --strands-box-bin" 1 \
  "${PKG_SCRIPT}" --strands-box-bin "${BUILD_NO_TRAMP}/strands-box" --require-linux-helpers \
  --output-dir "${TEST_ROOT}/pkg-out-require" --os linux --arch x86_64 --force

printf '\nSummary: %d passed, %d failed\n' "${PASS_COUNT}" "${FAIL_COUNT}"
[[ "${FAIL_COUNT}" -eq 0 ]]
