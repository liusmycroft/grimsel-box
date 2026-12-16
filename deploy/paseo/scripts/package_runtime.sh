#!/usr/bin/env bash
# Package a versioned Grimsel Runtime bundle (directory and optional .tar.gz tarball)
# for Paseo / `grimsel paseo` auto-discovery.
#
# Layout produced inside <output-dir>:
#   bin/strands-box
#   bin/strands-box-contain-trampoline   (optional Linux helper, included when present)
#   bin/strands-box-sock-alias           (optional Linux helper, included when present)
#   launchers/run-paseo-in-grimsel-box.sh
#   configs/*.toml
#   runtime-manifest.json                (schema_version: 1)

set -euo pipefail

SCRIPT_DIR="$(cd -P "$(dirname "$0")" && pwd -P)"
PASEO_DIR="$(cd -P "${SCRIPT_DIR}/.." && pwd -P)"
REPO_ROOT="$(cd -P "${PASEO_DIR}/../.." 2>/dev/null && pwd -P || true)"

die() {
  printf 'package_runtime: error: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat >&2 <<'EOF'
Usage: package_runtime.sh [options]

Options:
  --output-dir <dir>        Target directory for the packaged Grimsel Runtime bundle
                            (default: <repo>/dist/grimsel-runtime-<version>-<os>-<arch>)
  --tarball <path>          Optional .tar.gz archive path to create from the bundle
  --version <version>       Bundle version string (default: read from Cargo.toml or 0.1.0-dev)
  --bin-dir <dir>           Directory containing strands-box and optional Linux helper binaries
  --strands-box-bin <path>  Explicit path to strands-box binary
  --os <os>                 Override OS identifier (default: linux | darwin)
  --arch <arch>             Override architecture identifier (default: x86_64 | arm64)
  --force                   Replace --output-dir if it already exists
  -h, --help                Show this help message
EOF
}

detect_os() {
  local raw
  raw="$(uname -s | tr '[:upper:]' '[:lower:]')"
  case "${raw}" in
    linux*) printf 'linux' ;;
    darwin*) printf 'darwin' ;;
    *) printf '%s' "${raw}" ;;
  esac
}

detect_arch() {
  local raw
  raw="$(uname -m | tr '[:upper:]' '[:lower:]')"
  case "${raw}" in
    x86_64|amd64) printf 'x86_64' ;;
    aarch64|arm64) printf 'arm64' ;;
    *) printf '%s' "${raw}" ;;
  esac
}

detect_version() {
  local cargo_toml="${REPO_ROOT}/Cargo.toml"
  if [[ -n "${REPO_ROOT}" && -f "${cargo_toml}" ]]; then
    local parsed=""
    if command -v python3 >/dev/null 2>&1; then
      parsed="$(python3 - "${cargo_toml}" <<'PY' 2>/dev/null || true
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    data = tomllib.load(f)
ver = data.get("workspace", {}).get("package", {}).get("version") or data.get("package", {}).get("version")
if isinstance(ver, str) and ver.strip():
    print(ver.strip())
PY
)"
    fi
    if [[ -n "${parsed}" ]]; then
      printf '%s' "${parsed}"
      return 0
    fi
  fi
  printf '0.1.0-dev'
}

OUTPUT_DIR=""
TARBALL_PATH=""
VERSION=""
BIN_DIR=""
STRANDS_BOX_BIN=""
TARGET_OS=""
TARGET_ARCH=""
FORCE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output-dir)
      [[ $# -ge 2 ]] || die "missing value for --output-dir"
      OUTPUT_DIR="$2"
      shift 2
      ;;
    --output-dir=*)
      OUTPUT_DIR="${1#*=}"
      shift
      ;;
    --tarball)
      [[ $# -ge 2 ]] || die "missing value for --tarball"
      TARBALL_PATH="$2"
      shift 2
      ;;
    --tarball=*)
      TARBALL_PATH="${1#*=}"
      shift
      ;;
    --version)
      [[ $# -ge 2 ]] || die "missing value for --version"
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      shift
      ;;
    --bin-dir)
      [[ $# -ge 2 ]] || die "missing value for --bin-dir"
      BIN_DIR="$2"
      shift 2
      ;;
    --bin-dir=*)
      BIN_DIR="${1#*=}"
      shift
      ;;
    --strands-box-bin)
      [[ $# -ge 2 ]] || die "missing value for --strands-box-bin"
      STRANDS_BOX_BIN="$2"
      shift 2
      ;;
    --strands-box-bin=*)
      STRANDS_BOX_BIN="${1#*=}"
      shift
      ;;
    --os)
      [[ $# -ge 2 ]] || die "missing value for --os"
      TARGET_OS="$2"
      shift 2
      ;;
    --os=*)
      TARGET_OS="${1#*=}"
      shift
      ;;
    --arch)
      [[ $# -ge 2 ]] || die "missing value for --arch"
      TARGET_ARCH="$2"
      shift 2
      ;;
    --arch=*)
      TARGET_ARCH="${1#*=}"
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      usage
      die "unknown argument: $1"
      ;;
  esac
done

[[ -n "${TARGET_OS}" ]] || TARGET_OS="$(detect_os)"
[[ -n "${TARGET_ARCH}" ]] || TARGET_ARCH="$(detect_arch)"
[[ -n "${VERSION}" ]] || VERSION="$(detect_version)"

if [[ -z "${OUTPUT_DIR}" ]]; then
  if [[ -n "${REPO_ROOT}" ]]; then
    OUTPUT_DIR="${REPO_ROOT}/dist/grimsel-runtime-${VERSION}-${TARGET_OS}-${TARGET_ARCH}"
  else
    OUTPUT_DIR="${PWD}/grimsel-runtime-${VERSION}-${TARGET_OS}-${TARGET_ARCH}"
  fi
fi

# Resolve strands-box binary & sibling helper directory.
if [[ -n "${STRANDS_BOX_BIN}" ]]; then
  [[ -x "${STRANDS_BOX_BIN}" ]] || die "--strands-box-bin is not executable: ${STRANDS_BOX_BIN}"
  [[ -n "${BIN_DIR}" ]] || BIN_DIR="$(cd -P "$(dirname "${STRANDS_BOX_BIN}")" && pwd -P)"
elif [[ -n "${BIN_DIR}" ]]; then
  STRANDS_BOX_BIN="${BIN_DIR}/strands-box"
  [[ -x "${STRANDS_BOX_BIN}" ]] || die "strands-box not found or not executable in --bin-dir: ${STRANDS_BOX_BIN}"
elif [[ -n "${GRIMSEL_BOX_BIN-}" && -x "${GRIMSEL_BOX_BIN}" ]]; then
  STRANDS_BOX_BIN="${GRIMSEL_BOX_BIN}"
  BIN_DIR="$(cd -P "$(dirname "${STRANDS_BOX_BIN}")" && pwd -P)"
elif [[ -n "${REPO_ROOT}" && -x "${REPO_ROOT}/target/release/strands-box" ]]; then
  BIN_DIR="${REPO_ROOT}/target/release"
  STRANDS_BOX_BIN="${BIN_DIR}/strands-box"
elif [[ -n "${REPO_ROOT}" && -x "${REPO_ROOT}/target/debug/strands-box" ]]; then
  BIN_DIR="${REPO_ROOT}/target/debug"
  STRANDS_BOX_BIN="${BIN_DIR}/strands-box"
else
  die "strands-box binary not found; pass --strands-box-bin or --bin-dir (or build with cargo build --release -p strands-box)"
fi

WRAPPER_SRC="${PASEO_DIR}/wrappers/run-paseo-in-grimsel-box.sh"
CONFIGS_SRC="${PASEO_DIR}/configs"

[[ -f "${WRAPPER_SRC}" ]] || die "wrapper script not found: ${WRAPPER_SRC}"
[[ -d "${CONFIGS_SRC}" ]] || die "configs directory not found: ${CONFIGS_SRC}"

if [[ -e "${OUTPUT_DIR}" ]]; then
  if [[ "${FORCE}" -eq 1 ]]; then
    rm -rf "${OUTPUT_DIR}"
  else
    die "output directory already exists (pass --force to replace): ${OUTPUT_DIR}"
  fi
fi

mkdir -p "${OUTPUT_DIR}/bin" "${OUTPUT_DIR}/launchers" "${OUTPUT_DIR}/configs"

# Copy main strands-box binary + optional Linux helper binaries.
cp -f "${STRANDS_BOX_BIN}" "${OUTPUT_DIR}/bin/strands-box"
chmod 0755 "${OUTPUT_DIR}/bin/strands-box"

INCLUDED_HELPERS=()
for helper in strands-box-contain-trampoline strands-box-sock-alias; do
  if [[ -n "${BIN_DIR}" && -x "${BIN_DIR}/${helper}" ]]; then
    cp -f "${BIN_DIR}/${helper}" "${OUTPUT_DIR}/bin/${helper}"
    chmod 0755 "${OUTPUT_DIR}/bin/${helper}"
    INCLUDED_HELPERS+=("${helper}")
  fi
done

# Copy launcher wrapper script.
cp -f "${WRAPPER_SRC}" "${OUTPUT_DIR}/launchers/run-paseo-in-grimsel-box.sh"
chmod 0755 "${OUTPUT_DIR}/launchers/run-paseo-in-grimsel-box.sh"

# Copy all provider TOML templates.
COPIED_CONFIGS=0
shopt -s nullglob
for cfg in "${CONFIGS_SRC}"/*.toml; do
  cp -f "${cfg}" "${OUTPUT_DIR}/configs/$(basename "${cfg}")"
  chmod 0644 "${OUTPUT_DIR}/configs/$(basename "${cfg}")"
  COPIED_CONFIGS=$((COPIED_CONFIGS + 1))
done
shopt -u nullglob
[[ "${COPIED_CONFIGS}" -gt 0 ]] || die "no .toml templates found under ${CONFIGS_SRC}"

# Write runtime-manifest.json matching exact schema_version 1.
MANIFEST_PATH="${OUTPUT_DIR}/runtime-manifest.json"
if command -v python3 >/dev/null 2>&1; then
  python3 - "${MANIFEST_PATH}" "${VERSION}" "${TARGET_OS}" "${TARGET_ARCH}" <<'PY'
import json, sys
out_path, version, target_os, target_arch = sys.argv[1:5]
manifest = {
    "schema_version": 1,
    "version": version,
    "os": target_os,
    "arch": target_arch,
    "strands_box_bin": "bin/strands-box",
    "paseo_wrapper": "launchers/run-paseo-in-grimsel-box.sh",
    "config_dir": "configs",
    "provider_template_map": {
        "grimsel-claude": "claude",
        "grimsel-codex": "codex",
        "grimsel-opencode": "opencode",
        "claude": "claude",
        "codex": "codex",
        "opencode": "opencode",
        "pi": "pi",
    },
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
    f.write("\n")
PY
elif command -v node >/dev/null 2>&1; then
  node -e '
const fs = require("fs");
const [outPath, version, osName, arch] = process.argv.slice(1);
const manifest = {
  schema_version: 1,
  version,
  os: osName,
  arch,
  strands_box_bin: "bin/strands-box",
  paseo_wrapper: "launchers/run-paseo-in-grimsel-box.sh",
  config_dir: "configs",
  provider_template_map: {
    "grimsel-claude": "claude",
    "grimsel-codex": "codex",
    "grimsel-opencode": "opencode",
    claude: "claude",
    codex: "codex",
    opencode: "opencode",
    pi: "pi",
  },
};
fs.writeFileSync(outPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");
' "${MANIFEST_PATH}" "${VERSION}" "${TARGET_OS}" "${TARGET_ARCH}"
else
  die "python3 or node is required to emit runtime-manifest.json safely"
fi
chmod 0644 "${MANIFEST_PATH}"

if [[ -n "${TARBALL_PATH}" ]]; then
  mkdir -p "$(dirname "${TARBALL_PATH}")"
  tar -czf "${TARBALL_PATH}" -C "${OUTPUT_DIR}" .
fi

printf 'Packaged Grimsel Runtime bundle:\n'
printf '  dir:      %s\n' "${OUTPUT_DIR}"
printf '  manifest: %s\n' "${MANIFEST_PATH}"
printf '  version:  %s (%s/%s)\n' "${VERSION}" "${TARGET_OS}" "${TARGET_ARCH}"
printf '  configs:  %d templates\n' "${COPIED_CONFIGS}"
if [[ "${#INCLUDED_HELPERS[@]}" -gt 0 ]]; then
  printf '  helpers:  %s\n' "${INCLUDED_HELPERS[*]}"
fi
if [[ -n "${TARBALL_PATH}" ]]; then
  printf '  tarball:  %s\n' "${TARBALL_PATH}"
fi
