# syntax=docker/dockerfile:1.7
#
# Grimsel Box runtime image for OpenHands Custom Sandbox Spec.
#
# Build context MUST be the parent workspace containing:
#   - grimsel/
#   - grimsel-box/
#
# Example build command (run from the parent workspace root):
#   docker build -f grimsel-box/deploy/openhands/Dockerfile -t grimsel-box-openhands:local .
#
# Optional build args:
#   --build-arg RUST_IMAGE=rust:1.98.1-bookworm
#   --build-arg OPENHANDS_BASE_IMAGE=ghcr.io/openhands/agent-server:latest-python
#   --build-arg OPENHANDS_USER=openhands
#   --build-arg OPENHANDS_UID=10001
#   --build-arg OPENHANDS_GID=10001
#   --build-arg NODE_VERSION=22.21.1
#   --build-arg INSTALL_CLAUDE_ACP=true
#   --build-arg INSTALL_CODEX_ACP=true
#   --build-arg INSTALL_OPENCODE=true

ARG RUST_IMAGE=rust:1.98.1-bookworm
ARG OPENHANDS_BASE_IMAGE=ghcr.io/openhands/agent-server:latest-python

# -----------------------------------------------------------------------------
# Build stage: Build grimsel-box core binaries (strands-box, trampoline, sock-alias)
# -----------------------------------------------------------------------------
FROM ${RUST_IMAGE} AS box-build

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        cmake \
        git \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

# Copy only the sibling path dependencies and grimsel-box sources required by Cargo
# (avoids pulling large host target/ directories into the build stage).
COPY grimsel/Cargo.toml /src/grimsel/Cargo.toml
COPY grimsel/crates/dbox-proto /src/grimsel/crates/dbox-proto
COPY grimsel-box/Cargo.toml grimsel-box/Cargo.lock grimsel-box/rust-toolchain.toml /src/grimsel-box/
COPY grimsel-box/crates /src/grimsel-box/crates

WORKDIR /src/grimsel-box
# Compile the Linux native filesystem policy adapter into the image binaries. It stays disabled
# at runtime until `native-filesystem-policy = true` is set in the box configuration.
# The feature's C guard API is built with the `build-essential` toolchain installed above
# (cc/ar plus libc and Linux kernel headers); no clang BPF toolchain or libbpf is required.
RUN cargo build --locked --release -p strands-box -p strands-box-containment \
    --features strands-box/native-filesystem-policy

# Stage regular, independent executable copies (nlink == 1, non-symlink) for installation.rs
# and trampoline.rs integrity verification.
RUN install -d -m 0755 /out \
    && install -m 0755 target/release/strands-box /out/strands-box \
    && install -m 0755 target/release/strands-box-contain-trampoline /out/strands-box-contain-trampoline \
    && install -m 0755 target/release/strands-box-sock-alias /out/strands-box-sock-alias

# -----------------------------------------------------------------------------
# Runtime stage: Extend official OpenHands agent-server image (preserve native ENTRYPOINT)
# -----------------------------------------------------------------------------
FROM ${OPENHANDS_BASE_IMAGE} AS runtime

ARG INSTALL_CLAUDE_ACP=true
ARG INSTALL_CODEX_ACP=true
ARG INSTALL_OPENCODE=true
ARG NODE_VERSION=22.21.1
ARG OPENHANDS_USER=openhands
ARG OPENHANDS_UID=10001
ARG OPENHANDS_GID=10001

USER root

# Ensure CA certificates and basic download tools exist for Node.js/TLS verification.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && install -d -m 0755 /etc/ca-certificates /usr/local/lib/node_modules

# Ensure Node.js LTS supporting NODE_USE_ENV_PROXY / --use-env-proxy (>= 22.21.0) and npm
# are installed, and ensure /usr/local/bin/node is a regular executable file (not a symlink)
# so static Box [agent.filesystem] exec grants remain valid.
RUN set -eu; \
    NEED_NODE_INSTALL=true; \
    if command -v node >/dev/null 2>&1 \
      && command -v npm >/dev/null 2>&1 \
      && node --help 2>/dev/null | grep -q -- '--use-env-proxy'; then \
      NODE_REAL="$(readlink -f "$(command -v node)")"; \
      if [ -f "${NODE_REAL}" ] && [ -x "${NODE_REAL}" ]; then \
        if [ "${NODE_REAL}" != "/usr/local/bin/node" ] || [ -L /usr/local/bin/node ]; then \
          rm -f /usr/local/bin/node; \
          install -m 0755 "${NODE_REAL}" /usr/local/bin/node; \
        fi; \
        NEED_NODE_INSTALL=false; \
      fi; \
    fi; \
    if [ "${NEED_NODE_INSTALL}" = "true" ]; then \
      ARCH="$(dpkg --print-architecture)"; \
      case "${ARCH}" in \
        amd64) NODE_ARCH="x64" ;; \
        arm64) NODE_ARCH="arm64" ;; \
        *) echo "Unsupported architecture for Node.js LTS install: ${ARCH}" >&2; exit 1 ;; \
      esac; \
      curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" \
        -o /tmp/node.tar.xz; \
      tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 --no-same-owner; \
      rm -f /tmp/node.tar.xz; \
    fi; \
    test -f /usr/local/bin/node && test ! -L /usr/local/bin/node && test -x /usr/local/bin/node; \
    /usr/local/bin/node --version; \
    /usr/local/bin/node --use-env-proxy -e ""; \
    npm --version

# Install requested external ACP CLI agents into /usr/local (binaries in /usr/local/bin,
# packages under /usr/local/lib/node_modules) and ensure non-root readability/executability.
# Remove any pre-existing base-image wrapper shims for the requested binaries so npm global
# installation does not fail with EEXIST (e.g. OpenHands agent-server >= 1.36 ships shims in
# /usr/local/bin pointing to /opt/acp-node, which is outside Box's static filesystem grants).
RUN set -eu; \
    set --; \
    if [ "${INSTALL_CLAUDE_ACP}" = "true" ]; then \
      rm -f /usr/local/bin/claude-agent-acp; \
      set -- "$@" "@agentclientprotocol/claude-agent-acp"; \
    fi; \
    if [ "${INSTALL_CODEX_ACP}" = "true" ]; then \
      rm -f /usr/local/bin/codex-acp; \
      set -- "$@" "@agentclientprotocol/codex-acp"; \
    fi; \
    if [ "${INSTALL_OPENCODE}" = "true" ]; then \
      rm -f /usr/local/bin/opencode; \
      set -- "$@" "opencode-ai"; \
    fi; \
    if [ "$#" -gt 0 ]; then \
      NPM_CONFIG_PREFIX=/usr/local npm install -g --no-audit --no-fund "$@"; \
      npm cache clean --force; \
    fi; \
    if [ "${INSTALL_OPENCODE}" = "true" ] && [ -f /usr/local/lib/node_modules/opencode-ai/postinstall.mjs ]; then \
      node /usr/local/lib/node_modules/opencode-ai/postinstall.mjs; \
      /usr/local/bin/opencode --version; \
    fi; \
    chmod -R a+rX /usr/local/lib/node_modules /usr/local/bin

# Install grimsel-box binaries as regular executable files (strictly no symlinks).
RUN install -d -m 0755 /usr/local/lib/grimsel-box /etc/grimsel-box
COPY --from=box-build --chmod=0755 /out/strands-box /usr/local/lib/grimsel-box/strands-box
COPY --from=box-build --chmod=0755 /out/strands-box-contain-trampoline /usr/local/lib/grimsel-box/strands-box-contain-trampoline
COPY --from=box-build --chmod=0755 /out/strands-box-sock-alias /usr/local/lib/grimsel-box/strands-box-sock-alias

# Verify binary installation contract (regular files, executable, non-symlink).
RUN set -eu; \
    for bin in \
      /usr/local/lib/grimsel-box/strands-box \
      /usr/local/lib/grimsel-box/strands-box-contain-trampoline \
      /usr/local/lib/grimsel-box/strands-box-sock-alias; do \
      test -f "${bin}" && test ! -L "${bin}" && test -x "${bin}"; \
    done

# Install Grimsel Box templates for OpenHands ACP agents and the ACP wrapper script.
COPY --chmod=0644 grimsel-box/deploy/openhands/configs/claude.toml /etc/grimsel-box/claude.toml
COPY --chmod=0644 grimsel-box/deploy/openhands/configs/codex.toml /etc/grimsel-box/codex.toml
COPY --chmod=0644 grimsel-box/deploy/openhands/configs/opencode.toml /etc/grimsel-box/opencode.toml
COPY --chmod=0755 grimsel-box/deploy/openhands/wrappers/run-acp-in-grimsel-box.sh /usr/local/bin/run-acp-in-grimsel-box.sh

# Ensure ${OPENHANDS_USER} exists in /etc/passwd with a valid home directory (required by
# containment floors.rs libc::getpwuid), align /workspace ownership, and pre-create writable
# runtime directories for per-session state, dynamic configs, and isolated agent HOME.
RUN set -eu; \
    if ! getent passwd "${OPENHANDS_USER}" >/dev/null 2>&1; then \
      if getent group "${OPENHANDS_GID}" >/dev/null 2>&1; then \
        TARGET_GID="${OPENHANDS_GID}"; \
      else \
        groupadd --gid "${OPENHANDS_GID}" "${OPENHANDS_USER}"; \
        TARGET_GID="${OPENHANDS_GID}"; \
      fi; \
      useradd --uid "${OPENHANDS_UID}" --gid "${TARGET_GID}" \
        --create-home --home-dir "/home/${OPENHANDS_USER}" \
        --shell /bin/bash "${OPENHANDS_USER}"; \
    fi; \
    USER_ENTRY="$(getent passwd "${OPENHANDS_USER}")"; \
    USER_HOME="$(printf '%s' "${USER_ENTRY}" | cut -d: -f6)"; \
    test -n "${USER_HOME}"; \
    if [ ! -d "${USER_HOME}" ]; then \
      mkdir -p "${USER_HOME}"; \
      chown "${OPENHANDS_USER}" "${USER_HOME}"; \
    fi; \
    mkdir -p /workspace; \
    chown "${OPENHANDS_USER}" /workspace; \
    install -d -m 1777 /tmp/grimsel-box-state /tmp/grimsel-box-configs /tmp/grimsel-agent-home

# Restore the OpenHands non-root runtime user and intentionally leave ENTRYPOINT/CMD untouched
# so `tini -- /usr/local/bin/openhands-agent-server` remains active.
USER ${OPENHANDS_USER}
