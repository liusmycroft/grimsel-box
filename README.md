# Grimsel Box

[![Website](https://img.shields.io/badge/Website-grimselstack.com-2563eb.svg)](https://grimselstack.com)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

English | [简体中文](README_zh.md) | [Website (grimselstack.com)](https://grimselstack.com)

**OS-level security sandbox runtime for AI coding agents, supporting standalone local policies and centralized governance with [Grimsel](https://github.com/liusmycroft/grimsel).**

Explore the architecture, guides, and live overview at [grimselstack.com](https://grimselstack.com).

> **Apache-2.0 Attribution**: Grimsel Box is extended from [Strands Box](https://github.com/strands-agents/box) (Apache License 2.0). Original license terms and copyright notices are preserved in [LICENSE](LICENSE) and [NOTICE](NOTICE).

## What Is Grimsel Box?

Grimsel Box runs AI coding agents (such as Claude Code, Codex, OpenCode, Kiro CLI, or pi) inside an operating-system sandbox so every filesystem access, shell command, Python script, outbound network request, and MCP tool call is checked outside the agent process before execution.

Use it in two ways:
- **Standalone local mode**: Enforce local [Dogwood](https://github.com/dogwood-policy/dogwood) (`policy.dw`) policies on a single machine via the `box` CLI or `strands-box`.
- **Grimsel control-plane mode**: Connect to [Grimsel](https://github.com/liusmycroft/grimsel) for centralized policy decisions, dynamic policy updates, audit logging, multi-agent delegation, cross-agent taint tracking, and turnkey integrations for **OpenHands** and **Paseo**.

## Architecture & How It Works

![Grimsel Box Architecture](docs/assets/architecture-en.svg)

Grimsel Box organizes runtime sandboxing and policy enforcement into three layers from user applications and scenarios down to OS containment:

- **Apps & Scenarios (`box` CLI / Host Integrations)**: Supports standalone local execution via the interactive `box` CLI, centralized governance connected to Grimsel, turnkey integrations for **OpenHands** and **Paseo**, and templates for mainstream coding agents.
- **Core Services (`strands-box` / `grimsel-docker-proxy`)**: Runs the headless sandbox runtime to mediate filesystem, shell/Python, L4 network / L7 HTTP, and MCP tool calls outside the agent process before execution. Real API keys stay outside the sandbox and are injected at the egress gateway via placeholder tokens only on policy-permitted requests. Evaluates local `policy.dw` standalone, or delegates decisions and auditing to the Grimsel control plane when `[grimsel]` or `GRIMSEL_URL` is set (fail-closed if unreachable). In container platforms such as OpenHands in local Docker mode, `grimsel-docker-proxy` applies nested-sandbox options and per-sandbox `Agent Key` issuance/revocation only to matched Grimsel sandbox containers without exposing the host Docker socket directly.
- **Infrastructure & Foundation**: Built on Linux user/mount/PID/network namespaces with seccomp-BPF (plus optional native filesystem policy), macOS Seatbelt on Apple silicon, the official Dogwood policy engine, and Docker Compose v2 / Kubernetes 1.33+ with read-only (`:ro`) outbox mounting for external review.

## How the Three Components Work Together

![Grimsel Three-Component Collaboration](docs/assets/collaboration-en.svg)

- **Pre-Rollout Verification Loop (`Grimsel ↔ Grimsel Analyzer`)**: Before any Global Registry or `.dw` policy change takes effect, **Grimsel** compiles an immutable Security Model Bundle (`model_hash`) and **Grimsel Analyzer** verifies it via `GET /v1/verification/bundle` with `cvc5` SMT proofs, blocking privilege escalation and exfiltration defects prior to rollout.
- **Runtime Enforcement Loop (`Grimsel ↔ Grimsel Box`)**: Every filesystem, shell, network, HTTP, and MCP action inside **Grimsel Box** is intercepted outside the agent process and authorized by `dbox-server` (`POST /v1/decide`) using a scoped `Agent Key` and optional `Delegation Permit`. Decisions are enforced fail-closed, execution results and file digests are reported back (`POST /v1/record`), and optional `dbox-redactor` scans mounted `:ro` outbox files to release approved handoffs via `POST /v1/taint/declassify`.

## Build from Source

### Prerequisites

- **Platform**: Linux (`x86_64` / `aarch64`, bare metal, Docker Compose v2, or Kubernetes 1.33+ with User Namespaces) or macOS (Apple silicon, macOS 15+).
- **Toolchain**: [rustup](https://rustup.rs/) (installs Rust `1.98.1` automatically via `rust-toolchain.toml`); optional [`just`](https://github.com/casey/just).
- **Workspace layout**: `grimsel-box` depends on the sibling `../grimsel` repository (`dbox-proto`); official Dogwood engine crates are fetched automatically from crates.io.

```text
<workspace-root>/
├── grimsel/        # https://github.com/liusmycroft/grimsel
└── grimsel-box/    # https://github.com/liusmycroft/grimsel-box
```

### Clone & Build

```sh
git clone https://github.com/liusmycroft/grimsel.git
git clone https://github.com/liusmycroft/grimsel-box.git
cd grimsel-box

cargo fetch --locked

# Build headless Box Core binaries into target/release
cargo build --locked --release -p strands-box -p strands-box-containment

# Optional: include experimental native filesystem policy (macOS, Linux ARM64, and Linux x86-64)
cargo build --locked --release -p strands-box -p strands-box-containment --features native-filesystem-policy

# Build Box CLI (`box`) and Box Core helpers into target/debug
cargo build --locked -p strands-box-cli -p strands-box -p strands-box-containment \
  --bin box --bin strands-box --bin strands-box-sock-alias --bin strands-box-contain-trampoline

# Optional: build Box CLI (`box`) and helpers with experimental native filesystem policy
cargo build --locked -p strands-box-cli -p strands-box -p strands-box-containment \
  --features native-filesystem-policy \
  --bin box --bin strands-box --bin strands-box-sock-alias --bin strands-box-contain-trampoline
```

If [`just`](https://github.com/casey/just) is installed, you can also run `just release` or `just build-cli`.

## Usage

### Mode 1: Standalone Local Run

Run an agent locally with built-in profiles and local `policy.dw` policies:

```sh
export PATH="$PWD/target/debug:$PATH"
box profile create claude --with bedrock
cd /path/to/your-project
box run claude
```

To run a custom `box.toml` headlessly without the CLI TUI:

```sh
./target/release/strands-box run --config /path/to/box.toml
```

### Mode 2: Connect to the Grimsel Control Plane

Add a `[grimsel]` section to `box.toml` (local `policy` may be omitted in remote mode; secret tokens are passed only through environment variables, never stored in TOML):

```toml
name = "agent-sandbox"
box_dir = "/tmp/grimsel-box-state/agent-sandbox"

[grimsel]
url = "http://127.0.0.1:8080"
agent_id = "agent-01"
group_id = "team-dev"
token_env = "GRIMSEL_SCOPED_TOKEN"
delegation_env = "GRIMSEL_DELEGATION_TOKEN"
conversation_id_env = "OPENHANDS_CONVERSATION_ID"
heartbeat_interval_secs = 15
timeout_secs = 5
strict_record = false
```

Launch with environment variables (setting `GRIMSEL_URL` alone also activates remote mode without a `[grimsel]` section):

```sh
export GRIMSEL_URL="http://127.0.0.1:8080"
export GRIMSEL_AGENT_ID="agent-01"
export GRIMSEL_GROUP_ID="team-dev"
export GRIMSEL_SCOPED_TOKEN="<your-scoped-token>"

./target/release/strands-box run --config /path/to/box.toml -- <agent-args...>
```

Common environment variables:

| Variable | Purpose | Default / Notes |
| --- | --- | --- |
| `GRIMSEL_URL` | Control-plane base URL (`http://` or `https://`) | Activates remote mode when set |
| `GRIMSEL_AGENT_ID` | Agent identity reported to Grimsel | `[grimsel].agent_id` or box `name` |
| `GRIMSEL_GROUP_ID` | Policy group / scope | `"default"` |
| `GRIMSEL_SCOPED_TOKEN` | Agent Key (scoped bearer credential, env-only) | Referenced by `token_env` |
| `GRIMSEL_DELEGATION_TOKEN` | Delegation Permit (multi-agent handoff credential, optional) | Referenced by `delegation_env` |
| `GRIMSEL_TASK_ID` | Delegation task ID (optional) | Environment-only |
| `GRIMSEL_CONVERSATION_ID` | Conversation correlation ID (optional) | OpenHands uses `OPENHANDS_CONVERSATION_ID` |
| `GRIMSEL_HEARTBEAT_INTERVAL_SECS` | Heartbeat interval in seconds | `15` (must be `> 0`) |
| `GRIMSEL_BOX_DIR` | State directory override | Remote mode only; ignored locally |

### OpenHands & Paseo Integrations

- **OpenHands**: Build `grimsel-box-openhands` and `grimsel-docker-proxy` images and deploy with Docker Compose or Kubernetes. See [deploy/openhands/README.md](deploy/openhands/README.md).
- **Paseo**: Package the runtime bundle and pair via `grimsel paseo` to run managed `grimsel-claude`, `grimsel-codex`, and `grimsel-opencode` providers. See [deploy/paseo/README.md](deploy/paseo/README.md).

## Testing

```sh
# Rust workspace tests & upstream site-manifest check
cargo test --workspace --all-features
cargo test -p strands-box --test site_manifest --all-features

# Go Docker socket proxy tests
(cd deploy/openhands/docker-socket-proxy && go test -v -race ./...)

# Paseo wrapper unit tests
./deploy/paseo/tests/test_wrapper.sh
```

## Ecosystem, Documentation & Attribution

- **Grimsel Ecosystem**: [Grimsel](https://github.com/liusmycroft/grimsel) (control plane) · [Grimsel Analyzer](https://github.com/liusmycroft/grimsel-analyzer) (static policy analyzer) · [Grimsel Box](https://github.com/liusmycroft/grimsel-box) (sandbox runtime) · [grimselstack.com](https://grimselstack.com)
- **Box Reference Docs**: [Box CLI Guide](docs/cli/README.md) · [Box Core Guide](docs/user/README.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)
- **License & Upstream**: Licensed under **Apache-2.0** ([LICENSE](LICENSE), [NOTICE](NOTICE)). Built upon [Strands Box](https://github.com/strands-agents/box) and the official [Dogwood](https://github.com/dogwood-policy/dogwood) policy language and engine.
