# Grimsel Box — Paseo Integration Guide

This directory packages the Launch Wrap adapter, minimal-privilege provider templates, runtime bundler, and verification scripts for running Paseo's managed Grimsel providers (`grimsel-claude`, `grimsel-codex`, `grimsel-opencode`) — as well as optional wrapped terminals and commands — inside **Grimsel Box** (`strands-box`) governed by **Grimsel**.

## Layout

```text
deploy/paseo/
├── configs/{claude,codex,opencode,pi,acp}.toml  # Minimal-privilege Box templates
├── wrappers/run-paseo-in-grimsel-box.sh         # Headless Launch Wrap entrypoint
├── scripts/package_runtime.sh                   # Versioned runtime bundle packager
├── scripts/smoke_launch_wrap.sh                 # Live end-to-end smoke test
└── tests/test_wrapper.sh                        # Wrapper unit test suite
```

## Quick Start: Pair Paseo with Grimsel Box

The Grimsel plugin is optional in Paseo: standard Paseo providers (`claude`, `codex`, `opencode`, `pi`) stay untouched, while the three managed Grimsel providers run inside Grimsel Box and fail closed if the runtime or control plane is unavailable.

1. **Build and package the Grimsel runtime bundle** (from the `grimsel-box/` repository root):

```bash
cargo build --locked --release -p strands-box -p strands-box-containment \
  --features strands-box/native-filesystem-policy   # Linux only; runtime stays disabled by default

./deploy/paseo/scripts/package_runtime.sh \
  --output-dir ~/.grimsel/runtimes/0.1.0 \
  --tarball /tmp/grimsel-runtime-0.1.0.tar.gz \
  --force

ln -sfn ~/.grimsel/runtimes/0.1.0 ~/.grimsel/runtimes/current
```

2. **Pair Paseo with Grimsel**:

```bash
grimsel paseo
```

This writes pairing state under `~/.grimsel/` so the Paseo plugin automatically discovers the Grimsel control plane and `~/.grimsel/runtimes/current/runtime-manifest.json`.

3. **Launch a managed provider in Paseo**:

Select **Claude Code · Grimsel**, **Codex · Grimsel**, or **OpenCode · Grimsel** in Paseo. The wrapper runs headless `strands-box` so `stdout` stays clean for ACP JSON-RPC and PTY streams, isolates per-agent state, `HOME`, and `TMPDIR`, and injects `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` via phantom-token egress routes.

## Managed Providers & Wrapper Usage

| Provider / Kind | Template | Notes |
| --- | --- | --- |
| `grimsel-claude` / `claude` | `claude.toml` | Runs `claude-agent-acp` (or `claude`) with isolated config/tmp dirs and Anthropic phantom-token egress |
| `grimsel-codex` / `codex` | `codex.toml` | Runs `codex-acp` (or `codex`) with Codex's inner sandbox disabled and OpenAI phantom-token egress |
| `grimsel-opencode` / `opencode` | `opencode.toml` | Runs `opencode acp` over stdio with isolated XDG dirs and Anthropic/OpenAI phantom-token egress |
| `pi` | `pi.toml` | Runs Pi with isolated agent config and narrow Paseo helper path mounts |
| `acp` / `--kind terminal` / `--kind command` | `acp.toml` | Minimal baseline for custom ACP agents, terminals, and commands (no LLM key injection by default) |

Paseo invokes the wrapper directly without shell expansion:

```text
run-paseo-in-grimsel-box.sh \
  --provider <provider-id> \
  --cwd <abs-workspace-dir> \
  --agent-id <agent-id> \
  [--workspace-id <workspace-id>] \
  [--kind <agent|terminal|command>] \
  -- <command> [args...]
```

**Platform notes**:
- **Linux**: Uses private namespaces and seccomp-BPF (requires unprivileged user namespaces enabled on the host).
- **macOS (Apple silicon)**: Uses Seatbelt sandboxing and portable Bash 3.2+ path handling.

**Native filesystem policy (Linux)**: Linux runtime bundles are built with the `native-filesystem-policy` Cargo feature, disabled until a template enables it. Add this table to a provider template under `configs/` (the wrapper copies the `[experimental-features]` table verbatim, including `native-filesystem-mode`):

```toml
[experimental-features]
native-filesystem-policy = true
native-filesystem-mode = "read-write"   # or "full" (needs BPF LSM, BTF, CAP_BPF and CAP_PERFMON)
```

When the template enables `native-filesystem-policy` with `native-filesystem-mode = "read-write"` on Linux, the wrapper sets the workload's `TMPDIR` to `/tmp` (the sandbox's private `tmpfs`, where native deletes and renames work) and does not grant the per-agent host temporary directory. Every other configuration keeps the host-bound `TMPDIR`. Set `GIT_OPTIONAL_LOCKS=0` and `PYTHONDONTWRITEBYTECODE=1` for tools that would otherwise rename files in the workspace. See `docs/user/native-filesystem-policy.md` for the mode semantics.

`package_runtime.sh` on Linux requires `strands-box` and `strands-box-contain-trampoline` from the same build output directory (`--bin-dir` or `target/{release,debug}`) and fails when the trampoline is missing, not executable, a symlink, or from a different directory. Pass `--require-linux-helpers` to apply the same checks to `--strands-box-bin`.

## Common Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `GRIMSEL_URL` | `http://127.0.0.1:8080` | Grimsel control-plane URL (`http://` or `https://`) |
| `GRIMSEL_AGENT_ID` | `paseo-<provider>-<agent_id>` | Agent identity reported to Grimsel |
| `GRIMSEL_GROUP_ID` | `paseo-ws-<workspace_id>` or `paseo` | Policy group / scope |
| `GRIMSEL_CONVERSATION_ID` | `<workspace_id>` or `<agent_id>` | Conversation correlation ID |
| `GRIMSEL_SCOPED_TOKEN` | *(injected by Paseo plugin)* | Scoped bearer token for control-plane requests |
| `GRIMSEL_DELEGATION_TOKEN` | *(optional)* | Multi-agent delegation token |
| `GRIMSEL_BOX_DIR` | `<state_root>/<agent_id>` | Per-agent Grimsel Box state directory |
| `GRIMSEL_BOX_RUNTIME_MANIFEST` | auto-discovered | Explicit path to `runtime-manifest.json` |
| `GRIMSEL_BOX_BIN` | auto-discovered | Explicit path to `strands-box` binary |
| `GRIMSEL_BOX_TEMPLATE_DIR` | manifest or `configs/` | Directory containing provider `.toml` templates |
| `GRIMSEL_BOX_STATE_ROOT` | `/tmp/grimsel-box-paseo-state` | Parent directory for per-agent state dirs |
| `GRIMSEL_BOX_CONFIG_DIR` | `/tmp/grimsel-box-paseo-configs` | Directory for generated runtime configs (outside `GRIMSEL_BOX_DIR`) |
| `GRIMSEL_BOX_AGENT_HOME_ROOT` | `/tmp/grimsel-box-paseo-home` | Parent directory for isolated per-agent `HOME` |
| `GRIMSEL_BOX_TMP_ROOT` | `/tmp/grimsel-box-paseo-tmp` | Parent directory for isolated per-agent `TMPDIR` |
| `GRIMSEL_BOX_PASSTHROUGH_ENV` | *(empty)* | Comma-separated extra non-secret env var names to forward |
| `PASEO_EXTRA_READ_PATHS` | *(empty)* | Colon-separated extra absolute read-only paths |
| `PASEO_EXTRA_WRITE_PATHS` | *(empty)* | Colon-separated extra absolute read-write paths |

## Verification & Testing

Run syntax checks and the wrapper unit test suite from `grimsel-box/`:

```bash
bash -n deploy/paseo/wrappers/run-paseo-in-grimsel-box.sh
bash -n deploy/paseo/scripts/package_runtime.sh
bash -n deploy/paseo/tests/test_wrapper.sh
bash -n deploy/paseo/scripts/smoke_launch_wrap.sh

./deploy/paseo/tests/test_wrapper.sh
```

To run the live end-to-end smoke test against a running Grimsel control plane (`dbox-server`):

```bash
export GRIMSEL_URL="http://127.0.0.1:8080"
export GRIMSEL_ADMIN_TOKEN="<your-admin-token>"
./deploy/paseo/scripts/smoke_launch_wrap.sh
```
