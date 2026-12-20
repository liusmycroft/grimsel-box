# Grimsel Box

[![Website](https://img.shields.io/badge/Website-grimselstack.com-2563eb.svg)](https://grimselstack.com)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

[English](README.md) | 简体中文 | [项目官网 (grimselstack.com)](https://grimselstack.com)

**面向 AI 编程 Agent 的操作系统级安全沙箱运行时，支持单机本地策略与 [Grimsel](https://github.com/liusmycroft/grimsel) 集中式控制面治理。**

项目概览与架构介绍见 [Grimsel 官网（grimselstack.com）](https://grimselstack.com)。

> **Apache-2.0 归属声明**：Grimsel Box 基于 [Strands Box](https://github.com/strands-agents/box)（Apache License 2.0）扩展改造，原始许可证条款与版权声明保留在 [LICENSE](LICENSE) 与 [NOTICE](NOTICE) 中。

## 项目定位

Grimsel Box 在操作系统级沙箱中运行 AI 编程 Agent（如 Claude Code、Codex、OpenCode、Kiro CLI、pi），使每次文件读写、Shell 命令、Python 脚本、网络出站请求和 MCP 工具调用都在 Agent 进程之外经过策略检查后再执行。

它支持两种使用方式：
- **单机本地模式**：通过 `box` CLI 或 `strands-box` 在单机执行本地 [Dogwood](https://github.com/dogwood-policy/dogwood)（`policy.dw`）策略。
- **Grimsel 控制面模式**：接入 [Grimsel](https://github.com/liusmycroft/grimsel) 集中式控制面，实现多 Agent 统一裁决、策略热更新、操作审计、多 Agent 委托约束、跨 Agent 污点追踪，以及 **OpenHands** 与 **Paseo** 开箱即用集成。

## 架构与核心原理

![Grimsel Box 架构图](docs/assets/architecture-zh.svg)

Grimsel Box 自上而下按应用与场景、核心服务与基础底座组织，将 Agent 进程隔离在操作系统沙箱内，并在进程外完成策略裁决与边界防护：

- **应用与场景（`box` CLI / 宿主平台集成）**：支持通过交互式 `box` CLI 在单机运行本地策略、接入 Grimsel 控制面集中治理，以及 **OpenHands** 容器隔离、**Paseo** 受管运行与主流编程 Agent 适配模板。
- **核心服务（`strands-box` / `grimsel-docker-proxy`）**：由无界面沙箱运行时在 Agent 进程之外拦截每次文件读写、Shell 与 Python 命令、网络建连、HTTP 外发和 MCP 工具调用，先校验策略再执行。真实模型 API 密钥始终保存在沙箱外部，沙箱内仅使用占位凭证，仅当请求通过策略校验时才由出网网关在边界处替换注入。未配置远端地址时直接求值本地 `policy.dw`；配置 `[grimsel]` 或 `GRIMSEL_URL` 后交由 Grimsel 控制面集中裁决与审计，控制面不可达时自动阻断（fail-closed）。面对 OpenHands 单机 Docker 模式，由 `grimsel-docker-proxy` 仅对匹配的受管沙箱容器注入嵌套隔离选项并自动签发和吊销独立的沙箱 `Agent Key`，不向应用容器直接暴露宿主机 Docker Socket。
- **基础底座**：基于 Linux user/mount/PID/network namespaces 与 seccomp-BPF（可选启用原生文件系统策略）、macOS Apple silicon Seatbelt、官方 Dogwood 策略引擎，以及 Docker Compose v2 与 Kubernetes 1.33+ 运行环境构建，并支持将出站目录以 `:ro` 只读方式挂载给外部审核守护进程。

## 三组件协作流程

![Grimsel 三组件协作流程](docs/assets/collaboration-zh.svg)

- **上线前验证闭环（`Grimsel ↔ Grimsel Analyzer`）**：调整全局注册表或 `.dw` 策略后，**Grimsel** 编译生成带唯一哈希（`model_hash`）的安全模型包；**Grimsel Analyzer** 从 `GET /v1/verification/bundle` 拉取完整模型包执行 `cvc5` 形式化验证，在上线前阻断存在越权或数据泄露风险的规则。
- **运行时执行闭环（`Grimsel ↔ Grimsel Box`）**：受管 AI Agent 运行在 **Grimsel Box** 沙箱内，每次操作由进程外拦截组件携带限权 `Agent Key`（及可选 `Delegation Permit`）向 `dbox-server` 请求裁决（`POST /v1/decide`），严格按 fail-closed 方式执行，并在完成后通过 `POST /v1/record` 上报结果与文件摘要；需要对外交接文件时，可选的只读守护进程 `dbox-redactor` 以 `:ro` 权限扫描出站目录并调用 `POST /v1/taint/declassify` 受控放行。

## 从源码构建

### 环境前提

- **支持平台**：Linux（`x86_64` / `aarch64`，物理机、Docker Compose v2 或启用 User Namespaces 的 Kubernetes 1.33+）或 macOS（Apple silicon，macOS 15+）。
- **工具链**：[rustup](https://rustup.rs/)（依据 `rust-toolchain.toml` 自动安装 Rust `1.98.1`）；可选安装 [`just`](https://github.com/casey/just)。
- **工作区布局**：`grimsel-box` 通过相对路径依赖同级 `../grimsel` 仓库（`dbox-proto`）；官方 Dogwood 引擎 crate 由 Cargo 直接从 crates.io 拉取。

```text
<workspace-root>/
├── grimsel/        # https://github.com/liusmycroft/grimsel
└── grimsel-box/    # https://github.com/liusmycroft/grimsel-box
```

### 克隆与编译

```sh
git clone https://github.com/liusmycroft/grimsel.git
git clone https://github.com/liusmycroft/grimsel-box.git
cd grimsel-box

cargo fetch --locked

# 编译无界面的 Box Core 二进制到 target/release
cargo build --locked --release -p strands-box -p strands-box-containment

# 可选：启用实验性原生文件系统策略（支持 macOS、Linux ARM64 与 Linux x86-64）
cargo build --locked --release -p strands-box -p strands-box-containment --features native-filesystem-policy

# 编译 Box CLI（box）与 Box Core 辅助二进制到 target/debug
cargo build --locked -p strands-box-cli -p strands-box -p strands-box-containment \
  --bin box --bin strands-box --bin strands-box-sock-alias --bin strands-box-contain-trampoline

# 可选：启用实验性原生文件系统策略编译 Box CLI（box）与辅助二进制
cargo build --locked -p strands-box-cli -p strands-box -p strands-box-containment \
  --features native-filesystem-policy \
  --bin box --bin strands-box --bin strands-box-sock-alias --bin strands-box-contain-trampoline
```

如已安装 [`just`](https://github.com/casey/just)，也可直接使用 `just release` 或 `just build-cli`。

## 使用方法

### 模式一：本地独立运行

使用内置 Profile 与本地 `policy.dw` 策略在单机启动 Agent：

```sh
export PATH="$PWD/target/debug:$PATH"
box profile create claude --with bedrock
cd /path/to/your-project
box run claude
```

如需直接运行自定义 `box.toml`（不启动交互界面）：

```sh
./target/release/strands-box run --config /path/to/box.toml
```

### 模式二：连接 Grimsel 控制面

在 `box.toml` 中添加 `[grimsel]` 配置段（远端模式下可省略 `policy`；令牌仅通过环境变量传入，不写入 TOML 文件）：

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

配置环境变量并启动（仅设置 `GRIMSEL_URL` 也可在无 `[grimsel]` 段时直接启用远端模式）：

```sh
export GRIMSEL_URL="http://127.0.0.1:8080"
export GRIMSEL_AGENT_ID="agent-01"
export GRIMSEL_GROUP_ID="team-dev"
export GRIMSEL_SCOPED_TOKEN="<your-scoped-token>"

./target/release/strands-box run --config /path/to/box.toml -- <agent-args...>
```

常用环境变量：

| 变量名 | 用途 | 默认值与说明 |
| --- | --- | --- |
| `GRIMSEL_URL` | 控制面地址（`http://` 或 `https://`） | 配置后即启用远端模式 |
| `GRIMSEL_AGENT_ID` | 上报给 Grimsel 的 Agent 身份 | 默认取 `[grimsel].agent_id` 或 `box.toml` 的 `name` |
| `GRIMSEL_GROUP_ID` | 策略组 / 作用域 | `"default"` |
| `GRIMSEL_SCOPED_TOKEN` | Agent Key（限权运行时凭证，仅通过环境变量传入） | 对应 `token_env` 默认值 |
| `GRIMSEL_DELEGATION_TOKEN` | Delegation Permit（多 Agent 协作委托凭证，可选） | 对应 `delegation_env` 默认值 |
| `GRIMSEL_TASK_ID` | 委托任务 ID（可选） | 仅通过环境变量传入 |
| `GRIMSEL_CONVERSATION_ID` | 会话关联 ID（可选） | OpenHands 默认读取 `OPENHANDS_CONVERSATION_ID` |
| `GRIMSEL_HEARTBEAT_INTERVAL_SECS` | 心跳间隔（秒） | `15`（须为正整数） |
| `GRIMSEL_BOX_DIR` | 覆盖远端模式状态目录 `box_dir` | 仅远端模式生效，本地模式忽略 |

### OpenHands 与 Paseo 快速集成

- **OpenHands**：构建 `grimsel-box-openhands` 与 `grimsel-docker-proxy` 镜像，通过 Docker Compose 或 Kubernetes 运行隔离沙箱。详见 [deploy/openhands/README.md](deploy/openhands/README.md)。
- **Paseo**：打包运行时并执行 `grimsel paseo` 配对，即可在 Paseo 中使用受管的 `grimsel-claude`、`grimsel-codex`、`grimsel-opencode`。详见 [deploy/paseo/README.md](deploy/paseo/README.md)。

## 测试概览

```sh
# Rust 工作区测试与上游文档清单测试
cargo test --workspace --all-features
cargo test -p strands-box --test site_manifest --all-features

# Go Docker Socket 代理测试
(cd deploy/openhands/docker-socket-proxy && go test -v -race ./...)

# Paseo 包装脚本单元测试
./deploy/paseo/tests/test_wrapper.sh
```

## 生态项目、文档与致谢

- **Grimsel 生态**：[Grimsel](https://github.com/liusmycroft/grimsel)（集中式控制面）· [Grimsel Analyzer](https://github.com/liusmycroft/grimsel-analyzer)（静态策略分析器）· [Grimsel Box](https://github.com/liusmycroft/grimsel-box)（安全沙箱运行时）· [grimselstack.com](https://grimselstack.com)
- **Box 本地参考文档**：[Box CLI 指南](docs/cli/README.md) · [Box Core 指南](docs/user/README.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md)
- **许可证与上游归属**：采用 **Apache-2.0** 协议（见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)），基于上游 [Strands Box](https://github.com/strands-agents/box) 构建，并使用官方 [Dogwood](https://github.com/dogwood-policy/dogwood) 策略语言与引擎。
