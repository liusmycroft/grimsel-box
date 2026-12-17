# Grimsel Box — OpenHands 部署与使用指南

本目录提供将 **Grimsel Box** 接入 OpenHands 所需的镜像构建文件、安全 Docker Socket 代理、Docker Compose 模板与 Kubernetes PodTemplate，让 Claude Code、Codex、OpenCode 等 ACP Agent 在非特权嵌套沙箱内运行，并由 **Grimsel** 控制面统一执行策略裁决、审计与多 Agent 治理。

## 1. 目录结构与工作原理

```text
grimsel-box/deploy/openhands/
├── Dockerfile                         # 基于官方 OpenHands agent-server 扩展的运行时镜像
├── configs/{claude,codex,opencode}.toml  # 面向三种 ACP Agent 的 [grimsel] 配置模板
├── wrappers/run-acp-in-grimsel-box.sh # 无 TUI 启动脚本，保证 ACP stdout 零污染
├── docker-socket-proxy/               # 专用 Docker Unix Socket 代理（grimsel-docker-proxy）
├── docker-compose.openhands-app.yml   # 完整 OpenHands App + grimsel-docker-proxy 栈（推荐）
├── docker-compose.example.yml         # 单容器本地联调模板
└── k8s-sandbox-spec.yaml              # Kubernetes Custom Sandbox Spec PodTemplate
```

工作方式概要：
- **纯净 ACP 通道**：包装脚本 `/usr/local/bin/run-acp-in-grimsel-box.sh` 调用无 TUI 的 `strands-box run`，确保 OpenHands 的 ACP JSON-RPC 帧在 `stdin`/`stdout` 上不被状态栏或日志干扰。
- **非特权嵌套隔离**：外层容器以非 root 用户（UID/GID `10001`）运行，不开启 `privileged: true`，仅放行内层创建 Linux namespaces 与 `/proc` 所需的最小权限；实际 syscall 与文件系统限制由 Grimsel Box 在内层沙箱施加。
- **凭据不出沙箱**：若注入 `ANTHROPIC_API_KEY` 或 `OPENAI_API_KEY`，包装脚本会自动生成临时幻影令牌路由，真实 API 密钥只留在沙箱外的可信出网网关中。

## 2. 构建镜像

### 构建 `grimsel-box-openhands` 镜像

镜像构建需要同时访问同级 `grimsel/` 与 `grimsel-box/` 目录，请在包含两者的父工作区根目录执行：

```bash
cd <workspace-root>

docker build \
  --build-arg INSTALL_CLAUDE_ACP=true \
  --build-arg INSTALL_CODEX_ACP=true \
  --build-arg INSTALL_OPENCODE=true \
  -f grimsel-box/deploy/openhands/Dockerfile \
  -t grimsel-box-openhands:local \
  .
```

按需禁用不需要的 Agent 时，将对应 `INSTALL_*` 参数设为 `false`。生产环境建议推送后以不可变镜像摘要（`@sha256:...`）固定版本。

### 构建 `grimsel-docker-proxy` 镜像（可选单独构建）

使用下文的 `docker-compose.openhands-app.yml` 时会自动构建该代理镜像；如需单独构建：

```bash
docker build \
  -f grimsel-box/deploy/openhands/docker-socket-proxy/Dockerfile \
  -t grimsel-docker-proxy:local \
  grimsel-box/deploy/openhands/docker-socket-proxy
```

## 3. 方式一：单机 OpenHands App + `grimsel-docker-proxy`（推荐）

官方 `ghcr.io/openhands/openhands:latest` 在本地 Docker 模式下默认不会为动态沙箱设置嵌套隔离参数。通过 `grimsel-docker-proxy` 代理 Docker Socket，无需修改 OpenHands 源码即可实现：
- OpenHands App 不直接挂载宿主机 `/var/run/docker.sock`，仅连接受限代理 Socket。
- 仅对匹配的 `grimsel-box-openhands` 沙箱容器注入嵌套隔离选项与状态 tmpfs，拒绝特权容器、危险挂载与跨服务操作。
- 自动在每个沙箱创建时向 Grimsel 签发独立 Scoped Token 与 Agent ID，在沙箱销毁时自动吊销。

前置条件：先在宿主机启动 Grimsel 控制面（默认监听 `http://127.0.0.1:8080`），并准备好管理员令牌。

在 `grimsel-box/deploy/openhands/` 目录执行：

```bash
cd <workspace-root>/grimsel-box/deploy/openhands

export GRIMSEL_URL='http://host.docker.internal:8080'
export GRIMSEL_GROUP_ID='openhands'
export GRIMSEL_ADMIN_TOKEN='<your-admin-token>'
# 可选：为动态沙箱挂载本地工作目录
# export SANDBOX_VOLUMES='/path/to/repo:/workspace:rw'

docker compose -f docker-compose.openhands-app.yml up -d --build
docker compose -f docker-compose.openhands-app.yml ps
```

确认 `grimsel-docker-proxy` 与 `openhands-app` 均达到 `(healthy)` 后，访问 `http://127.0.0.1:3000` 即可使用 OpenHands。如需运行代理单元测试：

```bash
(cd docker-socket-proxy && go test -v -race ./...)
```

## 4. 方式二：单容器 Docker Compose 联调

适合直接测试单个 `grimsel-box-openhands` 容器接入 Grimsel 控制面。在 `grimsel-box/deploy/openhands/` 目录执行：

```bash
cd <workspace-root>/grimsel-box/deploy/openhands

# ./workspace 挂载给容器内 UID/GID 10001 使用
mkdir -p workspace
sudo chown -R 10001:10001 workspace

export GRIMSEL_URL='http://host.docker.internal:8080'
export GRIMSEL_GROUP_ID='team-dev'
export GRIMSEL_SCOPED_TOKEN='<your-scoped-token>'
export OPENHANDS_CONVERSATION_ID='conv-local-001'
# 可选：模型 API 密钥（通过幻影令牌代理注入）
# export ANTHROPIC_API_KEY='<your-anthropic-key>'
# export OPENAI_API_KEY='<your-openai-key>'
# 可选：多 Agent 委托联调
# export GRIMSEL_TASK_ID='<task-id>'
# export GRIMSEL_DELEGATION_TOKEN='<your-delegation-token>'

docker compose -f docker-compose.example.yml run --rm --entrypoint "" grimsel-openhands \
  /usr/local/bin/run-acp-in-grimsel-box.sh claude
```

将末尾参数 `claude` 替换为 `codex` 或 `opencode` 即可切换对应 Agent。Compose v2 模板已配置 `seccomp:unconfined`、`apparmor:unconfined`、`systempaths=unconfined` 以及带 `exec` 权限的 `/tmp/grimsel-box-state` tmpfs，无需开启 `privileged: true`。

## 5. 方式三：Kubernetes 部署与 Custom Sandbox Spec

适用于在 OpenHands Kubernetes Runtime 中注册自定义沙箱规格。

### 集群前置要求

- Kubernetes 1.33+，且节点与准入策略允许 Pod 级 `hostUsers: false`、容器级 `procMount: Unmasked` 与外层 `seccompProfile.type: Unconfined`。
- 节点可拉取已推送的 `grimsel-box-openhands` 镜像（推荐使用 `@sha256:...` 不可变摘要）。

### 创建命名空间与 Secret

```bash
kubectl create namespace grimsel-sandboxes

kubectl -n grimsel-sandboxes create secret generic grimsel-sandbox \
  --from-literal=scoped-token='<your-scoped-token>' \
  --from-literal=delegation-token="${GRIMSEL_DELEGATION_TOKEN:-}" \
  --from-literal=task-id="${GRIMSEL_TASK_ID:-}" \
  --from-literal=anthropic-api-key="${ANTHROPIC_API_KEY:-}" \
  --from-literal=openai-api-key="${OPENAI_API_KEY:-}"
```

### 配置并校验 PodTemplate

编辑 `k8s-sandbox-spec.yaml`，替换镜像摘要、`GRIMSEL_URL`（指向集群内 `dbox-server` Service）与 `GRIMSEL_GROUP_ID`，保持以下关键字段不变：
- 镜像默认入口不覆盖（`tini -- /usr/local/bin/openhands-agent-server`），工作目录为 `/workspace`。
- UID / GID / `fsGroup` 固定为 `10001`（`openhands`），保持非 root、非特权与 `capabilities.drop: ["ALL"]`。
- 挂载三个独立卷：`/workspace`、`/tmp/grimsel-box-state`（允许 `exec`）、`/tmp/grimsel-agent-home`。

在 OpenHands Super Admin 中按 `k8s-sandbox-spec.yaml` 注册 Custom Sandbox Spec 前，可先执行服务端 dry-run 校验：

```bash
kubectl -n grimsel-sandboxes create --dry-run=server -f k8s-sandbox-spec.yaml
```

### 可选：原生文件策略与最小化 `Localhost` seccomp 配置

镜像与发行产物缺省编入 `native-filesystem-policy` Cargo 特性，但运行时缺省关闭。在 `/etc/grimsel-box/<agent>.toml` 的 `[grimsel]` 之前取消注释即可开启（`configs/*.toml` 中已提供注释示例）：

```toml
[experimental-features]
native-filesystem-policy = true
native-filesystem-mode = "read-write"
```

`read-write` 模式不依赖 BPF LSM、BTF、`CAP_BPF` 与 `CAP_PERFMON`（Linux 5.15 LTS 起），可直接用于 `capabilities.drop: ["ALL"]` 与 `hostUsers: false` 的 Pod；宿主绑定路径（如 `/workspace`）上的删除与改名会被拒绝，沙箱私有 `/tmp` 内的删除与改名可用。`full` 模式需要 `CAP_BPF` 与 `CAP_PERFMON`，容器与 K8s 部署不应开启。

将外层 `Unconfined` seccomp 收紧为 `deploy/openhands/seccomp-grimsel-box.json`：

- Docker / Compose：`docker run --security-opt seccomp=/absolute/path/seccomp-grimsel-box.json ...`，或在 `docker-compose.example.yml` 中把 `seccomp:unconfined` 换成 `seccomp:./seccomp-grimsel-box.json`。`grimsel-docker-proxy` 的 `INJECT_SECURITY_OPT` 以逗号分隔，无法携带 JSON 内容，经代理动态创建的沙箱继续使用 `seccomp=unconfined`。
- Kubernetes：把文件放到每个节点的 `/var/lib/kubelet/seccomp/profiles/seccomp-grimsel-box.json`，再把 `k8s-sandbox-spec.yaml` 中的 `seccompProfile` 改为 `type: Localhost` 与 `localhostProfile: profiles/seccomp-grimsel-box.json`（模板内有逐步注释）。`examples/cloud-deployments/eks/run.py` 的准入校验目前只接受 `Unconfined`，切换前需同步放宽。
- 校验：`python3 -m json.tool deploy/openhands/seccomp-grimsel-box.json` 与 `python3 deploy/openhands/test_seccomp_profile.py`。

## 6. 在 OpenHands 中配置 ACP 预设与常用变量

建议在 OpenHands 中新增三个专用 ACP Profile，保留原有默认 Profile 以便随时切换：

| Profile 名称 | `acp_server` | 启动命令（`acp_command`） | 容器内配置模板 |
| --- | --- | --- | --- |
| `grimsel-claude` | `claude-code` | `/usr/local/bin/run-acp-in-grimsel-box.sh claude` | `/etc/grimsel-box/claude.toml` |
| `grimsel-codex` | `codex` | `/usr/local/bin/run-acp-in-grimsel-box.sh codex` | `/etc/grimsel-box/codex.toml` |
| `grimsel-opencode` | `custom` | `/usr/local/bin/run-acp-in-grimsel-box.sh opencode` | `/etc/grimsel-box/opencode.toml` |

常用环境变量（均由 `[grimsel]` 与包装脚本自动读取）：

| 环境变量 | 说明 |
| --- | --- |
| `GRIMSEL_URL` | Grimsel 控制面地址（例如 `http://host.docker.internal:8080`） |
| `GRIMSEL_GROUP_ID` | Agent 所属策略组（默认 `openhands`） |
| `GRIMSEL_AGENT_ID` | 可选；省略时自动生成 `oh-<kind>-<conversation_id>` |
| `GRIMSEL_SCOPED_TOKEN` | 沙箱 Scoped Bearer 令牌（推荐由 `grimsel-docker-proxy` 或 K8s Secret 注入） |
| `GRIMSEL_DELEGATION_TOKEN` / `GRIMSEL_TASK_ID` | 可选；多 Agent 委托场景传入委托令牌与任务 ID |
| `OPENHANDS_CONVERSATION_ID` / `GRIMSEL_CONVERSATION_ID` | 会话关联 ID，用于在 Grimsel 控制台按会话追踪 Agent |
| `GRIMSEL_BOX_DIR` | 可选；覆盖沙箱状态目录（默认 `/tmp/grimsel-box-state/<kind>-<conv_id>`） |
| `ANTHROPIC_API_KEY` / `OPENAI_API_KEY` | 可选；模型 API 密钥，通过出网幻影令牌注入，不落入沙箱工作区 |

请确保 Grimsel 策略已放行对应模型 API 域名的出站访问（如 `api.anthropic.com:443`、`api.openai.com:443`）。
