# 项目结构与开发边界

## 1. 目录结构

```text
ProxyForge/
├── main.py                    # FastAPI 入口、路由装配、生命周期与后台巡检
├── proxyforge/                # Controller 服务端包
│   ├── airports/              # 上游机场解析、并发拉取、原子缓存与后台刷新
│   ├── config/                # 模板事务与修订历史、DNS/TUN 校验、Mihomo 基线
│   ├── control/               # Agent 注册/心跳、Job 租约、多节点部署、接管资产、go-gost 编排与 SQLite 存储
│   ├── nodes/                 # 手工节点管理与订阅节点全局混排顺序
│   ├── security/              # 管理凭据/会话、登录限速、安全出站（DNS Pinning / 预算）
│   ├── subscription/          # 订阅总装、多用户配额与极简分流、Mihomo/Sing-box/Surge/Egern/URI 导出
│   └── templates/             # 模板保存、历史恢复与全局导入 Router
├── agent/                     # 独立节点守护程序（仅依赖 Python 3.9+ 标准库）
├── rust/                      # Linux Rust Agent 开发工作区，独立于 Python 安装包
│   ├── protocol/              # v1 请求限制、错误分类、修订摘要与离线任务回放
│   └── agent/                 # 注册、进程锁、HTTPS、清单、任务租约、结果回放与 Helper 客户端
├── static/                    # 原生 ES Module 前端（无构建步骤，修改即生效）
├── scripts/                   # CI 校验、依赖锁定、容器迁移与固定包工具
├── tests/                     # Python 单元/集成测试、Node.js 前端测试与 Mihomo 兼容样例
├── docs/                      # 部署、安全、导出与架构文档
├── requirements/              # 依赖输入（base/dev/lock.in）与开发/工具锁文件
├── data/                      # 运行数据目录（Git / Docker 忽略）
├── Dockerfile / docker-compose.yml
└── requirements.txt           # Controller 生产哈希锁文件
```

根目录中 `MEMORY.md`、`PLAN.md`、`TODO.md`、`AGENTS.md` 与 `.env` 仅限本机使用，已被 `.gitignore`、`.dockerignore` 与隐私脚本禁止提交或打包。

## 2. 核心模块职责

### Controller (`proxyforge/`)

| 模块 | 职责 |
| --- | --- |
| `airports/api.py`, `service.py`, `sources.py`, `parser.py` | 机场管理接口、统一单实例 `AirportService`（12h 节点缓存 / 24h 元信息缓存、来源代次失效、每批 5 并发与 180s 预算）及 YAML/Base64/URI 解析 |
| `config/template_store.py`, `network_config.py`, `mihomo_compat.py` | 文件锁、原子提交、事务恢复、乐观锁 `expected_revision` 与模板历史；基于 Mihomo v1.19.31 的 DNS/TUN 校验基线 |
| `control/control_store.py`, `job_store.py` | SQLite 存储（当前 `CURRENT_SCHEMA = 8` 并在 `_ensure_stage_extensions` 幂等维护扩展表）、Agent 注册/心跳/撤销与 Job 租约队列 |
| `control/deployment_store.py`, `deployment_api.py`, `chain_store.py`, `gost_store.py`, `gost_api.py`, `managed_inventory.py`, `agent_api.py`, `agent_installation.py` | Fernet 加密存储期望配置、单机多节点部署与同端口复用同步、`CLIENT_METADATA_ONLY_FIELDS` 零重启热改、接管资产、go-gost 转发/链/Best-Exit 与 `rewrite_subscription`、`/api/agent/install.sh` 与 `package.tar.gz` 托管 |
| `nodes/api.py`, `ordering.py` | 分享链接解析、手工节点 CRUD（保护托管只读节点）及 `data/node_order.json` 全局排序 |
| `security/runtime_security.py`, `api.py`, `network_security.py`, `outbound_budget.py`, `auth_rate_limit.py` | 管理/订阅凭据分离、HttpOnly 会话、登录限速、独立 Session + DNS Pinning + 显式 CA + 出站预算 |
| `subscription/api.py`, `builder.py`, `minimal_profile.py`, `users.py`, `nodes.py`, `links.py`, `validation.py`, `singbox.py`, `surge.py`, `egern.py` | 主订阅与 `/sub/{user_token}` 多用户 UA 自适应订阅、确定性每用户每节点凭据派生、`subuser:<mark_id>` 内核态流量核算与 60s 后台巡检、五端导出（含 `GEOSITE`/`GEOIP`/`DOMAIN-REGEX` 与 `,no-resolve`）及国旗/中转重写 |
| `templates/api.py` | 模板读取、校验、保存、历史恢复与原子全局导入 |

### Agent (`agent/`)

- **核心进程与通信**：`main.py`、`client.py`（严格 `ALLOWED_ENDPOINTS` 白名单）、`jobs.py`、`job_lease.py`、`system_info.py`（公网 IPv4/IPv6、`bundle_sha256`、`self_upgrade_protocol_version`、`nftables_capable` 上报）。
- **多服务运行时与零中断特权隔离**：`runtime_helper.py`（root Unix Socket `proxyforge-runtime.socket` 隔离特权操作）、`runtime_engine.py`（`RuntimeCoordinator`、`SingboxInstanceManager` 按监听端口组独立托管 `proxyforge-singbox@<key>.service` 且新增/变更单节点不重启同机已有实例、`Caddy` `systemctl reload`、`go-gost` 回环 Web API 增量热同步并保持 Prometheus `epoch`、跨服务端口冲突校验）、`runtime_download.py`（固定 SHA256 下载与 root 持久化 `gh-proxy` 镜像）、`runtime_spec.py`、`self_upgrade.py`（心跳感知 `latest_bundle_sha256`、SHA256 校验与按需平滑重启）。
- **协议与数据面**：`landing_spec.py`（五大抗封锁协议含 Trojan uTLS `client-fingerprint`、同端口 `auth_user` 合并、`split_runtime_configs` 按监听组拆分独立实例配置、`outbound_mode: chain` 1–4 跳 `detour`、多用户 `routing_mark = 0x50460000 | mark_id` 与 `no_user_marks` 降级）、`acme_manager.py`（HTTP-01 / DNS-01）、`caddy_manager.py`（三模伪装站，禁用 HTTP/3 免占 UDP 443）、`adoption.py`（宿主机 `sing-box` / `xray` 扫描接管归还）、`gost_manager.py`（`go-gost` 转发/链/Best-Exit 与回环 Web API 增量同步）、`nft_users.py`（`table inet proxyforge_users` 用户字节计数器）、`traffic_collector.py`（Prometheus + `nftables` 多 epoch 防重启回退增量上报）。

### 前端 (`static/`)

原生 ES Module 控制台（Dub.co 浅色中性风，严禁堆砌静态科普小字）：

- `index.html`、`style.css`、`app.js`：统一侧边栏/移动端抽屉、全局弹窗底栏 (`openModal` / `setModalFooter`)、规则与模板编辑、统一节点排序与地区选择器。
- `agents.js`：服务器卡片、一键安装与引导升级、五协议部署（含同端口复用锁定）、转发与存量接管 UI。
- `sub-users.js`：独立「多用户订阅」面板、配额进度与按服务器分组可视化节点选择器。
- 工具模块：`icons.js`、`html-utils.js`（XSS 转义）、`rule-utils.js`、`share-link-utils.js`、`node-order-utils.js`、`subscription-utils.js`（含纯 JS SVG 二维码）、`network-settings.js`、`template-session.js`、`template-history.js`、`managed-nodes.js`。

## 3. 依赖边界与工程不变量

```text
main.py → airports / nodes / templates / control / config / security / subscription
control → agent/*_spec.py + security
agent   → 仅 Python 3.9+ 标准库及 agent 内部模块（严禁反向导入 proxyforge.*）
```

- **单进程边界**：Controller 为单进程单副本运行（不启多 worker 共享同一 `data/` 目录）。
- **包隔离**：`proxyforge` 子包不得反向导入 `main.py`；`agent/` 不得依赖任何第三方包或 `proxyforge.*`（由 `tests/test_package_boundaries.py` 与 CI `python -S` 矩阵强制校验）。
- **日志与隐私**：服务端错误/校验日志仅记录固定提示与异常类型/数量，禁止输出订阅 URL、Token、私钥、PSK、DNS Secret 或代理密码；前端所有 `innerHTML` 动态字段必须经 `html-utils.js` 转义。
- **数据面隔离**：所有 L4/L7 转发与流量计数由托管 `sing-box` / `go-gost` / `nftables` 执行，Python 仅做控制面编排与增量入库。

## 4. 本地验证命令

```bash
# 后端与 Agent 全量测试
python -m unittest discover -s tests -v

# Agent 纯标准库隔离校验（无需第三方包）
python -S -m compileall -q agent
python -S -m unittest discover -s tests -p test_nft_users.py -v
python -S -m unittest discover -s tests -p test_agent_self_upgrade.py -v

# 前端语法与全量测试
node --test tests/*.test.js

# 静态检查、依赖锁与隐私边界
ruff check --select E9,F63,F7,F82 .
python -m compileall -q main.py proxyforge agent scripts
python scripts/check_dependency_locks.py
python scripts/check_repository_privacy.py
git diff --check
```

依赖锁更新流程见 [依赖锁说明](DEPENDENCIES.md)，容器权限与非 root 演练见 [容器权限说明](CONTAINER_PERMISSIONS.md)，出站安全见 [机场出站 HTTP 说明](OUTBOUND_HTTP.md)。

## Agent v1 迁移基线

`tests/fixtures/agent_v1.json` 保存跨语言样例，所有身份和凭据均为测试占位符。运行 `python -m unittest discover -s tests -p test_migration_baseline.py`，使用临时 SQLite 和进程内 FastAPI 回放，不需要连接远端。新增实现应读取同一 JSON。变更协议时先保留 v1 用例，再增加版本和迁移测试。

- `transport` 列出固定路径、批量例外、POST 请求和响应字节上限、HTTP 错误分类。默认 HTTPS，禁止重定向。注册请求合并 heartbeat 和 registration_extra，消费一次性凭据后不盲目重试。后续 POST 用 Bearer 认证。控制面严格拒绝多余请求字段，客户端应容忍回应中的附加字段。
- 心跳可返回 latest_bundle_sha256。仅 compatible 为真且 job_protocol_version 为 1 时领取任务。当前心跳间隔为 30 秒加 0 至 3 秒抖动，认证失效退出码为 4。能力字段取决于实际可用的本机服务，不能直接照抄样例。
- claim 返回 idle 或 assigned。样例只列执行所需的任务字段。向 /api/agent/jobs/{job_id}/start 和 renew 发送 lease，向 result 发送 lease 加 result 字段，值取 success 或 failure。控制面时间为准，样例时钟为 1000 秒，租约 60 秒，受任务截止时间限制。运行时任务每 10 秒续租，失败或 40 秒未确认时停止继续变更。先落盘再提交，重复提交须保持结果和租约一致。日志绑定 controller、agent_id 和 instance_id，最多 128 条及 256 KiB，不保存租约凭据。
- deployment_revision 对 [id, type, payload] 计算 SHA-256，spec_hash 对 spec 计算。两者都按 Python json.dumps 的 sort_keys=True、紧凑分隔符、默认 ASCII 转义和 UTF-8 编码生成字节。样例包含乱序键和非 BMP 字符。
- 普通运行时任务走 /run/proxyforge-runtime.sock，检查 socket 和对端 UID 均属 root。换行分隔 JSON，请求只含 id、type、payload、deployment_revision，配置动作额外传 deployment。响应最多 8192 字节，含 status、output、error。其他 Helper 动作及批量业务载荷后续分别补样例。

## Rust Agent 开发与验证

根目录的 `Cargo.toml` 定义工作区，`rust-toolchain.toml` 和 `Cargo.lock` 分别固定工具链与依赖。Linux 环境使用以下命令。Python 互通测试需要开发依赖和 OpenSSL，先构建二进制，缺少二进制时 Python 会跳过这组测试。

```bash
cargo fmt --all --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
cargo test --workspace --locked stalled_renewal -- --ignored
cargo build --workspace --locked
.venv/bin/python -m unittest discover -s tests -p test_rust_agent.py -v
```

`tests/test_rust_agent.py` 在回环地址启动临时 HTTP 或 HTTPS 服务，将请求交给 FastAPI 的注册、心跳和任务路由。每个测试使用独立 SQLite、注册身份和配置目录。Rust 与 Python 共享 `tests/fixtures/agent_v1.json`。任务样例覆盖摘要、租约与结果格式，摘要按 Python 规则处理有限浮点数。测试脚本 `tests/fixtures/runtime_vectors.py` 生成经 Python 校验的运行时任务，覆盖配置修订、防篡改和逐动作失租断开。Rust 测试通过临时 Unix 套接字连接 `tests/fixtures/runtime_peer.py`，使用 Python Helper 的请求解析和运行时回执，下载与服务启停均由测试替身完成。

当前二进制默认上报主机、证书摘要、地址和 sing-box 状态。默认不领取任务，所有模式均禁用自动升级。请只使用隔离控制面和独立身份，显式传入 `--config`，避免覆盖现有 Agent 的清单。注册使用 `register --server https://controller.example --token-stdin`，可用 `--ca-file` 指定 PEM 信任根。`--allow-insecure` 仅放行回环 HTTP，HTTPS 始终校验证书。注册失败后保留待确认的配置，先核实控制面是否已消费注册令牌，再处理临时身份。运行时使用 `run --once` 做单次心跳，或使用 `run` 持续上报。凭据被拒绝时退出码为 4。

默认通过本机路由选择 IPv4 和 IPv6 源地址，不发送探测包。`run --probe-public-ip` 仅为缺失的地址族访问 ipify 或 icanhazip，可能向这些服务暴露出口地址。成功结果缓存 10 分钟，失败后 1 分钟内不重复请求。

`run --status-jobs` 可与 `--once` 组合使用。此模式要求控制面支持注册和心跳中的可选布尔字段 `status_jobs_only`，旧 Agent 省略该字段时沿用原行为。Rust 在心跳中发送 `status_jobs_only=true` 和 `job_protocol_version=1`，控制面只接受并分配 `singbox.status`，其他待处理任务保留在队列中。协议不兼容时仅上报清单。普通 `run` 仍声明任务协议版本 0。

每份配置使用独立目录。状态任务开始后，新任务在探测前续租一次，随后将结果原子写入同目录的 `job-results.json`，再向控制面提交。重复领取时使用新租约重发已有结果。文件权限为 0600，最多保存 128 条记录、256 KiB，绑定控制面地址、Agent ID 和实例 ID。文件中不保存令牌。遇到身份不符、格式损坏或不支持的任务类型，Agent 会保留原文件并停止领取。

### sing-box 运行时任务

`run --runtime-jobs` 与 `--status-jobs` 互斥。仅在隔离测试身份上使用。运行时模式要求 HTTPS，支持 Debian 12/13 或 Ubuntu 22.04/24.04 的 amd64、arm64 环境。系统或本机套接字不满足条件时，本轮心跳只上报清单。控制面需支持可选布尔字段 `singbox_jobs_only`，省略时为 false。启用后只允许 `singbox.status`、`singbox.install`、`singbox.start`、`singbox.stop`、`singbox.restart` 和 `singbox.rollback`。安装版本由编译时的 `agent/singbox-release.json` 固定。该模式不领取配置部署或接管任务。

Rust 先校验任务身份、载荷和修订摘要，只向固定的 `/run/proxyforge-runtime.sock` 发送任务 ID、动作、载荷和修订摘要。套接字必须由 root 持有且不允许属主和属组以外的用户写入，内核返回的对端 UID 也必须为 0。请求和响应都以换行结束，响应含换行最多 8192 字节。

Agent 在执行前确认租约。运行时任务每 10 秒续租并更新心跳。续租或心跳失败、协议不兼容、租约过期或 40 秒未获得确认时，Agent 断开套接字。Helper 在下一次检查时停止后续操作，已经开始的系统调用可能先执行完毕。Agent 写盘失败时不提交结果。再次领取相同任务时，Helper 按任务 ID 和修订摘要查找已持久化的成功回执。状态任务和上述运行时任务可以共用一个结果文件。

### 托管模式与离线升级

`run --managed-jobs` 与其他任务模式互斥，沿用运行时模式的 HTTPS、平台和套接字检查。Agent 从 `/opt/proxyforge-agent/` 读取 root 持有且组和其他用户不可写的 `deployment-protocol`、`landing-protocol`、`chain-protocol` 和 `gost-protocol`。值为 1 时才声明对应能力。配置任务额外发送部署快照，Rust 先检查结构、数量和摘要，Python Helper 独立校验完整规格。Helper 请求含换行最多 1.5 MiB。Caddy 和 go-gost 仍由 Python Helper 管理。

- `adopt_scan` 任务和独立命令 `adopt-scan` 使用同一个特权扫描接口。凭据单独分批送到 `/api/agent/adoptions/secrets`，公开清单通过任务结果或 `/api/agent/adoptions` 提交。清单超过 16 KiB 请求预算时报告失败，禁止截断后覆盖原清单。
- `traffic-state.json` 保存 go-gost 回环指标和 Helper 返回的 nftables 计数基线、序号及最多 64 个待确认批次。先落盘再上传，重试复用批次 ID。每个身份须有独立目录。
- go-gost 配置生效后，`best-exit.json` 保存绑定当前身份的探测计划。持续运行时测量入口到出口的 TCP 建连时间与丢包率，控制面负责选择出口。每 12 小时检查证书，按需调用 Helper 续期。单次模式只同步流量，不启动周期任务。
- `upgrade-staged` 需要独占配置锁。管理员预置的 `rust-upgrade` 包含当前和目标二进制的 SHA-256，以空白分隔。Agent 核对运行中程序，向 Helper 发送 `agent.rust_upgrade` 和目标摘要。Helper 独立检查安装目录、文件权限、当前 `proxyforge-agent`、目标 `proxyforge-agent.next` 的摘要及目标 ELF 架构，保留 `proxyforge-agent.previous` 后原子替换并请求重启 Agent。仅允许固定目录下的文件。此命令不下载制品，不接受控制面下发的 Python 包。

### 同机对照

在没有受管运行时的 Linux 开发环境，以普通用户运行 `cargo build --release --workspace --locked` 和 `.venv/bin/python scripts/compare_agents.py`。脚本使用回环 HTTP、临时数据库和独立身份，默认空闲及状态任务各采 3 组，每组 65 秒。RSS 来自 /proc 的进程统计，CPU 按进程时钟滴答计。首个心跳到达时间含启动及本地传输，首次领取请求到达时间是就绪时间上界。心跳到领取的耗时包括控制面处理、回环通信和客户端调度。输出单列控制面耗时，无法单独测出网络往返时间。
