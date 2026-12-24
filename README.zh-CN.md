# DevEnv Doctor — AI 编程环境诊断医生

**面向 Windows AI 编程用户的本地、只读环境诊断工具。** 它帮助你排查 Codex、Claude Code、MCP 配置、Python、Node.js、npm、npx、uv、uvx 和 Git 的常见问题，不上传配置或凭据。

[下载 v0.2.0](https://github.com/KaizaKi08/DevEnvDoctor/releases/tag/v0.2.0) · [English](README.md) · [安装说明](docs/installation.md) · [安全与隐私](docs/security.md) · [更新日志](CHANGELOG.md) · [问题反馈](https://github.com/KaizaKi08/DevEnvDoctor/issues)

> **v0.2.0 公开测试版（GitHub Pre-release）。** 它不是 Latest 正式版。原生 Windows IPC/Job 集成测试已在过滤管理员 Token（非真正标准用户账户）下通过，便携包也已完成该 Token 下的扫描、取消和退出验证。v0.2.0 的真正标准用户与干净 Windows 来宾验证仍为 **NOT_VERIFIED**。MCP 仅做静态诊断，不验证远程连通性；诊断规则文本目前主要为英文；不自动修复系统；TOCTOU 保留已接受的 A+C 限定残余风险。

![DevEnv Doctor 主界面](docs/screenshots/dashboard-zh.png)

主界面按“基础开发环境 / AI 编程工具 / MCP 配置”三类展示结果，并用“正常 / 警告 / 错误 / 无法确认”统计需要处理的问题。

![MCP 配置诊断详情](docs/screenshots/mcp-details-zh.png)

选择一条诊断可查看诊断依据、可能原因、影响范围、修复步骤、脱敏后的安装位置和官方文档。上图筛选的是 MCP 问题。

![界面操作演示](docs/screenshots/demo.gif)

截图和 GIF 使用人工构造的演示配置，不包含真实用户路径、账户、令牌或 API Key。详见 [docs/screenshots/README.md](docs/screenshots/README.md)。

## 它解决什么问题？

| 真实问题 | DevEnv Doctor 的展示 |
| --- | --- |
| 终端里能用的命令，Codex/Claude Code 却找不到 | 是否在允许的 PATH 中发现、版本是否经过安全验证、程序是否受信任 |
| 修改 MCP 配置后 Server 无法启动 | JSON/TOML 语法、必需字段、传输方式冲突、command/script/cwd 路径、虚拟环境解释器、环境变量引用 |
| 同一个 MCP Server 出现在多个作用域 | 用户级、项目级、本地级定义，并识别重复与冲突 |
| 想知道某个 Server 是否被禁用 | Codex `enabled = false`、Claude Code `disabledMcpServers`、`disabledMcpjsonServers` |
| 远程 MCP URL 配置是否正确 | 只做静态 URL 语法检查，不访问网络，也不声称连通性 |
| 不想被一堆版本信息淹没 | 优先展示问题，支持按类别与状态筛选，详情给出证据和修复步骤 |

## 与相关诊断工具的差异

Claude Code 的 `/doctor` 和 `/mcp`、Codex 的 `codex mcp list` 和 `/mcp`、MCP Inspector、MCP-Scan、mcp-lint、mcp-config-guard 各自解决了部分问题：实时会话/Server 检查、提供商设置、协议调试、安全扫描或 schema lint。DevEnv Doctor 的定位是 **离线、跨客户端、面向 Windows 桌面**：静态检查 Codex/Claude MCP 配置及其依赖的 Python/Node/npm/npx/Git/uv 环境，给出确定性的修复指导，不启动 Server、不执行配置命令、不联网、不读取凭据值。

简要的来源链接对比见 [docs/positioning.md](docs/positioning.md)。

## 支持的工具与诊断范围

| 类别 | 工具 / 配置 | 检查内容 |
| --- | --- | --- |
| 基础开发环境 | Python、Git、Node.js、npm、npx、uv、uvx | 发现、安装位置、通过信任检查时的安全版本验证、PATH 问题 |
| AI 编程工具 | Codex CLI、Claude Code CLI | 发现、位置、可安全验证时的版本、“已发现但未验证”状态 |
| MCP 配置 | Codex、Claude Code | 用户级与项目级配置、静态结构与字段类型、stdio 本地字段、远程 URL 语法、command/script/cwd/解释器路径、环境变量引用、禁用/重复/冲突识别 |

**检查的 MCP 配置文件位置**

- Codex：用户级 `~/.codex/config.toml`；项目级为所选项目的 `.codex/config.toml`（Codex 仅对受信任项目加载项目级配置，本工具不验证信任状态）。
- Claude Code：用户级 `~/.claude.json`；项目级为所选项目的 `.mcp.json`；本地级为 `~/.claude.json` 中所选项目对应条目。
- Claude Code 设置：`~/.claude/settings.json`、所选项目的 `.claude/settings.json` 和 `.claude/settings.local.json` 中的批准/禁用字段。

只有用户主动选择项目目录后，才检查项目级配置；不会递归扫描磁盘。

## 安装

1. 从 [v0.2.0 预发布页](https://github.com/KaizaKi08/DevEnvDoctor/releases/tag/v0.2.0) 下载 Windows x64 便携包。文件名为 `DevEnvDoctor-v0.2.0-windows-x64.zip`。
2. 将完整的 `DevEnvDoctor` 文件夹解压到本地固定磁盘，运行 `DevEnvDoctor.exe`。请保持文件夹完整，不要直接运行 `DevEnvDoctorWorker.exe`。
3. 干净的 Windows 安装需要官方 Microsoft Visual C++ v14 Redistributable (x64)；v0.1.1 验证使用 14.52.37025。程序不会自动安装它。
4. 不需要单独安装 Python。

v0.2.0 公开测试版沿用 v0.1.1 的运行时依赖版本。发布包会附带对应的第三方源码归档与许可证材料；源码归档保留 v0.1.1 的源码载荷，并新增 OpenSSL 3.0.18 官方源码以覆盖 OpenSSL 运行库 DLL。详见 [安装说明](docs/installation.md) 和 [安全说明](docs/security.md)。

## 使用方法

1. 如需检查项目级 MCP 配置，点击 **选择项目目录…**；否则只检查用户级配置。
2. 点击 **开始扫描**。扫描在后台运行，进度条为不确定进度，不显示虚假百分比。
3. 可按 **类别**、**状态** 筛选，或勾选 **仅显示需处理项**。
4. 选择一条结果，查看诊断依据、可能原因、影响范围、修复步骤和官方文档。
5. 点击 **取消扫描** 或关闭窗口会异步取消，并等待确认进程和资源清理。若无法确认清理，程序会阻止继续扫描和自动关闭。

## 隐私与只读设计

- **不联网诊断。** 不调用在线模型、遥测服务或远程 MCP Server；远程配置只检查 URL 语法。
- **不执行 MCP。** 不启动 Server、不运行配置中的命令、不执行 `npx`/`uvx`、不安装依赖、不修改配置。
- **允许列表提取。** 原始配置不会进入 GUI、IPC、日志或报告；只提取必要的诊断字段，报告使用显式字段允许列表与共享脱敏规则。
- **不显示秘密值。** 不读取/显示 API Key、Token、密码、Authorization Header、Cookie 或凭据文件；环境变量检查只判断是否存在，不读取/显示值。
- **受控读取。** 只读取本地固定卷上、通过路径组件与重解析点检查、且在大小限制内的配置文件；UNC 路径、符号链接/重解析点和超大文件会被拒绝或标记为无法确认。
- **不自动修复。** 修复步骤仅供用户自行执行；程序不会修改 PATH、注册表、权限或用户配置。

JSON/HTML 导出默认仍然禁用。详见 [docs/security.md](docs/security.md)。

## 平台与已知限制

- 支持平台为 Windows 11 x64；v0.2.0 的干净 Windows 来宾验证尚未完成，不支持 Windows 10。源码运行要求 Python 3.11+。
- “已发现”不等于“已验证可运行”：批处理启动器或位于不受信任位置的程序可能只被发现，不会执行版本查询。
- MCP 检查是静态检查。语法正确、路径存在、环境变量已设置，并不能证明 Server 一定能启动，也不能证明远程服务可连通。
- Codex/Claude Code 实际执行命令时的环境可能与扫描进程不同；此时命令/环境变量问题会标记为“推测”。
- Codex 项目级配置只对受信任项目生效，本工具不验证该信任状态。
- 当前诊断规则文本为英文；主窗口标签支持中文和英文。
- v0.2.0 已通过单元测试、Ruff、PyInstaller 构建、过滤管理员 Token 下的原生 IPC/Job 集成测试和便携包扫描/取消/退出验证；真正标准用户和干净 Windows 来宾验证仍为 `NOT_VERIFIED`。本次以公开测试版（GitHub Pre-release）发布，不设为 Latest 正式版。
- v0.1.1 已接受的 A+C TOCTOU 风险处置方案保持不变；不声称能防护恶意同用户、管理员或内核攻击者。

## 从源码运行

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --index-url https://pypi.org/simple .
.\.venv\Scripts\python.exe -m dev_env_doctor.main
```

开发检查：

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m pytest -q -p no:cacheprovider tests/unit
.\.venv\Scripts\python.exe -m ruff check src tests
```

## 许可证与第三方材料

- DevEnv Doctor 源代码使用 [MIT License](LICENSE)。
- Windows 发布包包含第三方声明、许可证文本、逐文件许可证清单和对应源码说明。Qt 6.12.0 / PySide6 6.12.0 / Shiboken 6.12.0 以 LGPLv3 方式使用；不得限制对这些库的修改或逆向工程权利。
- 配套第三方源码归档包含分发的 LGPL 组件（Qt/PySide6/Shiboken）、Mesa/LLVM、pydantic-core crates 及其他记录组件，并新增 OpenSSL 3.0.18 官方源码以覆盖 OpenSSL 运行库 DLL；CPython 3.13.9 通过官方二进制对应证据和附属许可证/声明覆盖。请与二进制发布包一起保留。
- v0.2.0 未新增运行时依赖。

## 问题反馈

请在 [github.com/KaizaKi08/DevEnvDoctor/issues](https://github.com/KaizaKi08/DevEnvDoctor/issues) 提交 Issue。请勿粘贴真实配置文件、凭据或完整用户路径；请使用人工构造的示例。
