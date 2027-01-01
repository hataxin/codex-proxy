# Codex-Proxy

> 让 **OpenAI Codex Desktop**（含 Microsoft Store / MSIX 版）与 **Codex CLI**（`codex.exe`）在 Windows 上**不开 TUN 模式、不改系统全局代理、不设开机自启**，直接通过本地代理稳定联网。

[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0a84ff?style=flat-square)](https://github.com/hataxin/codex-proxy/releases)
[![Version](https://img.shields.io/badge/Release-v1.0.0-10a37f?style=flat-square)](https://github.com/hataxin/codex-proxy/releases/tag/v1.0.0)
[![License](https://img.shields.io/badge/License-MIT-64748b?style=flat-square)](LICENSE)

本项目采用模块化 C++17 引擎（`codex_proxy::`）与零依赖终端控制台构建，针对 Windows 平台 OpenAI Codex 的 **MSIX Electron + Rust CLI** 混合进程树专门设计；底层内联 Hook 与 JSON 解析使用开源库 `MinHook`（BSD-2-Clause）与 `nlohmann/json`（MIT，见 `third_party/` 与 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）。

---

## 核心特性

- **原生图标直启（无需新建桌面图标）**：基于 Windows 官方 `IPackageDebugSettings::EnableDebugging` 挂钩 MSIX 激活，直接点击开始菜单 / 任务栏自带 `ChatGPT` 图标或 `codex://` 链接即自动走代理；内置开机登录续钩任务，电脑重启后自动恢复挂钩（**绝不开机自动打开 Codex**）。
- **零注入直启备选（CodexRelay 模式）**：不想注册任何系统挂钩时，可在控制台按 `[2]` 经本机 HTTP / 混合代理端口零注入直接启动 Codex Desktop。
- **Codex CLI / ACP / MCP 全覆盖**：提供零侵入启动包装器 `cli\codex-proxy.exe`（不污染 stdout，兼容 JSON-RPC / `app-server` / `mcp-server`）以及仅对 `codex*.exe` 激活的 `cli\userenv.dll` 无感侧载垫片。
- **完整网络协议与本地回环保护**：支持 SOCKS5（含 RFC 1929 认证与 UDP Associate / QUIC）、HTTP CONNECT（含 Basic 认证）、跨进程共享内存 FakeIP（默认 `198.18.0.0/15`）、IPv6 dual-stack 与自定义分流路由；自动放行 `127.0.0.1` / `localhost` / `::1` 与内网网段，保障 OAuth 回调与本地沙箱服务零干扰。
- **高性能与高可靠性验证**：19 项 CTest（含 6 组属性与并发压力测试、实机 DLL 挂载测试）+ Python `.env` 集成测试全绿；本机 SOCKS5 握手经两轮优化降至约 `138 µs`（详见 [性能验证报告](docs/VERIFICATION.md) 与 [端到端实测](docs/E2E.md)）。

---

## 快速上手（免编译）

1. 前往 [Releases](https://github.com/hataxin/codex-proxy/releases/latest) 下载 `codex-proxy-v1.0.0-win-x64.zip`，解压到一个**固定、不常移动的目录**（如 `D:\Tools\codex-proxy-v1.0.0-win-x64`）。
2. 启动你的本地代理客户端（Clash / Mihomo / Bettbox / v2rayN 等，默认 `127.0.0.1:7890`）。
3. 双击 **`setup.bat`** 打开控制台：
   - 代理端口若不是 `7890`，按 **`[P]`** 输入端口号或输入 **`auto`** 自动探测；
   - **Codex Desktop（推荐）**：直接按 **`[1]`** 启用原生图标挂钩，退出已运行的 Codex 后直接点系统自带图标启动；
   - **Codex Desktop（免挂钩直启）**：按 **`[2]`** 零注入直启；
   - **Codex CLI**：直接运行 `cli\codex-proxy.exe`，或在控制台按 **`[M]`** 切至 CLI 模式后按 **`[1]`** 部署无感侧载；
   - **共享 `.codex\.env`**：按 **`[S]`** 一键开启/关闭（绝不覆盖已有自定义 `.env`）；
   - **双端点体检**：双击 **`doctor.bat`**（或在控制台按 **`[4]`**）实测 `api.openai.com:443` 隧道与 `codex-cloud-backend.chatgpt.com` 可达性。

更详细的终端用户步骤见 [docs/USAGE.md](docs/USAGE.md)（压缩包内同步提供 `使用说明.md`）。

### 发布包目录结构（解压即用）

```text
codex-proxy-v1.0.0-win-x64/
├── cli/                  # CLI 套件（codex-proxy.exe、userenv.dll、codex_proxy.dll、config.json）
├── desktop/              # Desktop 套件（CodexLauncher.exe、CodexNativeHook.exe、codex_proxy.dll、version.dll、config.json）
├── scripts/              # 内部脚本（setup.ps1、doctor.ps1）
├── doctor.bat            # 一键健康体检与双端点测速
├── setup.bat             # 双击启动控制向导
├── SHA256SUMS.txt        # 全量 SHA256 校验清单
└── 使用说明.md
```

---

## 从源码编译

需要 Windows 10/11、Visual Studio 2022（C++ 桌面开发 / Build Tools）与 CMake 3.15+：

```powershell
# Release x64 编译、运行全部 19 项 CTest，并打包纯净发布目录与 zip
.\build.ps1 -RunTests -Package

# 运行 Python .codex/.env 集成测试
python -m unittest -v tests/test_codex_env.py
```

---

## 文档索引

- [使用说明（面向终端用户）](docs/USAGE.md)
- [项目架构与配置说明书](docs/MANUAL.md)
- [端到端对照与精简报告](docs/E2E.md)
- [第一轮微基准与形式化边界验证](docs/VERIFICATION.md)

---

## 开源协议与致谢

- 许可证：[MIT](LICENSE)（第三方开源声明见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)）
- 致谢 [yuaotian/antigravity-proxy](https://github.com/yuaotian/antigravity-proxy) 在 MinHook + Winsock + FakeIP 透明代理方向上的启发，以及 Tsuda Kageyu 的 [MinHook](https://github.com/TsudaKageyu/minhook) 与 Niels Lohmann 的 [nlohmann/json](https://github.com/nlohmann/json)。
