# Codex-Proxy 项目说明书

> **版本**：`v1.0.0` · **目标平台**：Windows 10 / 11（x64 / x86）· **开源协议**：MIT

---

## 1. 项目概述

**Codex-Proxy** 是面向 Windows 平台 **OpenAI Codex Desktop**（Microsoft Store / MSIX 封装版与非 MSIX 解包版）及 **Codex CLI**（`codex.exe`、IDE 扩展内置后端、ACP / MCP 服务）的进程级透明代理工具。

### 1.1 解决什么问题

在受限网络环境中，传统让 Codex 联网的方式通常需要在代理软件中开启 **TUN 虚拟网卡（全局接管）** 或配置 **Windows 系统全局代理**，这往往带来两个痛点：

- 需要管理员权限，且可能影响本机开发服务、内网访问、Docker/WSL 网络或企业 VPN 路由；
- OpenAI Codex 在 Windows 上的多进程架构（Electron Chromium 沙箱 + Rust `codex.exe` 后端 + Node/Skydive 辅助进程）并非所有组件都会遵循单一环境变量或系统代理。

**Codex-Proxy** 的目标很明确：

- **只代理 Codex 进程树**：不开 TUN、不改系统全局代理，不影响本机其它软件；
- **零侵入只读 MSIX 包**：不修改受系统保护的 `C:\Program Files\WindowsApps\OpenAI.Codex_*` 目录；
- **支持原生快捷方式直启**：直接点击开始菜单、任务栏固定图标、`codex://` 协议链接、右键菜单或运行原生 `codex` 命令均可透明走代理；
- **全协议与本地回环保护**：支持 SOCKS5（含 RFC 1929 认证与 UDP Associate / QUIC）、HTTP CONNECT（含 Basic 认证）、FakeIP DNS 劫持、IPv6 dual-stack 与自定义分流路由，同时对 `127.0.0.1` / `localhost` / `::1` 全生命周期旁路，保障 OAuth 本地回调端口（`1455` / `1457`）与沙箱本地端口（`3128-3159` / `8081-8112`）不受影响。

### 1.2 与参考项目 `antigravity-proxy` 的关系与差异

本项目直接复用并重构自 [yuaotian/antigravity-proxy](https://github.com/yuaotian/antigravity-proxy) 经实战验证的底层网络代理引擎（MinHook + Winsock/ConnectEx/IOCP + FakeIP + SOCKS5/HTTP + 子进程注入），同时剥离了 Antigravity IDE 专属功能，并针对 Codex 的 Windows 形态做了专门架构适配：

| 对比维度 | `antigravity-proxy` | `codex-proxy` |
| :--- | :--- | :--- |
| 桌面端安装形态 | 普通可写目录（`%LOCALAPPDATA%\Programs\Antigravity`），投放 `version.dll` | Microsoft Store / MSIX 只读目录（`WindowsApps\OpenAI.Codex_*`），无法写入 DLL |
| 桌面端原生入口方案 | 目录侧载 `version.dll` + 独立启动器守护 | **`CodexNativeHook.exe`**（官方 `IPackageDebugSettings::EnableDebugging` 激活挂钩，零常驻、Windows 11 默认免管理员）+ **`CodexLauncher.exe`**（独立免管理员启动器）+ 可选 `version.dll`（非 MSIX） |
| Chromium 沙箱 `NetworkService` 覆盖 | 依赖侧载或旁路 | 启动器传参 + **`GetCommandLineW/A` Hook** 在主进程解析前插入 `--proxy-server` / `--proxy-bypass-list`（且插在 `--single-argument` 之前，兼容 `codex://` 协议） |
| CLI 二进制侧载点 | `agy.exe` 导入 `dbghelp.dll` -> `DbgHelpShim` | `codex.exe` 不导入 `version.dll`/`dbghelp.dll`，静态导入 `userenv.dll` -> **`UserEnvShim` (`userenv.dll`)** + 零侵入包装器 **`codex-proxy.exe`** |
| 跨进程内核对象隔离 | `Local\AntigravityProxy_*` | 全量独立命名 `Local\CodexProxy_*`（`LogFileMutex`、`Hooks_<pid>`、`FakeIP_Map`、`FakeIP_Mutex`），可与 `antigravity-proxy` 同时运行零冲突 |
| 额外依赖与宿主改写 | 含 IDE 插件、asar 改写、自动更新（链接 `winhttp.lib`） | 纯净代理核心，**不改写任何宿主文件**，不链接 `winhttp.lib` |

---

## 2. 系统架构与工作原理

### 2.1 Codex Desktop (MSIX) 原生快捷方式全链路

```mermaid
flowchart TD
    U["用户点击开始菜单 / 任务栏 Codex 图标<br/>或 codex:// 协议 / 右键菜单"] --> PLM["Windows MSIX 激活服务<br/>(IPackageDebugSettings::EnableDebugging)"]
    PLM -->|"以挂起态创建 ChatGPT.exe<br/>并注入 CODEX_PROXY_CONFIG"| SHIM["CodexNativeHook.exe --attach -p PID -tid TID"]
    SHIM -->|"CreateRemoteThread(LoadLibraryW)"| DLL["codex_proxy.dll 在 ChatGPT.exe DllMain 加载"]
    DLL --> CMD["Hook kernelbase!GetCommandLineW/A<br/>在 argv[0] 后插入 --proxy-server / --proxy-bypass-list"]
    DLL --> HOOKS["安装 Winsock / FakeIP / CreateProcessW/A Hook"]
    SHIM -->|"ResumeThread 后立即退出<br/>(零常驻后台)"| MAIN["ChatGPT.exe 主进程运行"]

    MAIN -->|"Mojo IPC 下发代理配置"| NET["Chromium NetworkService<br/>TCP 走原生 SOCKS5 + UDP 走 SOCKS5 Relay"]
    MAIN -->|"CreateProcessW 自动继承注入"| BACKEND["resources/codex.exe (app-server)<br/>cua_node/node.exe / NodeService / Skydive.exe"]
    MAIN -->|"filtered 跳过注入"| TOOLS["powershell.exe / git.exe / wsl.exe / crashpad-handler<br/>(保持原生直连与零干扰)"]

    NET --> PROXY["本地代理 127.0.0.1:7890 (SOCKS5 / HTTP)"]
    BACKEND -->|"FakeIP 198.18.0.0/15 + SOCKS5/HTTP 隧道"| PROXY
    BACKEND -->|"127.0.0.1 / localhost 全透明旁路"| LOCAL["OAuth 回调 (1455/1457) & 本地沙箱服务"]
```

### 2.2 Codex CLI (`codex.exe`) 双模式工作流

```mermaid
flowchart LR
    subgraph M1["模式一：零侵入包装器（推荐）"]
        A1["codex-proxy.exe [args]"] -->|"CREATE_SUSPENDED + 注入"| B1["codex.exe"]
        B1 -->|"stdio 原样继承 / 退出码透传"| C1["codex_proxy.dll"]
    end

    subgraph M2["模式二：无感侧载（原生 codex 命令直启）"]
        A2["原生 codex 命令"] -->|"静态 IAT 导入"| B2["同目录 userenv.dll"]
        B2 -->|"宿主匹配 codex*.exe"| C2["加载同目录 codex_proxy.dll"]
        A3["同目录其它工具 (如 uv.exe)"] -->|"静态 IAT 导入"| B2
        B2 -->|"非 Codex 进程：仅转发"| S2["System32/userenv.dll"]
    end
```

### 2.3 核心网络拦截引擎

`codex_proxy.dll` 在目标进程内部通过 MinHook 对 Winsock2 与内核进程创建 API 进行用户态拦截：

1. **DNS FakeIP 劫持**（`getaddrinfo` / `GetAddrInfoW` / `gethostbyname`）：
   - 对非本地且需走代理的域名，从跨进程共享内存环形缓冲池（默认 `198.18.0.0/15`，容量 131,072 个地址，`Local\CodexProxy_FakeIP_Map`）分配虚拟 IPv4 地址并返回给上层（如 Rust `reqwest`/`hyper`/`tokio` 或 Node）。
   - 上层 TLS 库仍使用原始域名（如 `chatgpt.com`、`api.openai.com`）发送 SNI 并校验服务器证书，避免证书错误与本地 DNS 污染。
2. **连接重定向与异步 IOCP 握手**（`connect` / `WSAConnect` / `WSAConnectByNameA/W` / `WSAIoctl(ConnectEx)` / `GetQueuedCompletionStatus` / `GetQueuedCompletionStatusEx` / `WSAGetOverlappedResult`）：
   - 拦截到连接目标为 FakeIP 或公网地址时，还原真实域名和端口，将底层 TCP 连接改向配置的代理服务器（`127.0.0.1:7890` 等），自动完成 **SOCKS5（RFC 1928 / RFC 1929 鉴权）** 或 **HTTP CONNECT（Basic 鉴权）** 握手。
   - 完整支持 Windows 现代异步网络框架（Tokio/Mio、libuv、Chromium）依赖的 `ConnectEx` + `GetQueuedCompletionStatusEx` 批量完成端口模式。
3. **IPv6 与 UDP/QUIC 支持**（`socket` / `WSASocketA/W` / `sendto` / `recvfrom` / `WSASendTo` / `WSARecvFrom`）：
   - IPv6 socket 自动启用 dual-stack（`IPV6_V6ONLY = 0`），使 IPv6 目标可通过 v4-mapped 地址经 IPv4 本地代理转发。
   - `udp_mode = auto` 下，当代理为 SOCKS5 时自动建立 UDP Associate 封装/解封装转发（覆盖 QUIC/HTTP3）；遇到 HTTP 代理或代理未开启 UDP 时按 `udp_fallback`（默认 `block`）处理防止流量直连泄漏，并内置失败退避机制避免逐包重复握手。
4. **本地回环全生命周期旁路**（`LocalTargetPolicy.hpp`）：
   - 对 `127.0.0.0/8`、`::1`、`localhost` 以及内网网段（`use_default_private = true`）在连接、收发、关闭全阶段直接走原始 Winsock，不经过代理。
5. **同进程单实例互斥保护**（`Local\CodexProxy_Hooks_<pid>`）：
   - 即使同时部署了 `userenv.dll` 侧载和外部注入包装器，同一进程内只有首个成功加载配置的实例安装 Hook，防止重复挂载导致崩溃或双重握手。

---

## 3. 代码结构说明

```text
codex-proxy/
├── CMakeLists.txt                   # 构建 2 个 DLL、3 个 EXE，支持 CTest、基准和可选 Z3 验证
├── build.ps1                        # Windows 一键编译、回归测试与 SHA256 打包脚本
├── README.md                        # 快速入门指南
├── LICENSE / THIRD_PARTY_NOTICES.md # MIT 许可证与第三方开源声明
├── third_party/
│   ├── minhook/                     # MinHook 源码与头文件（BSD-2-Clause）
│   └── nlohmann/include/            # nlohmann/json 单头文件库（MIT）
├── src/
│   ├── dll_entry.cpp                # codex_proxy.dll 入口（DllMain、单实例互斥、状态落盘）
│   ├── core/
│   │   ├── RuntimeConfig.hpp        # config.json 解析、CODEX_PROXY_CONFIG 支持与容错回退
│   │   ├── PolicyEngine.hpp         # IPv4/IPv6 CIDR、域名通配符、端口区间与 UDP 策略引擎
│   │   ├── RuntimeLog.hpp           # 跨进程互斥日志（按天切分、10MB 上限、非阻塞退出路径）
│   │   └── RuntimeState.hpp         # 原子文件 I/O、DLL 构建指纹与 load-status.json 序列化
│   ├── transport/
│   │   ├── NetPrimitives.hpp        # 统一超时时钟、精确收发、Dual-Stack、回环判定与 UDP 退避
│   │   ├── VirtualIpPool.hpp        # 跨进程共享内存 FakeIP 环形缓冲池（Local\CodexProxy_FakeIP_Map）
│   │   ├── UpstreamTunnel.hpp       # SOCKS5（含 RFC 1929）与 HTTP CONNECT（含 Basic）统一隧道客户端
│   │   └── Socks5UdpRelay.hpp       # SOCKS5 UDP Associate 与报文编解码
│   ├── intercept/
│   │   ├── InterceptState.hpp/.cpp  # 共享原始 API 表、Socket/Overlapped 注册表与上游地址解析
│   │   ├── TcpIntercept.cpp         # TCP / ConnectEx / WSAIoctl / IOCP 拦截模块
│   │   ├── DnsIntercept.cpp         # getaddrinfo / GetAddrInfoW / gethostbyname FakeIP 模块
│   │   ├── UdpIntercept.cpp         # sendto / WSASendTo / recvfrom / WSARecvFrom UDP/QUIC 中继模块
│   │   ├── ProcessIntercept.cpp     # CreateProcessW/A 子进程注入与 Chromium 命令行参数增强
│   │   ├── HookOrchestrator.cpp     # 表驱动 MinHook 安装与统一卸载调度器
│   │   ├── ProcessClassifier.hpp    # Codex 桌面宿主、CLI 二进制与核心子进程链识别
│   │   └── CommandLineAugment.hpp   # Chromium 代理命令行参数插入与 crashpad-handler 过滤
│   ├── inject/
│   │   └── RemoteDllLoader.hpp      # RAII 远程内存 + CreateRemoteThread(LoadLibraryW) 注入器
│   ├── shim/
│   │   ├── VersionForwarder.cpp / version.def # 宏驱动懒加载 version.dll 转发（非 MSIX 直投）
│   │   └── UserEnvShim.cpp / userenv.def      # Codex CLI 专用 userenv.dll 垫片（57 导出 + 进程门控）
│   └── launcher/
│       ├── WinLauncherUtil.hpp              # 三个启动器共享的 UTF-8 / 长路径 / 文件查找工具
│       ├── CodexNativeHook.cpp / Logic.hpp  # MSIX 原生快捷方式激活挂钩（IPackageDebugSettings）
│       ├── CodexLauncher.cpp / Logic.hpp    # 免管理员 Win32 GUI 桌面启动器
│       └── CodexProxyCli.cpp / Logic.hpp    # 零侵入 CLI / ACP / MCP 控制台包装器
├── scripts/
│   ├── doctor.ps1 / doctor.bat              # 一键体检 / 延迟测速 / 原生挂钩管理 / CLI 部署与卸载
│   └── setup.ps1 / setup.bat                # 精简终端控制台（Desktop/CLI、一键挂钩、代理探测与自检）
├── tests/                                   # C++ 回归测试、属性测试、基准与不变量模型
└── docs/
    └── MANUAL.md                            # 本项目说明书
```

---

## 4. 安装与使用指南

### 4.1 产物目录说明

编译（`.\build.ps1`）完成后，`output\` 目录包含开箱即用的全部组件：

| 文件 / 目录 | 作用 |
| :--- | :--- |
| `output\desktop\CodexNativeHook.exe` | **原生 MSIX 快捷方式挂钩工具**（启用后直接点系统开始菜单/任务栏 Codex 图标生效） |
| `output\desktop\CodexLauncher.exe` | **免管理员桌面启动器**（无需注册系统挂钩，直接双击或创建快捷方式启动 Codex Desktop） |
| `output\desktop\codex_proxy.dll` | 核心代理 DLL（桌面端套件） |
| `output\desktop\version.dll` | 核心代理 DLL 的 `version.dll` 副本（仅非 MSIX 解包目录直接投放使用） |
| `output\desktop\config.json` | 桌面端代理配置文件 |
| `output\cli\codex-proxy.exe` | **零侵入 CLI / ACP / MCP 启动包装器** |
| `output\cli\userenv.dll` | **Codex CLI 无感侧载垫片**（与 `codex_proxy.dll` 一起放入 `codex.exe` 目录） |
| `output\cli\codex_proxy.dll` | 核心代理 DLL（CLI 套件） |
| `output\cli\config.json` | CLI 代理配置文件 |
| `setup.bat`（配合 `scripts\setup.ps1`） | 精简终端控制台（Desktop / CLI 双模式、一键挂钩、代理修改/`auto` 探测与自检） |
| `doctor.bat`（配合 `scripts\doctor.ps1`） | 健康体检与命令行部署工具 |
| `SHA256SUMS.txt` | 产物 SHA256 校验清单 |
| `使用说明.md` | 快速使用指南 |

> **建议**：把 `output\` 整体放到一个固定且不常移动的目录（如 `%LOCALAPPDATA%\codex-proxy\`），再启用原生快捷方式挂钩；因为系统挂钩记录的是 `CodexNativeHook.exe` 的绝对路径。

### 4.2 场景一：Codex Desktop 原生快捷方式直启（推荐）

1. 双击 `setup.bat`，选择 **`[1]`**（或直接运行 PowerShell 命令）：
   ```powershell
   .\doctor.ps1 -Action EnableNativeHook -RegisterLogonSync
   ```
2. 脚本会自动探测本机可用代理端口（默认依次探测现有配置、环境变量、系统代理及 `7890/7897/7891/10808/10809/1080/8118`），经 `api.openai.com:443` 隧道实测连通后写入 `desktop\config.json`，并为 `OpenAI.Codex` 注册原生激活挂钩与登录自检任务。
3. 如 Codex Desktop 正在运行，先完全退出；随后直接点击 **Windows 开始菜单 / 任务栏 Codex 图标**、`codex://` 链接或右键菜单启动即可。
4. **随时彻底还原**：
   ```powershell
   .\doctor.ps1 -Action DisableNativeHook
   ```

#### 从原图标启动时的联网设置

版本记录只能说明这个目录曾为该版本配置过挂钩。登录任务返回成功也不能证明新进程已加载代理。若本机支持免密 HTTP CONNECT，可在运行包根目录执行 `.\setup.bat -Mode EnableCodexEnv`。Desktop 后端与使用同一 `CODEX_HOME` 的 CLI 在新进程里读取 `.env`。这项配置只覆盖支持 HTTP 代理变量的请求，不能替代整个桌面端的网络转发。

执行 `.\setup.bat -Mode DisableCodexEnv` 可撤销。该配置独立于两端的菜单 `[4]`，只有文件与工具生成的内容完全相同时才允许更新或移除。

### 4.3 场景二：Codex Desktop 独立启动器（零系统注册）

直接双击 `desktop\CodexLauncher.exe` 即可启动，无需注册系统激活挂钩。在 `setup.bat` 的桌面端菜单中，执行 `[1]`、`[3]` 或 `[4]` 后按回车关闭窗口，执行 `[2]` 后按回车返回菜单。

- 支持通过 `desktop\app_path.txt` 手动指定非 MSIX 版 `ChatGPT.exe` / `Codex.exe` 路径；
- 每次启动自动读取 `desktop\config.json`，注入 `codex_proxy.dll` 并透传全部命令行参数。

### 4.4 场景三：Codex CLI (`codex.exe`) 与 ACP / MCP 集成

在 `setup.bat` 的 CLI 菜单中，`[1]` 部署补丁，`[2]` 测试包装器版本，`[3]` 运行健康体检与隧道测速，`[4]` 移除补丁。每项任务完成后，按一次回车即可关闭窗口。

#### 方式 A：零侵入包装器（不改动 `codex.exe` 所在目录）

```powershell
# 自动查找本机 codex.exe 并透传全部参数
.\cli\codex-proxy.exe --version
.\cli\codex-proxy.exe
.\cli\codex-proxy.exe exec "review this PR"
.\cli\codex-proxy.exe app-server

# 显式指定目标程序（适合 ACP / MCP 或自定义路径）
.\cli\codex-proxy.exe --exec "C:\Users\<你>\.local\bin\codex.exe" mcp-server
```

- 可把 `cli\` 加入 `PATH`，或为 PowerShell 设置别名：`Set-Alias codex "C:\path\to\codex-proxy\cli\codex-proxy.exe"`；
- `codex-proxy.exe` 绝不向 `stdout` 写入任何提示（所有诊断只写 `stderr` 与日志文件），可安全用于 `app-server` / `mcp-server` / ACP JSON-RPC 管道。

#### 方式 B：原生 `codex` 命令无感侧载（同样适用于 IDE 扩展内置 `codex.exe`）

运行 `setup.bat` 按 **`[M]`** 切换到 CLI 模式后选择 **`[1]`**（或直接执行 `.\doctor.ps1 -Action Setup -DeployCliSideload`），将 `cli\userenv.dll`、`cli\codex_proxy.dll`、`cli\config.json` 复制到 `codex.exe` 同目录（例如 `%USERPROFILE%\.local\bin\` 或 `%USERPROFILE%\.vscode\extensions\openai.chatgpt-*\bin\windows-x86_64\`）。

- 仅当宿主进程名命中 Codex（`codex.exe`、`codex-cli.exe`、`codex-acp.exe`、`codex-*windows*.exe` 等）时加载 `codex_proxy.dll`；
- 同目录的其它程序加载 `userenv.dll` 时，仅透明转发至系统 `System32\userenv.dll`，完全不受影响；
- 卸载：`.\doctor.ps1 -Action Uninstall`（加 `-Purge` 连同 `config.json` 一起删除）。

---

## 5. 配置参考 (`config.json`)

配置文件搜索优先级：**环境变量 `CODEX_PROXY_CONFIG` > DLL 同目录 `config.json` > 当前工作目录 `config.json`**。

可直接双击 `setup.bat` 按 `[P]` 快速改代理 / `auto` 探测，或按 `[E]` 用记事本打开 `config.json` 编辑：

| 配置项 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `log_level` | string | `"info"` | 日志等级：`debug` / `info` / `warn` / `error` |
| `proxy.host` | string | `"127.0.0.1"` | 上游代理主机（IPv4 / IPv6 / 域名） |
| `proxy.port` | int | `7890` | 代理端口；设为 `0` 表示禁用代理全部直连 |
| `proxy.type` | string | `"socks5"` | 代理协议：`socks5`（推荐，支持 UDP）或 `http`（HTTP CONNECT） |
| `proxy.username` / `password` | string | `""` | 代理认证账密（可选；SOCKS5 RFC 1929 / HTTP Basic） |
| `fake_ip.enabled` | bool | `true` | 是否拦截 DNS 分配虚拟 IP（防止本地 DNS 污染并保留域名给代理） |
| `fake_ip.cidr` | string | `"198.18.0.0/15"` | FakeIP 虚拟网段（RFC 2544 基准测试保留地址） |
| `timeout.connect` / `send` / `recv` | int | `5000` | 代理连接/发送/接收超时（毫秒） |
| `desktop.chromium_proxy_args` | bool | `true` | 是否向 Codex Desktop 主进程注入 Chromium 原生 `--proxy-server` 参数（无账密时生效） |
| `traffic_logging` | bool | `false` | 是否记录流量级调试日志 |
| `diagnostics.ip_probe` | bool | `false` | 显式开启后才访问 `ipinfo.io` 探测代理出口 IP / ASN 特征（默认关闭，不主动外联） |
| `ui.load_notify` | string | `"once"` | `once`（写 `load-status.json`）/ `none` / `messagebox`（每次加载弹窗） |
| `child_injection` | bool | `true` | 是否自动向新建子进程注入 DLL |
| `child_injection_mode` | string | `"filtered"` | `filtered`（按 `target_processes` 过滤，推荐）或 `inherit`（注入全部子进程） |
| `child_injection_exclude` | string[] | `[]` | 子进程排除列表（大小写不敏感，子串匹配，优先级高于 `target_processes`） |
| `target_processes` | string[] | 见下方默认列表 | 允许注入的目标进程名列表（空数组表示全部） |
| `proxy_rules.allowed_ports` | int[] | `[80, 443]` | 代理端口白名单；设为空数组 `[]` 表示代理所有端口 |
| `proxy_rules.dns_mode` | string | `"direct"` | UDP/TCP 53 端口策略：`direct` / `proxy` |
| `proxy_rules.ipv6_mode` | string | `"proxy"` | IPv6 策略：`proxy` / `direct` / `block` |
| `proxy_rules.udp_mode` | string | `"auto"` | UDP 策略：`auto`（SOCKS5 走 UDP Associate）/ `proxy` / `block` / `direct` |
| `proxy_rules.udp_fallback` | string | `"block"` | UDP 代理失败或 HTTP 代理时的回退：`block`（防泄漏）/ `direct` |
| `proxy_rules.routing.*` | object | 默认内网直连 | 支持按域名通配符（`*.openai.com` / `.chatgpt.com`）、IPv4/IPv6 CIDR、端口范围与协议分流 |

默认 `target_processes`：
`["ChatGPT.exe", "Codex.exe", "codex.exe", "codex-code-mode-host.exe", "codex-chrome-native-host.exe", "Skydive.exe", "node.exe"]`

### 环境变量

| 环境变量 | 作用 |
| :--- | :--- |
| `CODEX_PROXY_CONFIG` | 显式指定 `config.json` 绝对路径（优先级最高，适合多配置切换与自动化测试） |
| `CODEX_PROXY_TARGET` | 显式指定 `codex-proxy.exe` 默认启动的 `codex.exe` 路径 |

---

## 6. 诊断、排障与限制

### 6.1 一键体检与日志位置

- 运行 `doctor.bat`（或 `.\doctor.ps1 -Action Diagnose -Json`）可只读检查：本机 Codex Desktop / CLI / IDE 扩展安装情况、原生挂钩状态、产物完整性与架构、本地代理端口到 `api.openai.com:443` 实际隧道连通性及最近日志错误数。
- 日志文件默认生成于 DLL 同目录 `logs\proxy-YYYYMMDD.log`（目录不可写时回退 `%TEMP%\codex-proxy-logs\`），单文件上限 10 MB 自动覆盖，自动清理非当日旧日志。
- 正常工作的典型日志特征：
  - 桌面端原生启动：`收到系统激活回调` -> `已为桌面主进程 ChatGPT.exe 注入 Chromium 原生代理命令行参数` -> `已注入新建进程 ... target_basename=codex.exe` -> `SOCKS5: 隧道建立成功, 目标=chatgpt.com:443`；
  - CLI 启动：`Codex-Proxy DLL 已加载，宿主进程: codex.exe` -> `所有 API Hook 安装成功 (Phase 1-3)` -> `SOCKS5: 隧道建立成功`。

### 6.2 常见问题

| 现象 / 报错 | 原因与处理 |
| :--- | :--- |
| 报错出现 `198.18.x.x` 连接拒绝/超时 | `198.18.x.x` 是 FakeIP 虚拟占位地址，通常说明**连本地代理失败**：检查代理软件是否启动、端口是否正确、`proxy.type`（`socks5` vs `http`）是否与端口协议匹配。 |
| 日志出现 `WSA错误码=10061` / `10060` | `10061` 为本地代理端口未监听，`10060` 为上游代理超时。先运行 `doctor.bat` 验证端口。 |
| 带账号密码的代理在 Codex Desktop 前端不生效 | Chromium 原生 `--proxy-server` 参数不支持内嵌账密；`codex_proxy.dll` 对 `resources\codex.exe` 后端完整支持账密认证，但桌面前端建议通过本地免密中转端口（如 Clash/Mihomo 本地端口）转发上游带账密节点。 |
| Microsoft Store 更新 Codex 后原生快捷方式失效 | 商店更新会变更 `PackageFullName`。运行 `.\doctor.ps1 -Action SyncNativeHook` 即可刷新；若启用时已勾选登录自检任务（`-RegisterLogonSync`），下次登录会自动同步。 |
| 被安全软件拦截或误报 | 未签名注入 DLL 偶发触发启发式拦截；可对照 `SHA256SUMS.txt` 校验文件哈希后将 `codex-proxy` 目录加入白名单。 |
| WSL2 内使用 `codex` | 本工具仅作用于 Windows PE 进程，无法 Hook WSL2 Linux 内核 socket。WSL2 请使用 Mirrored 网络模式 + `ALL_PROXY` 或代理软件 TUN 模式。 |

---

## 7. 编译、测试与二次开发

### 7.1 环境要求

- Windows 10 / 11
- Visual Studio 2022（含「使用 C++ 的桌面开发」或 Build Tools）
- CMake 3.15+

### 7.2 编译与回归测试

```powershell
# Release x64 编译 + 运行全部 CTest + 生成纯净发布包（release\codex-proxy-v1.0.0-win-x64.zip）
.\build.ps1 -RunTests -Package

# Debug 编译或 x86 架构编译
.\build.ps1 -Config Debug -RunTests
.\build.ps1 -Arch x86 -RunTests

# 输出到自定义目录（当前 Codex Desktop 正在占用 output\desktop\codex_proxy.dll 时很有用）
.\build.ps1 -RunTests -OutDir .\output-staging
```

### 7.3 单元测试清单

- **原有 13 项 C++ 回归与集成测试**
  1. `ipv6_parser_tests`：IPv6 / CIDR / v4-embedded 解析校验
  2. `process_name_tests`：Codex 桌面宿主、CLI 二进制与核心子进程链识别
  3. `codex_launcher_logic_tests`：CLI 包装器命令行解析、桌面 Chromium 参数拼接与只读路径判定
  4. `load_status_tests`：`load-status.json` 序列化与同版本去重
  5. `udp_policy_tests`：UDP 策略与代理协议组合推导
  6. `udp_associate_backoff_tests`：SOCKS5 UDP Associate 失败退避逻辑
  7. `socket_family_tests`：IPv6 dual-stack 与 v4-mapped 转换
  8. `local_target_policy_tests`：回环 / localhost 旁路判定
  9. `proxy_auth_tests`：SOCKS5 RFC 1929 与 HTTP Basic 认证编码
  10. `userenv_shim_tests`（输出名 `codex.exe`）：验证 `userenv.dll` 侧载自动加载 `codex_proxy.dll` 并正确转发系统 API
  11. `userenv_shim_non_codex_tests`（输出名 `other_tool.exe`）：验证非 Codex 进程绝不误加载 `codex_proxy.dll`
  12. `native_hook_logic_tests`：`CodexNativeHook` 参数解析、环境块、`GetCommandLineW` 参数插入与 `crashpad-handler` 过滤
  13. `cmdline_hook_live_tests`（输出名 `ChatGPT.exe`）：装载真实 `codex_proxy.dll`，验证 `GetCommandLineW/A`、`kernel32` 与 `kernelbase` 全部实时改写且保留 `--single-argument` 顺序

开启 `BUILD_TESTS` 还会运行 `policy_properties`、`transport_properties`、`runtime_properties`、`udp_io_properties` 和 `log_properties`。开启 `VERIFY_MODELS` 可加入第 19 项 `invariant_models`。详见[验证说明](VERIFICATION.md)。
