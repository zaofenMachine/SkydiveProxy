# SkydiveProxy

针对 Windows 版 OpenAI Codex `Skydive.exe` 的轻量级**单进程透明代理与 Win10 兼容修复工具**（**无需开启 TUN，无需加载内核驱动，与雷神加速器等 WFP 驱动 100% 共存**）。

## 解决的问题
1. **Windows 10 WinHTTP 兼容 Bug**：Codex `26.1218+` 的 `Skydive.exe` 在 `WinHttpOpen` 之后调用了 Windows 11 专属选项 `WINHTTP_OPTION_DISABLE_GLOBAL_POOLING (195)`，在 Windows 10 上返回 `12009`（`ERROR_WINHTTP_INVALID_OPTION`）导致全部 HTTPS 代理请求中断。本工具在 Win10 返回 `12009` 时自动将其平滑兼容为成功。
2. **WebRTC UDP 绕过系统代理**：`SkydiveRTC.dll` 仅使用原始 UDP（`WS2_32.dll`），不会走 Windows HTTP 系统代理。本工具拦截其 `bind`/`getsockname`/`sendto`/`recvfrom`，通过本地代理混合端口（如 Clash Verge `127.0.0.1:7897`）的 **SOCKS5 `UDP ASSOCIATE`** 完整转发与解包。
3. **进程内 Fake-IP 反 DNS 污染**：拦截 `getaddrinfo` 与 `GetAddrInfoExW`，分配 `198.18.x.y` 虚拟地址并在 SOCKS5 阶段还原真实域名（`ATYP=0x03`），绕过本地 DNS 污染。

## 特性
- **默认无内核驱动模式 (`--mode hook`)**：仅对 `Skydive.exe` 内部相关模块做 `WS2_32.dll` / `WINHTTP.dll` IAT Hook，不创建 TUN 虚拟网卡、不改全局路由表、不加载 `WinDivert64.sys`，与雷神加速器（`NNDivert64.sys`）及游戏反作弊完全不冲突。
- **自动跟随 Windows 系统代理**：自动读取 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ProxyServer`（如 `127.0.0.1:7897`）。
- **抗更新**：按进程名 `Skydive.exe` 自动匹配，不受 Codex MSIX 自动更新路径变化影响。
- **可选 WinDivert 内核模式 (`--mode windivert`)**：内置基于 `smoltcp` + TLS SNI + WinDivert 2.2.2 的透明转发模式备用（注意不可与 `NNDivert` 同时加载）。

## 编译要求
- Windows x64 + Rust (`stable-x86_64-pc-windows-msvc`) + Visual Studio MSVC Build Tools
- 需确保本地代理软件（如 Clash Verge）的混合端口已开启，且节点支持 UDP 转发（`udp: true`）

```powershell
cargo build --release --workspace
```

编译产物位于 `target\release\`：
- `skydive-proxy.exe`（守护注入与日志主程序）
- `skydive_hook.dll`（无驱动 IAT Hook DLL）

## 使用方法

### 1. 环境自检（无需管理员）
```powershell
.\target\release\skydive-proxy.exe --check
```

### 2. 启动运行（需管理员权限，因为 `Skydive.exe` 声明了 `uiAccess="true"`）
直接双击 [run-admin.cmd](run-admin.cmd)（自动请求 UAC 提权并同步记录 `skydive-proxy.log`），或在**管理员终端**中运行：
```powershell
.\target\release\skydive-proxy.exe
```

常用参数：
- `--mode hook`（默认，无驱动）或 `--mode windivert`（内核驱动模式）
- `--targets Skydive.exe`：指定目标进程名（逗号分隔）
- `--proxy 127.0.0.1:7897`：手动覆盖上游 SOCKS5 代理地址
- `--log-file <path>`：同时将日志写入文件

### 3. （可选）配置开机静默自启免 UAC
在项目根目录以**管理员 PowerShell** 执行：
```powershell
$rel = Join-Path (Get-Location).Path "target\release"
$action = New-ScheduledTaskAction -Execute (Join-Path $rel "skydive-proxy.exe") -WorkingDirectory $rel
$trigger = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0)
Register-ScheduledTask -TaskName "SkydiveProxy" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force
```

卸载计划任务：
```powershell
Unregister-ScheduledTask -TaskName "SkydiveProxy" -Confirm:$false
```

## 第三方组件
- `third_party/windivert/WinDivert-2.2.2-A` 来自 [basil00/WinDivert](https://github.com/basil00/WinDivert)（LGPL-3.0 / GPL-2.0，仅在显式使用 `--mode windivert` 时加载）。
