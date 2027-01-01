<#
.SYNOPSIS
    Codex-Proxy v1.0.0 融合控制台（原生图标挂钩 + 零注入直启 + CLI + 共享 .env，零开机自启）
#>
[CmdletBinding()]
param(
    [ValidateSet(
        "Interactive", "Render", "SelfTest",
        "NativeHook", "DirectLaunch", "SyncHook", "Shortcuts", "Diagnostics", "UninstallDesktop",
        "DeployCli", "UninstallCli", "EnableCodexEnv", "DisableCodexEnv"
    )]
    [string]$Mode = "Interactive",
    [ValidateSet("", "Desktop", "CLI")]
    [string]$Product = "",
    [switch]$SkipProbe,
    [switch]$NoPause
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

try {
    [Console]::InputEncoding  = [System.Text.Encoding]::UTF8
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch { }

try {
    $tls = [Net.SecurityProtocolType]::Tls12
    if ([Enum]::IsDefined([Net.SecurityProtocolType], 12288)) {
        $tls = $tls -bor [Net.SecurityProtocolType]12288
    }
    [Net.ServicePointManager]::SecurityProtocol = $tls
} catch { }

$script:Version       = "1.0.0"
$script:PackageFamily = "OpenAI.Codex_2p2nqsd0c76g0"
$script:BackendUrl    = "https://codex-cloud-backend.chatgpt.com/"
$script:ProbePorts    = @(7890, 7897, 7891, 10809, 10808, 8118, 1080)
$script:Utf8NoBom     = New-Object System.Text.UTF8Encoding($false)
$script:ScriptDir     = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:RootDir       = $script:ScriptDir
if ((Split-Path -Leaf $script:ScriptDir) -match '^(scripts|launcher)$') {
    $parent = Split-Path -Parent $script:ScriptDir
    if (Test-Path -LiteralPath (Join-Path $parent "output\desktop")) { $script:RootDir = Join-Path $parent "output" }
    elseif (Test-Path -LiteralPath (Join-Path $parent "desktop"))    { $script:RootDir = $parent }
}

$script:DesktopDir    = Join-Path $script:RootDir "desktop"
$script:CliDir        = Join-Path $script:RootDir "cli"
$script:LauncherExe   = Join-Path $script:DesktopDir "CodexLauncher.exe"
$script:CliWrapperExe = Join-Path $script:CliDir "codex-proxy.exe"
$script:HookStateFile = Join-Path $script:DesktopDir "native_hook_package.txt"
$script:CliBindFile   = Join-Path $script:RootDir "codex_cli_path.txt"
$codexHomeDir         = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $HOME ".codex" }
$script:EnvPath       = Join-Path $codexHomeDir ".env"
$script:EnvHeader     = "# Managed by Codex-Proxy (local HTTP proxy)`n"
$script:DoctorScript  = Join-Path $script:RootDir "doctor.ps1"
if (-not (Test-Path -LiteralPath $script:DoctorScript)) {
    $alt = Join-Path $script:ScriptDir "doctor.ps1"
    if (Test-Path -LiteralPath $alt) { $script:DoctorScript = $alt }
}
$script:ShortcutNames = @("Codex (代理).lnk", "Codex (Proxy).lnk", "Codex (Прокси).lnk")

# ---- 基础与纯逻辑辅助 ----
function Get-Prop($Obj, [string]$Name, $Default = $null) {
    if ($null -eq $Obj) { return $Default }
    $p = $Obj.PSObject.Properties[$Name]
    if ($null -ne $p -and $null -ne $p.Value) { return $p.Value }
    return $Default
}

function Set-Prop($Obj, [string]$Name, $Value) {
    if ($null -ne $Obj.PSObject.Properties[$Name]) { $Obj.$Name = $Value }
    else { $Obj | Add-Member -NotePropertyName $Name -NotePropertyValue $Value }
}

function Test-ValidPort($Value, [bool]$AllowZero = $false) {
    $n = 0
    if (-not [int]::TryParse([string]$Value, [ref]$n)) { return $false }
    $min = if ($AllowZero) { 0 } else { 1 }
    return ($n -ge $min -and $n -le 65535)
}

function Test-HttpReadyCode([int]$Code) {
    return (($Code -ge 200 -and $Code -lt 400) -or $Code -in 401, 404, 405)
}

# ---- 目标探测与进程状态 ----
function Get-DesktopState {
    $pkg = Get-AppxPackage -Name "OpenAI.Codex" -ErrorAction SilentlyContinue |
        Where-Object { $_.PackageFamilyName -eq $script:PackageFamily } |
        Sort-Object { try { [Version]$_.Version } catch { [Version]"0.0.0.0" } } -Descending |
        Select-Object -First 1
    if (-not $pkg) {
        $pkg = Get-AppxPackage -Name "OpenAI.Codex" -ErrorAction SilentlyContinue | Select-Object -First 1
    }

    $icon = ""; $exePath = ""
    if ($pkg -and $pkg.InstallLocation) {
        foreach ($exe in @("ChatGPT.exe", "Codex.exe")) {
            $fp = Join-Path $pkg.InstallLocation "app\$exe"
            if (Test-Path -LiteralPath $fp -PathType Leaf) { $exePath = $fp; break }
        }
        $cand = Join-Path $pkg.InstallLocation "app\resources\icon-chatgpt.ico"
        if (Test-Path -LiteralPath $cand -PathType Leaf) { $icon = $cand }
    } else {
        foreach ($d in @(
            (Join-Path $env:LOCALAPPDATA "Programs\Codex"),
            (Join-Path $env:LOCALAPPDATA "Programs\ChatGPT"),
            (Join-Path $env:ProgramFiles "Codex")
        )) {
            foreach ($exe in @("ChatGPT.exe", "Codex.exe")) {
                $fp = Join-Path $d $exe
                if (Test-Path -LiteralPath $fp -PathType Leaf) { $exePath = $fp; break }
            }
            if ($exePath) { break }
        }
    }

    $saved = if (Test-Path -LiteralPath $script:HookStateFile) {
        (Get-Content -LiteralPath $script:HookStateFile -Raw -Encoding UTF8).Trim()
    } else { "" }
    $hook = "Off"
    if ($pkg -and $saved -and $saved -eq $pkg.PackageFullName) {
        $bootTime = $null
        try { $bootTime = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).LastBootUpTime } catch { }
        $mtime = (Get-Item -LiteralPath $script:HookStateFile -ErrorAction SilentlyContinue).LastWriteTime
        $hook = if ($null -eq $bootTime -or ($null -ne $mtime -and $mtime -ge $bootTime)) { "Active" } else { "NeedsRearm" }
    } elseif ($saved) {
        $hook = "Stale"
    }

    return [pscustomobject]@{
        IsMsix    = [bool]$pkg
        HasTarget = [bool]($pkg -or $exePath)
        ExePath   = $exePath
        Display   = if ($pkg) { "OpenAI.Codex v$($pkg.Version) (MSIX)" } elseif ($exePath) { $exePath } else { "未检测到本机安装" }
        IconPath  = $icon
        HookState = $hook
    }
}

function Test-CodexRunning([string]$ExePath) {
    if ([string]::IsNullOrWhiteSpace($ExePath)) { return $false }
    $curSession = [Diagnostics.Process]::GetCurrentProcess().SessionId
    $procName = [IO.Path]::GetFileName($ExePath)
    try {
        $hits = @(Get-CimInstance -ClassName Win32_Process -Filter ("Name='{0}'" -f $procName.Replace("'", "''")) -ErrorAction Stop)
        foreach ($p in $hits) {
            if ($p.SessionId -eq $curSession -and $p.ExecutablePath -and
                [string]::Equals($p.ExecutablePath, $ExePath, [StringComparison]::OrdinalIgnoreCase)) {
                return $true
            }
        }
        return $false
    } catch {
        $base = [IO.Path]::GetFileNameWithoutExtension($ExePath)
        foreach ($p in @(Get-Process -Name $base -ErrorAction SilentlyContinue)) {
            try {
                if ($p.SessionId -eq $curSession -and $p.MainModule -and
                    [string]::Equals($p.MainModule.FileName, $ExePath, [StringComparison]::OrdinalIgnoreCase)) {
                    return $true
                }
            } catch { } finally { $p.Dispose() }
        }
        return $false
    }
}

function Find-CliDirectory([bool]$PromptDialog = $false) {
    if (Test-Path -LiteralPath $script:CliBindFile) {
        $saved = (Get-Content -LiteralPath $script:CliBindFile -Raw -Encoding UTF8).Trim()
        if ($saved -and (Test-Path -LiteralPath (Join-Path $saved "codex.exe") -PathType Leaf)) { return $saved }
    }
    $cands = @(
        (Join-Path $HOME ".local\bin\codex.exe"),
        (Join-Path $HOME ".codex\bin\codex.exe"),
        (Join-Path $HOME ".cargo\bin\codex.exe"),
        (Join-Path $env:LOCALAPPDATA "Programs\Codex\codex.exe"),
        (Join-Path $env:APPDATA "npm\node_modules\@openai\codex\vendor\x86_64-pc-windows-msvc\codex\codex.exe")
    )
    $cmd = Get-Command "codex.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($cmd -and $cmd.Source) { $cands = @($cmd.Source) + $cands }
    foreach ($p in $cands) {
        if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) {
            $dir = Split-Path -Parent ([IO.Path]::GetFullPath($p))
            if ($dir -notmatch '\\WindowsApps(\\|$)') { return $dir }
        }
    }
    if ($PromptDialog -and [Environment]::UserInteractive) {
        try {
            Add-Type -AssemblyName System.Windows.Forms
            $dlg = New-Object System.Windows.Forms.OpenFileDialog
            $dlg.Filter = "codex.exe|codex.exe|Executable (*.exe)|*.exe"
            if ($dlg.ShowDialog() -eq [Windows.Forms.DialogResult]::OK) {
                $dir = Split-Path -Parent $dlg.FileName
                if (Test-Path -LiteralPath (Join-Path $dir "codex.exe")) {
                    [IO.File]::WriteAllText($script:CliBindFile, $dir, $script:Utf8NoBom)
                    return $dir
                }
            }
        } catch { }
    }
    return ""
}

function Get-ProxyEndpoint([string]$PreferDir) {
    foreach ($p in @((Join-Path $PreferDir "config.json"), (Join-Path $script:DesktopDir "config.json"), (Join-Path $script:CliDir "config.json"))) {
        if ($p -and (Test-Path -LiteralPath $p -PathType Leaf)) {
            try {
                $px = Get-Prop (Get-Content -LiteralPath $p -Raw -Encoding UTF8 | ConvertFrom-Json) "proxy"
                if ($null -ne $px) {
                    return [pscustomobject]@{
                        Type = ([string](Get-Prop $px "type" "socks5")).ToLower()
                        Host = [string](Get-Prop $px "host" "127.0.0.1")
                        Port = [int](Get-Prop $px "port" 7890)
                    }
                }
            } catch { }
        }
    }
    return [pscustomobject]@{ Type = "socks5"; Host = "127.0.0.1"; Port = 7890 }
}

# ---- 快筛 + 双协议隧道与 Codex 后端实测 ----
function Test-LocalPortOpen([string]$TargetHost, [int]$Port, [int]$TimeoutMs = 250) {
    if ($Port -le 0 -or $Port -gt 65535) { return $false }
    $tcp = $null
    try {
        $tcp = New-Object Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect($TargetHost, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne($TimeoutMs, $false)) { return $false }
        $tcp.EndConnect($ar)
        return $true
    } catch {
        return $false
    } finally {
        if ($tcp) { $tcp.Dispose() }
    }
}

function Measure-Tunnel([string]$Proto, [string]$ProxyHost, [int]$Port) {
    if ($Port -le 0) { return [pscustomobject]@{ Status = "Bypass"; Ms = 0 } }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $tcp = $null
    try {
        $tcp = New-Object Net.Sockets.TcpClient
        $ar = $tcp.BeginConnect($ProxyHost, $Port, $null, $null)
        if (-not $ar.AsyncWaitHandle.WaitOne(1800, $false)) { return [pscustomobject]@{ Status = "Fail"; Ms = 0 } }
        $tcp.EndConnect($ar)
        $st = $tcp.GetStream(); $st.ReadTimeout = 2000; $st.WriteTimeout = 2000
        $ok = $false
        if ($Proto -eq "socks5") {
            $st.Write([byte[]]@(0x05, 0x01, 0x00), 0, 3)
            $r1 = New-Object byte[] 2
            if ($st.Read($r1, 0, 2) -eq 2 -and $r1[0] -eq 0x05 -and $r1[1] -eq 0x00) {
                $hb = [Text.Encoding]::ASCII.GetBytes("api.openai.com")
                $buf = New-Object System.Collections.Generic.List[byte]
                $buf.AddRange([byte[]]@(0x05, 0x01, 0x00, 0x03, [byte]$hb.Length))
                $buf.AddRange($hb)
                $buf.Add([byte]((443 -shr 8) -band 0xFF)); $buf.Add([byte](443 -band 0xFF))
                $bytes = $buf.ToArray(); $st.Write($bytes, 0, $bytes.Length)
                $r2 = New-Object byte[] 10
                $ok = ($st.Read($r2, 0, 4) -ge 4 -and $r2[0] -eq 0x05 -and $r2[1] -eq 0x00)
            }
        } else {
            $req = [Text.Encoding]::ASCII.GetBytes("CONNECT api.openai.com:443 HTTP/1.1`r`nHost: api.openai.com:443`r`n`r`n")
            $st.Write($req, 0, $req.Length)
            $buf = New-Object byte[] 256
            $n = $st.Read($buf, 0, $buf.Length)
            $ok = ($n -gt 0 -and ([Text.Encoding]::ASCII.GetString($buf, 0, $n) -match '^HTTP/1\.[01]\s+200\b'))
        }
        $sw.Stop()
        return [pscustomobject]@{ Status = $(if ($ok) { "Ok" } else { "Fail" }); Ms = [int]$sw.ElapsedMilliseconds }
    } catch {
        return [pscustomobject]@{ Status = "Fail"; Ms = 0 }
    } finally {
        if ($tcp) { $tcp.Dispose() }
    }
}

function Test-CodexBackendHttp([string]$ProxyHost, [int]$Port, [int]$TimeoutMs = 4500) {
    if ($Port -le 0 -or $ProxyHost -notin "127.0.0.1", "localhost") {
        return [pscustomobject]@{ Ready = $false; StatusCode = 0; Ms = 0; Error = "仅支持本机 HTTP / 混合端口" }
    }
    if (-not (Test-LocalPortOpen "127.0.0.1" $Port 250)) {
        return [pscustomobject]@{ Ready = $false; StatusCode = 0; Ms = 0; Error = "本机端口 $Port 未监听" }
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $resp = $null
    try {
        $req = [Net.HttpWebRequest][Net.WebRequest]::Create($script:BackendUrl)
        $req.Method = "HEAD"
        $req.AllowAutoRedirect = $false
        $req.KeepAlive = $false
        $req.Proxy = New-Object Net.WebProxy("http://127.0.0.1:$Port", $false)
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = $TimeoutMs
        try {
            $resp = [Net.HttpWebResponse]$req.GetResponse()
        } catch [Net.WebException] {
            $resp = $_.Exception.Response -as [Net.HttpWebResponse]
            if ($null -eq $resp) {
                $sw.Stop()
                return [pscustomobject]@{ Ready = $false; StatusCode = 0; Ms = [int]$sw.ElapsedMilliseconds; Error = $_.Exception.Message }
            }
        }
        $code = [int]$resp.StatusCode
        $sw.Stop()
        return [pscustomobject]@{
            Ready      = (Test-HttpReadyCode $code)
            StatusCode = $code
            Ms         = [int]$sw.ElapsedMilliseconds
            Error      = $(if (Test-HttpReadyCode $code) { "" } else { "HTTP $code" })
        }
    } catch {
        $sw.Stop()
        return [pscustomobject]@{ Ready = $false; StatusCode = 0; Ms = [int]$sw.ElapsedMilliseconds; Error = $_.Exception.Message }
    } finally {
        if ($resp) { $resp.Dispose() }
    }
}

# ---- 零注入直启（CodexRelay 方案融合，不挂钩、不改系统代理、不开机自启） ----
function New-RelayStartInfo([string]$ExePath, [int]$Port) {
    $url = "http://127.0.0.1:$Port"
    $psi = New-Object Diagnostics.ProcessStartInfo
    $psi.FileName = $ExePath
    $psi.Arguments = "--proxy-server=$url"
    $psi.UseShellExecute = $false
    $psi.WorkingDirectory = [Environment]::GetFolderPath("UserProfile")
    $psi.EnvironmentVariables["HTTP_PROXY"] = $url
    $psi.EnvironmentVariables["HTTPS_PROXY"] = $url
    $psi.EnvironmentVariables["NODE_USE_ENV_PROXY"] = "1"
    if ([string]::IsNullOrEmpty($psi.EnvironmentVariables["NO_PROXY"])) {
        $psi.EnvironmentVariables["NO_PROXY"] = "localhost,127.0.0.1,::1"
    }
    return $psi
}

function Invoke-DirectRelayLaunch($Desk, $Proxy) {
    $exe = [string](Get-Prop $Desk "ExePath" "")
    if ([string]::IsNullOrWhiteSpace($exe) -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) {
        throw "未找到本机 Codex Desktop 安装。"
    }
    if ($Proxy.Port -le 0) { throw "当前端口为 0（直连模式），请先按 [P] 设置本机 HTTP / 混合代理端口。" }
    $chk = Test-CodexBackendHttp $Proxy.Host $Proxy.Port
    if (-not $chk.Ready) {
        throw "零注入直启需要本机可用 HTTP / 混合端口 ($($Proxy.Host):$($Proxy.Port) 检测失败: $($chk.Error))。"
    }
    if (Test-CodexRunning $exe) {
        Write-Host "  [提示] Codex 已在运行，请先从托盘完全退出后再启动。" -ForegroundColor Yellow
        return
    }
    $proc = [Diagnostics.Process]::Start((New-RelayStartInfo $exe $Proxy.Port))
    if ($null -eq $proc) { throw "未能启动 Codex 进程。" }
    $pidVal = $proc.Id
    $proc.Dispose()
    Write-Host ("  [完成] 已通过零注入代理 http://127.0.0.1:{0} 启动 Codex (PID {1}，后端 HTTP {2}, {3}ms)。" -f $Proxy.Port, $pidVal, $chk.StatusCode, $chk.Ms) -ForegroundColor Green
}

# ---- 共享 .codex/.env 管理（只管理用户明确启用、且内容与模板完全一致的文件） ----
function Format-CodexEnv([int]$Port) {
    if ($Port -eq 0) { return $script:EnvHeader }
    $url = "http://127.0.0.1:$Port"
    return $script:EnvHeader + "HTTP_PROXY=$url`nHTTPS_PROXY=$url`n"
}

function Get-CodexEnvPort {
    # -1 不存在，-2 自定义或不可读，0 暂停，正值为已配置的端口。
    try {
        if (-not (Test-Path -LiteralPath $script:EnvPath)) { return -1 }
        $f = Get-Item -Force -LiteralPath $script:EnvPath
        if ($f.PSIsContainer -or $f.Length -gt 160 -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return -2 }
        $raw = $script:Utf8NoBom.GetString([IO.File]::ReadAllBytes($f.FullName))
        if ($raw.Equals($script:EnvHeader, [StringComparison]::Ordinal)) { return 0 }
        if ($raw -cmatch 'HTTP_PROXY=http://127\.0\.0\.1:([1-9][0-9]{0,4})') {
            $port = [int]$Matches[1]
            if ($port -le 65535 -and $raw.Equals((Format-CodexEnv $port), [StringComparison]::Ordinal)) { return $port }
        }
    } catch { }
    return -2
}

function Set-CodexEnv([string]$Address, [int]$Port, [switch]$Remove) {
    $old = Get-CodexEnvPort
    if ($old -eq -2) { throw "已保留现有 .env，文件内容不属于本工具或不可读。" }
    if ($Remove) {
        if ($old -ge 0) { [IO.File]::Delete($script:EnvPath) }
        Write-Host "  已关闭 Codex 共享代理配置。" -ForegroundColor Green
        return
    }
    if ($Port -lt 0 -or $Port -gt 65535) { throw "端口超出范围。" }
    if ($Port -gt 0 -and ($Address -notin "127.0.0.1", "localhost" -or
            (Measure-Tunnel "http" "127.0.0.1" $Port).Status -ne "Ok")) {
        throw "仅支持本机可用的 HTTP 或混合代理端口，.env 未修改。"
    }
    if ($old -ne $Port) {
        $dir = Split-Path -Parent $script:EnvPath
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $tmp = $script:EnvPath + "." + [guid]::NewGuid().ToString("N") + ".tmp"
        try {
            [IO.File]::WriteAllText($tmp, (Format-CodexEnv $Port), $script:Utf8NoBom)
            if ((Get-CodexEnvPort) -ne $old) { throw ".env 已被修改，已取消写入。" }
            if ($old -eq -1) { [IO.File]::Move($tmp, $script:EnvPath) }
            else { [IO.File]::Replace($tmp, $script:EnvPath, [NullString]::Value) }
        } finally {
            if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
        }
    }
    Write-Host "  已同步 Codex 共享代理配置，重新启动 Desktop 和 CLI 后生效。" -ForegroundColor Green
}

# ---- 快捷方式与代理配置 ----
function Test-OwnedShortcut([string]$LnkPath) {
    if (-not (Test-Path -LiteralPath $LnkPath -PathType Leaf)) { return $false }
    $wsh = $null; $sc = $null
    try {
        $wsh = New-Object -ComObject WScript.Shell
        $sc = $wsh.CreateShortcut($LnkPath)
        return ([string]$sc.TargetPath -like "*CodexLauncher.exe*")
    } catch { return $false }
    finally {
        if ($sc)  { [Runtime.InteropServices.Marshal]::ReleaseComObject($sc)  | Out-Null }
        if ($wsh) { [Runtime.InteropServices.Marshal]::ReleaseComObject($wsh) | Out-Null }
    }
}

function New-ManagedShortcuts([string]$IconPath) {
    if (-not (Test-Path -LiteralPath $script:LauncherExe -PathType Leaf)) {
        Write-Host "  [错误] 未找到 CodexLauncher.exe，请先执行 build.ps1。" -ForegroundColor Red; return
    }
    foreach ($dir in @([Environment]::GetFolderPath("Desktop"), [Environment]::GetFolderPath("Programs"))) {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $dst = Join-Path $dir "Codex (代理).lnk"
        $wsh = $null; $sc = $null
        try {
            $wsh = New-Object -ComObject WScript.Shell
            $sc = $wsh.CreateShortcut($dst)
            $sc.TargetPath = $script:LauncherExe; $sc.WorkingDirectory = $script:DesktopDir
            $sc.Description = "Codex Desktop (Codex-Proxy)"
            if ($IconPath -and (Test-Path -LiteralPath $IconPath)) { $sc.IconLocation = "$IconPath,0" }
            $sc.Save()
        } finally {
            if ($sc)  { [Runtime.InteropServices.Marshal]::ReleaseComObject($sc)  | Out-Null }
            if ($wsh) { [Runtime.InteropServices.Marshal]::ReleaseComObject($wsh) | Out-Null }
        }
        Write-Host "  [完成] $dst" -ForegroundColor Green
    }
}

function Remove-ManagedShortcuts {
    $dirs = @(
        [Environment]::GetFolderPath("Desktop"),
        [Environment]::GetFolderPath("Programs"),
        (Join-Path $env:APPDATA "Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar")
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
    foreach ($d in @($dirs)) {
        foreach ($name in $script:ShortcutNames) {
            $fp = Join-Path $d $name
            if (Test-OwnedShortcut $fp) {
                Remove-Item -LiteralPath $fp -Force -ErrorAction SilentlyContinue
                Write-Host "  [已删] $fp" -ForegroundColor Green
            }
        }
    }
}

function Invoke-ProxyEdit([string]$PreferDir, [string]$BoundCliDir) {
    $cur = Get-ProxyEndpoint $PreferDir
    Write-Host ""
    Write-Host ("  当前代理: {0}://{1}:{2}" -f $cur.Type, $cur.Host, $cur.Port) -ForegroundColor Cyan
    $raw = Read-Host "  输入端口(如 7897)、完整地址(http://127.0.0.1:7890)、0(直连) 或 auto [回车取消]"
    if ([string]::IsNullOrWhiteSpace($raw)) { return $false }
    $val = $raw.Trim()

    $nt = $cur.Type; $nh = $cur.Host; $np = $cur.Port
    if ($val -ieq "auto") {
        $found = $null
        foreach ($p in $script:ProbePorts) {
            if (-not (Test-LocalPortOpen "127.0.0.1" $p 250)) { continue }
            $r5 = Measure-Tunnel "socks5" "127.0.0.1" $p
            if ($r5.Status -eq "Ok") { $found = @{ T = "socks5"; H = "127.0.0.1"; P = $p; Ms = $r5.Ms }; break }
            $rh = Measure-Tunnel "http" "127.0.0.1" $p
            if ($rh.Status -eq "Ok") { $found = @{ T = "http"; H = "127.0.0.1"; P = $p; Ms = $rh.Ms }; break }
        }
        if (-not $found) { Write-Host "  [提示] 未探测到可连通 api.openai.com:443 的本地代理端口。" -ForegroundColor Yellow; return $false }
        $nt = $found.T; $nh = $found.H; $np = $found.P
    } elseif ($val -match '^\d+$' -and (Test-ValidPort $val $true)) {
        $np = [int]$val
    } elseif ($val -match '^(socks5|https?)://(\[[^\]]+\]|[^:/]+):(\d+)$' -and (Test-ValidPort $Matches[3] $true)) {
        $nt = if ($Matches[1] -like "http*") { "http" } else { "socks5" }
        $nh = $Matches[2].Trim('[', ']')
        $np = [int]$Matches[3]
    } else {
        Write-Host "  [错误] 格式无效，请输入 0-65535 端口或 socks5/http://host:port。" -ForegroundColor Red; return $false
    }

    $targets = @((Join-Path $script:DesktopDir "config.json"), (Join-Path $script:CliDir "config.json"))
    if ($BoundCliDir -and (Test-Path -LiteralPath (Join-Path $BoundCliDir "config.json"))) {
        $targets += (Join-Path $BoundCliDir "config.json")
    }
    foreach ($f in @($targets | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { continue }
        $doc = [IO.File]::ReadAllText($f, $script:Utf8NoBom) | ConvertFrom-Json
        $px = Get-Prop $doc "proxy"
        if ($null -eq $px) { $px = [pscustomobject]@{}; Set-Prop $doc "proxy" $px }
        Set-Prop $px "type" $nt; Set-Prop $px "host" $nh; Set-Prop $px "port" $np
        [IO.File]::WriteAllText($f, (($doc | ConvertTo-Json -Depth 10) + "`n"), $script:Utf8NoBom)
    }

    Write-Host "  [完成] 已同步更新配置 -> ${nt}://${nh}:${np}" -ForegroundColor Green
    if ((Get-CodexEnvPort) -ge 0) {
        try { Set-CodexEnv $nh $np }
        catch { Write-Warning $_.Exception.Message }
    }
    if ($np -gt 0) {
        $chk = Measure-Tunnel $nt $nh $np
        if ($chk.Status -eq "Ok") { Write-Host "  [测速] api.openai.com:443 连通 ($($chk.Ms)ms)" -ForegroundColor Green }
        else { Write-Host "  [提醒] 当前端点暂无法连通 api.openai.com:443。" -ForegroundColor Yellow }
    }
    return $true
}

# ---- 界面渲染与离线自检 ----
function Show-Console([string]$Domain, $Desk, [string]$BoundCliDir, $Proxy, $Probe) {
    $isCli = ($Domain -eq "CLI")
    $bar = "─" * 74

    if ($isCli) {
        $hasSide = $BoundCliDir -and (Test-Path -LiteralPath (Join-Path $BoundCliDir "userenv.dll")) -and (Test-Path -LiteralPath (Join-Path $BoundCliDir "codex_proxy.dll"))
        $target  = if ($BoundCliDir) { Join-Path $BoundCliDir "codex.exe" } else { "未检测到 codex.exe" }
        $runTag  = ""
        $stTxt   = if ($hasSide) { "● userenv.dll 侧载已部署" } else { "○ 零侵入模式就绪" }
        $stCol   = if ($hasSide) { "Green" } else { "DarkGray" }
    } else {
        $target  = [string](Get-Prop $Desk "Display" "未检测到本机安装")
        $exePath = [string](Get-Prop $Desk "ExePath" "")
        $isRun   = if ($exePath) { Test-CodexRunning $exePath } else { $false }
        $runTag  = if ($exePath) { if ($isRun) { " [运行中]" } else { " [未运行]" } } else { "" }
        $hk      = [string](Get-Prop $Desk "HookState" "Off")
        $stTxt   = switch ($hk) {
            "Active"     { "● 原生挂钩已生效（本次开机）" }
            "Recorded"   { "● 原生挂钩匹配当前版本" }
            "NeedsRearm" { "● 挂钩需刷新（重启后未恢复）" }
            "Stale"      { "● 挂钩记录已过期" }
            default      { "○ 未启用原生挂钩" }
        }
        $stCol   = switch ($hk) { "Active" { "Green" } "Recorded" { "Green" } "NeedsRearm" { "Yellow" } "Stale" { "Yellow" } default { "DarkGray" } }
    }

    $ep = "{0}://{1}:{2}" -f $Proxy.Type, $Proxy.Host, $Proxy.Port
    $pTag = switch ($Probe.Status) {
        "Ok"     { "($($Probe.Ms)ms)" }
        "Bypass" { "(直连)" }
        "Skip"   { "" }
        default  { "(未连通)" }
    }
    $pCol = switch ($Probe.Status) { "Ok" { "Green" } "Fail" { "Red" } default { "Yellow" } }

    Write-Host ""
    Write-Host $bar -ForegroundColor DarkGreen
    Write-Host ("  Codex-Proxy 控制台 v{0}  ·  {1}" -f $script:Version, $(if ($isCli) { "命令行 (CLI)" } else { "桌面端 (Desktop)" })) -ForegroundColor Green
    Write-Host $bar -ForegroundColor DarkGreen
    Write-Host ("  目标: {0}{1}" -f $target, $runTag) -ForegroundColor White
    Write-Host -NoNewline "  状态: " -ForegroundColor DarkGray
    Write-Host -NoNewline $stTxt -ForegroundColor $stCol
    Write-Host -NoNewline "  |  代理: " -ForegroundColor DarkGray
    Write-Host -NoNewline "$ep " -ForegroundColor Cyan
    Write-Host $pTag -ForegroundColor $pCol
    $envPort = Get-CodexEnvPort
    if ($envPort -gt 0) { Write-Host "  共享配置 (.codex\.env): http://127.0.0.1:$envPort (已启用)" -ForegroundColor Cyan }
    elseif ($envPort -eq 0) { Write-Host "  共享配置 (.codex\.env): 已暂停" -ForegroundColor Gray }
    Write-Host ""

    if ($isCli) {
        Write-Host "  [1] 部署 userenv.dll 无感侧载（原生 codex 命令直启走代理）" -ForegroundColor White
        Write-Host "  [2] 实测零侵入包装器 (cli\codex-proxy.exe --version)" -ForegroundColor Gray
        Write-Host "  [3] 运行健康体检与双端点测速" -ForegroundColor Gray
        Write-Host "  [4] 移除侧载补丁还原官方 codex.exe" -ForegroundColor Gray
    } else {
        Write-Host "  [1] 启用原生图标挂钩（推荐：无需新图标，点系统原图标即走代理）" -ForegroundColor White
        Write-Host "  [2] 零注入直启 Codex（免挂钩 / CodexRelay 模式，HTTP 混合端口）" -ForegroundColor Gray
        Write-Host "  [3] 重启 / Codex 更新后刷新原生挂钩" -ForegroundColor Gray
        Write-Host "  [4] 运行健康体检与双端点测速" -ForegroundColor Gray
        Write-Host "  [5] 卸载原生挂钩并清理代理快捷方式" -ForegroundColor Gray
    }

    Write-Host ""
    $swTxt  = if ($isCli) { "切 Desktop" } else { "切 CLI" }
    $envTxt = if ($envPort -ge 0) { "关闭 .env" } else { "启用 .env" }
    Write-Host ("  [M] {0}  [P] 改代理/auto  [S] {1}  [E] config.json  [0] 退出" -f $swTxt, $envTxt) -ForegroundColor Cyan
    Write-Host ""
}

function Invoke-SelfTest {
    $psi = New-RelayStartInfo "sample.exe" 8123
    if ($psi.UseShellExecute -or
        $psi.Arguments -ne "--proxy-server=http://127.0.0.1:8123" -or
        $psi.EnvironmentVariables["HTTP_PROXY"] -ne "http://127.0.0.1:8123" -or
        $psi.EnvironmentVariables["HTTPS_PROXY"] -ne "http://127.0.0.1:8123" -or
        $psi.EnvironmentVariables["NODE_USE_ENV_PROXY"] -ne "1" -or
        [string]::IsNullOrEmpty($psi.EnvironmentVariables["NO_PROXY"])) {
        throw "SelfTest failed: Relay ProcessStartInfo mismatch"
    }
    foreach ($bad in @(0, 407, 408, 429, 502, 503)) {
        if (Test-HttpReadyCode $bad) { throw "SelfTest failed: expected $bad not ready" }
    }
    foreach ($ok in @(200, 204, 301, 401, 404, 405)) {
        if (-not (Test-HttpReadyCode $ok)) { throw "SelfTest failed: expected $ok ready" }
    }
    if ((Test-ValidPort 0 $false) -or -not (Test-ValidPort 0 $true) -or (Test-ValidPort 65536 $true) -or -not (Test-ValidPort 7890 $false)) {
        throw "SelfTest failed: Test-ValidPort assertion failed"
    }
    if ((Format-CodexEnv 7890) -cne ($script:EnvHeader + "HTTP_PROXY=http://127.0.0.1:7890`nHTTPS_PROXY=http://127.0.0.1:7890`n")) {
        throw "SelfTest failed: Format-CodexEnv mismatch"
    }
    Write-Host "SELF_TEST_OK" -ForegroundColor Green
}

# ---- 主流程 ----
if ($Mode -eq "SelfTest")        { Invoke-SelfTest; exit 0 }
if ($Mode -eq "DisableCodexEnv") { Set-CodexEnv -Remove; exit 0 }
if ($Mode -eq "EnableCodexEnv") {
    $endpoint = Get-ProxyEndpoint $script:DesktopDir
    if ($endpoint.Port -le 0) { throw "请先用 [P] 设置本地代理端口。" }
    Set-CodexEnv $endpoint.Host $endpoint.Port
    exit 0
}

$desk = Get-DesktopState
$boundCliDir = Find-CliDirectory -PromptDialog $false
$domain = if ($Product) { $Product } elseif (-not $desk.HasTarget -and $boundCliDir) { "CLI" } else { "Desktop" }

if ($Mode -eq "Render") {
    $prefer = if ($domain -eq "CLI") { $script:CliDir } else { $script:DesktopDir }
    $px = Get-ProxyEndpoint $prefer
    $pr = if ($SkipProbe) { [pscustomobject]@{ Status = "Skip"; Ms = 0 } } else { Measure-Tunnel $px.Type $px.Host $px.Port }
    Show-Console -Domain $domain -Desk $desk -BoundCliDir $boundCliDir -Proxy $px -Probe $pr
    exit 0
}

if ($Mode -ne "Interactive") {
    switch ($Mode) {
        "NativeHook"       { & $script:DoctorScript -Action EnableNativeHook -RegisterLogonSync -Yes }
        "DirectLaunch"     { Invoke-DirectRelayLaunch $desk (Get-ProxyEndpoint $script:DesktopDir) }
        "SyncHook"         { & $script:DoctorScript -Action SyncNativeHook -Yes }
        "Shortcuts"        { New-ManagedShortcuts (Get-Prop $desk "IconPath" "") }
        "Diagnostics"      { & $script:DoctorScript -Action Diagnose }
        "UninstallDesktop" { & $script:DoctorScript -Action DisableNativeHook -Yes; Remove-ManagedShortcuts }
        "DeployCli"        { & $script:DoctorScript -Action Setup -DeployCliSideload -Yes }
        "UninstallCli"     { & $script:DoctorScript -Action Uninstall -Yes }
    }
    exit 0
}

$needProbe = (-not $SkipProbe)
$cachedProbe = $null
$first = $true

while ($true) {
    if (-not $first) { try { if (-not [Console]::IsOutputRedirected) { Clear-Host } } catch { } }
    $first = $false

    $desk = Get-DesktopState
    if (-not $boundCliDir) { $boundCliDir = Find-CliDirectory -PromptDialog $false }
    $prefer = if ($domain -eq "CLI") { $script:CliDir } else { $script:DesktopDir }
    $px = Get-ProxyEndpoint $prefer
    if ($needProbe) { $cachedProbe = Measure-Tunnel $px.Type $px.Host $px.Port; $needProbe = $false }
    elseif ($null -eq $cachedProbe) { $cachedProbe = [pscustomobject]@{ Status = "Skip"; Ms = 0 } }

    Show-Console -Domain $domain -Desk $desk -BoundCliDir $boundCliDir -Proxy $px -Probe $cachedProbe
    $raw = Read-Host "  选择操作 [默认 1]"
    if ($null -eq $raw) { break }
    $key = ([string]$raw).Trim().ToUpperInvariant()
    if ([string]::IsNullOrWhiteSpace($key)) { $key = "1" }

    if ($key -eq "0" -or $key -eq "Q") { break }
    if ($key -eq "M") { $domain = if ($domain -eq "CLI") { "Desktop" } else { "CLI" }; continue }
    if ($key -eq "P") {
        if (Invoke-ProxyEdit -PreferDir $prefer -BoundCliDir $boundCliDir) { $needProbe = $true }
        if (-not $NoPause) { Read-Host "  按回车返回..." | Out-Null }
        continue
    }
    if ($key -eq "S") {
        try {
            if ((Get-CodexEnvPort) -ge 0) { Set-CodexEnv -Remove }
            else {
                if ($px.Port -le 0) { throw "请先按 [P] 设置本机 HTTP / 混合代理端口。" }
                Set-CodexEnv $px.Host $px.Port
            }
        } catch { Write-Host ("  [错误] " + $_.Exception.Message) -ForegroundColor Red }
        if (-not $NoPause) { Read-Host "  按回车返回..." | Out-Null }
        continue
    }
    if ($key -eq "E") {
        $cfg = Join-Path $prefer "config.json"
        if (Test-Path -LiteralPath $cfg -PathType Leaf) {
            Start-Process notepad.exe ('"' + $cfg + '"')
            Write-Host "  [已打开] $cfg" -ForegroundColor Green
        } else {
            Write-Host "  [错误] 未找到 $cfg" -ForegroundColor Red
        }
        if (-not $NoPause) { Read-Host "  按回车返回..." | Out-Null }
        continue
    }

    try {
        if ($domain -eq "Desktop") {
            switch ($key) {
                "1" {
                    if (Get-Prop $desk "IsMsix" $false) { & $script:DoctorScript -Action EnableNativeHook -RegisterLogonSync -Yes }
                    else { New-ManagedShortcuts (Get-Prop $desk "IconPath" "") }
                }
                "2" { Invoke-DirectRelayLaunch $desk $px }
                "3" { & $script:DoctorScript -Action SyncNativeHook -Yes }
                "4" { & $script:DoctorScript -Action Diagnose; $needProbe = $true }
                "5" { & $script:DoctorScript -Action DisableNativeHook -Yes; Remove-ManagedShortcuts }
                default { Write-Host "  [提示] 无效选项，请输入菜单中的编号或字母。" -ForegroundColor Yellow }
            }
        } else {
            switch ($key) {
                "1" {
                    if (-not $boundCliDir) { $boundCliDir = Find-CliDirectory -PromptDialog $true }
                    if (-not $boundCliDir) { Write-Host "  [错误] 未找到 codex.exe 目录。" -ForegroundColor Red }
                    else { & $script:DoctorScript -Action Setup -InstallDir $boundCliDir -DeployCliSideload -Yes }
                }
                "2" {
                    if (Test-Path -LiteralPath $script:CliWrapperExe -PathType Leaf) {
                        & $script:CliWrapperExe --version
                        Write-Host "  [退出码 $LASTEXITCODE]" -ForegroundColor $(if ($LASTEXITCODE -eq 0) { "Green" } else { "Red" })
                    } else { Write-Host "  [错误] 未找到 $script:CliWrapperExe" -ForegroundColor Red }
                }
                "3" { & $script:DoctorScript -Action Diagnose; $needProbe = $true }
                "4" {
                    if (-not $boundCliDir) { Write-Host "  [错误] 未找到 codex.exe 目录。" -ForegroundColor Red }
                    else { & $script:DoctorScript -Action Uninstall -InstallDir $boundCliDir -Yes }
                }
                default { Write-Host "  [提示] 无效选项，请输入菜单中的编号或字母。" -ForegroundColor Yellow }
            }
        }
    } catch {
        Write-Host ("  [错误] " + $_.Exception.Message) -ForegroundColor Red
    }

    if (-not $NoPause) {
        Write-Host ""
        Read-Host "  按回车返回..." | Out-Null
    }
}
