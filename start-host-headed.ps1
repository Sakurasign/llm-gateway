#Requires -Version 5.1
<#
.SYNOPSIS
  在 Windows 宿主机以「有头桌面浏览器模式」启动 Sakura Gateway (gateway-go.exe)，
  复用 Docker 中的 PostgreSQL (127.0.0.1:15433) 与可选代理节点，
  遇到人机验证时直接在桌面弹出真实 Chrome/Edge 窗口供手动点击通过。
#>
param(
  [switch]$Rebuild
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$envFile = Join-Path $root '.env'
if (-not (Test-Path $envFile)) {
  throw "未找到 $envFile，请先从 .env.example 复制并填写配置。"
}

# 读取 .env
$envMap = @{}
foreach ($rawLine in (Get-Content -Path $envFile -Encoding UTF8)) {
  $line = $rawLine.Trim()
  if (-not $line -or $line.StartsWith('#')) { continue }
  $eq = $line.IndexOf('=')
  if ($eq -le 0) { continue }
  $k = $line.Substring(0, $eq).Trim()
  $v = $line.Substring($eq + 1).Trim()
  if (($v.StartsWith('"') -and $v.EndsWith('"')) -or ($v.StartsWith("'") -and $v.EndsWith("'"))) {
    if ($v.Length -ge 2) { $v = $v.Substring(1, $v.Length - 2) }
  }
  $envMap[$k] = $v
}

function Get-EnvVal([string]$key, [string]$defaultVal = '') {
  if ($envMap.ContainsKey($key) -and $envMap[$key] -ne '') { return $envMap[$key] }
  return $defaultVal
}

$dataDir = Join-Path $root 'data'
$journalDir = Join-Path $dataDir 'journal'
$exePath = Join-Path $dataDir 'gateway-go.exe'
$pidFile = Join-Path $dataDir 'host-gateway.pid'
$logFile = Join-Path $dataDir 'host-gateway.log'
$errFile = Join-Path $dataDir 'host-gateway.err.log'
$consoleDist = Join-Path $root 'gateway-console\dist'

New-Item -ItemType Directory -Force -Path $journalDir | Out-Null

$port = Get-EnvVal 'GATEWAY_PORT' '18081'
$pgPort = Get-EnvVal 'POSTGRES_HOST_PORT' '15433'

# 1. 停止已运行的宿主机旧实例（同时检查 pidfile、同路径进程及占用目标端口的 gateway-go 进程，避免端口冲突或覆盖 exe 失败）
$pidsToStop = New-Object System.Collections.Generic.HashSet[int]
if (Test-Path $pidFile) {
  $oldPid = (Get-Content $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
  if ($oldPid -match '^\d+$') { [void]$pidsToStop.Add([int]$oldPid) }
  Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
}
foreach ($p in (Get-Process -Name 'gateway-go' -ErrorAction SilentlyContinue)) {
  if ($p.Path -and ($p.Path -ieq $exePath)) {
    [void]$pidsToStop.Add($p.Id)
  }
}
foreach ($conn in (Get-NetTCPConnection -LocalPort ([int]$port) -State Listen -ErrorAction SilentlyContinue)) {
  $owner = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
  if ($owner -and $owner.ProcessName -like 'gateway-go*') {
    [void]$pidsToStop.Add($owner.Id)
  }
}
foreach ($killId in $pidsToStop) {
  $proc = Get-Process -Id $killId -ErrorAction SilentlyContinue
  if ($proc -and $proc.ProcessName -like 'gateway-go*') {
    Write-Host "[Sakura] 停止旧的宿主机进程 PID=$killId ..."
    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
  }
}
if ($pidsToStop.Count -gt 0) {
  Start-Sleep -Milliseconds 500
}

# 2. 如需重建或缺少二进制，则编译 Windows 版 gateway-go.exe
if ($Rebuild -or -not (Test-Path $exePath)) {
  $goBin = if ($env:GO_BIN) { $env:GO_BIN } else { 'go' }
  if (-not (Get-Command $goBin -ErrorAction SilentlyContinue)) {
    $candidates = @()
    if ($env:GOROOT) { $candidates += (Join-Path $env:GOROOT 'bin\go.exe') }
    $candidates += 'C:\Program Files\Go\bin\go.exe'
    foreach ($cand in $candidates) {
      if (Test-Path $cand) { $goBin = $cand; break }
    }
  }
  if (-not (Get-Command $goBin -ErrorAction SilentlyContinue) -and -not (Test-Path $goBin)) {
    throw "未找到 Go 编译器，请安装 Go 1.24+ 并加入 PATH（或通过环境变量 GO_BIN 指定 go.exe 路径）。"
  }
  Write-Host "[Sakura] 正在编译 Windows 宿主机版 gateway-go.exe ..."
  Push-Location (Join-Path $root 'gateway-go')
  try {
    $env:GOTOOLCHAIN = 'local'
    & $goBin build -mod=readonly -trimpath -o $exePath .
    if ($LASTEXITCODE -ne 0) { throw "go build 失败 (exit $LASTEXITCODE)" }
  } finally {
    Pop-Location
  }
}

if (-not (Test-Path (Join-Path $consoleDist 'index.html'))) {
  throw "未找到前端构建产物 $consoleDist\index.html，请先在 gateway-console 目录运行 npm run build。"
}

# 3. 确保 PostgreSQL 容器在运行，并停止 Docker 版 gateway 容器以释放 18081 端口
if (Get-Command docker -ErrorAction SilentlyContinue) {
  $gwState = (docker inspect -f '{{.State.Running}}' sakura-gateway 2>$null)
  if ($gwState -eq 'true') {
    Write-Host "[Sakura] 停止 Docker 容器 sakura-gateway（保留 sakura-postgres 数据库）..."
    docker stop sakura-gateway | Out-Null
  }
  $pgState = (docker inspect -f '{{.State.Running}}' sakura-postgres 2>$null)
  if ($pgState -ne 'true') {
    Write-Host "[Sakura] 启动 Docker PostgreSQL 容器 sakura-postgres ..."
    Push-Location $root
    try { docker compose up -d postgres --wait | Out-Null } finally { Pop-Location }
  }
}

# 4. 配置宿主机有头模式环境变量（明确关闭强制无头）
$env:SAKURA_LISTEN = "127.0.0.1:$port"
$env:SAKURA_PG_HOST = '127.0.0.1'
$env:SAKURA_PG_PORT = $pgPort
$env:SAKURA_PG_USER = Get-EnvVal 'POSTGRES_USER' 'sakura'
$env:SAKURA_PG_PASSWORD = Get-EnvVal 'POSTGRES_PASSWORD'
$env:SAKURA_PG_DATABASE = Get-EnvVal 'POSTGRES_DB' 'sakura_go'
$env:SAKURA_PG_SSLMODE = 'disable'
$env:SAKURA_DATA_KEY = Get-EnvVal 'SAKURA_DATA_KEY'
$env:SAKURA_ADMIN_USERNAME = Get-EnvVal 'SAKURA_ADMIN_USERNAME' 'admin'
$env:SAKURA_ADMIN_PASSWORD = Get-EnvVal 'SAKURA_ADMIN_PASSWORD'
$env:SAKURA_CONSOLE_DIR = $consoleDist
$env:SAKURA_BILLING_JOURNAL_DIR = $journalDir
$env:SAKURA_ALLOW_PRIVATE_PROXY = Get-EnvVal 'SAKURA_ALLOW_PRIVATE_PROXY' '1'

# 4.5 自动准备内置 Mihomo 代理内核（用于 VLESS / VMess / Trojan / SS / Hy2 / TUIC 等订阅节点）
$binDir = Join-Path $dataDir 'bin'
$mihomoExe = Join-Path $binDir 'mihomo.exe'
if (-not (Test-Path $mihomoExe)) {
  try {
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    $mihomoVer = 'v1.19.35'
    $zipUrl = "https://github.com/MetaCubeX/mihomo/releases/download/$mihomoVer/mihomo-windows-amd64-v1-$mihomoVer.zip"
    $tmpZip = Join-Path $binDir 'mihomo.zip'
    Write-Host "[Sakura] 首次启动正在下载内置 Mihomo 代理内核 ($mihomoVer) ..."
    Invoke-WebRequest -UseBasicParsing -Uri $zipUrl -OutFile $tmpZip -TimeoutSec 60
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $tmpExtract = Join-Path $binDir 'mihomo-extract'
    if (Test-Path $tmpExtract) { Remove-Item $tmpExtract -Recurse -Force -ErrorAction SilentlyContinue }
    [System.IO.Compression.ZipFile]::ExtractToDirectory($tmpZip, $tmpExtract)
    Remove-Item $tmpZip -Force -ErrorAction SilentlyContinue
    $extracted = Get-ChildItem -Path $tmpExtract -Recurse -Filter 'mihomo*.exe' | Select-Object -First 1
    if ($extracted) {
      Move-Item -Path $extracted.FullName -Destination $mihomoExe -Force
    }
    Remove-Item $tmpExtract -Recurse -Force -ErrorAction SilentlyContinue
  } catch {
    Write-Warning "[Sakura] 自动下载 Mihomo 内核失败（不影响 HTTP/SOCKS5 代理）：$_"
  }
}
if (Test-Path $mihomoExe) {
  $env:SAKURA_MIHOMO_PATH = $mihomoExe
}
Remove-Item Env:\SAKURA_BROWSER_FORCE_HEADLESS -ErrorAction SilentlyContinue
Remove-Item Env:\SAKURA_BROWSER_NO_SANDBOX -ErrorAction SilentlyContinue
Remove-Item Env:\SAKURA_BROWSER_PATH -ErrorAction SilentlyContinue

# 5. 后台启动宿主机 gateway-go.exe
Write-Host "[Sakura] 启动宿主机有头模式网关 http://127.0.0.1:$port ..."
$started = Start-Process -FilePath $exePath `
  -WorkingDirectory $root `
  -WindowStyle Hidden `
  -RedirectStandardOutput $logFile `
  -RedirectStandardError $errFile `
  -PassThru

Set-Content -Path $pidFile -Value $started.Id -Encoding ASCII

# 6. 等待 /healthz 就绪（同时校验新进程未提前退出，防止误命中残留旧进程）
$healthy = $false
for ($i = 0; $i -lt 30; $i++) {
  Start-Sleep -Milliseconds 400
  if ($started.HasExited) {
    Write-Host "=== stderr ==="
    Get-Content $errFile -Tail 40 -ErrorAction SilentlyContinue
    throw "宿主机 gateway-go.exe 启动后立即退出 (ExitCode=$($started.ExitCode))。"
  }
  try {
    $resp = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$port/healthz" -TimeoutSec 2
    if ($resp.StatusCode -eq 200) { $healthy = $true; break }
  } catch {}
}

if (-not $healthy) {
  Write-Host "=== stderr ==="
  Get-Content $errFile -Tail 40 -ErrorAction SilentlyContinue
  throw "宿主机 gateway-go.exe 启动超时或健康检查失败。"
}

Write-Host "[Sakura] 宿主机有头模式已就绪：http://127.0.0.1:$port (PID=$($started.Id))"
