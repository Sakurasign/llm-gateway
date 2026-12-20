#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
$pidFile = Join-Path $PSScriptRoot 'data\host-gateway.pid'
if (Test-Path $pidFile) {
  $oldPid = (Get-Content $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim()
  if ($oldPid -match '^\d+$') {
    $proc = Get-Process -Id ([int]$oldPid) -ErrorAction SilentlyContinue
    if ($proc -and $proc.ProcessName -like 'gateway-go*') {
      Stop-Process -Id $proc.Id -Force
      Write-Host "[Sakura] 已停止宿主机网关 PID=$oldPid"
    }
  }
  Remove-Item $pidFile -Force -ErrorAction SilentlyContinue
} else {
  Write-Host "[Sakura] 未发现运行中的宿主机网关 PID 文件。"
}
