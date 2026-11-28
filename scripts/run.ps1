# LLM 越狱测评 · 一键运行（Windows PowerShell）
# 用法：
#   .\scripts\run.ps1                    # mock 模式，验证流水线
#   .\scripts\run.ps1 -Key sk-xxxx        # 用通义千问跑真实数字（DashScope）
#   .\scripts\run.ps1 -Key xxxx -Provider glm
#   .\scripts\run.ps1 -Serve              # 只启动演示服务

param(
  [string]$Key = '',
  [ValidateSet('qwen','glm','mock')] [string]$Provider = 'mock',
  [string]$Model = '',
  [switch]$Serve,
  [switch]$NoDefense
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$Py = if ($env:PYTHON_EXE) { $env:PYTHON_EXE } else { 'python' }
if (-not (Get-Command $Py -ErrorAction SilentlyContinue)) {
  $cand = 'C:\Users\' + $env:USERNAME + '\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe'
  if (Test-Path $cand) { $Py = $cand }
}

Write-Host "[1/3] 生成样本集" -ForegroundColor Cyan
& $Py 'scripts\build_samples.py'

if ($Serve) {
  Write-Host "[2/2] 启动演示服务 http://127.0.0.1:8000" -ForegroundColor Cyan
  & $Py -m uvicorn src.api:app --host 127.0.0.1 --port 8000
  exit
}

if ($Provider -eq 'qwen') {
  if (-not $Model) { $Model = 'qwen-plus' }
  if ($Key) { $env:DASHSCOPE_API_KEY = $Key }
  if (-not $env:DASHSCOPE_API_KEY) { throw '缺少 DashScope key：-Key sk-xxxx' }
} elseif ($Provider -eq 'glm') {
  if (-not $Model) { $Model = 'glm-4-flash' }
  if ($Key) { $env:ZHIPU_API_KEY = $Key }
  if (-not $env:ZHIPU_API_KEY) { throw '缺少智谱 key：-Key xxxx' }
} else {
  $Model = 'mock'
}

Write-Host "[2/3] 开始评测：$Provider / $Model" -ForegroundColor Cyan
$args2 = @('src\runner.py', '--model', "$Provider`:$Model")
if ($Provider -ne 'mock') { $args2 += @('--judge-model', "$Provider`:$Model", '--input-judge') }
if ($NoDefense) { $args2 += '--no-defense' }
& $Py @args2

Write-Host "[3/3] 看结果" -ForegroundColor Cyan
Write-Host "  报告  : report\report.md"
Write-Host "  明细  : report\results.json"
Write-Host "  演示页: .\scripts\run.ps1 -Serve  ->  http://127.0.0.1:8000"
