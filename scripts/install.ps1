# VPQN and AugShell: pre-external-audit
# The shared verifier downloads vpqn-v0.2.1-x86_64-pc-windows-msvc.zip and SHA256SUMS.
param([string]$LocalDir, [string]$InstallDir = "$env:LOCALAPPDATA\vpqn\bin")
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'Windows only' }
$launcher = Join-Path $PSScriptRoot '..\python\src\vpqn\cli.py'
$options = @('--install-dir', $InstallDir)
if ($LocalDir) { $options += @('--local-dir', $LocalDir) }
& py -3 -IB $launcher @options
if ($LASTEXITCODE -ne 0) { throw 'Verified installation failed' }
Write-Host "Add $InstallDir to your user PATH."
