#Requires -RunAsAdministrator
#Requires -Modules PSDesiredStateConfiguration, SecurityPolicyDsc, NetworkingDsc, ComputerManagementDsc

<#
.SYNOPSIS
    Apply CIS Benchmark baseline configurations via DSC.

.PARAMETER Level
    Baseline level to apply: L1 (default) or L2.

.PARAMETER WhatIf
    Show what would change without applying.

.PARAMETER ConfigurationsPath
    Path to the DSC Configurations directory (default: ./DSC/Configurations).

.EXAMPLE
    .\Apply-Baseline.ps1 -Level L1 -WhatIf
    .\Apply-Baseline.ps1 -Level L1
#>

[CmdletBinding(SupportsShouldProcess)]
param (
    [ValidateSet('L1', 'L2')]
    [string]$Level = 'L1',

    [string]$ConfigurationsPath = "$PSScriptRoot\..\DSC\Configurations"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Step {
    param([string]$Message)
    Write-Host "`n[$((Get-Date).ToString('HH:mm:ss'))] $Message" -ForegroundColor Cyan
}

function Compile-Configuration {
    param([string]$ScriptPath, [string]$OutputDir)
    Write-Step "Compiling: $([System.IO.Path]::GetFileName($ScriptPath))"
    . $ScriptPath
    $configName = [System.IO.Path]::GetFileNameWithoutExtension($ScriptPath)
    & $configName -OutputPath $OutputDir | Out-Null
    Write-Host "  MOF generated: $OutputDir\localhost.mof" -ForegroundColor Gray
}

function Apply-Configuration {
    param([string]$MofDir)
    if ($WhatIfPreference) {
        Write-Host "  [WhatIf] Would apply: Start-DscConfiguration -Path $MofDir" -ForegroundColor Yellow
        return
    }
    Start-DscConfiguration -Path $MofDir -Wait -Verbose -Force
}

# ---- Main ----
Write-Step "Starting CIS $Level baseline for $($env:COMPUTERNAME)"

$tempDir = Join-Path $env:TEMP "DSCBaseline_$(Get-Random)"
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

$filter = "CIS_${Level}_*.ps1"
$configs = Get-ChildItem -Path $ConfigurationsPath -Filter $filter

if (-not $configs) {
    Write-Error "No configuration files found matching: $filter in $ConfigurationsPath"
}

foreach ($config in $configs) {
    $mofDir = Join-Path $tempDir $config.BaseName
    New-Item -ItemType Directory -Path $mofDir -Force | Out-Null
    Compile-Configuration -ScriptPath $config.FullName -OutputDir $mofDir
    Apply-Configuration -MofDir $mofDir
}

Write-Step "Baseline application complete."
if ($WhatIfPreference) {
    Write-Host "Re-run without -WhatIf to apply changes." -ForegroundColor Yellow
} else {
    Write-Host "Run .\scripts\Test-Compliance.ps1 -Level $Level to verify." -ForegroundColor Green
}

# Cleanup
Remove-Item -Recurse -Force $tempDir -ErrorAction SilentlyContinue
