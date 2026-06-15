#Requires -Modules Az.Automation

<#
.SYNOPSIS
    Import DSC configurations into Azure Automation State Configuration.

.PARAMETER ResourceGroup
.PARAMETER AutomationAccountName
.PARAMETER Level        L1 or L2
.PARAMETER ConfigurationsPath

.EXAMPLE
    .\Import-ToAzureAutomation.ps1 `
        -ResourceGroup 'ACG-DataPlatform-Prod-RG' `
        -AutomationAccountName 'myAutomationAccount' `
        -Level L1
#>

[CmdletBinding(SupportsShouldProcess)]
param (
    [Parameter(Mandatory)][string]$ResourceGroup,
    [Parameter(Mandatory)][string]$AutomationAccountName,
    [ValidateSet('L1', 'L2')][string]$Level = 'L1',
    [string]$ConfigurationsPath = "$PSScriptRoot\..\DSC\Configurations"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$configs = Get-ChildItem -Path $ConfigurationsPath -Filter "CIS_${Level}_*.ps1"
if (-not $configs) { Write-Error "No configs found for level $Level in $ConfigurationsPath" }

foreach ($config in $configs) {
    $configName = $config.BaseName
    Write-Host "Importing: $configName" -ForegroundColor Cyan

    if ($PSCmdlet.ShouldProcess($configName, "Import to Azure Automation")) {
        Import-AzAutomationDscConfiguration `
            -ResourceGroupName      $ResourceGroup `
            -AutomationAccountName  $AutomationAccountName `
            -SourcePath             $config.FullName `
            -Published              `
            -Force

        Start-AzAutomationDscCompilationJob `
            -ResourceGroupName      $ResourceGroup `
            -AutomationAccountName  $AutomationAccountName `
            -ConfigurationName      $configName

        Write-Host "  Compilation job started for $configName" -ForegroundColor Gray
    }
}

Write-Host "`nAll $Level configurations imported and compilation started." -ForegroundColor Green
Write-Host "Monitor compilation status in the Azure Portal → Automation Account → State Configuration → Configurations."
