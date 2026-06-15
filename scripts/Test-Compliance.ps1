#Requires -RunAsAdministrator

<#
.SYNOPSIS
    Read-only compliance check: compares current system state against CIS baseline.
    Does NOT modify anything.

.PARAMETER Level
    Baseline level to check: L1 (default) or L2.

.PARAMETER OutputPath
    Optional path for JSON compliance report.

.EXAMPLE
    .\Test-Compliance.ps1 -Level L1
    .\Test-Compliance.ps1 -Level L1 -OutputPath C:\Reports\compliance.json
#>

[CmdletBinding()]
param (
    [ValidateSet('L1', 'L2')]
    [string]$Level = 'L1',

    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'  # Don't stop on individual check failures

$findings = [System.Collections.Generic.List[hashtable]]::new()

function Add-Finding {
    param(
        [string]$Control,
        [string]$Description,
        [string]$Expected,
        [string]$Actual,
        [bool]$Pass
    )
    $findings.Add(@{
        Control     = $Control
        Description = $Description
        Expected    = $Expected
        Actual      = $Actual
        Status      = if ($Pass) { 'PASS' } else { 'FAIL' }
    })
    $symbol = if ($Pass) { '[PASS]' } else { '[FAIL]' }
    $color  = if ($Pass) { 'Green' } else { 'Red' }
    Write-Host "  $symbol $Control — $Description" -ForegroundColor $color
}

function Get-RegistryValue {
    param([string]$Key, [string]$Name)
    try { (Get-ItemProperty -Path $Key -Name $Name -ErrorAction Stop).$Name }
    catch { $null }
}

function Get-SecEditValue {
    param([string]$PolicyName)
    $tmp = "$env:TEMP\secedit_$(Get-Random).cfg"
    try {
        secedit /export /cfg $tmp /quiet 2>$null
        $content = Get-Content $tmp -Raw
        if ($content -match "$PolicyName\s*=\s*(\d+)") { return [int]$Matches[1] }
    }
    finally { Remove-Item $tmp -ErrorAction SilentlyContinue }
    return $null
}

Write-Host "`nCIS Windows Server 2022 $Level Compliance Check — $($env:COMPUTERNAME)" -ForegroundColor Cyan
Write-Host "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')`n"

# --- Account Policies ---
Write-Host "Account Policies:" -ForegroundColor White
$hist = Get-SecEditValue 'PasswordHistorySize'
Add-Finding 'CIS 1.1.1' 'Password history' '24' "$hist" ($hist -ge 24)

$maxAge = Get-SecEditValue 'MaximumPasswordAge'
Add-Finding 'CIS 1.1.2' 'Max password age' '≤365, ≠0' "$maxAge" ($maxAge -le 365 -and $maxAge -gt 0)

$minLen = Get-SecEditValue 'MinimumPasswordLength'
Add-Finding 'CIS 1.1.4' 'Min password length' '≥14' "$minLen" ($minLen -ge 14)

$complex = Get-SecEditValue 'PasswordComplexity'
Add-Finding 'CIS 1.1.5' 'Password complexity' '1 (Enabled)' "$complex" ($complex -eq 1)

$lockout = Get-SecEditValue 'LockoutBadCount'
Add-Finding 'CIS 1.2.2' 'Lockout threshold' '1–5' "$lockout" ($lockout -ge 1 -and $lockout -le 5)

# --- Registry Controls ---
Write-Host "`nRegistry Controls:" -ForegroundColor White

$smb = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' 'RequireSecuritySignature'
Add-Finding 'CIS 2.3.9.6' 'SMB server signing required' '1' "$smb" ($smb -eq 1)

$lsa = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
Add-Finding 'CIS 18.3.3' 'LSASS protected process' '1' "$lsa" ($lsa -eq 1)

$llmnr = Get-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
Add-Finding 'CIS 18.3.1' 'LLMNR disabled' '0' "$llmnr" ($llmnr -eq 0)

$ntlm = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
Add-Finding 'CIS 2.3.11.7' 'NTLMv2 only (LmCompatibilityLevel)' '5' "$ntlm" ($ntlm -eq 5)

$nla = Get-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'UserAuthentication'
Add-Finding 'CIS 18.9.65.3' 'RDP requires NLA' '1' "$nla" ($nla -eq 1)

$wdigest = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
Add-Finding 'CIS 18.3.6' 'WDigest disabled' '0' "$wdigest" ($wdigest -eq 0)

# --- Summary ---
$pass  = @($findings | Where-Object { $_.Status -eq 'PASS' }).Count
$fail  = @($findings | Where-Object { $_.Status -eq 'FAIL' }).Count
$total = $findings.Count

Write-Host "`n$('='*60)"
Write-Host "Result: $pass/$total passed ($fail failed)" -ForegroundColor $(if ($fail -eq 0) { 'Green' } else { 'Yellow' })

if ($OutputPath) {
    $report = @{
        ComputerName = $env:COMPUTERNAME
        CheckedAt    = (Get-Date -Format 'o')
        Level        = $Level
        Passed       = $pass
        Failed       = $fail
        Total        = $total
        Findings     = $findings
    }
    $report | ConvertTo-Json -Depth 5 | Set-Content -Path $OutputPath
    Write-Host "Report written: $OutputPath"
}

exit $fail
