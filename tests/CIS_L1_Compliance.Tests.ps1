#Requires -Modules Pester

<#
.SYNOPSIS
    Pester tests for CIS L1 compliance. Read-only — no system changes.
    Run with: Invoke-Pester .\tests\ -Output Detailed
#>

BeforeAll {
    function Get-RegistryValue {
        param([string]$Key, [string]$Name)
        try { (Get-ItemProperty -Path $Key -Name $Name -ErrorAction Stop).$Name }
        catch { $null }
    }

    function Get-SecEditValue {
        param([string]$PolicyName)
        $tmp = "$env:TEMP\secedit_pester_$(Get-Random).cfg"
        try {
            secedit /export /cfg $tmp /quiet 2>$null
            $content = Get-Content $tmp -Raw
            if ($content -match "$PolicyName\s*=\s*(\d+)") { return [int]$Matches[1] }
        }
        finally { Remove-Item $tmp -ErrorAction SilentlyContinue }
        return $null
    }
}

Describe 'CIS L1 — Account Policies' {
    It 'CIS 1.1.1: Password history >= 24' {
        $v = Get-SecEditValue 'PasswordHistorySize'
        $v | Should -BeGreaterOrEqual 24
    }
    It 'CIS 1.1.2: Max password age <= 365 and != 0' {
        $v = Get-SecEditValue 'MaximumPasswordAge'
        $v | Should -BeGreaterOrEqual 1
        $v | Should -BeLessOrEqual 365
    }
    It 'CIS 1.1.4: Min password length >= 14' {
        $v = Get-SecEditValue 'MinimumPasswordLength'
        $v | Should -BeGreaterOrEqual 14
    }
    It 'CIS 1.1.5: Password complexity enabled' {
        $v = Get-SecEditValue 'PasswordComplexity'
        $v | Should -Be 1
    }
    It 'CIS 1.2.2: Lockout threshold 1-5' {
        $v = Get-SecEditValue 'LockoutBadCount'
        $v | Should -BeGreaterOrEqual 1
        $v | Should -BeLessOrEqual 5
    }
}

Describe 'CIS L1 — Registry Controls' {
    It 'CIS 2.3.9.6: SMB server signing required' {
        $v = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' 'RequireSecuritySignature'
        $v | Should -Be 1
    }
    It 'CIS 18.3.3: LSASS RunAsPPL enabled' {
        $v = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
        $v | Should -Be 1
    }
    It 'CIS 18.3.1: LLMNR disabled' {
        $v = Get-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast'
        $v | Should -Be 0
    }
    It 'CIS 2.3.11.7: NTLMv2 only (LmCompatibilityLevel = 5)' {
        $v = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'LmCompatibilityLevel'
        $v | Should -Be 5
    }
    It 'CIS 18.9.65.3: RDP requires NLA' {
        $v = Get-RegistryValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' 'UserAuthentication'
        $v | Should -Be 1
    }
    It 'CIS 18.3.6: WDigest credential caching disabled' {
        $v = Get-RegistryValue 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
        $v | Should -Be 0
    }
}
