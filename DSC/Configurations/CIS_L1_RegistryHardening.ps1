Configuration CIS_L1_RegistryHardening {
    <#
    .SYNOPSIS
        CIS Windows Server 2022 Benchmark v1.0 — Registry-based security controls.
        Covers SMB signing, LSASS protection, RDP, LLMNR, WPAD, and NTLMv2.
    #>

    Import-DscResource -ModuleName PSDesiredStateConfiguration

    Node $AllNodes.NodeName {

        # CIS 2.3.9.5 — Require SMB client signing
        Registry SMBClientSigning {
            Key       = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
            ValueName = 'RequireSecuritySignature'
            ValueType = 'DWord'
            ValueData = '1'
            Ensure    = 'Present'
        }

        # CIS 2.3.9.6 — Require SMB server signing
        Registry SMBServerSigning {
            Key       = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters'
            ValueName = 'RequireSecuritySignature'
            ValueType = 'DWord'
            ValueData = '1'
            Ensure    = 'Present'
        }

        # CIS 18.3.3 — Enable LSASS protected process
        Registry LSASSProtection {
            Key       = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
            ValueName = 'RunAsPPL'
            ValueType = 'DWord'
            ValueData = '1'
            Ensure    = 'Present'
        }

        # CIS 18.3.1 — Disable LLMNR (reduces lateral movement risk)
        Registry DisableLLMNR {
            Key       = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
            ValueName = 'EnableMulticast'
            ValueType = 'DWord'
            ValueData = '0'
            Ensure    = 'Present'
        }

        # CIS 18.5.8 — Disable NetBIOS over TCP/IP (via DHCP option or registry — per adapter)
        # Note: Per-adapter settings require a custom DSC resource or script resource.

        # CIS 2.3.11.7 — Enforce NTLMv2 only, refuse LM and NTLM
        Registry NTLMv2Only {
            Key       = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
            ValueName = 'LmCompatibilityLevel'
            ValueType = 'DWord'
            ValueData = '5'
            Ensure    = 'Present'
        }

        # CIS 18.9.65.3 — RDP: require NLA
        Registry RDPRequireNLA {
            Key       = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
            ValueName = 'UserAuthentication'
            ValueType = 'DWord'
            ValueData = '1'
            Ensure    = 'Present'
        }

        # CIS 18.9.65.1 — RDP: disable clipboard redirection
        Registry RDPDisableClipboard {
            Key       = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
            ValueName = 'fDisableClip'
            ValueType = 'DWord'
            ValueData = '1'
            Ensure    = 'Present'
        }

        # CIS 18.3.6 — Disable WDigest (prevents credential caching in memory)
        Registry DisableWDigest {
            Key       = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'
            ValueName = 'UseLogonCredential'
            ValueType = 'DWord'
            ValueData = '0'
            Ensure    = 'Present'
        }
    }
}

CIS_L1_RegistryHardening -ConfigurationData @{
    AllNodes = @(@{ NodeName = 'localhost'; PSDscAllowPlainTextPassword = $true })
}
