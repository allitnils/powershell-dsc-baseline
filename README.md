# PowerShell DSC Baseline Library

CIS Benchmark Level 1 and Level 2 Windows Server 2022 hardening configurations using PowerShell Desired State Configuration (DSC). Covers account policies, audit policies, local firewall, Windows Defender, service hardening, and registry security settings.

## CIS Coverage

| Section | Controls | Level |
|---------|----------|-------|
| Account Policies | Password policy, lockout policy | L1 |
| Local Policies | Audit policy (SACL), user rights, security options | L1 + L2 |
| Windows Firewall | Domain/Private/Public profiles, inbound/outbound rules | L1 |
| Audit Policy (Advanced) | Logon events, object access, policy change, privilege use | L1 |
| Windows Defender | Real-time protection, cloud delivery, PUA blocking | L1 |
| Services | Disable unnecessary services (Bluetooth, Print Spooler on DC, etc.) | L1 |
| Registry | LSASS protection, SMB signing, RDP settings, LLMNR/WPAD disable | L1 + L2 |

## Quick Start

```powershell
# Test compliance against baseline (no changes)
.\scripts\Test-Compliance.ps1 -Level L1

# Apply baseline (dry-run first)
.\scripts\Apply-Baseline.ps1 -Level L1 -WhatIf

# Apply baseline
.\scripts\Apply-Baseline.ps1 -Level L1
```

## Repository Layout

```
DSC/
  Configurations/   MOF-generating configuration scripts
  Resources/        Custom DSC resource modules
  CompositeResources/ Reusable composite configurations
tests/              Pester test suite (read-only compliance checks)
scripts/            Apply-Baseline.ps1, Test-Compliance.ps1, Import-ToAzureAutomation.ps1
docs/               Remediation guidance per control
```

## Azure Automation Integration

```powershell
# Import configurations to Azure Automation State Configuration
.\scripts\Import-ToAzureAutomation.ps1 `
  -ResourceGroup "ACG-DataPlatform-Prod-RG" `
  -AutomationAccountName "myAutomationAccount" `
  -Level L1
```

Nodes onboarded to Azure Automation DSC are continuously assessed against the baseline. Drift triggers an alert.

## Running Pester Tests

```powershell
Invoke-Pester .\tests\ -Output Detailed
```

Tests are read-only (use `Get-*` cmdlets and registry reads only — no configuration changes). Safe to run on production nodes for compliance snapshots.

## Requirements

- PowerShell 5.1 or 7+
- Windows Server 2019 / 2022
- Modules: `PSDesiredStateConfiguration`, `SecurityPolicyDsc`, `AuditPolicyDsc`, `NetworkingDsc`, `ComputerManagementDsc`
- For Azure Automation: `Az.Automation` module

## License

MIT
