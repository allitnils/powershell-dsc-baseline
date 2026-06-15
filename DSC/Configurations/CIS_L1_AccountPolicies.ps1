Configuration CIS_L1_AccountPolicies {
    <#
    .SYNOPSIS
        CIS Windows Server 2022 Benchmark v1.0 — Section 1: Account Policies.
        Covers password complexity, history, max/min age, and lockout policy.
    #>

    Import-DscResource -ModuleName SecurityPolicyDsc

    Node $AllNodes.NodeName {

        # CIS 1.1.1 — Enforce password history: 24 or more passwords
        SecurityPolicy AccountPolicy_PasswordHistory {
            Name  = 'PasswordHistorySize'
            Value = '24'
        }

        # CIS 1.1.2 — Maximum password age: 365 days or fewer, but not 0
        SecurityPolicy AccountPolicy_MaxPasswordAge {
            Name  = 'MaximumPasswordAge'
            Value = '365'
        }

        # CIS 1.1.3 — Minimum password age: 1 or more days
        SecurityPolicy AccountPolicy_MinPasswordAge {
            Name  = 'MinimumPasswordAge'
            Value = '1'
        }

        # CIS 1.1.4 — Minimum password length: 14 or more characters
        SecurityPolicy AccountPolicy_MinPasswordLength {
            Name  = 'MinimumPasswordLength'
            Value = '14'
        }

        # CIS 1.1.5 — Password complexity: Enabled
        SecurityPolicy AccountPolicy_Complexity {
            Name  = 'PasswordComplexity'
            Value = '1'
        }

        # CIS 1.1.6 — Store passwords using reversible encryption: Disabled
        SecurityPolicy AccountPolicy_ReversibleEncryption {
            Name  = 'ClearTextPassword'
            Value = '0'
        }

        # CIS 1.2.1 — Account lockout duration: 15 or more minutes
        SecurityPolicy AccountPolicy_LockoutDuration {
            Name  = 'LockoutDuration'
            Value = '15'
        }

        # CIS 1.2.2 — Account lockout threshold: 5 or fewer invalid attempts, not 0
        SecurityPolicy AccountPolicy_LockoutThreshold {
            Name  = 'LockoutBadCount'
            Value = '5'
        }

        # CIS 1.2.3 — Reset account lockout counter: 15 or more minutes
        SecurityPolicy AccountPolicy_LockoutObservationWindow {
            Name  = 'ResetLockoutCount'
            Value = '15'
        }
    }
}

CIS_L1_AccountPolicies -ConfigurationData @{
    AllNodes = @(@{ NodeName = 'localhost'; PSDscAllowPlainTextPassword = $true })
}
