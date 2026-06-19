#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$LogPath,

    [string]$OffendingLinePrefix = "WorldSocket::ReadHeaderHandler(): client",

    [string]$PersistFile = (Join-Path $PSScriptRoot "blocked-ips.txt"),

    [string]$RuleGroup = "Game Server Dynamic IP Blocks",

    [string]$RuleNamePrefix = "Game Server Dynamic IP Block",

    [ValidateSet("Inbound", "Outbound", "Both")]
    [string]$Direction = "Both",

    [ValidateRange(1, 2000)]
    [int]$AddressesPerRule = 500,

    [ValidateRange(0, 255)]
    [int]$SubnetBlockThreshold = 3,

    [switch]$IncludePrivateAddresses,

    [switch]$ProcessExistingLines,

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Write-Status {
    param([Parameter(Mandatory = $true)][string]$Message)

    Write-Host ("[{0}] {1}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"), $Message)
}

function Get-ManagedDirections {
    if ($Direction -eq "Both") {
        return @("Inbound", "Outbound")
    }

    return @($Direction)
}

function Test-IsPrivateOrLocalAddress {
    param([Parameter(Mandatory = $true)][System.Net.IPAddress]$Address)

    if ($Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $bytes = $Address.GetAddressBytes()

        return (
            $bytes[0] -eq 10 -or
            ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or
            ($bytes[0] -eq 192 -and $bytes[1] -eq 168) -or
            $bytes[0] -eq 127 -or
            ($bytes[0] -eq 169 -and $bytes[1] -eq 254) -or
            ($bytes[0] -eq 100 -and ($bytes[1] -band 0xC0) -eq 0x40) -or
            $bytes[0] -eq 0 -or
            $bytes[0] -ge 224
        )
    }

    if ($Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        $bytes = $Address.GetAddressBytes()

        return (
            [System.Net.IPAddress]::IPv6Loopback.Equals($Address) -or
            $Address.IsIPv6LinkLocal -or
            $Address.IsIPv6SiteLocal -or
            (($bytes[0] -band 0xFE) -eq 0xFC) -or
            $bytes[0] -eq 0xFF
        )
    }

    return $true
}

function Convert-ToNormalizedIp {
    param([Parameter(Mandatory = $true)][string]$Candidate)

    $clean = $Candidate.Trim()

    if ($clean -match '^\[(?<ip>[^\]]+)\](?::\d+)?$') {
        $clean = $Matches.ip
    }
    elseif ($clean -match '^(?<ip>(?:\d{1,3}\.){3}\d{1,3})(?::\d+)?$') {
        $clean = $Matches.ip
    }

    $clean = $clean -replace '^[\[\]\(\)\{\}<>,;"'']+', ''
    $clean = $clean -replace '[\[\]\(\)\{\}<>,;"'']+$', ''

    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($clean, [ref]$ip)) {
        return $null
    }

    if ($ip.IsIPv4MappedToIPv6) {
        $ip = $ip.MapToIPv4()
    }

    if (-not $IncludePrivateAddresses -and (Test-IsPrivateOrLocalAddress -Address $ip)) {
        return $null
    }

    return $ip.ToString()
}

function Get-IpAddressesFromLogLine {
    param([AllowEmptyString()][string]$Line)

    if ([string]::IsNullOrEmpty($Line)) {
        return @()
    }

    if (-not $Line.StartsWith($OffendingLinePrefix, [System.StringComparison]::Ordinal)) {
        return @()
    }

    $tail = $Line.Substring($OffendingLinePrefix.Length)
    $candidates = New-Object System.Collections.Generic.List[string]
    $ipv4Pattern = '(?<![\d.])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?::\d{1,5})?(?![\d.])'

    foreach ($match in [regex]::Matches($tail, $ipv4Pattern)) {
        $candidates.Add($match.Value)
    }

    foreach ($part in ($tail -split '\s+')) {
        if ($part -like '*:*') {
            $candidates.Add($part)
        }
    }

    $normalized = foreach ($candidate in $candidates) {
        Convert-ToNormalizedIp -Candidate $candidate
    }

    return @($normalized | Where-Object { $_ } | Sort-Object -Unique)
}

function Get-IPv4Subnet24 {
    param([string]$IpAddress)

    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($IpAddress, [ref]$ip)) {
        return $null
    }

    if ($ip.IsIPv4MappedToIPv6) {
        $ip = $ip.MapToIPv4()
    }

    if ($ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return $null
    }

    $bytes = $ip.GetAddressBytes()
    return "{0}.{1}.{2}.0/24" -f $bytes[0], $bytes[1], $bytes[2]
}

function Get-EscalatedIPv4Subnets {
    param([System.Collections.Generic.HashSet[string]]$BlockedSet)

    if ($SubnetBlockThreshold -le 0) {
        return @()
    }

    $subnetCounts = @{}

    foreach ($ip in @($BlockedSet)) {
        $subnet = Get-IPv4Subnet24 -IpAddress $ip
        if (-not $subnet) {
            continue
        }

        if (-not $subnetCounts.ContainsKey($subnet)) {
            $subnetCounts[$subnet] = 0
        }

        $subnetCounts[$subnet]++
    }

    return @(
        $subnetCounts.GetEnumerator() |
            Where-Object { $_.Value -ge $SubnetBlockThreshold } |
            ForEach-Object { $_.Key } |
            Sort-Object
    )
}

function Get-FirewallBlockTargets {
    param([System.Collections.Generic.HashSet[string]]$BlockedSet)

    $observedIps = @($BlockedSet | Sort-Object)
    if ($SubnetBlockThreshold -le 0) {
        return $observedIps
    }

    $escalatedSubnets = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($subnet in @(Get-EscalatedIPv4Subnets -BlockedSet $BlockedSet)) {
        [void]$escalatedSubnets.Add($subnet)
    }

    $targets = New-Object System.Collections.Generic.List[string]

    foreach ($ip in $observedIps) {
        $subnet = Get-IPv4Subnet24 -IpAddress $ip
        if ($subnet -and $escalatedSubnets.Contains($subnet)) {
            continue
        }

        $targets.Add($ip)
    }

    foreach ($subnet in @($escalatedSubnets | Sort-Object)) {
        $targets.Add($subnet)
    }

    return @($targets | Sort-Object -Unique)
}

function Save-BlockedIpList {
    param([System.Collections.Generic.HashSet[string]]$BlockedSet)

    if ($DryRun) {
        return
    }

    $directory = Split-Path -Parent $PersistFile
    if ($directory -and -not (Test-Path -LiteralPath $directory)) {
        New-Item -Path $directory -ItemType Directory -Force | Out-Null
    }

    $BlockedSet | Sort-Object | Set-Content -LiteralPath $PersistFile -Encoding ASCII
}

function Sync-FirewallRules {
    param([System.Collections.Generic.HashSet[string]]$BlockedSet)

    $observedIps = @($BlockedSet | Sort-Object)
    $firewallTargets = @(Get-FirewallBlockTargets -BlockedSet $BlockedSet)
    $subnetTargets = @($firewallTargets | Where-Object { $_ -like "*/24" })
    $directions = @(Get-ManagedDirections)
    $expectedRuleNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    if ($DryRun) {
        Write-Status ("Dry run: would sync {0} firewall target(s) from {1} observed IP address(es) to firewall group '{2}'. {3} target(s) are /24 subnet blocks." -f $firewallTargets.Count, $observedIps.Count, $RuleGroup, $subnetTargets.Count)
        return
    }

    if ($firewallTargets.Count -eq 0) {
        Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        return
    }

    foreach ($managedDirection in $directions) {
        $chunkNumber = 0

        for ($i = 0; $i -lt $firewallTargets.Count; $i += $AddressesPerRule) {
            $chunkNumber++
            $end = [Math]::Min($i + $AddressesPerRule - 1, $firewallTargets.Count - 1)
            $chunk = @($firewallTargets[$i..$end])
            $ruleName = "{0} {1} {2}" -f $RuleNamePrefix, $managedDirection, $chunkNumber

            [void]$expectedRuleNames.Add($ruleName)

            $rule = Get-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Select-Object -First 1

            if ($null -eq $rule) {
                New-NetFirewallRule `
                    -DisplayName $ruleName `
                    -Group $RuleGroup `
                    -Direction $managedDirection `
                    -Action Block `
                    -RemoteAddress $chunk `
                    -Enabled True `
                    -Profile Any `
                    -Description "Managed by Monitor-ServerLogFirewallBlock.ps1" | Out-Null
            }
            else {
                Set-NetFirewallRule `
                    -InputObject $rule `
                    -Action Block `
                    -Direction $managedDirection `
                    -Enabled True `
                    -Profile Any `
                    -Description "Managed by Monitor-ServerLogFirewallBlock.ps1" | Out-Null

                Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $rule |
                    Set-NetFirewallAddressFilter -RemoteAddress $chunk | Out-Null
            }
        }
    }

    foreach ($rule in @(Get-NetFirewallRule -Group $RuleGroup -ErrorAction SilentlyContinue)) {
        if (-not $expectedRuleNames.Contains($rule.DisplayName)) {
            Remove-NetFirewallRule -InputObject $rule
        }
    }
}

function Import-PersistedBlockedIps {
    param([System.Collections.Generic.HashSet[string]]$BlockedSet)

    if (-not (Test-Path -LiteralPath $PersistFile)) {
        return
    }

    foreach ($line in Get-Content -LiteralPath $PersistFile) {
        $candidate = $line.Trim()
        if (-not $candidate -or $candidate.StartsWith("#")) {
            continue
        }

        $ip = Convert-ToNormalizedIp -Candidate $candidate
        if ($ip) {
            [void]$BlockedSet.Add($ip)
        }
    }
}

function Process-LogLine {
    param(
        [AllowEmptyString()][string]$Line,
        [System.Collections.Generic.HashSet[string]]$BlockedSet
    )

    $ips = @(Get-IpAddressesFromLogLine -Line $Line)
    if ($ips.Count -eq 0) {
        return
    }

    $changed = $false
    $previousSubnetBlocks = @(Get-EscalatedIPv4Subnets -BlockedSet $BlockedSet)

    foreach ($ip in $ips) {
        if ($BlockedSet.Add($ip)) {
            Write-Status ("New offending IP detected: {0}" -f $ip)
            $changed = $true
        }
    }

    if ($changed) {
        $currentSubnetBlocks = @(Get-EscalatedIPv4Subnets -BlockedSet $BlockedSet)
        foreach ($subnet in $currentSubnetBlocks) {
            if ($previousSubnetBlocks -notcontains $subnet) {
                Write-Status ("Subnet threshold reached: blocking {0} because {1} observed IPs are now in that /24." -f $subnet, $SubnetBlockThreshold)
            }
        }

        Save-BlockedIpList -BlockedSet $BlockedSet
        Sync-FirewallRules -BlockedSet $BlockedSet
        $firewallTargets = @(Get-FirewallBlockTargets -BlockedSet $BlockedSet)
        Write-Status ("Firewall history contains {0} observed IP address(es); active firewall targets: {1}." -f $BlockedSet.Count, $firewallTargets.Count)
    }
}

if (-not (Test-Path -LiteralPath $LogPath -PathType Leaf)) {
    throw "Log file not found: $LogPath"
}

$blockedIps = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
Import-PersistedBlockedIps -BlockedSet $blockedIps
Write-Status ("Loaded {0} persisted blocked IP address(es)." -f $blockedIps.Count)

if ($SubnetBlockThreshold -gt 0) {
    $startupSubnetBlocks = @(Get-EscalatedIPv4Subnets -BlockedSet $blockedIps)
    if ($startupSubnetBlocks.Count -gt 0) {
        Write-Status ("Subnet escalation active: {0} /24 subnet block(s) meet the threshold of {1} observed IPs." -f $startupSubnetBlocks.Count, $SubnetBlockThreshold)
    }
}

Sync-FirewallRules -BlockedSet $blockedIps

if ($ProcessExistingLines) {
    Write-Status "Processing existing log lines before watching for new entries."
    Get-Content -LiteralPath $LogPath | ForEach-Object {
        Process-LogLine -Line $_ -BlockedSet $blockedIps
    }
}

Write-Status ("Watching '{0}' for offending lines that start with '{1}'." -f $LogPath, $OffendingLinePrefix)
Write-Status "Press Ctrl+C to stop."

Get-Content -LiteralPath $LogPath -Tail 0 -Wait | ForEach-Object {
    Process-LogLine -Line $_ -BlockedSet $blockedIps
}
