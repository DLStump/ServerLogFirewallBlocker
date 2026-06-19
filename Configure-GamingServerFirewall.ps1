#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = "Medium")]
param(
    [ValidateSet("Domain", "Private", "Public")]
    [string[]]$Profiles = @("Domain", "Private", "Public"),

    [ValidateSet("Allow", "Block", "NotConfigured")]
    [string]$DefaultInboundAction = "Allow",

    [ValidateSet("Allow", "Block", "NotConfigured")]
    [string]$DefaultOutboundAction = "Allow",

    [string[]]$BlockedTcpPorts = @(),

    [string[]]$BlockedUdpPorts = @(),

    [string]$BlockedPortRuleGroup = "Game Server Static Port Blocks"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Remove-BlankValues {
    param([string[]]$Values)

    return @($Values | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim() })
}

$tcpPorts = @(Remove-BlankValues -Values $BlockedTcpPorts)
$udpPorts = @(Remove-BlankValues -Values $BlockedUdpPorts)
$profileText = $Profiles -join ", "

Write-Warning "This sets Windows Firewall profile defaults to inbound '$DefaultInboundAction' and outbound '$DefaultOutboundAction' for: $profileText."
Write-Warning "Block rules still take precedence over allow rules, including the dynamic IP block rules created by Monitor-ServerLogFirewallBlock.ps1."

if ($PSCmdlet.ShouldProcess("Windows Firewall profiles: $profileText", "Set default inbound/outbound actions")) {
    Set-NetFirewallProfile `
        -Profile $Profiles `
        -Enabled True `
        -DefaultInboundAction $DefaultInboundAction `
        -DefaultOutboundAction $DefaultOutboundAction
}

if ($PSCmdlet.ShouldProcess("Firewall rule group '$BlockedPortRuleGroup'", "Refresh managed static blocked-port rules")) {
    Get-NetFirewallRule -Group $BlockedPortRuleGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule

    if ($tcpPorts.Count -gt 0) {
        New-NetFirewallRule `
            -DisplayName "Game Server Block TCP Ports" `
            -Group $BlockedPortRuleGroup `
            -Direction Inbound `
            -Action Block `
            -Protocol TCP `
            -LocalPort $tcpPorts `
            -RemoteAddress Any `
            -Enabled True `
            -Profile $Profiles `
            -Description "Managed by Configure-GamingServerFirewall.ps1" | Out-Null
    }

    if ($udpPorts.Count -gt 0) {
        New-NetFirewallRule `
            -DisplayName "Game Server Block UDP Ports" `
            -Group $BlockedPortRuleGroup `
            -Direction Inbound `
            -Action Block `
            -Protocol UDP `
            -LocalPort $udpPorts `
            -RemoteAddress Any `
            -Enabled True `
            -Profile $Profiles `
            -Description "Managed by Configure-GamingServerFirewall.ps1" | Out-Null
    }
}

Write-Host "Firewall baseline configured."
Write-Host "Profiles: $profileText"
Write-Host "Default inbound action: $DefaultInboundAction"
Write-Host "Default outbound action: $DefaultOutboundAction"
Write-Host ("Blocked TCP ports: {0}" -f ($(if ($tcpPorts.Count) { $tcpPorts -join ", " } else { "none" })))
Write-Host ("Blocked UDP ports: {0}" -f ($(if ($udpPorts.Count) { $udpPorts -join ", " } else { "none" })))
