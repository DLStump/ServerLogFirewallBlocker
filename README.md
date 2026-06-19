# Game Server Firewall Scripts

These scripts are intended for Windows Server 2022 and must be run from an elevated PowerShell session.

## 1. Configure the firewall baseline

This opens the selected firewall profiles by setting default inbound and outbound actions to `Allow`. Windows Firewall block rules still take precedence, so dynamic IP block rules and static port block rules will continue to deny traffic.

Preview the changes first:

```powershell
.\Configure-GamingServerFirewall.ps1 -WhatIf
```

Apply the allow-all baseline:

```powershell
.\Configure-GamingServerFirewall.ps1
```

Apply the baseline while explicitly blocking selected inbound ports:

```powershell
.\Configure-GamingServerFirewall.ps1 -BlockedTcpPorts 135,139,445 -BlockedUdpPorts 137,138
```

Be careful with remote administration ports such as RDP `3389`. Do not block the port you use to manage the server unless you have console access.

## 2. Monitor server.log and block offending IPs

Start monitoring new log entries:

```powershell
.\Monitor-ServerLogFirewallBlock.ps1 -LogPath "C:\Path\To\server.log"
```

Also scan existing lines once before watching for new entries:

```powershell
.\Monitor-ServerLogFirewallBlock.ps1 -LogPath "C:\Path\To\server.log" -ProcessExistingLines
```

The monitor only reacts to lines that start with:

```text
WorldSocket::ReadHeaderHandler(): client
```

Detected public IP addresses are stored in `blocked-ips.txt` and synced into Windows Firewall rules under the group `Game Server Dynamic IP Blocks`.

By default, after `3` observed IP addresses from the same IPv4 `/24`, the firewall target is promoted from individual IP blocks to the whole subnet, such as `203.0.113.0/24`. The individual IP history stays in `blocked-ips.txt` for auditing.

Change the subnet threshold:

```powershell
.\Monitor-ServerLogFirewallBlock.ps1 -LogPath "C:\Path\To\server.log" -SubnetBlockThreshold 5
```

Disable subnet promotion entirely:

```powershell
.\Monitor-ServerLogFirewallBlock.ps1 -LogPath "C:\Path\To\server.log" -SubnetBlockThreshold 0
```

By default the monitor ignores private, loopback, link-local, carrier-grade NAT, multicast, and other local/reserved ranges. To block those too:

```powershell
.\Monitor-ServerLogFirewallBlock.ps1 -LogPath "C:\Path\To\server.log" -IncludePrivateAddresses
```

Dry-run mode shows what would be changed without touching firewall rules or the persisted list:

```powershell
.\Monitor-ServerLogFirewallBlock.ps1 -LogPath "C:\Path\To\server.log" -DryRun
```

## Optional startup task

After testing the monitor interactively, you can register it to run at startup as `SYSTEM`:

```powershell
$script = "C:\Full\Path\To\Monitor-ServerLogFirewallBlock.ps1"
$log = "C:\Path\To\server.log"
$argument = "-NoProfile -ExecutionPolicy Bypass -File `"$script`" -LogPath `"$log`""
$action = New-ScheduledTaskAction -Execute "PowerShell.exe" -Argument $argument
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName "Game Server Log IP Blocker" -Action $action -Trigger $trigger -RunLevel Highest -User "SYSTEM"
```
