# INTRUDER

**I**nfrastructure **N**etwork **T**esting, **R**econnaissance & **U**tility for **D**iscovery,
**E**numeration and **R**eporting.

A structured, modular C# (.NET 8) network penetration testing suite covering:

- TCP port scanning and service banner grabbing
- WiFi access point discovery
- LAN host discovery (ping sweep + neighbor/ARP table correlation)
- SSH authentication testing (SSH.NET)
- FTP authentication testing (FluentFTP)
- LDAP service fingerprinting, bind testing, and directory enumeration (Novell.Directory.Ldap.NETStandard)
- RDP reconnaissance (TPKT/X.224 connection-confirm probing - no exploit code)
- RTCP (RTP Control Protocol) monitoring for VoIP/media network recon

**Authorized use only.** This toolkit performs active network probing and credential testing.
Only run it against systems and networks you own or are explicitly authorized to test
(e.g. under a signed engagement letter / rules of engagement). Unauthorized access to
computer systems is illegal in most jurisdictions.

## Design Principle: No External Programs

Unlike many pentest scripts that shell out to `nmcli`, `iwlist`, `netsh`, `arp`, `ip neigh`, or
`termux-wifi-scaninfo`, INTRUDER never spawns another program to do the actual work. Every
scan runs on INTRUDER's own code, talking to the OS kernel directly:

| Capability | How it runs natively |
|---|---|
| Port scanning / banner grabbing | `System.Net.Sockets.TcpClient` directly (always was native) |
| LAN ping sweep | `System.Net.NetworkInformation.Ping` - OS ICMP API, not a `ping` process |
| LAN neighbor/ARP table | **Windows:** `iphlpapi.dll` `GetIpNetTable` via P/Invoke. **Linux/Termux:** reads `/proc/net/arp` directly |
| WiFi scanning | **Windows:** `wlanapi.dll` (`WlanOpenHandle`/`WlanScan`/`WlanGetNetworkBssList`) via P/Invoke. **Linux/Termux:** a raw `AF_NETLINK` generic-netlink socket speaking the kernel's `nl80211` protocol directly, built from scratch on top of `libc` `socket()`/`bind()`/`sendto()`/`recvfrom()` |
| SSH / FTP / LDAP | Managed .NET libraries linked into the binary (SSH.NET, FluentFTP, Novell LDAP) - not CLI tools |
| RDP probe | Raw TPKT/X.224 handshake bytes over a TCP socket |
| RTCP monitor | Raw UDP socket parsing RTCP packets itself |

This is what makes it run the same way on Linux, Windows, **and Termux** - Termux doesn't ship
`nmcli`, `arp`, or desktop `NetworkManager`, so a tool that depends on those simply doesn't work
there. INTRUDER's WiFi and LAN code talks straight to the Linux kernel (`nl80211` over netlink,
`/proc/net/arp`), which exists on Termux too because Termux runs on the same Linux kernel as
any other Android device.

### The one real-world limit this can't code around

Triggering an active WiFi scan (`NL80211_CMD_TRIGGER_SCAN`) requires `CAP_NET_ADMIN` on Linux,
Termux included. A non-rooted Termux or an unprivileged Linux user won't have that capability -
no implementation, including this one, can get around that without root or a `setcap` grant,
because it's a kernel permission check, not a tool limitation. INTRUDER still attempts the
trigger, ignores the permission error if it happens, and reads whatever scan results the OS
already has cached (e.g. from Android's own periodic scanning) via `NL80211_CMD_GET_SCAN`, which
typically doesn't require the same privilege. Every other command (port scanning, banner
grabbing, LAN discovery, SSH/FTP/LDAP audits, RDP probe, RTCP monitor) needs no elevated
privilege anywhere.

## Project Layout

```
INTRUDER/
  INTRUDER.sln
  src/
    Intruder.Core/      Models, abstractions, credential engine, JSON report generator
    Intruder.Modules/    One folder per protocol/capability
      Wireless/          Windows wlanapi.dll P/Invoke + Linux/Termux raw nl80211 netlink scanner
      WiredDiscovery/    Ping sweep + native neighbor-table readers (Windows iphlpapi.dll / Linux procfs)
      PortScanning/, ServiceFingerprinting/, SecureShell/, FileTransferProtocol/,
      DirectoryServices/, RemoteDesktopProtocol/, RealTimeTransportControl/
    Intruder.Cli/        Command-line entry point
  wordlists/             Sample username/password dictionaries (replace with your own)
  scripts/               .NET SDK installers for Linux, Termux, Windows (no other dependency)
```

## Build Requirements

Only the .NET SDK 8.0 (https://dotnet.microsoft.com/download). Nothing else - no
NetworkManager, no wireless-tools, no Termux:API companion app. Install scripts for each
platform are in `scripts/`.

## Build & Run

```bash
cd INTRUDER
dotnet restore
dotnet build -c Release
dotnet run --project src/Intruder.Cli -- <command> [options]
```

> **Note:** This project was authored and structured in an offline environment without
> access to the .NET SDK or NuGet, so it has not been compiled here. Run `dotnet build`
> first. Most likely friction points: FluentFTP's exact exception type name and the Novell
> LDAP attribute accessors (both shift slightly between package versions), and the P/Invoke
> struct layouts in the Wireless/WiredDiscovery native readers, which are written against
> the documented Windows and Linux kernel ABIs but were never run against real hardware in
> this environment. Everything with no external package dependency (port scanner, banner
> grabber, RDP probe, RTCP monitor) is the most likely to build and run clean immediately.

## Commands

| Command | Description | Required options |
|---|---|---|
| `port-scan` | TCP connect scan over a port range | `--target`, `--start-port`, `--end-port` |
| `banner-grab` | Grab a raw service banner on one port | `--target`, `--port` |
| `wifi-scan` | Enumerate nearby wireless access points | `--interface` (optional) |
| `lan-discover` | Ping sweep + neighbor-table correlation on a /24 | `--subnet` |
| `ssh-audit` | SSH banner grab + dictionary credential attack | `--target`, `--user-list`, `--password-list` |
| `ftp-audit` | FTP banner grab + dictionary credential attack | `--target`, `--user-list`, `--password-list` |
| `ldap-audit` | LDAP banner grab + dictionary bind attack | `--target`, `--user-list`, `--password-list` |
| `ldap-enumerate` | Enumerate directory entries via LDAP search | `--target`, `--base-dn`, `--filter` |
| `rdp-probe` | RDP TPKT/X.224 handshake probe (security protocol detection) | `--target` |
| `rtcp-monitor` | Listen for and parse RTCP control packets | `--port` |

Every command accepts `--output <path.json>` to write a JSON `EngagementReportDocument`.
That is the only report format INTRUDER produces - no plain-text or HTML summary.

### Examples

```bash
dotnet run --project src/Intruder.Cli -- port-scan --target 192.168.1.10 --start-port 1 --end-port 1000

dotnet run --project src/Intruder.Cli -- wifi-scan

dotnet run --project src/Intruder.Cli -- lan-discover --subnet 192.168.1.0

dotnet run --project src/Intruder.Cli -- ssh-audit --target 192.168.1.10 \
  --user-list wordlists/CommonUserNameWordList.txt \
  --password-list wordlists/CommonPasswordWordList.txt \
  --output ssh-report.json

dotnet run --project src/Intruder.Cli -- ldap-enumerate --target 192.168.1.20 \
  --base-dn "dc=example,dc=com" --filter "(objectClass=user)"

dotnet run --project src/Intruder.Cli -- rdp-probe --target 192.168.1.30
```

## Extending the Toolkit

Each protocol module implements `IProtocolTestModule` (banner capture) and, where
credential testing applies, `ICredentialTestableProtocolModule` (single-attempt
authentication). To add a new protocol:

1. Create a folder under `src/Intruder.Modules/`
2. Implement the interface(s) from `Intruder.Core.Abstractions`
3. Wire a new command into `src/Intruder.Cli/Program.cs`

The `CredentialDictionaryAttackEngine` in `Intruder.Core` is protocol-agnostic and works
against any `ICredentialTestableProtocolModule` implementation, so new credential-testable
modules get dictionary-attack support for free.

## Legal / Ethical Notice

This code performs active reconnaissance and authentication testing. It does not contain
exploit code for any specific CVE or vulnerability (e.g. no BlueKeep-style RDP exploitation)
- RDP and RTCP modules are reconnaissance/monitoring only. Use it solely within the scope
of authorized penetration testing engagements.

## Contact

[CONTACT](mailto:anonymous.matrixtm26.dev@gmail.com)
