# NetPenToolkit

A structured, modular C# (.NET 8) network penetration testing suite covering:

- TCP port scanning and service banner grabbing
- WiFi access point discovery (Linux `nmcli`/`iwlist`, Termux `termux-wifi-scaninfo`, Windows `netsh`)
- LAN host discovery (ping sweep + ARP/neighbor table correlation)
- SSH authentication testing (SSH.NET)
- FTP authentication testing (FluentFTP)
- LDAP service fingerprinting, bind testing, and directory enumeration (Novell.Directory.Ldap.NETStandard)
- RDP reconnaissance (TPKT/X.224 connection-confirm probing — no exploit code)
- RTCP (RTP Control Protocol) monitoring for VoIP/media network recon

**Authorized use only.** This toolkit performs active network probing and credential testing.
Only run it against systems and networks you own or are explicitly authorized to test
(e.g. under a signed engagement letter / rules of engagement). Unauthorized access to
computer systems is illegal in most jurisdictions.

## Project Layout

```
NetPenToolkit/
  NetPenToolkit.sln
  src/
    NetPenToolkit.Core/        Models, abstractions, credential engine, report generation
    NetPenToolkit.Modules/     One folder per protocol module
    NetPenToolkit.Cli/         Command-line entry point
  wordlists/                   Sample username/password dictionaries (replace with your own)
  scripts/                     Dependency installers for Linux, Termux, Windows
```

## Build Requirements

- .NET SDK 8.0 (https://dotnet.microsoft.com/download)
- Linux: `network-manager` (nmcli) or `wireless-tools` (iwlist), `iproute2`
- Termux: `termux-api` package (for `termux-wifi-scaninfo`), location permission granted
- Windows: run as Administrator for `netsh wlan` and raw socket operations

Install scripts are provided in `scripts/` for each platform.

## Build & Run

```bash
cd NetPenToolkit
dotnet restore
dotnet build -c Release
dotnet run --project src/NetPenToolkit.Cli -- <command> [options]
```

> **Note:** This project was authored and structured in an offline environment without
> access to the .NET SDK or NuGet, so it has not been compiled here. Run `dotnet build`
> first and fix any package-version-specific API mismatches (most likely in the FluentFTP
> exception types or Novell LDAP attribute accessors, which shift slightly between
> package versions) before relying on it.

## Commands

| Command | Description | Required options |
|---|---|---|
| `port-scan` | TCP connect scan over a port range | `--target`, `--start-port`, `--end-port` |
| `banner-grab` | Grab a raw service banner on one port | `--target`, `--port` |
| `wifi-scan` | Enumerate nearby wireless access points | `--interface` (optional) |
| `lan-discover` | Ping sweep + ARP table correlation on a /24 | `--subnet` |
| `ssh-audit` | SSH banner grab + dictionary credential attack | `--target`, `--user-list`, `--password-list` |
| `ftp-audit` | FTP banner grab + dictionary credential attack | `--target`, `--user-list`, `--password-list` |
| `ldap-audit` | LDAP banner grab + dictionary bind attack | `--target`, `--user-list`, `--password-list` |
| `ldap-enumerate` | Enumerate directory entries via LDAP search | `--target`, `--base-dn`, `--filter` |
| `rdp-probe` | RDP TPKT/X.224 handshake probe (security protocol detection) | `--target` |
| `rtcp-monitor` | Listen for and parse RTCP control packets | `--port` |

Every command accepts `--output <path.json>` to write a structured `EngagementReportDocument`.

### Examples

```bash
dotnet run --project src/NetPenToolkit.Cli -- port-scan --target 192.168.1.10 --start-port 1 --end-port 1000

dotnet run --project src/NetPenToolkit.Cli -- wifi-scan

dotnet run --project src/NetPenToolkit.Cli -- lan-discover --subnet 192.168.1.0

dotnet run --project src/NetPenToolkit.Cli -- ssh-audit --target 192.168.1.10 \
  --user-list wordlists/CommonUserNameWordList.txt \
  --password-list wordlists/CommonPasswordWordList.txt \
  --output ssh-report.json

dotnet run --project src/NetPenToolkit.Cli -- ldap-enumerate --target 192.168.1.20 \
  --base-dn "dc=example,dc=com" --filter "(objectClass=user)"

dotnet run --project src/NetPenToolkit.Cli -- rdp-probe --target 192.168.1.30
```

## Extending the Toolkit

Each protocol module implements `IProtocolTestModule` (banner capture) and, where
credential testing applies, `ICredentialTestableProtocolModule` (single-attempt
authentication). To add a new protocol:

1. Create a folder under `src/NetPenToolkit.Modules/`
2. Implement the interface(s) from `NetPenToolkit.Core.Abstractions`
3. Wire a new command into `src/NetPenToolkit.Cli/Program.cs`

The `CredentialDictionaryAttackEngine` in `NetPenToolkit.Core` is protocol-agnostic and
works against any `ICredentialTestableProtocolModule` implementation, so new
credential-testable modules get dictionary-attack support for free.

## Platform Notes

- **Linux**: WiFi scanning prefers `nmcli`; falls back to `iwlist` if NetworkManager
  isn't present. LAN discovery reads `ip neigh show`.
- **Termux**: WiFi scanning uses `termux-wifi-scaninfo` (requires `termux-api` package
  and location permission granted to Termux:API). Root is not required for any
  included command, but some carriers/ROMs restrict raw scanning without it.
- **Windows**: WiFi scanning shells out to `netsh wlan show networks mode=bssid`.
  LAN discovery reads the `arp -a` table. Run as Administrator for reliable results.

## Legal / Ethical Notice

This code performs active reconnaissance and authentication testing. It does not
contain exploit code for any specific CVE or vulnerability (e.g. no BlueKeep-style RDP
exploitation) — RDP and RTCP modules are reconnaissance/monitoring only. Use it solely
within the scope of authorized penetration testing engagements.
