<p align="center">
  <img src="docs/assets/banner.png" alt="VenSniffer" width="100%">
</p>

<p align="center">
  <a href="https://github.com/M4xSec/VenSniffer/releases/latest"><img src="https://img.shields.io/github/v/release/M4xSec/VenSniffer?style=for-the-badge&color=a855f7&labelColor=12051f&label=release" alt="Latest release"></a>
  <a href="https://github.com/M4xSec/VenSniffer/releases"><img src="https://img.shields.io/github/downloads/M4xSec/VenSniffer/total?style=for-the-badge&color=d946ef&labelColor=12051f" alt="Downloads"></a>
  <a href="https://github.com/M4xSec/VenSniffer/stargazers"><img src="https://img.shields.io/github/stars/M4xSec/VenSniffer?style=for-the-badge&color=c026d3&labelColor=12051f" alt="Stars"></a>
  <img src="https://img.shields.io/badge/platform-linux%20%7C%20windows-9333ea?style=for-the-badge&labelColor=12051f" alt="Linux and Windows">
  <img src="https://img.shields.io/badge/made%20with-rust-a855f7?style=for-the-badge&logo=rust&logoColor=white&labelColor=12051f" alt="Rust">
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20%7C%20Apache--2.0-8b5cf6?style=for-the-badge&labelColor=12051f" alt="License"></a>
</p>

<h3 align="center">See what your Linux or Windows machine is talking to, which program is doing it, read every packet, and find out whether anything on the box looks like an intrusion.</h3>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#features">Features</a> ·
  <a href="#packets">Packets</a> ·
  <a href="#host-security">Host security</a> ·
  <a href="#what-it-detects">Detections</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="#faq">FAQ</a>
</p>

<p align="center">
  <img src="docs/assets/screenshots/overview.png" alt="VenSniffer live overview dashboard" width="100%">
</p>

<p align="center">
  <img src="docs/assets/screenshots/start-screen.png" alt="VenSniffer start screen with adapter cards and the launch console" width="100%">
</p>

## Why I built it

I wanted one window that answers two questions at a glance: what is my machine talking to right now, and should I be worried about it. Packet tools show packets, `top` shows processes and rootkit scanners run once and print a wall of text. Nothing tied them together live, so I built VenSniffer.

It captures traffic on any adapter and draws it in real time, takes every packet apart, maps every connection to the process that owns it, and keeps scanning processes, sockets and autostart locations for the things attackers leave behind: reverse shells, fileless payloads, fake system processes, miners, backdoor ports, trojaned system binaries and persistence hooks. Each finding comes with a severity, a MITRE ATT&CK technique and a plain explanation of why it matters.

It's written in Rust, runs as a normal user on both systems, and everything stays on your machine.

## Install

### Debian / Ubuntu (.deb)

Ubuntu 24.04 or newer and Debian 13 or newer, amd64:

```bash
wget https://github.com/M4xSec/VenSniffer/releases/download/v1.7.0/vensniffer_1.7.0-1_amd64.deb
sudo apt install ./vensniffer_1.7.0-1_amd64.deb
vensniffer
```

The package grants the capture capabilities during install, so you don't need `sudo` to run it. It also adds a desktop entry, so you can launch it from your app menu.

### Windows (.msi)

Windows 10 or 11, 64-bit:

1. Download [VenSniffer_1.7.0_x64.msi](https://github.com/M4xSec/VenSniffer/releases/download/v1.7.0/VenSniffer_1.7.0_x64.msi) and run it. It adds a Start menu entry, a desktop shortcut and `vensniffer` on the PATH.
2. Install [Npcap](https://npcap.com/#download) with its default options. Windows cannot hand packets to a program by itself, and Npcap is the driver Wireshark and Nmap use for that. Its license doesn't let me ship it inside my installer.

You can do the second step later. Without Npcap the Connections, Processes and Threats tabs work as usual, and the adapters show up by themselves as soon as it is installed.

The installer isn't signed with a paid certificate, so SmartScreen may ask once: **More info**, then **Run anyway**. The SHA-256 of every file is in the release notes if you want to check what you downloaded.

If you don't want to install anything, take [VenSniffer_1.7.0_x64_portable.zip](https://github.com/M4xSec/VenSniffer/releases/download/v1.7.0/VenSniffer_1.7.0_x64_portable.zip), unpack it and start `vensniffer.exe`.

### From source

See [Build from source](#build-from-source).

## Quick start

```bash
vensniffer              # pick an adapter on the start screen
vensniffer -a eth0      # start capturing on eth0 straight away
```

1. The start screen shows every capture source as a card with live packet sparklines, so the busy adapter is obvious. Pick one.
2. Optionally pick a quick filter (Web, DNS, Remote access, ICMP, Internet only) or write your own BPF filter.
3. Press **Start capture**. The pre-flight check on the right tells you up front if capture permission is missing.

## Features

### Live traffic

- Capture from any network adapter, import a PCAP file, or collect IPFIX.
- Traffic chart with live, average and peak rates in both directions, over a 30 s, 1 min or 5 min window.
- Two refresh sliders in the top strip. GRAPH drives the chart, the overview box and the strip (50 ms to 1 s, so up to 20 updates a second). TABLES drives the host, service and program columns. Per-second figures are measured over each area's own interval, so the numbers mean the same thing at any speed.
- Dashboard tiles for the protocol mix (TCP, UDP, ICMP, IGMP, ARP), where traffic goes (internet, local network, multicast and broadcast, loopback), top countries with flags, and the current host security verdict.
- Network host, service and program rankings, with favourites and filters.

### Inspect

Every connection in one table with its network host (reverse DNS, or the owner's ASN when there is no name) and the program behind it. The table refreshes on its own slider (0.5 to 10 s) so rows stay readable, **Freeze table** holds the rows still while capture keeps running, and the sort order is stable, so rows with equal values don't keep swapping places.

### Packets

The Packets tab shows what is inside the traffic, packet by packet, while it is being captured.

<p align="center">
  <img src="docs/assets/screenshots/packets.png" alt="Packets tab with the packet list, the details of one packet and its bytes" width="100%">
</p>

- About 65 protocols taken apart field by field, from Ethernet and Wi-Fi up to TLS, QUIC, HTTP/2, DNS, SMB, Kerberos, MQTT and more. Click a field and its bytes light up, click a byte and its field does.
- Every packet comes with one plain sentence about what it does, and with the program that sent it.
- **Filters in two languages.** The Wireshark syntax works (`tcp.port == 443 && ip.addr == 10.0.0.0/8`, `tls.handshake.extensions_server_name contains "example"`), and so do plain words: `dns`, `firefox`, `outgoing`, `errors`, `192.168.1.20`. It suggests fields while you type and tells you what is wrong with a filter that doesn't parse. Right click any value to filter for it.
- **Conversations** with their program, volume, speed and round trip time, a **protocol** breakdown, a **timeline** you can drag over, and an **activity** list of names looked up, pages opened and logins made.
- **Follow a conversation** as text, or as a ladder diagram of who said what and when.
- **Files** sent over HTTP/1 and HTTP/2 are listed with their SHA-256 and can be saved.
- **TLS decryption** with a key log file, the one browsers write when `SSLKEYLOGFILE` is set. It covers TLS 1.3 and the AEAD suites of 1.2, HTTP/2 included.
- **Deep decode** hands a packet to `tshark`, if you have it, for the thousands of protocols I don't read myself.
- Bookmarks and notes on packets, and export of what you see to pcapng (with the program names as comments), CSV or JSON.

<table>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/packets-findings.png" alt="Findings in the network traffic"></td>
    <td width="50%"><img src="docs/assets/screenshots/packets-diagram.png" alt="Ladder diagram of one conversation"></td>
  </tr>
  <tr>
    <td align="center">Attacks and mistakes found in the traffic, with the packets that prove them</td>
    <td align="center">One conversation as a diagram</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/packets-conversations.png" alt="Conversations with their programs"></td>
    <td width="50%"><img src="docs/assets/screenshots/packets-filter.png" alt="Filter with suggestions while typing"></td>
  </tr>
  <tr>
    <td align="center">Conversations and the programs behind them</td>
    <td align="center">Suggestions while you type a filter</td>
  </tr>
</table>

How does it compare to Wireshark? Wireshark reads thousands of protocols and I read about 65, so for an exotic one it stays the better tool, and exports open there directly. What I wanted on top is that the traffic is judged while it runs, that every packet is explained in words, that filters forgive you, and that one click leads from a packet to its process and to what that process does on the machine. I checked my decoder against tshark 4.2 on 69 sample captures: about 138,000 field values are equal.

Keys in the Packets tab: `Ctrl F` goes to the filter, the arrows, `Page Up/Down`, `Home` and `End` move, `Alt Up/Down` stays inside the conversation, `Alt Left` goes back, `Ctrl M` marks a packet, `Esc` clears.

Packets are kept in memory only, up to 256 MB by default, and the oldest go first. You can change the limit or switch recording off.

### Comfort

- The whole interface scales from 50% to 300% (default 125%) with the A- / A+ buttons, `Ctrl +` / `Ctrl -` (`Ctrl 0` resets) or the slider in Settings > General.
- **VenSniffer Glass**, the default theme, is translucent black glass with neon purple panels. On Linux it needs a compositor (KWin, Mutter, picom), on Windows 11 it uses the blurred acrylic backdrop. **VenSniffer Void** is the same look on solid black, and there are twelve more themes in Settings > Appearance.
- Notifications for data thresholds, favourite hosts and blacklisted IPs.
- Capture export to a `.pcap` file you can open in Wireshark later.

## Host security

Three extra tabs refresh every 2 seconds straight from the system (`/proc` on Linux, the native interfaces on Windows), with no extra daemons or services.

**Connections** lists every inbound, outbound and listening TCP and UDP socket on the machine, with the owning process, pid, user, state, remote host and country. Connections to an address on your IP blacklist are tagged `BLACKLISTED`. You can search across process, pid, user, IP, port, domain and ASN, and filter by direction, protocol and peer scope (public, private, loopback, any address). The Packet/raw view shows who holds packet capture and raw IP sockets (the level below TCP and UDP where sniffers and "magic packet" backdoors live) and which interfaces are in promiscuous mode. Click a row to jump to its process.

**Processes** shows the full process tree or a sortable list with CPU, memory, socket count and executable. Select a process to see its parent chain, children, sockets, full command line, executable, working directory, uid/euid, age, whatever is tracing it with ptrace, and every indicator raised for it. **SHA-256** hashes the file the process is really running (`/proc/<pid>/exe`, even if the file on disk was swapped) and **Look up on VirusTotal** opens the hash in your browser. Only the hash leaves the machine. Suspend, Resume, Terminate and Kill all ask first and re-check that the pid still belongs to the same process before sending the signal. pid 1, kernel threads and VenSniffer itself are refused.

**Threats** gives an overall verdict (no indicators, minor anomalies, suspicious, likely compromised) and lists every indicator with its severity, ATT&CK technique and explanation, plus Open process, Copy and Dismiss buttons. Dismissals persist; per-process ones last for the session. Below that you get a security timeline, logged-in users and recent SSH logins, package integrity and SSH attempt counts, and an inventory of every autostart location. **Alerts** plays a sound and shows a desktop notification when a new HIGH or CRITICAL indicator appears, and **Export report** saves everything as a Markdown report.

On Windows the same tabs show what matters there: whether a program is signed and by whom, the web address it was downloaded from, whether it runs with administrator rights, which programs loaded a packet capture library, Remote Desktop sessions, and network logins from the Security event log. **Restart as administrator** next to the visibility line gets you the details of every process.

<table>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/threats.png" alt="Threats tab during a simulated intrusion"></td>
    <td width="50%"><img src="docs/assets/screenshots/connections.png" alt="Connections tab"></td>
  </tr>
  <tr>
    <td align="center">Threats, catching a staged reverse shell, a fake kworker and a miner</td>
    <td align="center">Connections, with the suspicious sockets marked</td>
  </tr>
  <tr>
    <td width="50%"><img src="docs/assets/screenshots/processes.png" alt="Processes tab"></td>
    <td width="50%"><img src="docs/assets/screenshots/inspect.png" alt="Inspect tab"></td>
  </tr>
  <tr>
    <td align="center">Processes, as a tree with flagged entries in red</td>
    <td align="center">Inspect, every connection with host and program</td>
  </tr>
</table>

> The screenshots come from a throwaway demo machine (a separate Linux namespace with generated traffic), not my real system. The intrusion in the Threats screenshot is staged on purpose so there is something to detect.

## What it detects

### On Linux

Live indicators, checked on every scan:

| Indicator | Severity | ATT&CK |
|---|---|---|
| Process running from an anonymous in-memory file (`memfd`, fileless malware) | Critical | T1620 |
| Shell or netcat whose stdin/stdout/stderr is a TCP/UDP socket (reverse or bind shell) | Critical | T1059.004 |
| Reverse shell or download-and-execute command line (`/dev/tcp`, `nc -e`, `socat exec:`, scripted socket + `dup2`/`pty`, `curl ... \| sh`, `base64 -d \| bash`, mining pool URLs) | Critical / High | T1059, T1496 |
| User-space process disguised as a kernel thread (`[kworker/...]`) | Critical | T1036.004 |
| Known cryptominer or Linux malware binary name | Critical | T1496 |
| Executable running from `/tmp`, `/var/tmp` or `/dev/shm` | High | T1036.005 |
| Executable deleted after launch (Medium when a new file now sits at the same path, as after a rebuild or self-update; Low for a system binary replaced by an upgrade) | High | T1070.004 |
| Process named like a system daemon but running from somewhere else | High | T1036.005 |
| Web or database server spawning a shell, interpreter, netcat or recon tool (web shell / RCE) | High | T1505.003 |
| Shell or netcat holding a TCP connection | High | T1059.004 |
| Library injected through the dynamic linker preload variable (Low for package-managed libraries) | High | T1574.006 |
| Root process running from a user-writable location | High | T1548 |
| Listening on a default backdoor port (1337, 31337, 4444, 12345, ...) | High | T1571 |
| Packet capture socket held by something that isn't a known network or capture tool (sniffer, BPFDoor-style "magic packet" backdoor); High when it captures all traffic | High / Medium | T1040 |
| Raw IP socket held by something that isn't a known network tool | High / Medium | T1205.002 |
| Process traced with ptrace by something that isn't a debugger; High when the tracer runs as another user | High / Medium | T1055.008 |
| Network interface in promiscuous mode | Medium | T1040 |
| Connection to a port favoured by backdoors, IRC botnets, mining pools or Tor relays (9001, 9030, 9050, 9051, 9150) | Medium | T1571 |
| Sustained CPU above 90% of a core for 10+ seconds (VenSniffer's own load excluded) | Low | T1496 |
| Login session opened from another machine | Info | T1021.004 |

Deep scan, at start-up and on demand, in the background:

| Check | Severity | ATT&CK |
|---|---|---|
| `/etc/ld.so.preload` forcing a library into every program | Critical | T1574.006 |
| A second uid 0 account in `/etc/passwd` | Critical | T1136.001 |
| Process hidden from the `/proc` listing (userland rootkit), probed across the whole pid range | Critical | T1014 |
| Running system program whose content no longer matches the checksum dpkg recorded at install (trojaned `sshd`, `ps`, `ls`...), the same check `debsums` does | Critical | T1554 |
| Malicious or `/tmp`-launched cron entry, `at` job, systemd unit, XDG autostart entry, `rc.local` command, udev `RUN` rule, motd script, APT `Pre/Post-Invoke` hook or NetworkManager dispatcher script | High | T1053.003, T1053.002, T1543.002, T1547.013, T1037.004, T1546, T1037 |
| SSH login from an address that failed 5+ times first | High | T1110.001 |
| Compiled (ELF) program stored in a temporary directory; High in `/dev/shm` | High / Medium | T1105 |
| An address failed 10+ SSH logins (password guessing), from `/var/log/auth.log` or `/var/log/secure` | Medium | T1110.001 |
| Root logged in over SSH with a password | Medium | T1078.003 |
| Malicious line in a shell rc file (`.bashrc`, `.profile`, `.zshrc`, `/etc/profile.d`, ...) | High | T1546.004 |
| SUID/SGID binary in a temporary directory | High | T1548.001 |
| `authorized_keys` changed in the last 7 days | Medium | T1098.004 |
| Passwordless sudo for every command | Medium | T1548.003 |
| Commands run at boot from `/etc/rc.local` | Medium | T1037.004 |
| Cron, systemd, autostart, sudoers, udev, motd, APT hook, NetworkManager or init.d entry changed in the last 7 days | Low | as above |
| Out-of-tree or unsigned kernel modules loaded (the module names are part of the indicator, so a newly loaded module raises it again after a dismissal) | Low | T1547.006 |
| Running program in a system directory that no installed package owns | Low | T1036.005 |

Package integrity only covers programs that run from the host's own filesystem. Processes in containers, snaps and flatpaks see their own `/usr` and are skipped, while sandboxed systemd services (private mount namespace, same files) are still verified.

The detections are based on published research: [BPFDoor](https://www.elastic.co/security-labs/a-peek-behind-the-bpfdoor) and [MITRE T1205.002](https://attack.mitre.org/techniques/T1205/002) for packet socket backdoors, [MITRE T1055.008](https://attack.mitre.org/techniques/T1055/008/) and [Akamai's Linux process injection guide](https://akamai.com/blog/security-research/the-definitive-guide-to-linux-process-injection) for ptrace, [debsums](https://manpages.debian.org/testing/debsums/debsums.1.en.html) for package integrity, [Elastic's SSH brute force rule](https://www.elastic.co/guide/en/security/master/potential-linux-ssh-brute-force-detected.html) for authentication logs, [Elastic's persistence primer](https://www.elastic.co/security-labs/primer-on-persistence-mechanisms) and [its follow-up](https://www.elastic.co/security-labs/continuation-on-persistence-mechanisms) for udev, motd, APT and NetworkManager hooks, and [Sandfly Security](https://sandflysecurity.com/blog/detecting-linux-memfd-create-fileless-malware-with-command-line-forensics) for fileless `memfd` execution.

To print what the rules report on your current machine from a terminal:

```bash
cargo test print_live_report -- --ignored --nocapture
```

### On Windows

Live indicators:

| Indicator | Severity | ATT&CK |
|---|---|---|
| Core Windows program (`svchost.exe`, `lsass.exe`, `csrss.exe`...) running from the wrong folder | Critical | T1036.005 |
| Core program started by the wrong parent, or `svchost.exe` without a service group (process hollowing) | High | T1055.012 |
| Name one letter away from a core program (`svch0st.exe`, `scvhost.exe`) | High | T1036.005 |
| Command that dumps LSASS or the SAM, deletes shadow copies, blinds Defender or AMSI, or clears event logs | Critical / High | T1003, T1490, T1562.001, T1070.001 |
| Reverse shells, encoded or download-and-run PowerShell (the encoded text is decoded and judged too), `mshta`, `regsvr32`, `rundll32`, `certutil` and `bitsadmin` fetching code | Critical / High / Medium | T1059.001, T1027, T1218, T1105 |
| Office or a PDF reader starting a shell | High | T1566.001 |
| Web or database server starting a shell (web shell) | High | T1505.003 |
| Shell running as a service, as remote attack tools start them | High | T1569.002 |
| Program running from Temp, Public, the recycle bin or a log folder, weighed by its signature | High / Medium / Low | T1036.005 |
| Unsigned program in `System32`, or a signed one that was changed | High | T1553.002 |
| SYSTEM process running from a folder users can write to | High | T1574 |
| Document disguise (`invoice.pdf.exe`) or a name written backwards | Critical / High | T1036.007, T1036.002 |
| `rundll32`, `regsvr32`, script hosts and other quiet programs connected to the internet | High / Medium | T1071 |
| Known attack tool, cryptominer or remote control tool by name | Critical / Medium | T1003.001, T1496, T1569.002 |
| Unknown program that loaded a packet capture library | High / Low | T1040 |
| Sustained CPU above 90% of a core for 10+ seconds by a program that isn't signed | Low | T1496 |
| Remote Desktop session open | Info | T1021.001 |

Deep scan:

| Check | Severity | ATT&CK |
|---|---|---|
| Back door on the login screen (a debugger for `sethc.exe`, `utilman.exe`...) | Critical | T1546.008 |
| Process missing from the process list | Critical | T1014 |
| Run keys, services, drivers, scheduled tasks, startup folders, COM classes, print monitors, Active Setup, netsh helpers, time providers and PowerShell profiles, each judged by command, folder, age and signature | High / Medium / Low | T1547, T1543.003, T1053.005, T1546 |
| Permanent WMI event subscriptions | High | T1546.003 |
| Winlogon `Shell` and `Userinit`, `AppInit_DLLs`, `AppCertDlls`, LSA packages, `BootExecute`, hidden logon scripts | High | T1547.004, T1546.010, T1547.005 |
| Threads running in memory no file belongs to (code injection) | High / Medium | T1055 |
| Passwords kept readable by WDigest | High | T1112 |
| Defender switched off by policy, or told to skip places malware runs from | High | T1562.001 |
| Defender detections, erased event logs and suspicious service installs from the last week | High | T1204, T1070.001, T1543.003 |
| Password guessing over the network, and a login that succeeded after it | High / Medium | T1110.001 |
| Update or security servers redirected in the hosts file | High | T1562.001 |
| Administrator prompt (UAC) or firewall switched off, SMB 1 switched on | Medium | T1548.002, T1562.004, T1210 |
| Root certificate added for the current user | Medium | T1553.004 |

I tuned the rules on a real, well used Windows 11 laptop so that they stay quiet about normal software, and checked the signature verdicts against `Get-AuthenticodeSignature`. Encoded PowerShell commands are shown decoded, so you can read what they do right in the finding.

### In the network traffic

Found by the Packets tab on both systems:

| Finding | ATT&CK |
|---|---|
| Passwords sent in clear text (HTTP, FTP, mail, Telnet...) | T1040 |
| Two devices claiming one address (ARP spoofing) | T1557.002 |
| One machine answering for many local names (LLMNR and NetBIOS poisoning) | T1557.001 |
| Several DHCP servers on one network | T1557.003 |
| Port scans and network sweeps, also the ones coming from your own machine | T1046 |
| Regular check-ins with a control server (beacons) | T1071.001 |
| Data hidden in DNS lookups or pings | T1071.004, T1095 |
| Lookups of generated names (DGA) | T1568.002 |
| Programs downloaded without encryption | T1105 |
| Telnet and IRC connections, traffic with blacklisted addresses | T1021, T1071.003, T1071 |
| Outdated or weak TLS, and certificate problems | T1573.002 |

## Permissions

### Linux

Packet capture needs raw socket access. Rather than running the whole GUI as root, VenSniffer uses Linux capabilities:

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_sys_ptrace,cap_dac_read_search=eip /usr/bin/vensniffer
```

| Capability | Why |
|---|---|
| `cap_net_raw`, `cap_net_admin` | capture packets on the adapters |
| `cap_sys_ptrace` | inspect other users' processes (executable, sockets, open files, preloaded libraries) |
| `cap_dac_read_search` | read root-only autostart locations and logs |

The `.deb` does this for you. If you build from source, run it on `target/release/vensniffer`, and run it again after every build, because `cargo build` replaces the binary and the capabilities go with it. Without the last two capabilities VenSniffer only sees your own processes, and the Threats tab tells you how many it could fully inspect.

### Windows

VenSniffer runs as a normal user, and Npcap lets normal users capture unless you ticked its administrator option. As a normal user you see the details of your own programs. Start it as administrator, or press **Restart as administrator** in the app, to see those of services and other users, the Security event log, WMI subscriptions and Defender exclusions.

### On both

All scans are read-only. The only thing that changes your system is a process action you confirm yourself, and those signals follow the normal permission rules.

## Build from source

### Linux

You need a recent stable Rust toolchain ([rustup](https://rustup.rs), then `rustup update stable`) and the build dependencies:

```bash
sudo apt install libpcap-dev libasound2-dev libfontconfig1-dev pkg-config
git clone https://github.com/M4xSec/VenSniffer.git
cd VenSniffer
cargo build --release
sudo setcap cap_net_raw,cap_net_admin,cap_sys_ptrace,cap_dac_read_search=eip target/release/vensniffer
./target/release/vensniffer
```

### Build the .deb yourself

```bash
sudo apt install debhelper dpkg-dev
python3 resources/packaging/linux/deb-source/prepare.py --worktree --build-binary
sudo apt install ./target/debian-source/vensniffer_1.7.0-1_amd64.deb
```

`prepare.py` vendors every Cargo dependency, writes their license notices into the package and builds with debhelper using your Rust toolchain. Build paths are remapped, so the binary doesn't carry your home directory. Without `--worktree` it packages the `v<version>` git tag instead of your working tree, and `--build-source` also produces an unsigned Debian source upload.

### Windows

On Windows, with Rust, the Visual Studio build tools and the [Npcap SDK](https://npcap.com/#download):

```powershell
$env:LIB = "C:\npcap-sdk\Lib\x64;$env:LIB"
cargo build --release
```

On Linux, `resources/packaging/windows/build.sh` builds the program, the `.msi` and the portable `.zip` in one go. The packages it needs are listed at its top:

```bash
rustup target add x86_64-pc-windows-gnu
sudo apt install gcc-mingw-w64-x86-64 msitools wixl zip
NPCAP_SDK=~/npcap-sdk resources/packaging/windows/build.sh
```

## FAQ

**Does it send my data anywhere?**
No. Capture, scanning and the country/ASN lookups all happen locally against bundled databases. On its own it only does reverse DNS lookups for the hosts you're talking to. Everything else is something you trigger: the latency button in connection details sends three pings to that host, Look up on VirusTotal opens your browser with the file hash and nothing else, and remote notifications post alerts to a webhook only if you turn them on and give them a URL.

**Why is the window black instead of see-through?**
The Glass theme needs a compositing window manager. KDE, GNOME and picom all work. Without one it falls back to solid black, which is what the Void theme looks like anyway.

**Can it replace an EDR or antivirus?**
No, and it doesn't try to. It's a live monitor that makes suspicious behaviour visible and explains it. Treat a red verdict as a reason to look closer.

**Does it run on Windows or macOS?**
Linux and Windows 10/11 are supported, with the same tabs on both. macOS isn't.

**Why does Windows warn about the installer?**
Because it isn't signed with a paid certificate. Compare its SHA-256 with the one in the release notes, or build it yourself with the script above.

**Does it slow my machine down?**
A scan of about 280 processes takes around 15 ms on my Windows laptop, every 2 seconds. Recording packets costs memory up to the limit you set.

**Where are the settings stored?**
`~/.config/vensniffer/` on Linux and `%APPDATA%\vensniffer\` on Windows. The binary is `vensniffer`.

## Contributing

Bug reports and pull requests are welcome. If you're sending code, please run these first:

```bash
cargo fmt
cargo clippy --all-targets
cargo test
```

The two loopback latency tests need `cap_net_raw` on the test binary. Everything else runs as a normal user. The suite runs on Linux and Windows, and each system also tests its own collectors against the machine it runs on.

If VenSniffer helped you spot something, or you just like it, a star helps other people find it.

## Star history

<a href="https://star-history.com/#M4xSec/VenSniffer&Date">
  <img src="https://api.star-history.com/svg?repos=M4xSec/VenSniffer&type=Date&theme=dark" alt="Star history chart" width="100%">
</a>

## License

VenSniffer is dual licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option. See [NOTICE](NOTICE) for attribution.

<p align="center">
  <sub>Made by Venexy · #rust #linux #windows #cybersecurity #infosec #networkmonitoring #packetsniffer #packetanalysis #wiresharkalternative #intrusiondetection #threathunting #blueteam #dfir #opensource</sub>
</p>
