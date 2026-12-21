<p align="center">
  <img src="docs/assets/banner.png" alt="VenSniffer" width="100%">
</p>

<p align="center">
  <a href="https://github.com/M4xSec/VenSniffer/releases/latest"><img src="https://img.shields.io/github/v/release/M4xSec/VenSniffer?style=for-the-badge&color=a855f7&labelColor=12051f&label=release" alt="Latest release"></a>
  <a href="https://github.com/M4xSec/VenSniffer/releases"><img src="https://img.shields.io/github/downloads/M4xSec/VenSniffer/total?style=for-the-badge&color=d946ef&labelColor=12051f" alt="Downloads"></a>
  <a href="https://github.com/M4xSec/VenSniffer/stargazers"><img src="https://img.shields.io/github/stars/M4xSec/VenSniffer?style=for-the-badge&color=c026d3&labelColor=12051f" alt="Stars"></a>
  <img src="https://img.shields.io/badge/platform-linux-9333ea?style=for-the-badge&logo=linux&logoColor=white&labelColor=12051f" alt="Linux">
  <img src="https://img.shields.io/badge/made%20with-rust-a855f7?style=for-the-badge&logo=rust&logoColor=white&labelColor=12051f" alt="Rust">
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20%7C%20Apache--2.0-8b5cf6?style=for-the-badge&labelColor=12051f" alt="License"></a>
</p>

<h3 align="center">See what your Linux machine is talking to, which program is doing it, and whether anything on the box looks like an intrusion.</h3>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#features">Features</a> ·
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

It captures traffic on any adapter and draws it in real time, maps every connection to the process that owns it, and keeps scanning `/proc`, sockets and autostart locations for the things attackers actually leave behind: reverse shells, fileless payloads, fake kernel threads, miners, backdoor ports, trojaned system binaries and persistence hooks. Each finding comes with a severity, a MITRE ATT&CK technique and a plain explanation of why it matters.

It's written in Rust, runs as a normal user once the capabilities are granted, and everything stays on your machine.

## Install

### Debian / Ubuntu (.deb)

Ubuntu 24.04 or newer and Debian 13 or newer, amd64:

```bash
wget https://github.com/M4xSec/VenSniffer/releases/download/v1.6.0/vensniffer_1.6.0-1_amd64.deb
sudo apt install ./vensniffer_1.6.0-1_amd64.deb
vensniffer
```

The package grants the capture capabilities during install, so you don't need `sudo` to run it. It also adds a desktop entry, so you can launch it from your app menu.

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

### Comfort

- The whole interface scales from 50% to 300% (default 125%) with the A- / A+ buttons, `Ctrl +` / `Ctrl -` (`Ctrl 0` resets) or the slider in Settings > General.
- **VenSniffer Glass**, the default theme, is translucent black glass with neon purple panels. It needs a compositor (KWin, Mutter, picom). **VenSniffer Void** is the same look on solid black, and there are twelve more themes in Settings > Appearance.
- Notifications for data thresholds, favourite hosts and blacklisted IPs.
- Capture export to a `.pcap` file you can open in Wireshark later.

## Host security

Three extra tabs refresh every 2 seconds straight from `/proc`, with no extra daemons or dependencies.

**Connections** lists every inbound, outbound and listening TCP and UDP socket on the machine, with the owning process, pid, user, state, remote host and country. Connections to an address on your IP blacklist are tagged `BLACKLISTED`. You can search across process, pid, user, IP, port, domain and ASN, and filter by direction, protocol and peer scope (public, private, loopback, any address). The Packet/raw view shows who holds packet capture and raw IP sockets (the level below TCP and UDP where sniffers and "magic packet" backdoors live) and which interfaces are in promiscuous mode. Click a row to jump to its process.

**Processes** shows the full process tree or a sortable list with CPU, memory, socket count and executable. Select a process to see its parent chain, children, sockets, full command line, executable, working directory, uid/euid, age, whatever is tracing it with ptrace, and every indicator raised for it. **SHA-256** hashes the file the process is really running (`/proc/<pid>/exe`, even if the file on disk was swapped) and **Look up on VirusTotal** opens the hash in your browser. Only the hash leaves the machine. Suspend, Resume, Terminate and Kill all ask first and re-check that the pid still belongs to the same process before sending the signal. pid 1, kernel threads and VenSniffer itself are refused.

**Threats** gives an overall verdict (no indicators, minor anomalies, suspicious, likely compromised) and lists every indicator with its severity, ATT&CK technique and explanation, plus Open process, Copy and Dismiss buttons. Dismissals persist; per-process ones last for the session. Below that you get a security timeline, logged-in users and recent SSH logins, package integrity and SSH attempt counts, and an inventory of every autostart location. **Alerts** plays a sound and shows a desktop notification when a new HIGH or CRITICAL indicator appears, and **Export report** saves everything as a Markdown report.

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

## Permissions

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

All scans are read-only. The only thing that changes your system is a process action you confirm yourself, and those signals follow the normal permission rules.

## Build from source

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
sudo apt install ./target/debian-source/vensniffer_1.6.0-1_amd64.deb
```

`prepare.py` vendors every Cargo dependency, writes their license notices into the package and builds with debhelper using your Rust toolchain. Build paths are remapped, so the binary doesn't carry your home directory. Without `--worktree` it packages the `v<version>` git tag instead of your working tree, and `--build-source` also produces an unsigned Debian source upload.

## FAQ

**Does it send my data anywhere?**
No. Capture, scanning and the country/ASN lookups all happen locally against bundled databases. On its own it only does reverse DNS lookups for the hosts you're talking to. Everything else is something you trigger: the latency button in connection details sends three pings to that host, Look up on VirusTotal opens your browser with the file hash and nothing else, and remote notifications post alerts to a webhook only if you turn them on and give them a URL.

**Why is the window black instead of see-through?**
The Glass theme needs a compositing window manager. KDE, GNOME and picom all work. Without one it falls back to solid black, which is what the Void theme looks like anyway.

**Can it replace an EDR or antivirus?**
No, and it doesn't try to. It's a live monitor that makes suspicious behaviour visible and explains it. Treat a red verdict as a reason to look closer.

**Does it run on Windows or macOS?**
I develop and test it on Linux, and the host security tabs read Linux's `/proc`. Linux is the supported platform.

**Where are the settings stored?**
`~/.config/vensniffer/`. The binary is `vensniffer`.

## Contributing

Bug reports and pull requests are welcome. If you're sending code, please run these first:

```bash
cargo fmt
cargo clippy --all-targets
cargo test
```

The two loopback latency tests need `cap_net_raw` on the test binary. Everything else runs as a normal user.

If VenSniffer helped you spot something, or you just like it, a star helps other people find it.

## Star history

<a href="https://star-history.com/#M4xSec/VenSniffer&Date">
  <img src="https://api.star-history.com/svg?repos=M4xSec/VenSniffer&type=Date&theme=dark" alt="Star history chart" width="100%">
</a>

## License

VenSniffer is dual licensed under [MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), at your option. See [NOTICE](NOTICE) for attribution.

<p align="center">
  <sub>Made by Venexy · #rust #linux #cybersecurity #infosec #networkmonitoring #packetsniffer #intrusiondetection #threathunting #blueteam #dfir #opensource</sub>
</p>
