# VenSniffer

**Author:** Venexy

VenSniffer is a real-time network traffic monitor and host compromise detector with a futuristic interface: translucent black glass, electric purple and magenta neon, a live telemetry strip and charts that update up to 20 times per second. Besides the captured traffic it watches every process, socket and autostart location on the machine and tells you whether anything looks like an intrusion.

## Features

- **Live capture** on any network adapter, PCAP file import, or IPFIX collection.
- **Two independent refresh sliders**, each from 50 ms (20 updates per second) to 1 s, in the live strip under the header and in Settings → General. **GRAPH** drives the traffic chart, the left overview box and the telemetry strip (default 200 ms). **TABLES** drives the network host, service and program columns (default 500 ms). Every "per second" figure is measured over its own area's interval, so values read the same at any speed.
- **Start screen (launch console)**: every capture source as a card with its kind (Ethernet, Wi-Fi, loopback, VPN/tunnel, virtual, Bluetooth, USB, system), link state and speed, addresses, a 30-second packet sparkline with the current packets per second, and a MOST ACTIVE badge on the busiest adapter; sources that are not IP traffic are grouped separately. The right side shows the selected source in detail, quick capture filters (Web, DNS, Remote access, ICMP, Internet only, each a checked BPF expression you can still edit), capture file export, a pre-flight check (capture permission, host and OS, kernel and uptime, default route, DNS servers, the host security verdict) and a start button that names what it will capture.
- **Overview dashboard**: a link card (adapter kind, state, speed, MAC, MTU, addresses, active filter), the traffic chart with live, average and peak rates for both directions and a 30 s / 1 min / 5 min window (five minutes of history are kept, and the scale follows the visible window), and four tiles: protocol mix (TCP, UDP, ICMP, IGMP, ARP), where traffic goes (internet, local network, multicast/broadcast, loopback), top countries with flags and in/out bars, and host security (verdict, indicator counts, reachable ports, internet connections, shortcuts to Threats, Connections and Processes). The tiles follow the data representation buttons: totals since the start, or per-second rates.
- **Smooth traffic chart** with one point per graph update.
- **Live telemetry strip** while capturing: source, state (LIVE / PAUSED / PCAP / IPFIX), elapsed time, both refresh sliders, incoming and outgoing rate, total packets, total data, connections, hosts, services and dropped packets. Readouts have fixed widths and large counts are shortened (`16.1k`), so the strip never jumps onto a second line as numbers grow.
- **Text size**: the whole interface (text, buttons, tables) scales from 50% to 300%, default 125%. Use the **A− / A+** buttons in the header, `Ctrl +` / `Ctrl −` (`Ctrl 0` resets), or the slider in Settings → General. Configurations from older versions move to 125% once; a size you choose afterwards is kept.
- **Inspect** lists every connection with its network host (reverse DNS, else the owner's ASN) and the program that owns it. The table has its own refresh slider (0.5–10 s, default 2 s) so rows stay readable, a **Freeze table** button that holds the rows still while the capture keeps running, and a stable sort order (rows with equal values no longer swap places between refreshes).

### Host security monitoring

Three extra tabs, refreshed every 2 seconds from `/proc` with no extra dependencies:

- **Connections**: every inbound, outbound and listening TCP/UDP socket on the machine, with its owning process, pid, user, state, the remote host (reverse DNS, else the owner's ASN) and its country. Connections to an address on your IP blacklist (Settings → Notifications) are marked ⛔ BLACKLISTED and counted in the summary. Filters: free-text search (process, pid, user, IP, port, domain, ASN), direction, protocol, peer scope (public / private / loopback / any-address), flagged processes only, hide loopback, and sorting by process, remote, port or state. **Packet/raw** switches to the packet-capture and raw IP sockets (who sees traffic below TCP/UDP, on which interface, and whether that is expected for the program) and shows interfaces in promiscuous mode. Clicking a row opens the owning process.
- **Processes**: the full process tree (or a sortable list) with CPU, memory, socket count and executable; the summary gives total CPU against the number of cores. Filters: search over pid, name, user, path and command line; show all, with network, flagged or root processes; hide kernel threads. Selecting a process shows its parent chain, children, sockets, full command line (copyable), executable, working directory, uid/euid, age, the process tracing it with ptrace (if any) and every indicator raised for it. **SHA-256** hashes the file the process is really running (`/proc/<pid>/exe`, even if the file on disk was replaced) with **Look up on VirusTotal** (only the hash leaves the machine, opened in your browser). **Suspend / Resume / Terminate / Kill** ask for confirmation first and re-check that the pid still belongs to the same process before sending the signal; pid 1, kernel threads and VenSniffer itself are refused.
- **Threats**: an overall verdict (no indicators / minor anomalies / suspicious / likely compromised), every indicator with severity, MITRE ATT&CK technique, explanation and Open process / Copy / Dismiss actions (dismissals persist; per-process ones last for the session), a security timeline (new and cleared indicators, new and closed listening ports, process starts, actions taken), logged-in users and recent SSH logins, package integrity and SSH attempt counts, and an inventory of every autostart location. Filters: minimum severity, area (process, network, persistence, integrity) and search. **Alerts** plays a sound and shows a desktop notification when a new HIGH or CRITICAL indicator appears. **Export report** saves a Markdown report (verdict, indicators, package integrity, SSH activity, sessions, ports reachable from the network, public connections, packet/raw sockets, autostart inventory, timeline). The tab shows a badge with the number of high and critical indicators.

Live indicators (every scan):

| Indicator | Severity | ATT&CK |
|---|---|---|
| Process running from an anonymous in-memory file (`memfd`, fileless malware) | Critical | T1620 |
| Shell or netcat whose stdin/stdout/stderr is a TCP/UDP socket (reverse or bind shell) | Critical | T1059.004 |
| Reverse-shell or download-and-execute command line (`/dev/tcp`, `nc -e`, `socat exec:`, scripted socket + `dup2`/`pty`, `curl … \| sh`, `base64 -d \| bash`, mining pool URLs) | Critical / High | T1059, T1496 |
| User-space process disguised as a kernel thread (`[kworker/…]`) | Critical | T1036.004 |
| Known cryptominer or Linux malware binary name | Critical | T1496 |
| Executable running from `/tmp`, `/var/tmp` or `/dev/shm` | High | T1036.005 |
| Executable deleted after launch (Medium when a new file now sits at the same path, as after a rebuild or self-update; Low when it is a system binary replaced by an upgrade) | High | T1070.004 |
| Process named like a system daemon but running from elsewhere | High | T1036.005 |
| Web or database server spawning a shell, interpreter, netcat or recon tool (web shell / RCE) | High | T1505.003 |
| Shell or netcat holding a TCP connection | High | T1059.004 |
| Library injected with the dynamic linker preload variable (one indicator per library; Low for package-managed libraries) | High | T1574.006 |
| Root process running from a user-writable location | High | T1548 |
| Listening on a default backdoor port (1337, 31337, 4444, 12345, …) | High | T1571 |
| Packet-capture socket held by a program that is not a known network or capture tool (sniffer, BPFDoor-style "magic packet" backdoor); High when it captures all traffic | High / Medium | T1040 |
| Raw IP socket held by a program that is not a known network tool | High / Medium | T1205.002 |
| Process traced with ptrace by something that is not a debugger (code injection, credential theft); High when the tracer runs as another user | High / Medium | T1055.008 |
| Network interface in promiscuous mode | Medium | T1040 |
| Connection to a port favoured by backdoors, IRC botnets, mining pools or Tor relays (9001, 9030, 9050, 9051, 9150) | Medium | T1571 |
| Sustained CPU above 90% of a core for 10+ seconds (VenSniffer's own load excluded) | Low | T1496 |
| Login session opened from another machine | Info | T1021.004 |

Deep scan (at start-up and on demand, in the background):

| Check | Severity | ATT&CK |
|---|---|---|
| `/etc/ld.so.preload` forcing a library into every program | Critical | T1574.006 |
| Second uid-0 account in `/etc/passwd` | Critical | T1136.001 |
| Process hidden from the `/proc` listing (userland rootkit), probed across the whole pid range | Critical | T1014 |
| Running system program whose content differs from the checksum dpkg recorded at install (trojaned `sshd`, `ps`, `ls`…), the check `debsums` performs | Critical | T1554 |
| Malicious or `/tmp`-launched cron entry, `at` job, systemd unit, XDG autostart entry, `rc.local` command, udev `RUN` rule, login banner (`update-motd.d`) script, APT `Pre/Post-Invoke` hook or NetworkManager dispatcher script | High | T1053.003, T1053.002, T1543.002, T1547.013, T1037.004, T1546, T1037 |
| SSH login from an address that had failed 5+ times first | High | T1110.001 |
| Compiled (ELF) program stored in a temporary directory; High in `/dev/shm` | High / Medium | T1105 |
| An address failed 10+ SSH logins (password guessing), from `/var/log/auth.log` or `/var/log/secure` | Medium | T1110.001 |
| Root logged in over SSH with a password | Medium | T1078.003 |
| Malicious line in a shell rc file (`.bashrc`, `.profile`, `.zshrc`, `/etc/profile.d`, …) | High | T1546.004 |
| SUID/SGID binary in a temporary directory | High | T1548.001 |
| `authorized_keys` changed in the last 7 days | Medium | T1098.004 |
| Password-less sudo for every command | Medium | T1548.003 |
| Commands run at boot from `/etc/rc.local` | Medium | T1037.004 |
| Cron, systemd, autostart, sudoers, udev, motd, APT hook, NetworkManager or init.d entry changed in the last 7 days | Low | as above |
| Out-of-tree or unsigned kernel modules loaded (the module names are part of the indicator, so a newly loaded module raises it again after a dismissal) | Low | T1547.006 |
| Running program in a system directory that no installed package owns | Low | T1036.005 |

Package integrity only counts programs that run from the host's filesystem: processes in containers, snaps and flatpaks see their own `/usr` and are skipped, while sandboxed systemd services (private mount namespace, same files) are verified.

The `setcap` line in Run grants `cap_sys_ptrace` and `cap_dac_read_search` alongside the capture capabilities, so VenSniffer inspects every user's processes (executable, sockets, open files, preloaded libraries) and reads root-only autostart locations without running as root. Without them it sees only your own processes, and the Threats tab states how many processes were fully inspected. `cargo build` replaces the binary and drops its capabilities, so run `setcap` again after every build. Scans are read-only; the only thing that changes the system is a process action you confirm. Those signals follow the normal permission rules: your own processes always, other users' processes only when VenSniffer runs as root.

The detections follow published research: [BPFDoor](https://www.elastic.co/security-labs/a-peek-behind-the-bpfdoor) and [MITRE T1205.002](https://attack.mitre.org/techniques/T1205/002) for packet-socket backdoors, [MITRE T1055.008](https://attack.mitre.org/techniques/T1055/008/) and [Akamai's Linux process injection guide](https://akamai.com/blog/security-research/the-definitive-guide-to-linux-process-injection) for ptrace, [debsums](https://manpages.debian.org/testing/debsums/debsums.1.en.html) for package integrity, [Elastic's SSH brute-force rule](https://www.elastic.co/guide/en/security/master/potential-linux-ssh-brute-force-detected.html) for authentication logs, [Elastic's persistence primer](https://www.elastic.co/security-labs/primer-on-persistence-mechanisms) and [its continuation](https://www.elastic.co/security-labs/continuation-on-persistence-mechanisms) for udev, motd, APT and NetworkManager hooks, and [Sandfly Security](https://sandflysecurity.com/blog/detecting-linux-memfd-create-fileless-malware-with-command-line-forensics) for fileless `memfd` execution.

To print what the rules report on the current machine from the command line:

```bash
cargo test print_live_report -- --ignored --nocapture
```
- **VenSniffer Glass** (default theme): translucent black window with neon purple panels, glow on hover and sharp corners. Needs a compositing window manager (KDE/KWin, GNOME/Mutter, picom); without one the background renders opaque black.
- **VenSniffer Void**: the same look on an opaque black background. Twelve more themes are available in Settings → Appearance.
- Notifications on data thresholds, favorites and blacklisted IPs. Threshold checks run on one-second batches, whatever the refresh rate.

Binary name: `vensniffer`. Configuration: `~/.config/vensniffer/`.

## Build

Requires a stable Rust toolchain ([rustup](https://rustup.rs)).

```bash
cargo build --release
```

Linux build dependencies: `libpcap-dev libasound2-dev libfontconfig1-dev pkg-config`.

### Debian package

```bash
sudo apt install debhelper dpkg-dev
python3 resources/packaging/linux/deb-source/prepare.py --worktree --build-binary
sudo apt install ./target/debian-source/vensniffer_1.6.0-1_amd64.deb
```

`prepare.py` vendors every Cargo dependency, writes their license notices into the package, and builds with debhelper using your Rust toolchain. Build paths are remapped, so the binary does not carry the builder's home directory. The package's post-install step grants the capture capabilities listed under Run. Without `--worktree` it packages the `v<version>` git tag instead of the working tree, and `--build-source` also produces an unsigned Debian source upload.

## Run

Packet capture needs raw-socket capabilities:

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_sys_ptrace,cap_dac_read_search=eip target/release/vensniffer
./target/release/vensniffer            # pick an adapter in the UI
./target/release/vensniffer -a eth0    # start capturing on eth0 immediately
```

## License

MIT OR Apache-2.0. See `LICENSE-MIT`, `LICENSE-APACHE` and `NOTICE`.
