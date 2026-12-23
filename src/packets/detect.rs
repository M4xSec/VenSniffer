//! Attack and trouble patterns recognised in the traffic while it is captured

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use crate::packets::dissect::{ACK, Ev, SYN, tls};
use crate::packets::proto::Proto;
use crate::packets::record::Packet;
use crate::packets::stream::Stream;
use crate::packets::tree::hex;
use crate::security::findings::Severity;
use crate::security::sockets::AddrScope;

/// A pattern found in the traffic
#[derive(Debug, Clone, PartialEq)]
pub struct WireFinding {
    /// Same pattern, same parties: one finding with a counter
    pub key: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    /// What to do about it
    pub advice: &'static str,
    /// MITRE ATT&CK technique, empty for plain network trouble
    pub mitre: &'static str,
    /// Filter that shows the packets behind it
    pub filter: String,
    pub count: u32,
    pub first_no: u64,
    pub last_no: u64,
    pub last_us: i64,
    pub owner: Option<String>,
}

#[derive(Debug, Default)]
struct Scan {
    ports: HashSet<(IpAddr, u16)>,
    hosts: HashSet<IpAddr>,
    since: i64,
}

#[derive(Debug, Default)]
struct Domain {
    names: HashSet<String>,
    len: usize,
    entropy: f64,
}

/// Connection starts towards one service, for the beacon score
#[derive(Debug, Default)]
struct Calls {
    times: VecDeque<i64>,
    streams: VecDeque<u32>,
    owner: Option<String>,
    first_no: u64,
}

#[derive(Debug, Default)]
pub struct Detector {
    pub found: Vec<WireFinding>,
    index: HashMap<String, usize>,
    macs: HashMap<IpAddr, [u8; 6]>,
    scans: HashMap<(IpAddr, bool), Scan>,
    domains: HashMap<String, Domain>,
    missing: VecDeque<(i64, String)>,
    dhcp: BTreeMap<IpAddr, u64>,
    calls: HashMap<(IpAddr, u16), Calls>,
    answered: HashMap<IpAddr, HashSet<String>>,
    pings: HashMap<IpAddr, (u32, usize)>,
}

const WINDOW_US: i64 = 60_000_000;
/// Domains whose machine-made names are normal
const NOISY: &[&str] = &[
    "arpa",
    "local",
    "akamai.net",
    "akamaiedge.net",
    "akadns.net",
    "cloudfront.net",
    "amazonaws.com",
    "azure.com",
    "windows.net",
    "googleusercontent.com",
    "gvt1.com",
    "fastly.net",
    "edgekey.net",
    "sophosxl.net",
    "mcafee.com",
    "trendmicro.com",
];

/// Shannon entropy in bits per character
pub fn entropy(s: &str) -> f64 {
    let mut n = [0u32; 256];
    for b in s.bytes() {
        n[usize::from(b)] += 1;
    }
    let len = s.len().max(1) as f64;
    n.iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = f64::from(*c) / len;
            -p * p.log2()
        })
        .sum()
}

/// Registered domain and the part below it
pub fn split_domain(name: &str) -> (String, String) {
    let labels: Vec<&str> = name.trim_end_matches('.').split('.').collect();
    let n = labels.len();
    // co.uk, com.br and the like take three labels
    let second = n >= 3 && labels[n - 1].len() == 2 && labels[n - 2].len() <= 3;
    let keep = if second { 3 } else { 2 }.min(n);
    (
        labels[n - keep..].join(".").to_ascii_lowercase(),
        labels[..n - keep].join("."),
    )
}

fn quantile(sorted: &[f64], q: f64) -> f64 {
    let at = q * (sorted.len() - 1) as f64;
    let (lo, hi) = (at.floor() as usize, at.ceil() as usize);
    sorted[lo] + (sorted[hi] - sorted[lo]) * (at - at.floor())
}

/// How evenly spaced events are, 0 to 1, after RITA: symmetry (Bowley skew) and dispersion
/// (median absolute deviation) of the gaps
pub fn regularity(times: &[i64]) -> Option<(f64, f64)> {
    if times.len() < 8 {
        return None;
    }
    let mut gaps: Vec<f64> = times
        .windows(2)
        .map(|w| (w[1] - w[0]) as f64 / 1e6)
        .collect();
    gaps.sort_by(f64::total_cmp);
    let (q1, mid, q3) = (
        quantile(&gaps, 0.25),
        quantile(&gaps, 0.5),
        quantile(&gaps, 0.75),
    );
    if mid < 1.0 {
        return None;
    }
    let skew = if (q3 - q1).abs() < f64::EPSILON || mid == q1 || mid == q3 {
        0.0
    } else {
        (q1 + q3 - 2.0 * mid) / (q3 - q1)
    };
    let mut dev: Vec<f64> = gaps.iter().map(|g| (g - mid).abs()).collect();
    dev.sort_by(f64::total_cmp);
    let spread = (1.0 - quantile(&dev, 0.5) / mid).max(0.0);
    Some((f64::midpoint(1.0 - skew.abs(), spread), mid))
}

fn public(ip: IpAddr) -> bool {
    AddrScope::of(ip) == AddrScope::Public
}

struct New<'a> {
    key: String,
    severity: Severity,
    title: &'a str,
    detail: String,
    advice: &'static str,
    mitre: &'static str,
    filter: String,
}

impl Detector {
    fn report(&mut self, p: &Packet, s: Option<&Stream>, n: New) {
        if let Some(i) = self.index.get(&n.key) {
            let f = &mut self.found[*i];
            f.count += 1;
            f.last_no = p.no;
            f.last_us = p.us;
            f.detail = n.detail;
            f.severity = f.severity.max(n.severity);
            return;
        }
        if self.found.len() >= 2000 {
            return;
        }
        self.index.insert(n.key.clone(), self.found.len());
        self.found.push(WireFinding {
            key: n.key,
            severity: n.severity,
            title: n.title.to_string(),
            detail: n.detail,
            advice: n.advice,
            mitre: n.mitre,
            filter: n.filter,
            count: 1,
            first_no: p.no,
            last_no: p.no,
            last_us: p.us,
            owner: s
                .and_then(|s| s.owner.as_ref())
                .map(|o| format!("{} ({})", o.name, o.pid)),
        });
    }

    /// Fills in owners that became known after a finding was made
    pub fn attribute(&mut self, streams: &HashMap<u32, Stream>) {
        for f in self.found.iter_mut().filter(|f| f.owner.is_none()) {
            if let Some(id) = f
                .filter
                .strip_prefix("stream == ")
                .and_then(|v| v.parse().ok())
                && let Some(o) = streams.get(&id).and_then(|s: &Stream| s.owner.as_ref())
            {
                f.owner = Some(format!("{} ({})", o.name, o.pid));
            }
        }
    }

    pub fn blacklisted(&mut self, p: &Packet, s: &Stream) {
        let (ip, _) = s.remote();
        self.report(
            p,
            Some(s),
            New {
                key: format!("blacklist {ip}"),
                severity: Severity::High,
                title: "Traffic with a blacklisted address",
                detail: format!("{ip} is on your IP blacklist."),
                advice: "Find the program behind it in the Processes tab, and stop it if you do not know it.",
                mitre: "T1071",
                filter: format!("ip.addr == {ip}"),
            },
        );
    }

    /// A new connection attempt
    #[allow(clippy::too_many_lines)]
    pub fn opened(&mut self, p: &Packet, s: &Stream) {
        if p.tcp.is_none_or(|m| m.flags & (SYN | ACK) != SYN) {
            return;
        }
        let (src, dst) = (s.ends[0].0, s.ends[1]);
        let ours = p.out == Some(true);
        let scan = self.scans.entry((src, ours)).or_default();
        if p.us - scan.since > WINDOW_US {
            *scan = Scan {
                since: p.us,
                ..Scan::default()
            };
        }
        scan.ports.insert(dst);
        scan.hosts.insert(dst.0);
        // a browser opens many connections, but to few ports: count distinct ports per host
        let on_host = scan.ports.iter().filter(|e| e.0 == dst.0).count();
        let same_port = scan.ports.iter().filter(|e| e.1 == dst.1).count();
        let web = matches!(dst.1, 80 | 443);
        if on_host >= 25 {
            self.report(
                p,
                Some(s),
                New {
                    key: format!("scan {src} {}", dst.0),
                    severity: if ours { Severity::High } else { Severity::Medium },
                    title: if ours { "This machine is scanning ports" } else { "Port scan" },
                    detail: format!("{src} tried {on_host} different ports on {} within a minute.", dst.0),
                    advice: if ours {
                        "Unless you started a scanner yourself, look at the program that sends it."
                    } else {
                        "Block the source if you do not know it, and close ports you do not use."
                    },
                    mitre: "T1046",
                    filter: format!("ip.src == {src} && ip.dst == {} && tcp.flags.syn == 1 && tcp.flags.ack == 0", dst.0),
                },
            );
        } else if same_port >= 40 && !web {
            self.report(
                p,
                Some(s),
                New {
                    key: format!("sweep {src} {}", dst.1),
                    severity: if ours { Severity::High } else { Severity::Medium },
                    title: "Network sweep",
                    detail: format!("{src} tried port {} on {same_port} different hosts within a minute.", dst.1),
                    advice: "Worms and attackers look for one open service this way. Check the program that sends it.",
                    mitre: "T1046",
                    filter: format!("ip.src == {src} && tcp.dstport == {} && tcp.flags.syn == 1", dst.1),
                },
            );
        }
        if ours && public(dst.0) {
            let c = self.calls.entry(dst).or_default();
            if c.times.is_empty() {
                c.first_no = p.no;
            }
            c.times.push_back(p.us);
            c.streams.push_back(s.id);
            if c.times.len() > 400 {
                c.times.pop_front();
                c.streams.pop_front();
            }
        }
        if ours && matches!(dst.1, 6660..=6669 | 6697) && public(dst.0) {
            self.report(
                p,
                Some(s),
                New {
                    key: format!("irc {}", dst.0),
                    severity: Severity::Medium,
                    title: "Connection to a chat server (IRC)",
                    detail: format!("Connection to {}:{}. Old botnets take their orders over IRC.", dst.0, dst.1),
                    advice: "Fine if you use an IRC client. Otherwise look at the program behind it.",
                    mitre: "T1071.003",
                    filter: format!("stream == {}", s.id),
                },
            );
        }
    }

    #[allow(clippy::too_many_lines)]
    pub fn event(&mut self, p: &Packet, s: Option<&Stream>, ev: &Ev) {
        let stream_filter = s.map_or_else(
            || format!("frame.number == {}", p.no),
            |s| format!("stream == {}", s.id),
        );
        match ev {
            Ev::Cred {
                proto,
                user,
                secret: true,
            } => {
                let far = p.dst.is_some_and(public) || p.src.is_some_and(public);
                let user = match (user.is_empty(), s.map(|s| s.user.as_str())) {
                    (false, _) => user.as_str(),
                    (true, Some(u)) => u,
                    _ => "",
                };
                let who = if user.is_empty() {
                    String::new()
                } else {
                    format!(" for user \"{user}\"")
                };
                let (a, b) = (p.end(true), p.end(false));
                self.report(
                    p,
                    s,
                    New {
                        key: format!("cred {} {:?}", proto.label(), p.dst),
                        severity: match (far, proto) {
                            (true, _) => Severity::High,
                            (_, Proto::Snmp) => Severity::Low,
                            _ => Severity::Medium,
                        },
                        title: "Password sent in clear text",
                        detail: format!("{} login{who} from {a} to {b}. Anyone on the path can read it.", proto.label()),
                        advice: "Change that password and switch to the encrypted version of the service.",
                        mitre: "T1040",
                        filter: format!("credentials && {}", proto.filter()),
                    },
                );
            }
            Ev::Arp {
                ip,
                mac,
                reply,
                gratuitous,
            } => {
                // virtual router addresses move between machines on purpose
                if mac[..3] == [0, 0, 0x5e] || mac[0] & 1 == 1 {
                    return;
                }
                let old = self.macs.insert(*ip, *mac);
                if let Some(old) = old.filter(|o| o != mac)
                    && (*reply || *gratuitous)
                {
                    self.report(
                        p,
                        s,
                        New {
                            key: format!("arp {ip}"),
                            severity: Severity::High,
                            title: "Two devices claim one address (ARP spoofing?)",
                            detail: format!("{ip} is claimed by two devices: {} and {}.", hex((&old).min(mac)), hex((&old).max(mac))),
                            advice: "Someone on your network may be routing your traffic through their machine. Compare the new address with the label on your router. A replaced router or a phone that changes its address looks the same.",
                            mitre: "T1557.002",
                            filter: format!("arp.src.proto_ipv4 == {ip} || icmpv6.nd.na.target_address == {ip}"),
                        },
                    );
                }
            }
            Ev::DnsQuery { name, qtype, .. } => {
                if p.protos.has(Proto::Mdns)
                    || p.protos.has(Proto::Nbns)
                    || p.protos.has(Proto::Llmnr)
                {
                    return;
                }
                let (domain, sub) = split_domain(name);
                if sub.is_empty() || NOISY.iter().any(|n| domain.ends_with(n)) {
                    return;
                }
                if self.domains.len() > 20_000 {
                    self.domains.clear();
                }
                let d = self.domains.entry(domain.clone()).or_default();
                if d.names.len() < 5000 && d.names.insert(sub.clone()) {
                    d.len += sub.len();
                    d.entropy += entropy(&sub);
                }
                let n = d.names.len();
                let (len, ent) = (d.len as f64 / n as f64, d.entropy / n as f64);
                let odd = matches!(qtype.as_str(), "TXT" | "NULL" | "CNAME" | "MX");
                if (n >= 25 && len >= 30.0 && ent >= 3.3) || (n >= 100 && (len >= 15.0 || odd)) {
                    self.report(
                        p,
                        s,
                        New {
                            key: format!("tunnel {domain}"),
                            severity: Severity::High,
                            title: "Data hidden in DNS lookups",
                            detail: format!("{n} different names under {domain}, {len:.0} characters long on average and random looking ({ent:.1} bits per character)."),
                            advice: "Malware moves data past firewalls this way. Block the domain and find the program that asks. Some security products and trackers do it too.",
                            mitre: "T1071.004",
                            filter: format!("dns.qry.name contains \"{domain}\""),
                        },
                    );
                }
            }
            Ev::DnsReply { name, rcode, .. } => {
                if p.protos.has(Proto::Llmnr) || p.protos.has(Proto::Nbns) {
                    if let Some(src) = p.src.filter(|_| p.out != Some(true) && *rcode == 0) {
                        let set = self.answered.entry(src).or_default();
                        set.insert(name.clone());
                        let n = set.len();
                        if n >= 3 {
                            self.report(
                                p,
                                s,
                                New {
                                    key: format!("poison {src}"),
                                    severity: Severity::High,
                                    title: "One machine answers for many local names",
                                    detail: format!("{src} claimed to be {n} different computers. The tool Responder steals Windows logins this way."),
                                    advice: "Find that machine, and turn off LLMNR and NetBIOS names on your computers.",
                                    mitre: "T1557.001",
                                    filter: format!("(llmnr || nbns) && ip.src == {src}"),
                                },
                            );
                        }
                    }
                } else if *rcode == 3 && !p.protos.has(Proto::Mdns) {
                    let (domain, _) = split_domain(name);
                    if NOISY.iter().any(|n| domain.ends_with(n)) {
                        return;
                    }
                    self.missing.push_back((p.us, domain));
                    while self
                        .missing
                        .front()
                        .is_some_and(|m| p.us - m.0 > 5 * WINDOW_US)
                    {
                        self.missing.pop_front();
                    }
                    let names: HashSet<&str> = self
                        .missing
                        .iter()
                        .map(|m| m.1.as_str())
                        .filter(|d| {
                            d.split('.')
                                .next()
                                .is_some_and(|l| l.len() >= 8 && entropy(l) >= 2.8)
                        })
                        .collect();
                    if names.len() >= 20 {
                        let sample: Vec<&str> = names.iter().copied().take(3).collect();
                        let detail = format!(
                            "{} random looking domains that do not exist within five minutes, such as {}.",
                            names.len(),
                            sample.join(", ")
                        );
                        self.report(
                            p,
                            s,
                            New {
                                key: "dga".to_string(),
                                severity: Severity::High,
                                title: "Search for a control server (generated domains)",
                                detail,
                                advice: "Malware tries many generated names until one answers. Find the program that asks for them.",
                                mitre: "T1568.002",
                                filter: "dns.flags.rcode == 3".to_string(),
                            },
                        );
                    }
                }
            }
            Ev::DhcpServer { ip } => {
                self.dhcp.entry(*ip).or_insert(p.no);
                if self.dhcp.len() > 1 {
                    let list: Vec<String> = self.dhcp.keys().map(ToString::to_string).collect();
                    self.report(
                        p,
                        s,
                        New {
                            key: "dhcp".to_string(),
                            severity: Severity::Medium,
                            title: "Several DHCP servers on one network",
                            detail: format!("Addresses are handed out by {}.", list.join(" and ")),
                            advice: "Usually a second router plugged in by mistake. An attacker does the same to become your gateway.",
                            mitre: "T1557.003",
                            filter: "dhcp".to_string(),
                        },
                    );
                }
            }
            Ev::HttpResp {
                magic: Some(kind), ..
            } if kind.contains("program") || *kind == "shell script" => {
                self.report(
                    p,
                    s,
                    New {
                        key: format!("program {stream_filter}"),
                        severity: Severity::High,
                        title: "Program downloaded without encryption",
                        detail: format!("A {kind} came from {} over plain HTTP.", s.and_then(|s| s.host.as_deref()).map_or_else(|| p.end(true), ToString::to_string)),
                        advice: "Open the Files view to get its SHA-256 and look it up. Package managers do this safely because they check signatures.",
                        mitre: "T1105",
                        filter: stream_filter,
                    },
                );
            }
            Ev::TlsServer {
                version,
                suite,
                cipher,
                ..
            } => {
                let far = p.src.is_some_and(public);
                if matches!(version.as_str(), "SSL 3.0" | "TLS 1.0" | "TLS 1.1") {
                    self.report(
                        p,
                        s,
                        New {
                            key: format!("oldtls {:?}", p.src),
                            severity: Severity::Low,
                            title: "Outdated encryption",
                            detail: format!(
                                "{} still uses {version}, which has known weaknesses.",
                                p.end(true)
                            ),
                            advice: "Update the server or the program that connects to it.",
                            mitre: "",
                            filter: stream_filter,
                        },
                    );
                } else if tls::weak_suite(*suite) {
                    self.report(
                        p,
                        s,
                        New {
                            key: format!("weak {:?}", p.src),
                            severity: if far { Severity::Medium } else { Severity::Low },
                            title: "Weak encryption",
                            detail: format!(
                                "{} picked {cipher}, which can be broken.",
                                p.end(true)
                            ),
                            advice: "Update the server or the program that connects to it.",
                            mitre: "",
                            filter: stream_filter,
                        },
                    );
                }
            }
            Ev::TlsCert(c) => {
                let far = p.src.is_some_and(public);
                let now = p.us / 1_000_000;
                let sni = s
                    .and_then(|s| s.tls.as_ref())
                    .map(|t| t.sni.clone())
                    .unwrap_or_default();
                let (what, sev) = if c.self_signed() {
                    (
                        "signed by itself, so nobody vouches for it",
                        if far {
                            Severity::Medium
                        } else {
                            Severity::Info
                        },
                    )
                } else if now > c.to {
                    ("expired", Severity::Medium)
                } else if now < c.from {
                    ("not valid yet", Severity::Medium)
                } else if !sni.is_empty()
                    && !c.names.is_empty()
                    && !c.names.iter().any(|n| covers(n, &sni))
                {
                    ("made for other names", Severity::Medium)
                } else {
                    return;
                };
                self.report(
                    p,
                    s,
                    New {
                        key: format!("cert {:?}", p.src),
                        severity: sev,
                        title: "Certificate problem",
                        detail: format!("The certificate of {} ({}) is {what}. Valid until {}.", if sni.is_empty() { p.end(true) } else { sni }, c.subject, tls::date(c.to)),
                        advice: "Common for devices at home. On the internet it can mean malware or someone in the middle.",
                        mitre: "T1573.002",
                        filter: stream_filter,
                    },
                );
            }
            Ev::IcmpEcho { len, .. } if *len >= 256 => {
                let Some(peer) = (if p.out == Some(true) { p.dst } else { p.src }) else {
                    return;
                };
                let e = self.pings.entry(peer).or_default();
                e.0 += 1;
                e.1 += len;
                let (n, total) = *e;
                if n >= 20 && public(peer) {
                    self.report(
                        p,
                        s,
                        New {
                            key: format!("icmp {peer}"),
                            severity: Severity::Medium,
                            title: "Large pings, possibly a hidden channel",
                            detail: format!("{n} pings with {total} bytes of content exchanged with {peer}. A normal ping carries 56."),
                            advice: "Fine if you are testing the line with large pings. Tunnels hide data in them too.",
                            mitre: "T1095",
                            filter: format!("icmp && ip.addr == {peer}"),
                        },
                    );
                }
            }
            _ => {}
        }
    }

    /// Slower checks over all conversations, run every few seconds
    pub fn sweep(&mut self, last: &Packet, streams: &HashMap<u32, Stream>) {
        let mut hits = Vec::new();
        for ((ip, port), c) in &mut self.calls {
            let times: Vec<i64> = c.times.iter().copied().collect();
            let span = times.last().unwrap_or(&0) - times.first().unwrap_or(&0);
            let Some((score, gap)) = regularity(&times).filter(|_| span >= 2 * WINDOW_US) else {
                continue;
            };
            // the same amount of data each time makes it more likely to be automatic
            let sizes: Vec<f64> = c
                .streams
                .iter()
                .filter_map(|id| streams.get(id))
                .map(|s| (s.bytes[0]) as f64)
                .collect();
            let even = if sizes.len() >= 4 {
                let mut v = sizes.clone();
                v.sort_by(f64::total_cmp);
                let mid = quantile(&v, 0.5).max(1.0);
                let mut dev: Vec<f64> = v.iter().map(|x| (x - mid).abs()).collect();
                dev.sort_by(f64::total_cmp);
                (1.0 - quantile(&dev, 0.5) / mid).max(0.0)
            } else {
                0.5
            };
            let total = (score * 2.0 + even) / 3.0;
            if total < 0.85 {
                continue;
            }
            let s = c.streams.iter().rev().find_map(|id| streams.get(id));
            c.owner = s
                .and_then(|s| s.owner.as_ref())
                .map(|o| format!("{} ({})", o.name, o.pid));
            hits.push((
                *ip,
                *port,
                total,
                gap,
                times.len(),
                c.owner.clone(),
                s.and_then(|s| s.host.clone()),
            ));
        }
        for (ip, port, score, gap, n, owner, host) in hits {
            let name = host.map_or_else(|| ip.to_string(), |h| format!("{h} ({ip})"));
            self.report(
                last,
                None,
                New {
                    key: format!("beacon {ip} {port}"),
                    severity: if score >= 0.95 { Severity::Medium } else { Severity::Low },
                    title: "Regular check-ins (beacon)",
                    detail: format!("{n} connections to {name} port {port}, one every {gap:.0} seconds. Regularity {:.0}%.", score * 100.0),
                    advice: "Remote control malware calls home like clockwork, but so do update checkers and chat apps. Decide by the program and the destination.",
                    mitre: "T1071.001",
                    filter: format!("ip.addr == {ip} && tcp.port == {port}"),
                },
            );
            if let Some(f) = self
                .index
                .get(&format!("beacon {ip} {port}"))
                .map(|i| &mut self.found[*i])
            {
                f.count = u32::try_from(n).unwrap_or(u32::MAX);
                if owner.is_some() {
                    f.owner = owner;
                }
            }
        }
        for s in streams.values() {
            let total = s.packets[0] + s.packets[1];
            if s.retrans >= 10
                && u64::from(s.retrans) * 100 >= total * 5
                && s.last_us >= last.us - WINDOW_US
            {
                let name = s
                    .host
                    .as_deref()
                    .map_or_else(|| s.ends[1].0.to_string(), ToString::to_string);
                self.report(
                    last,
                    Some(s),
                    New {
                        key: format!("loss {}", s.id),
                        severity: Severity::Info,
                        title: "Lossy connection",
                        detail: format!("{} of {total} packets with {name} had to be sent again.", s.retrans),
                        advice: "Check Wi-Fi signal and cables first. If every connection suffers, the problem is close to you.",
                        mitre: "",
                        filter: format!("stream == {}", s.id),
                    },
                );
            }
        }
        self.attribute(streams);
    }

    pub fn telnet(&mut self, p: &Packet, s: &Stream) {
        self.report(
            p,
            Some(s),
            New {
                key: format!("telnet {}", s.ends[1].0),
                severity: if public(s.ends[1].0) || public(s.ends[0].0) {
                    Severity::High
                } else {
                    Severity::Medium
                },
                title: "Remote shell in clear text (Telnet)",
                detail: format!(
                    "{} controls {} without encryption.",
                    s.ends[0].0, s.ends[1].0
                ),
                advice: "Use SSH instead. Infected routers and cameras also spread over Telnet.",
                mitre: "T1021",
                filter: format!("stream == {}", s.id),
            },
        );
    }
}

/// Whether a certificate name covers a host (`*.example.com` covers one level)
pub fn covers(pattern: &str, host: &str) -> bool {
    let (p, h) = (pattern.to_ascii_lowercase(), host.to_ascii_lowercase());
    match p.strip_prefix("*.") {
        Some(base) => h.split_once('.').is_some_and(|(_, rest)| rest == base),
        None => p == h,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_regularity_tells_a_clock_from_a_person() {
        let clock: Vec<i64> = (0..20)
            .map(|i| i * 60_000_000 + (i % 3) * 500_000)
            .collect();
        let (score, gap) = regularity(&clock).unwrap();
        assert!(score > 0.9, "{score}");
        assert!((gap - 60.0).abs() < 1.5);
        let mut t = 0;
        let person: Vec<i64> = [3, 40, 2, 300, 7, 90, 1, 700, 15, 4, 220, 33]
            .iter()
            .map(|g| {
                t += g * 1_000_000;
                t
            })
            .collect();
        assert!(regularity(&person).unwrap().0 < 0.6);
        assert!(regularity(&clock[..5]).is_none());
    }

    #[test]
    fn test_split_domain() {
        assert_eq!(
            split_domain("a.b.example.com"),
            ("example.com".into(), "a.b".into())
        );
        assert_eq!(
            split_domain("www.shop.co.uk"),
            ("shop.co.uk".into(), "www".into())
        );
        assert_eq!(
            split_domain("localhost"),
            ("localhost".into(), String::new())
        );
    }

    #[test]
    fn test_entropy() {
        assert!(entropy("aaaaaaaa") < 0.01);
        assert!(entropy("q7x2k9vb3mzp8w4t") > 3.9);
    }

    #[test]
    fn test_certificate_names() {
        assert!(covers("*.example.com", "www.example.com"));
        assert!(!covers("*.example.com", "a.b.example.com"));
        assert!(!covers("*.example.com", "example.com"));
        assert!(covers("Example.com", "example.COM"));
    }
}
