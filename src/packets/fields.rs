//! Every field a filter can use

/// Type of a field: decides how the other side of a comparison is read
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ty {
    Num,
    Ip,
    Mac,
    Str,
    Bool,
    Bytes,
}

macro_rules! fields {
    ($($name:literal $ty:ident $desc:literal;)*) => {
        pub const FIELDS: &[(&str, Ty, &str)] = &[$(($name, Ty::$ty, $desc),)*];
    };
}

fields! {
    // answered from the packet list, without dissecting again
    "ip.addr" Ip "Source or destination address, or a range like 10.0.0.0/8";
    "port" Num "Source or destination port, TCP or UDP";
    "process" Str "Program that owns the connection";
    "pid" Num "Process id that owns the connection";
    "host" Str "Name of the server (TLS, HTTP or DNS)";
    "country" Str "Country of the remote address, as two letters";
    "asn" Str "Company that runs the remote network";
    "dir" Str "in, out or other";
    "info" Str "Text of the info column";
    "stream" Num "Conversation number";
    "bad" Bool "Anything that points to a problem";
    "marked" Bool "Packets you marked";
    "note" Str "Notes you wrote";
    "local" Bool "Both ends are on private addresses";
    "broadcast" Bool "Sent to everyone (broadcast or multicast)";
    "frame.number" Num "Packet number";
    "frame.len" Num "Length on the wire";
    "frame.cap_len" Num "Bytes captured";
    "frame.time_relative" Num "Seconds since the first packet";
    "eth.addr" Mac "Source or destination MAC";
    "eth.src" Mac "Source MAC";
    "eth.dst" Mac "Destination MAC";
    "ip.src" Ip "Source address";
    "ip.dst" Ip "Destination address";
    "ip.ttl" Num "Time to live";
    "ipv6.addr" Ip "Source or destination IPv6 address";
    "ipv6.src" Ip "Source IPv6 address";
    "ipv6.dst" Ip "Destination IPv6 address";
    "tcp.port" Num "Source or destination TCP port";
    "tcp.srcport" Num "Source TCP port";
    "tcp.dstport" Num "Destination TCP port";
    "tcp.stream" Num "TCP conversation number";
    "tcp.len" Num "TCP payload length";
    "tcp.seq" Num "TCP sequence number";
    "tcp.ack" Num "TCP acknowledgment number";
    "tcp.flags" Num "TCP flags as a number";
    "tcp.flags.syn" Bool "Opens a connection";
    "tcp.flags.ack" Bool "Acknowledges data";
    "tcp.flags.fin" Bool "Closes a connection";
    "tcp.flags.reset" Bool "Cuts a connection";
    "tcp.flags.push" Bool "Deliver at once";
    "tcp.analysis.flags" Bool "Any TCP problem";
    "tcp.analysis.initial_rtt" Num "Handshake round trip in seconds";
    "udp.port" Num "Source or destination UDP port";
    "udp.srcport" Num "Source UDP port";
    "udp.dstport" Num "Destination UDP port";
    "udp.stream" Num "UDP conversation number";
    // read from the packet itself
    "tcp.analysis.retransmission" Bool "Sent again";
    "tcp.analysis.fast_retransmission" Bool "Sent again after duplicate acknowledgments";
    "tcp.analysis.spurious_retransmission" Bool "Sent again without need";
    "tcp.analysis.out_of_order" Bool "Arrived in the wrong order";
    "tcp.analysis.lost_segment" Bool "Something before it is missing";
    "tcp.analysis.duplicate_ack" Bool "Repeated acknowledgment";
    "tcp.analysis.zero_window" Bool "Receiver is full";
    "tcp.analysis.window_full" Bool "Sender used the whole window";
    "tcp.analysis.window_update" Bool "Receiver has space again";
    "tcp.analysis.keep_alive" Bool "Check that the peer is still there";
    "tcp.analysis.keep_alive_ack" Bool "Answer to a keep-alive";
    "tcp.analysis.zero_window_probe" Bool "Check whether the receiver has space";
    "tcp.analysis.zero_window_probe_ack" Bool "Answer to that check";
    "tcp.analysis.reused_ports" Bool "Same ports as an earlier connection";
    "tcp.analysis.ack_lost_segment" Bool "Acknowledges data not captured";
    "tcp.analysis.reset" Bool "Connection cut";
    "malformed_packet" Bool "Broken packet";
    "ip.checksum_bad" Bool "Wrong header checksum";
    "dns_error" Bool "Failed name lookup";
    "http_error" Bool "HTTP status 400 or above";
    "tls_alert" Bool "Failed encrypted connection";
    "credentials" Bool "Password in clear text";
    "sll.pkttype" Num "Direction in a cooked capture";
    "sll.etype" Num "Protocol in a cooked capture";
    "sll.ifindex" Num "Interface number";
    "sll.src.eth" Mac "Source MAC in a cooked capture";
    "eth.type" Num "Protocol inside the frame";
    "eth.len" Num "Length of an 802.3 frame";
    "llc.dsap" Num "LLC destination";
    "llc.ssap" Num "LLC source";
    "stp.type" Num "Spanning tree message type";
    "stp.root.hw" Mac "Spanning tree root bridge";
    "vlan.id" Num "VLAN number";
    "vlan.priority" Num "VLAN priority";
    "vlan.etype" Num "Protocol inside the VLAN tag";
    "mpls.label" Num "MPLS label";
    "mpls.ttl" Num "MPLS time to live";
    "pppoe.code" Num "PPPoE message";
    "pppoe.session_id" Num "PPPoE session";
    "eapol.type" Num "802.1X message type";
    "lldp.port.desc" Str "Switch port";
    "lldp.tlv.system.name" Str "Switch name";
    "lldp.tlv.system.desc" Str "Switch description";
    "arp.opcode" Num "1 request, 2 reply";
    "arp.src.hw_mac" Mac "Sender MAC";
    "arp.src.proto_ipv4" Ip "Sender address";
    "arp.dst.hw_mac" Mac "Target MAC";
    "arp.dst.proto_ipv4" Ip "Target address";
    "arp.isgratuitous" Bool "Announces itself";
    "ip.version" Num "IP version";
    "ip.hdr_len" Num "IPv4 header length";
    "ip.dsfield.dscp" Num "Priority class";
    "ip.dsfield.ecn" Num "Congestion mark";
    "ip.len" Num "IPv4 total length";
    "ip.id" Num "Identification";
    "ip.flags.df" Bool "Don't fragment";
    "ip.flags.mf" Bool "More fragments follow";
    "ip.frag_offset" Num "Fragment offset";
    "ip.proto" Num "Protocol number inside IPv4";
    "ip.checksum" Num "Header checksum";
    "ip.options" Bytes "IPv4 options";
    "ipv6.version" Num "IP version";
    "ipv6.tclass" Num "Traffic class";
    "ipv6.flow" Num "Flow label";
    "ipv6.plen" Num "Payload length";
    "ipv6.nxt" Num "Protocol number inside IPv6";
    "ipv6.hlim" Num "Hop limit";
    "gre.proto" Num "Protocol inside the tunnel";
    "esp.spi" Num "IPsec connection";
    "esp.sequence" Num "IPsec sequence number";
    "ospf.msg" Num "OSPF message type";
    "sctp.srcport" Num "Source SCTP port";
    "sctp.dstport" Num "Destination SCTP port";
    "sctp.verification_tag" Num "SCTP tag";
    "sctp.chunk_type" Num "SCTP chunk type";
    "tcp.hdr_len" Num "TCP header length";
    "tcp.flags.cwr" Bool "Congestion window reduced";
    "tcp.flags.ece" Bool "Congestion echo";
    "tcp.flags.urg" Bool "Urgent data";
    "tcp.window_size_value" Num "Window, before scaling";
    "tcp.checksum" Num "TCP checksum";
    "tcp.urgent_pointer" Num "Urgent pointer";
    "tcp.options.mss_val" Num "Maximum segment size";
    "tcp.options.wscale.shift" Num "Window scale";
    "tcp.options.sack_le" Num "Start of a selective acknowledgment";
    "tcp.options.timestamp.tsval" Num "TCP timestamp";
    "udp.length" Num "UDP length";
    "udp.checksum" Num "UDP checksum";
    "icmp.type" Num "ICMP type (8 ping, 0 answer, 3 unreachable)";
    "icmp.code" Num "ICMP code";
    "icmp.checksum" Num "ICMP checksum";
    "icmp.ident" Num "Ping identifier";
    "icmp.seq" Num "Ping sequence";
    "icmp.redir_gw" Ip "Gateway of a redirect";
    "icmpv6.type" Num "ICMPv6 type";
    "icmpv6.code" Num "ICMPv6 code";
    "icmpv6.nd.ns.target_address" Ip "Address asked for";
    "icmpv6.nd.na.target_address" Ip "Address announced";
    "icmpv6.opt.linkaddr" Mac "Link address";
    "icmpv6.echo.identifier" Num "Ping identifier";
    "icmpv6.echo.sequence_number" Num "Ping sequence";
    "igmp.type" Num "IGMP type";
    "igmp.maddr" Ip "Multicast group";
    "vxlan.vni" Num "Virtual network number";
    "data.data" Bytes "Raw payload";
    "data.len" Num "Raw payload length";
    "dns.id" Num "Transaction number";
    "dns.flags.response" Bool "Answer rather than question";
    "dns.flags.opcode" Num "Operation";
    "dns.flags.authoritative" Bool "From the server in charge";
    "dns.flags.recavail" Bool "Recursion available";
    "dns.flags.recdesired" Bool "Recursion wanted";
    "dns.flags.truncated" Bool "Answer was cut";
    "dns.flags.rcode" Num "Result (3 = no such name)";
    "dns.count.queries" Num "Number of questions";
    "dns.count.answers" Num "Number of answers";
    "dns.count.auth_rr" Num "Number of authority records";
    "dns.count.add_rr" Num "Number of additional records";
    "dns.qry.name" Str "Name asked for";
    "dns.qry.type" Str "Record type asked for (A, AAAA, TXT)";
    "dns.qry.class" Num "Class asked for";
    "dns.resp.name" Str "Name in an answer";
    "dns.resp.type" Str "Record type in an answer";
    "dns.resp.ttl" Num "Seconds the answer may be kept";
    "dns.resp.data" Str "Other record data";
    "dns.rr.udp_payload_size" Num "Largest UDP answer accepted";
    "dns.a" Ip "IPv4 address in an answer";
    "dns.aaaa" Ip "IPv6 address in an answer";
    "dns.cname" Str "Alias";
    "dns.txt" Str "Text record";
    "dns.ptr.domain_name" Str "Name of an address";
    "dns.ns" Str "Name server";
    "dns.mx.mail_exchange" Str "Mail server";
    "dhcp.op" Num "1 request, 2 answer";
    "dhcp.id" Num "Transaction number";
    "dhcp.ip.client" Ip "Client address";
    "dhcp.ip.your" Ip "Address handed out";
    "dhcp.ip.server" Ip "Next server";
    "dhcp.ip.relay" Ip "Relay";
    "dhcp.hw.mac_addr" Mac "Client MAC";
    "dhcp.option.dhcp" Num "Message type (1 discover to 8 inform)";
    "dhcp.option.hostname" Str "Name of the device";
    "dhcp.option.vendor_class_id" Str "Client software";
    "dhcp.option.requested_ip_address" Ip "Address asked for";
    "dhcp.option.subnet_mask" Ip "Subnet mask";
    "dhcp.option.router" Ip "Router";
    "dhcp.option.dhcp_server_id" Ip "DHCP server";
    "dhcp.option.domain_name_server" Ip "DNS server";
    "dhcp.option.ip_address_lease_time" Num "Lease time in seconds";
    "dhcpv6.msgtype" Num "Message type";
    "dhcpv6.xid" Num "Transaction number";
    "tls.record.content_type" Num "22 handshake, 23 data, 21 alert";
    "tls.record.version" Num "Record version";
    "tls.record.length" Num "Record length";
    "tls.app_data" Bytes "Encrypted data";
    "tls.alert_message.desc" Num "Alert code";
    "tls.handshake.type" Num "1 client hello, 2 server hello, 11 certificate";
    "tls.handshake.version" Num "Legacy version";
    "tls.handshake.random" Bytes "Random";
    "tls.handshake.session_id" Bytes "Session id";
    "tls.handshake.ciphersuite" Num "Cipher suite";
    "tls.handshake.extensions_server_name" Str "Server name (SNI)";
    "tls.handshake.extensions_alpn_str" Str "Protocol offered inside (h2, http/1.1)";
    "tls.handshake.extensions.supported_version" Num "Version offered";
    "tls.handshake.extensions_supported_group" Num "Key exchange group offered";
    "tls.handshake.extensions_key_share_group" Num "Key share group";
    "tls.handshake.ja3" Str "JA3 client fingerprint";
    "tls.handshake.ja3s" Str "JA3S server fingerprint";
    "tls.handshake.ja4" Str "JA4 client fingerprint";
    "tls.version" Str "Version agreed (\"TLS 1.3\")";
    "x509.subject" Str "Owner of the certificate";
    "x509.issuer" Str "Who signed the certificate";
    "x509.serial" Str "Certificate serial number";
    "x509.dns_name" Str "Name the certificate is valid for";
    "x509.not_before" Str "Valid from";
    "x509.not_after" Str "Valid until";
    "x509.sha256" Str "Certificate fingerprint";
    "dtls.record.content_type" Num "DTLS content type";
    "dtls.record.version" Num "DTLS version";
    "quic.version" Num "QUIC version";
    "quic.long.packet_type" Num "QUIC packet type";
    "quic.dcid" Bytes "Destination connection id";
    "quic.scid" Bytes "Source connection id";
    "quic.packet_number" Num "QUIC packet number";
    "quic.crypto.offset" Num "Position of handshake data";
    "http.request.method" Str "GET, POST and so on";
    "http.request.uri" Str "Path";
    "http.request.full_uri" Str "Full address";
    "http.response.code" Num "Status code";
    "http.response.phrase" Str "Status text";
    "http.host" Str "Host header";
    "http.user_agent" Str "Client software";
    "http.referer" Str "Page it came from";
    "http.cookie" Str "Cookies sent";
    "http.set_cookie" Str "Cookies set";
    "http.authorization" Str "Login header";
    "http.content_type" Str "Kind of content";
    "http.content_length_header" Str "Announced length";
    "http.content_encoding" Str "Compression";
    "http.server" Str "Server software";
    "http.location" Str "Redirect target";
    "http.x_forwarded_for" Str "Original client";
    "http.header" Str "Any other header";
    "http.file_data" Bytes "Body";
    "http2.type" Num "HTTP/2 frame type";
    "websocket.opcode" Num "WebSocket frame type";
    "websocket.payload_length" Num "WebSocket payload length";
    "websocket.payload.text" Str "WebSocket text";
    "ssh.protocol" Str "SSH software";
    "ssh.message_code" Num "SSH message";
    "ssh.kex_algorithms" Str "Key exchange methods";
    "ssh.server_host_key_algorithms" Str "Host key types";
    "ssh.encryption_algorithms_client_to_server" Str "Ciphers, client to server";
    "ssh.encryption_algorithms_server_to_client" Str "Ciphers, server to client";
    "ssh.mac_algorithms_client_to_server" Str "Integrity, client to server";
    "ssh.mac_algorithms_server_to_client" Str "Integrity, server to client";
    "ssh.compression_algorithms_client_to_server" Str "Compression, client to server";
    "ssh.compression_algorithms_server_to_client" Str "Compression, server to client";
    "ssh.kex.hassh" Str "SSH client fingerprint";
    "ssh.kex.hasshserver" Str "SSH server fingerprint";
    "ftp.line" Str "FTP line";
    "smtp.line" Str "SMTP line";
    "pop.line" Str "POP3 line";
    "imap.line" Str "IMAP line";
    "irc.line" Str "IRC line";
    "redis.line" Str "Redis line";
    "ssdp.line" Str "SSDP line";
    "sip.line" Str "SIP line";
    "rtsp.line" Str "RTSP line";
    "telnet.data" Str "Telnet text";
    "ntp.flags.vn" Num "NTP version";
    "ntp.flags.mode" Num "NTP mode";
    "ntp.stratum" Num "Distance from a reference clock";
    "ntp.xmt" Str "Transmit time";
    "stun.type" Num "STUN message type";
    "stun.att.ipv4" Ip "Public address seen by STUN";
    "stun.att.software" Str "STUN software";
    "snmp.version" Num "SNMP version (0 = 1, 1 = 2c)";
    "snmp.community" Str "SNMP password";
    "wg.type" Num "WireGuard message type";
    "wg.counter" Num "WireGuard counter";
    "smb.cmd" Num "SMB1 command";
    "smb2.cmd" Num "SMB2 command";
    "smb2.nt_status" Num "SMB result";
    "tftp.opcode" Num "TFTP operation";
    "tftp.source_file" Str "TFTP file name";
    "syslog.level" Num "Log level (0 worst, 7 debug)";
    "syslog.msg" Str "Log message";
    "mqtt.msgtype" Num "MQTT message type";
    "mqtt.clientid" Str "MQTT client";
    "mqtt.topic" Str "MQTT topic";
    "mysql.version" Str "MySQL version";
    "mysql.query" Str "MySQL query";
    "pgsql.startup" Str "PostgreSQL login";
    "pgsql.query" Str "PostgreSQL query";
    "ldap.protocolop" Num "LDAP operation";
    "ldap.name" Str "LDAP user";
}

/// Other spellings people type
const ALIASES: &[(&str, &str)] = &[
    ("ip", "ip.addr"),
    ("addr", "ip.addr"),
    ("src", "ip.src"),
    ("dst", "ip.dst"),
    ("mac", "eth.addr"),
    ("program", "process"),
    ("app", "process"),
    ("frame.process.name", "process"),
    ("frame.process.pid", "pid"),
    ("sni", "host"),
    ("server", "host"),
    ("domain", "host"),
    ("direction", "dir"),
    ("len", "frame.len"),
    ("length", "frame.len"),
    ("frame", "frame.number"),
    ("no", "frame.number"),
    ("time", "frame.time_relative"),
    (
        "ssl.handshake.extensions_server_name",
        "tls.handshake.extensions_server_name",
    ),
    ("dns.name", "dns.qry.name"),
    ("dns.type", "dns.qry.type"),
    ("http.status", "http.response.code"),
    ("http.method", "http.request.method"),
    ("http.uri", "http.request.uri"),
    ("tls.sni", "tls.handshake.extensions_server_name"),
    ("ja3", "tls.handshake.ja3"),
    ("ja4", "tls.handshake.ja4"),
    ("ttl", "ip.ttl"),
];

pub fn find(name: &str) -> Option<&'static (&'static str, Ty, &'static str)> {
    let name = ALIASES.iter().find(|a| a.0 == name).map_or(name, |a| a.1);
    FIELDS.iter().find(|f| f.0 == name)
}

/// Edit distance, to suggest the field that was meant
fn distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, x) in a.chars().enumerate() {
        let mut left = i + 1;
        let mut diag = i;
        row[0] = left;
        for (j, y) in b.iter().enumerate() {
            let cur = (diag + usize::from(x != *y))
                .min(left + 1)
                .min(row[j + 1] + 1);
            diag = row[j + 1];
            row[j + 1] = cur;
            left = cur;
        }
    }
    row[b.len()]
}

pub fn closest(name: &str) -> Option<&'static str> {
    FIELDS
        .iter()
        .map(|f| (distance(name, f.0), f.0))
        .min_by_key(|x| x.0)
        .filter(|(d, _)| *d <= 2 + name.len() / 5)
        .map(|x| x.1)
}

/// Fields and protocols that complete what is being typed, best first
pub fn complete(word: &str, max: usize) -> Vec<(&'static str, &'static str)> {
    let w = word.to_ascii_lowercase();
    if w.is_empty() {
        return Vec::new();
    }
    let protos = crate::packets::proto::Proto::ALL
        .iter()
        .map(|p| (p.filter(), p.desc()));
    let fields = FIELDS.iter().map(|f| (f.0, f.2));
    let mut hits: Vec<(u8, usize, (&str, &str))> = protos
        .chain(fields)
        .filter_map(|(n, d)| {
            let rank = if n.starts_with(&w) {
                0
            } else if n.split('.').any(|p| p.starts_with(&w)) {
                1
            } else if w.len() >= 3 && n.contains(&w) {
                2
            } else if w.len() >= 4 && d.to_ascii_lowercase().contains(&w) {
                3
            } else {
                return None;
            };
            (n != w).then_some((rank, n.len(), (n, d)))
        })
        .collect();
    hits.sort_by_key(|h| (h.0, h.1));
    hits.into_iter().take(max).map(|h| h.2).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Every field a dissector writes must be known to the filter, or it could be seen in the
    /// details but not filtered on. And every field listed must exist somewhere
    #[test]
    fn test_registry_matches_the_dissectors() {
        let sources = [
            include_str!("dissect/mod.rs"),
            include_str!("dissect/l4.rs"),
            include_str!("dissect/names.rs"),
            include_str!("dissect/tls.rs"),
            include_str!("dissect/quic.rs"),
            include_str!("dissect/apps.rs"),
        ]
        .map(|s| s.split("#[cfg(test)]").next().unwrap_or(""))
        .join("\n");
        let re = regex::Regex::new(r#""([a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+)""#).unwrap();
        let used: HashSet<&str> = re
            .captures_iter(&sources)
            .map(|c| c.get(1).unwrap().as_str())
            .collect();
        let listed: HashSet<&str> = FIELDS.iter().map(|f| f.0).collect();
        let missing: Vec<_> = used.difference(&listed).collect();
        assert!(missing.is_empty(), "not in the registry: {missing:?}");
        let engine = concat!(include_str!("filter.rs"), include_str!("stream.rs"));
        let dead: Vec<_> = listed
            .iter()
            .filter(|f| !used.contains(*f) && !engine.contains(&format!("\"{f}\"")))
            .collect();
        assert!(dead.is_empty(), "listed but never produced: {dead:?}");
        assert_eq!(listed.len(), FIELDS.len(), "duplicate field");
        for (a, f) in ALIASES {
            assert!(find(a).is_some(), "{a} points to unknown {f}");
        }
    }

    #[test]
    fn test_suggestions() {
        assert_eq!(closest("tcp.prt"), Some("tcp.port"));
        assert_eq!(closest("dns.qry.nam"), Some("dns.qry.name"));
        assert_eq!(closest("completely.different"), None);
        assert_eq!(complete("dn", 1)[0].0, "dns");
        assert!(complete("qry", 5).iter().any(|c| c.0 == "dns.qry.name"));
        assert!(
            complete("fingerprint", 9)
                .iter()
                .any(|c| c.0 == "tls.handshake.ja4")
        );
    }
}
