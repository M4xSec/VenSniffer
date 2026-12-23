//! Protocols the packet engine recognises, with their filter names and colour families

/// Colour family of a protocol (the packet list colours rows by it)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    Link,
    Network,
    Control,
    Transport,
    Names,
    Web,
    Secure,
    Files,
    Infra,
    /// Protocols that send everything, passwords included, in clear text
    Clear,
    Media,
    Data,
}

macro_rules! protos {
    ($($variant:ident $filter:literal $label:literal $family:ident $desc:literal;)*) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[repr(u8)]
        pub enum Proto { $($variant,)* }

        impl Proto {
            pub const ALL: &'static [Proto] = &[$(Proto::$variant,)*];

            /// Name used in filters
            pub fn filter(self) -> &'static str {
                match self { $(Proto::$variant => $filter,)* }
            }
            /// Name shown in the packet list
            pub fn label(self) -> &'static str {
                match self { $(Proto::$variant => $label,)* }
            }
            pub fn family(self) -> Family {
                match self { $(Proto::$variant => Family::$family,)* }
            }
            pub fn desc(self) -> &'static str {
                match self { $(Proto::$variant => $desc,)* }
            }
        }
    };
}

protos! {
    Eth "eth" "Ethernet" Link "Ethernet frame";
    Vlan "vlan" "VLAN" Link "802.1Q virtual LAN tag";
    Sll "sll" "Linux cooked" Link "Linux cooked capture (any interface)";
    Null "null" "Loopback" Link "BSD loopback";
    Llc "llc" "LLC" Link "802.2 logical link control";
    Stp "stp" "STP" Link "Spanning tree between switches";
    Lldp "lldp" "LLDP" Link "Neighbour discovery between switches";
    Eapol "eapol" "EAPOL" Link "Wi-Fi / 802.1X authentication";
    Pppoe "pppoe" "PPPoE" Link "PPP over Ethernet";
    Mpls "mpls" "MPLS" Link "Label switching";
    Arp "arp" "ARP" Control "Finds which MAC address owns an IP address";
    Ipv4 "ip" "IPv4" Network "Internet protocol version 4";
    Ipv6 "ipv6" "IPv6" Network "Internet protocol version 6";
    Icmp "icmp" "ICMP" Control "Ping and network errors";
    Icmpv6 "icmpv6" "ICMPv6" Control "Ping, errors and neighbour discovery for IPv6";
    Igmp "igmp" "IGMP" Control "Multicast group membership";
    Gre "gre" "GRE" Network "Tunnel";
    Esp "esp" "ESP" Secure "IPsec encrypted payload";
    Ah "ah" "AH" Secure "IPsec authentication header";
    Ospf "ospf" "OSPF" Infra "Routing protocol";
    Sctp "sctp" "SCTP" Transport "Stream control transmission protocol";
    Tcp "tcp" "TCP" Transport "Reliable connection";
    Udp "udp" "UDP" Transport "Datagrams without a connection";
    Vxlan "vxlan" "VXLAN" Network "Virtual network tunnel";
    Dns "dns" "DNS" Names "Turns names into addresses";
    Mdns "mdns" "mDNS" Names "Names on the local network";
    Llmnr "llmnr" "LLMNR" Names "Windows local names";
    Nbns "nbns" "NBNS" Names "NetBIOS names";
    Dhcp "dhcp" "DHCP" Infra "Hands out IP addresses";
    Dhcpv6 "dhcpv6" "DHCPv6" Infra "Hands out IPv6 addresses";
    Http "http" "HTTP" Web "Web traffic in clear text";
    Http2 "http2" "HTTP/2" Web "Web traffic, version 2";
    Websocket "websocket" "WebSocket" Web "Two-way channel over HTTP";
    Tls "tls" "TLS" Secure "Encrypted connection (HTTPS and others)";
    Dtls "dtls" "DTLS" Secure "TLS over UDP";
    Quic "quic" "QUIC" Secure "Encrypted transport of HTTP/3";
    Ssh "ssh" "SSH" Secure "Encrypted remote shell";
    Wireguard "wg" "WireGuard" Secure "VPN tunnel";
    Openvpn "openvpn" "OpenVPN" Secure "VPN tunnel";
    Ntp "ntp" "NTP" Infra "Clock synchronisation";
    Ssdp "ssdp" "SSDP" Infra "UPnP device discovery";
    Snmp "snmp" "SNMP" Infra "Network device management";
    Syslog "syslog" "Syslog" Infra "Log forwarding";
    Radius "radius" "RADIUS" Infra "Network login";
    Tftp "tftp" "TFTP" Files "Simple file transfer";
    Ftp "ftp" "FTP" Clear "File transfer in clear text";
    Smtp "smtp" "SMTP" Clear "Sends mail";
    Pop "pop" "POP3" Clear "Reads mail";
    Imap "imap" "IMAP" Clear "Reads mail";
    Telnet "telnet" "Telnet" Clear "Remote shell in clear text";
    Irc "irc" "IRC" Clear "Chat, also used by botnets";
    Smb "smb" "SMB" Files "Windows file sharing, version 1";
    Smb2 "smb2" "SMB2" Files "Windows file sharing";
    Rdp "rdp" "RDP" Files "Windows remote desktop";
    Vnc "vnc" "VNC" Files "Remote desktop";
    Ldap "ldap" "LDAP" Infra "Directory queries";
    Kerberos "kerberos" "Kerberos" Infra "Windows domain login";
    Mysql "mysql" "MySQL" Files "Database";
    Postgres "pgsql" "PostgreSQL" Files "Database";
    Redis "redis" "Redis" Files "Key value store";
    Mqtt "mqtt" "MQTT" Infra "Messages between IoT devices";
    Modbus "modbus" "Modbus" Infra "Industrial control";
    Sip "sip" "SIP" Media "Phone call signalling";
    Rtsp "rtsp" "RTSP" Media "Camera and media control";
    Rtp "rtp" "RTP" Media "Live audio or video";
    Stun "stun" "STUN" Media "NAT traversal for calls";
    Bittorrent "bittorrent" "BitTorrent" Files "Peer to peer file sharing";
    Data "data" "Data" Data "Payload with no known protocol";
    Malformed "malformed" "Malformed" Data "Broken or cut packet";
}

impl Proto {
    pub fn from_filter(name: &str) -> Option<Proto> {
        // names people type that Wireshark spells differently
        let name = match name {
            "ipv4" => "ip",
            "ssl" => "tls",
            "https" => "tls",
            "ethernet" => "eth",
            "bootp" => "dhcp",
            "wireguard" => "wg",
            "http3" | "h3" => "quic",
            "h2" => "http2",
            "postgres" | "postgresql" => "pgsql",
            "pop3" => "pop",
            "torrent" => "bittorrent",
            n => n,
        };
        Self::ALL.iter().copied().find(|p| p.filter() == name)
    }
}

/// Set of protocols found in one packet
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProtoSet(u128);

impl ProtoSet {
    pub fn add(&mut self, p: Proto) {
        self.0 |= 1 << p as u8;
    }
    pub fn has(self, p: Proto) -> bool {
        self.0 & (1 << p as u8) != 0
    }
    pub fn iter(self) -> impl Iterator<Item = Proto> {
        Proto::ALL.iter().copied().filter(move |p| self.has(*p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_every_protocol_fits_the_set_and_has_a_unique_filter_name() {
        assert!(Proto::ALL.len() <= 128);
        let mut names: Vec<_> = Proto::ALL.iter().map(|p| p.filter()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), Proto::ALL.len());
        for p in Proto::ALL {
            assert_eq!(Proto::from_filter(p.filter()), Some(*p));
        }
        assert_eq!(Proto::from_filter("https"), Some(Proto::Tls));
    }

    #[test]
    fn test_proto_set() {
        let mut s = ProtoSet::default();
        s.add(Proto::Tcp);
        s.add(Proto::Malformed);
        assert!(s.has(Proto::Tcp) && s.has(Proto::Malformed) && !s.has(Proto::Udp));
        assert_eq!(s.iter().collect::<Vec<_>>(), [Proto::Tcp, Proto::Malformed]);
    }
}
