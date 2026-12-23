//! Two independent live views of the captured traffic, each with its own refresh clock:
//! - the *overview* view drives the traffic chart, the left overview box and the telemetry strip;
//! - the *tables* view drives the network host, service and program columns.
//!
//! The backend emits traffic updates every `gcd(overview, tables)` milliseconds; each view
//! accumulates updates until its own interval has elapsed and then takes a snapshot whose
//! per-second figures cover exactly that interval.

use std::collections::HashMap;

use crate::countries::types::country::Country;
use crate::networking::types::address_port_pair::AddressPortPair;
use crate::networking::types::data_info::DataInfo;
use crate::networking::types::data_info_host::DataInfoHost;
use crate::networking::types::dropped_packets::DroppedPackets;
use crate::networking::types::host::Host;
use crate::networking::types::info_address_port_pair::InfoAddressPortPair;
use crate::networking::types::info_traffic::InfoTraffic;
use crate::networking::types::program::Program;
use crate::networking::types::traffic_type::TrafficType;
use crate::{Protocol, Service};

/// Accumulates backend intervals until a view is due for a refresh
#[derive(Debug, Default, Clone, Copy)]
pub struct ViewClock {
    pending_ms: u32,
}

impl ViewClock {
    /// Adds an interval of `interval_ms`; returns the accumulated duration when the view
    /// should refresh (its `target_ms` has elapsed, give or take half a backend tick).
    pub fn advance(
        &mut self,
        interval_ms: u32,
        target_ms: u32,
        tick_ms: u32,
        force: bool,
    ) -> Option<u32> {
        self.pending_ms = self.pending_ms.saturating_add(interval_ms);
        if force || self.pending_ms.saturating_add(tick_ms / 2) >= target_ms {
            Some(std::mem::take(&mut self.pending_ms))
        } else {
            None
        }
    }
}

/// Snapshot shown by the chart, the left overview box and the telemetry strip
#[derive(Debug, Clone, Copy)]
pub struct OverviewView {
    /// Totals, with the previous snapshot's totals as baseline for per-second figures
    pub tot_data_info: DataInfo,
    pub dropped_packets: Option<DroppedPackets>,
    pub connections: usize,
    pub hosts: usize,
    pub services: usize,
    /// Duration covered by this snapshot, in milliseconds
    pub window_ms: u32,
}

impl Default for OverviewView {
    fn default() -> Self {
        Self {
            tot_data_info: DataInfo::default(),
            dropped_packets: None,
            connections: 0,
            hosts: 0,
            services: 0,
            window_ms: 1000,
        }
    }
}

impl OverviewView {
    /// Takes a new snapshot of the live traffic covering the last `window_ms` milliseconds
    pub fn snapshot(&mut self, live: &InfoTraffic, window_ms: u32) {
        *self = Self {
            tot_data_info: live.tot_data_info.rebased(Some(&self.tot_data_info)),
            dropped_packets: live
                .dropped_packets
                .map(|d| d.rebased(self.dropped_packets)),
            connections: live.map.len(),
            hosts: live.hosts.len(),
            services: live.services.len(),
            window_ms: window_ms.max(1),
        };
    }
}

/// Protocols of the protocol mix, in display order
pub const PROTOCOL_LABELS: [&str; 5] = ["TCP", "UDP", "ICMP", "IGMP", "ARP"];
/// Where traffic goes, in display order. Broadcast counts as multicast to everybody
pub const SCOPE_LABELS: [&str; 4] = ["Internet", "Local network", "Multicast", "Loopback"];

fn protocol_index(protocol: Protocol) -> usize {
    match protocol {
        Protocol::Tcp => 0,
        Protocol::Udp => 1,
        Protocol::Icmpv4 | Protocol::Icmpv6 => 2,
        Protocol::Igmp => 3,
        Protocol::Arp => 4,
    }
}

fn scope_index(info: &DataInfoHost) -> usize {
    match (info.is_loopback, info.traffic_type, info.is_local) {
        (true, _, _) => 3,
        (false, TrafficType::Multicast | TrafficType::Broadcast, _) => 2,
        (false, TrafficType::Unicast, true) => 1,
        (false, TrafficType::Unicast, false) => 0,
    }
}

/// Totals shown by the overview tiles, with the same per-second baselines as the columns
#[derive(Debug, Clone, Default)]
pub struct TrafficInsights {
    /// Indexed like `PROTOCOL_LABELS`
    pub protocols: [DataInfo; 5],
    /// Indexed like `SCOPE_LABELS`
    pub scopes: [DataInfo; 4],
    /// Internet hosts grouped by country (unknown locations excluded)
    pub countries: HashMap<Country, DataInfo>,
}

impl TrafficInsights {
    fn compute(
        live: &InfoTraffic,
        hosts: &HashMap<Host, DataInfoHost>,
        previous: &TrafficInsights,
    ) -> Self {
        let mut protocols = [DataInfo::default(); 5];
        for (key, info) in &live.map {
            protocols[protocol_index(key.protocol)].add_packets(
                info.packets,
                info.bytes,
                info.traffic_direction,
                info.final_instant,
            );
        }
        for (now, before) in protocols.iter_mut().zip(&previous.protocols) {
            *now = now.rebased(Some(before));
        }
        // host figures are already rebased: summing keeps both totals and baselines
        let mut scopes = [DataInfo::default(); 4];
        let mut countries: HashMap<Country, DataInfo> = HashMap::new();
        for (host, info) in hosts {
            let scope = scope_index(info);
            scopes[scope].refresh(info.data_info);
            if scope == 0 && host.country != Country::ZZ {
                countries
                    .entry(host.country)
                    .or_default()
                    .refresh(info.data_info);
            }
        }
        Self {
            protocols,
            scopes,
            countries,
        }
    }
}

/// Snapshot shown by the network host, service and program columns
#[derive(Debug, Clone)]
pub struct TablesView {
    pub hosts: HashMap<Host, DataInfoHost>,
    pub services: HashMap<Service, DataInfo>,
    pub programs: HashMap<Program, DataInfo>,
    /// Protocol, scope and country totals for the overview tiles
    pub insights: TrafficInsights,
    /// Duration covered by this snapshot, in milliseconds
    pub window_ms: u32,
}

impl Default for TablesView {
    fn default() -> Self {
        Self {
            hosts: HashMap::new(),
            services: HashMap::new(),
            programs: HashMap::new(),
            insights: TrafficInsights::default(),
            window_ms: 1000,
        }
    }
}

impl TablesView {
    /// Takes a new snapshot of the live traffic covering the last `window_ms` milliseconds
    pub fn snapshot(
        &mut self,
        live: &InfoTraffic,
        programs: Option<&HashMap<Program, DataInfo>>,
        window_ms: u32,
    ) {
        let hosts = live
            .hosts
            .iter()
            .map(|(host, info)| {
                let mut info = *info;
                info.data_info = info
                    .data_info
                    .rebased(self.hosts.get(host).map(|old| &old.data_info));
                (host.clone(), info)
            })
            .collect();
        let services = rebase_map(&live.services, &self.services);
        let programs = programs.map_or_else(HashMap::new, |p| rebase_map(p, &self.programs));
        let insights = TrafficInsights::compute(live, &hosts, &self.insights);
        *self = Self {
            hosts,
            services,
            programs,
            insights,
            window_ms: window_ms.max(1),
        };
    }
}

/// Snapshot of the connections listed by the Inspect page.
///
/// The table is read row by row, so it refreshes on its own (slower) clock and can be frozen
/// while the capture keeps running.
#[derive(Debug, Clone)]
pub struct InspectView {
    pub map: HashMap<AddressPortPair, InfoAddressPortPair>,
    /// Duration covered by this snapshot, in milliseconds
    pub window_ms: u32,
}

impl Default for InspectView {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
            window_ms: 1000,
        }
    }
}

impl InspectView {
    /// Takes a new snapshot of the live connections covering the last `window_ms` milliseconds
    pub fn snapshot(&mut self, live: &InfoTraffic, window_ms: u32) {
        let map = live
            .map
            .iter()
            .map(|(key, info)| {
                let mut info = info.clone();
                let (packets, bytes) = self
                    .map
                    .get(key)
                    .map_or((0, 0), |old| (old.packets, old.bytes));
                info.previous_packets = packets.min(info.packets);
                info.previous_bytes = bytes.min(info.bytes);
                (*key, info)
            })
            .collect();
        *self = Self {
            map,
            window_ms: window_ms.max(1),
        };
    }
}

fn rebase_map<K: Clone + Eq + std::hash::Hash>(
    live: &HashMap<K, DataInfo>,
    previous: &HashMap<K, DataInfo>,
) -> HashMap<K, DataInfo> {
    live.iter()
        .map(|(k, v)| (k.clone(), v.rebased(previous.get(k))))
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::networking::types::data_representation::DataRepr;
    use crate::utils::refresh_rate::with_rate_window;

    #[test]
    fn test_frozen_clock_saturates_without_overflow() {
        let mut clock = ViewClock::default();
        assert_eq!(
            clock.advance(u32::MAX - 10, u32::MAX, 1000, false),
            Some(u32::MAX - 10)
        );
        assert_eq!(
            clock.advance(u32::MAX, u32::MAX, 1000, false),
            Some(u32::MAX)
        );
        assert_eq!(clock.advance(5, u32::MAX, 0, false), None);
    }

    #[test]
    fn test_clock_fires_at_its_own_interval() {
        let mut clock = ViewClock::default();
        // backend tick 50 ms (gcd of 200 and 50), measured ticks run a little long
        let fired: Vec<Option<u32>> = (0..8).map(|_| clock.advance(52, 200, 50, false)).collect();
        assert_eq!(
            fired,
            vec![None, None, None, Some(208), None, None, None, Some(208)]
        );
        // a forced refresh (end of a capture) always fires
        assert_eq!(clock.advance(52, 1000, 50, true), Some(52));
        // a view as fast as the backend fires every tick
        assert_eq!(clock.advance(51, 50, 50, false), Some(51));
    }

    #[test]
    fn test_insights_group_protocols_scopes_and_countries() {
        use crate::networking::types::traffic_direction::TrafficDirection;
        use std::net::{IpAddr, Ipv4Addr};

        let mut live = InfoTraffic::default();
        let pair = |port: u16, protocol: Protocol| {
            AddressPortPair::new(
                IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
                Some(port),
                IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
                Some(443),
                protocol,
            )
        };
        let flow = |packets: u128, bytes: u128, dir: TrafficDirection| InfoAddressPortPair {
            packets,
            bytes,
            traffic_direction: dir,
            ..InfoAddressPortPair::default()
        };
        live.map.insert(
            pair(1, Protocol::Tcp),
            flow(10, 1000, TrafficDirection::Incoming),
        );
        live.map.insert(
            pair(2, Protocol::Tcp),
            flow(2, 100, TrafficDirection::Outgoing),
        );
        live.map.insert(
            pair(3, Protocol::Icmpv6),
            flow(1, 50, TrafficDirection::Incoming),
        );
        let host = |domain: &str, country: Country| Host {
            domain: domain.to_string(),
            country,
            ..Host::default()
        };
        let info =
            |bytes: u128, local: bool, loopback: bool, traffic_type: TrafficType| DataInfoHost {
                data_info: DataInfo::new_for_tests(1, 0, bytes, 0),
                is_local: local,
                is_loopback: loopback,
                traffic_type,
                ..DataInfoHost::default()
            };
        let mut hosts = HashMap::new();
        hosts.insert(
            host("a", Country::US),
            info(700, false, false, TrafficType::Unicast),
        );
        hosts.insert(
            host("b", Country::US),
            info(300, false, false, TrafficType::Unicast),
        );
        hosts.insert(
            host("c", Country::ZZ),
            info(5, false, false, TrafficType::Unicast),
        );
        hosts.insert(
            host("lan", Country::ZZ),
            info(40, true, false, TrafficType::Unicast),
        );
        hosts.insert(
            host("mdns", Country::ZZ),
            info(9, true, false, TrafficType::Multicast),
        );
        hosts.insert(
            host("lo", Country::ZZ),
            info(3, true, true, TrafficType::Unicast),
        );

        let first = TrafficInsights::compute(&live, &hosts, &TrafficInsights::default());
        let bytes = DataRepr::bytes(false);
        let totals = |d: &[DataInfo]| d.iter().map(|i| i.tot_data(bytes)).collect::<Vec<_>>();
        assert_eq!(totals(&first.protocols), vec![1100, 0, 50, 0, 0]);
        assert_eq!(first.protocols[0].outgoing_data(bytes), 100);
        assert_eq!(totals(&first.scopes), vec![1005, 40, 9, 3]);
        assert_eq!(first.countries.len(), 1);
        assert_eq!(first.countries[&Country::US].tot_data(bytes), 1000);

        // the next snapshot measures protocol rates since this one
        live.map.get_mut(&pair(1, Protocol::Tcp)).unwrap().bytes += 500;
        let second = TrafficInsights::compute(&live, &hosts, &first);
        assert_eq!(second.protocols[0].tot_data(bytes), 1600);
        assert_eq!(
            with_rate_window(1000, || second.protocols[0].tot_data(DataRepr::bytes(true))),
            500
        );
    }

    #[test]
    fn test_snapshots_measure_rates_over_their_own_window() {
        let mut live = InfoTraffic::default();
        let mut overview = OverviewView::default();
        let mut tables = TablesView::default();
        let service = Service::Name("https");
        let tick = |live: &mut InfoTraffic, bytes: u128| {
            let mut msg = InfoTraffic::default();
            msg.tot_data_info = DataInfo::new_for_tests(1, 0, bytes, 0);
            msg.services
                .insert(service, DataInfo::new_for_tests(1, 0, bytes, 0));
            msg.tick_ms = 100;
            live.refresh(&mut msg, &mut None);
        };
        // 10 ticks of 100 ms; overview every 200 ms, tables every 1000 ms
        for i in 1..=10_u128 {
            tick(&mut live, 100 * i);
            if i % 2 == 0 {
                overview.snapshot(&live, 200);
            }
        }
        tables.snapshot(&live, None, 1000);

        let bytes_s = DataRepr::bytes(true);
        let bytes = DataRepr::bytes(false);
        // overview: last 200 ms carried 900 + 1000 bytes = 9500 B/s
        assert_eq!(
            with_rate_window(overview.window_ms, || overview
                .tot_data_info
                .tot_data(bytes_s)),
            9500
        );
        // tables: the whole second carried 5500 bytes = 5500 B/s, totals unchanged
        let https = tables.services[&service];
        assert_eq!(
            with_rate_window(tables.window_ms, || https.tot_data(bytes_s)),
            5500
        );
        assert_eq!(https.tot_data(bytes), 5500);
        assert_eq!(overview.tot_data_info.tot_data(bytes), 5500);
        assert_eq!(overview.services, 1);

        // next tables snapshot only counts what arrived since the previous one
        tick(&mut live, 300);
        tables.snapshot(&live, None, 1000);
        let https = tables.services[&service];
        assert_eq!(
            with_rate_window(tables.window_ms, || https.tot_data(bytes_s)),
            300
        );
    }
}
