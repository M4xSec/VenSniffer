use crate::networking::types::data_info::DataInfo;
use crate::networking::types::data_representation::{DataRepr, DataUnit};

/// Represents the number of dropped packets
#[derive(Debug, Default, Clone, Copy)]
pub struct DroppedPackets {
    /// Number of packets dropped by the network interface or its driver
    by_adapter: u32,
    /// Packets dropped because they weren't being read fast enough (PCAP buffer was full)
    by_vensniffer: u32,
    /// Previous interval's `by_adapter` value
    previous_by_adapter: u32,
    /// Previous interval's `by_vensniffer` value
    previous_by_vensniffer: u32,
}

impl DroppedPackets {
    /// Creates a `DroppedPackets` instance from a `pcap::Stat` struct
    pub fn from_pcap_stats(stats: &pcap::Stat) -> Self {
        Self {
            by_adapter: stats.if_dropped,
            by_vensniffer: stats.dropped,
            ..Self::default()
        }
    }

    /// Update the cumulative counters without changing the current interval's baseline.
    pub fn refresh(&mut self, rhs: Self) {
        let Self {
            by_adapter,
            by_vensniffer,
            previous_by_adapter: _,
            previous_by_vensniffer: _,
        } = rhs;

        self.by_adapter = by_adapter;
        self.by_vensniffer = by_vensniffer;
    }

    /// Same counters, with `baseline`'s counters as the previous interval's values
    pub fn rebased(self, baseline: Option<Self>) -> Self {
        let b = baseline.unwrap_or_default();
        Self {
            previous_by_adapter: b.by_adapter,
            previous_by_vensniffer: b.by_vensniffer,
            ..self
        }
    }

    /// Assign current totals to previous values, to be used as baselines for the next interval
    pub fn start_interval(&mut self) {
        self.previous_by_adapter = self.by_adapter;
        self.previous_by_vensniffer = self.by_vensniffer;
    }

    /// Returns the total number of dropped data,
    /// assuming that dropped packets have the same size as the average packet
    pub fn total(self, data_repr: DataRepr, tot_data_info: DataInfo) -> u128 {
        let (by_adapter, by_vensniffer) = self.counters(data_repr);
        averaged_data(
            u128::from(by_adapter) + u128::from(by_vensniffer),
            data_repr.data_unit,
            tot_data_info,
        )
    }

    /// Returns the number of data dropped by the network adapter,
    /// assuming that dropped packets have the same size as the average packet
    pub fn by_adapter(self, data_repr: DataRepr, tot_data_info: DataInfo) -> u128 {
        let (by_adapter, _) = self.counters(data_repr);
        averaged_data(u128::from(by_adapter), data_repr.data_unit, tot_data_info)
    }

    /// Returns the number of data dropped by the `VenSniffer`,
    /// assuming that dropped packets have the same size as the average packet
    pub fn by_vensniffer(self, data_repr: DataRepr, tot_data_info: DataInfo) -> u128 {
        let (_, by_vensniffer) = self.counters(data_repr);
        averaged_data(
            u128::from(by_vensniffer),
            data_repr.data_unit,
            tot_data_info,
        )
    }

    fn counters(self, data_repr: DataRepr) -> (u32, u32) {
        if data_repr.per_second {
            let scale = |delta: u32| {
                u32::try_from(crate::utils::refresh_rate::per_second(u128::from(delta)))
                    .unwrap_or(u32::MAX)
            };
            (
                scale(self.by_adapter.saturating_sub(self.previous_by_adapter)),
                scale(
                    self.by_vensniffer
                        .saturating_sub(self.previous_by_vensniffer),
                ),
            )
        } else {
            (self.by_adapter, self.by_vensniffer)
        }
    }
}

fn averaged_data(dropped_packets: u128, data_unit: DataUnit, tot_data_info: DataInfo) -> u128 {
    if data_unit == DataUnit::Packets {
        return dropped_packets;
    }

    let all = tot_data_info.tot_data(DataRepr {
        data_unit,
        per_second: false,
    });
    let all_packets = tot_data_info.tot_data(DataRepr::packets(false));
    dropped_packets
        .saturating_mul(all)
        .checked_div(all_packets)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_averaged_data() {
        // 6 packets carrying 100 bytes in total
        let data_info = DataInfo::new_for_tests(2, 4, 30, 70);

        assert_eq!(averaged_data(3, DataUnit::Packets, data_info), 3);
        // multiply before dividing to avoid truncating the average packet size.
        assert_eq!(averaged_data(3, DataUnit::Bytes, data_info), 50);
        assert_eq!(averaged_data(3, DataUnit::Bits, data_info), 400);

        // fractional results are truncated only after scaling by dropped packets.
        assert_eq!(averaged_data(1, DataUnit::Bytes, data_info), 16);
        assert_eq!(averaged_data(1, DataUnit::Bits, data_info), 133);
        assert_eq!(averaged_data(9, DataUnit::Bytes, data_info), 150);

        assert_eq!(averaged_data(0, DataUnit::Packets, data_info), 0);
        assert_eq!(averaged_data(0, DataUnit::Bytes, data_info), 0);
        assert_eq!(averaged_data(0, DataUnit::Bits, data_info), 0);
    }

    #[test]
    fn test_averaged_data_no_observed_packets() {
        let data_info = DataInfo::default();

        assert_eq!(averaged_data(3, DataUnit::Packets, data_info), 3);
        assert_eq!(averaged_data(3, DataUnit::Bytes, data_info), 0);
        assert_eq!(averaged_data(3, DataUnit::Bits, data_info), 0);
    }

    #[test]
    fn test_dropped_packets_total_overflow() {
        let dropped = DroppedPackets {
            by_adapter: u32::MAX,
            by_vensniffer: u32::MAX,
            ..Default::default()
        };
        let data_info = DataInfo::new_for_tests(1, 1, 100, 100);

        assert_eq!(
            dropped.total(DataRepr::packets(false), data_info),
            8_589_934_590
        );
        assert_eq!(
            dropped.total(DataRepr::bytes(false), data_info),
            858_993_459_000
        );
        assert_eq!(
            dropped.total(DataRepr::bits(false), data_info),
            6_871_947_672_000
        );
    }

    #[test]
    fn interval_values_use_previous_counters() {
        let data_info = DataInfo::new_for_tests(1, 1, 100, 100);
        let mut dropped = DroppedPackets {
            by_adapter: 2,
            by_vensniffer: 3,
            ..Default::default()
        };

        dropped.start_interval();
        dropped.refresh(DroppedPackets {
            by_adapter: 5,
            by_vensniffer: 4,
            ..Default::default()
        });

        assert_eq!(dropped.total(DataRepr::packets(true), data_info), 4);
        assert_eq!(dropped.total(DataRepr::packets(false), data_info), 9);

        dropped.start_interval();
        assert_eq!(dropped.total(DataRepr::packets(true), data_info), 0);
        assert_eq!(dropped.total(DataRepr::packets(false), data_info), 9);
    }
}
