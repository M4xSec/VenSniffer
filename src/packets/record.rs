//! Packets and activity rows kept by the engine

use std::net::IpAddr;
use std::sync::Arc;

use crate::packets::dissect::{Ctx, TcpMeta};
use crate::packets::proto::{Proto, ProtoSet};
use crate::packets::stream::Flags;

/// A captured packet with its summary
#[derive(Debug, Clone)]
pub struct Packet {
    /// 1-based, never reused
    pub no: u64,
    /// Capture time, microseconds since the Unix epoch
    pub us: i64,
    /// Length on the wire (the capture can hold less)
    pub olen: u32,
    pub data: Box<[u8]>,
    pub proto: Proto,
    pub protos: ProtoSet,
    pub info: Box<str>,
    pub smac: Option<[u8; 6]>,
    pub dmac: Option<[u8; 6]>,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub sport: u16,
    pub dport: u16,
    pub l4: Option<Proto>,
    pub tcp: Option<TcpMeta>,
    /// Transport payload: offset and length in `data`
    pub payload: (u32, u32),
    pub ttl: u8,
    pub stream: Option<u32>,
    /// Side of the stream that sent it
    pub side: u8,
    /// Sent by this machine (`None` when neither end is local)
    pub out: Option<bool>,
    pub flags: Flags,
    /// Stream context it was dissected with, to rebuild the same details later
    pub ctx: Ctx,
}

impl Packet {
    pub fn payload(&self) -> &[u8] {
        let (o, n) = (self.payload.0 as usize, self.payload.1 as usize);
        self.data.get(o..o + n).unwrap_or_default()
    }

    /// Memory the packet takes
    pub fn cost(&self) -> usize {
        std::mem::size_of::<Self>()
            + self.data.len()
            + self.info.len()
            + self.ctx.reasm.as_ref().map_or(0, |r| r.len())
    }

    pub fn end(&self, src: bool) -> String {
        let (ip, port, mac) = if src {
            (self.src, self.sport, self.smac)
        } else {
            (self.dst, self.dport, self.dmac)
        };
        match (ip, self.l4) {
            (Some(IpAddr::V6(ip)), Some(_)) => format!("[{ip}]:{port}"),
            (Some(ip), Some(_)) => format!("{ip}:{port}"),
            (Some(ip), None) => ip.to_string(),
            (None, _) => mac.map_or_else(|| "-".to_string(), |m| crate::packets::tree::hex(&m)),
        }
    }
}

/// Kind of an activity row
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Act {
    Dns,
    Tls,
    Http,
    Ssh,
}

impl Act {
    pub const ALL: [Act; 4] = [Act::Dns, Act::Tls, Act::Http, Act::Ssh];

    pub fn label(self) -> &'static str {
        match self {
            Act::Dns => "DNS",
            Act::Tls => "TLS",
            Act::Http => "HTTP",
            Act::Ssh => "SSH",
        }
    }
}

/// One thing a program did on the network, built from a request and its answer
#[derive(Debug, Clone)]
pub struct Activity {
    pub no: u64,
    pub us: i64,
    pub kind: Act,
    pub stream: Option<u32>,
    pub name: String,
    pub detail: String,
    /// Milliseconds until the answer
    pub ms: Option<f64>,
    pub bad: bool,
}

/// Traffic of one time slice
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Slice {
    pub packets: u32,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub bad: u32,
}

/// Traffic over time in at most `MAX` slices: the slices get wider as the capture gets longer
#[derive(Debug, Clone)]
pub struct Timeline {
    pub start_us: i64,
    pub width_us: i64,
    pub slices: Vec<Slice>,
}

impl Default for Timeline {
    fn default() -> Self {
        Self {
            start_us: 0,
            width_us: 250_000,
            slices: Vec::new(),
        }
    }
}

impl Timeline {
    const MAX: usize = 1200;

    pub fn add(&mut self, p: &Packet) {
        if self.slices.is_empty() {
            self.start_us = p.us;
        }
        let mut at = usize::try_from((p.us - self.start_us).max(0) / self.width_us).unwrap_or(0);
        while at >= Self::MAX {
            self.slices = self
                .slices
                .chunks(2)
                .map(|c| {
                    c.iter().fold(Slice::default(), |a, b| Slice {
                        packets: a.packets + b.packets,
                        bytes_in: a.bytes_in + b.bytes_in,
                        bytes_out: a.bytes_out + b.bytes_out,
                        bad: a.bad + b.bad,
                    })
                })
                .collect();
            self.width_us *= 2;
            at /= 2;
        }
        if at >= self.slices.len() {
            self.slices.resize(at + 1, Slice::default());
        }
        let s = &mut self.slices[at];
        s.packets += 1;
        s.bad += u32::from(p.flags.bad());
        if p.out == Some(true) {
            s.bytes_out += u64::from(p.olen);
        } else {
            s.bytes_in += u64::from(p.olen);
        }
    }

    pub fn end_us(&self) -> i64 {
        self.start_us + self.width_us * i64::try_from(self.slices.len()).unwrap_or(0)
    }
}

/// Process owning a socket, as read from the system
#[derive(Debug, Clone)]
pub struct SocketOwner {
    pub l4: Proto,
    pub local: (Option<IpAddr>, u16),
    pub remote: Option<(IpAddr, u16)>,
    pub pid: u32,
    pub name: Arc<str>,
}
