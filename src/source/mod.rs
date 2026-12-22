//! Where flow counters come from: the kernel, or a simulator for demos.

pub mod demo;
pub mod ebpf;

use std::net::IpAddr;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    pub fn name(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
        }
    }
}

/// Identifies one connection. `start_ns` separates two connections that reused
/// the same kernel socket address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowId {
    pub socket: u64,
    pub start_ns: u64,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub proto: Proto,
}

/// One reading of a flow. `tx` and `rx` are totals since the flow was first seen.
#[derive(Clone, Debug)]
pub struct Sample {
    pub id: FlowId,
    pub pid: u32,
    pub comm: String,
    pub local_port: u16,
    pub tx: u64,
    pub rx: u64,
    pub closed: bool,
    /// Known up front only for simulated flows; otherwise looked up later.
    pub exe: Option<String>,
    pub host: Option<String>,
    pub country: Option<String>,
}

pub trait Source {
    fn label(&self) -> &'static str;
    fn poll(&mut self) -> anyhow::Result<Vec<Sample>>;
}
