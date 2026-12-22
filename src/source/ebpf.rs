use std::{
    collections::HashMap as StdHashMap,
    net::{IpAddr, Ipv6Addr},
};

use anyhow::{Context, Result};
use aya::{
    Btf, Ebpf, Pod, include_bytes_aligned,
    maps::{HashMap, MapData},
    programs::{BtfTracePoint, FExit, ProgramError},
};

use super::{FlowId, Proto, Sample, Source};

const MAX_FLOWS: usize = 16384;
/// UDP has no close event, so a quiet flow is dropped after this long.
const UDP_IDLE_NS: u64 = 30_000_000_000;

// Keep both structs in sync with bpf/sockscope.bpf.c.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct RawKey {
    socket: u64,
    raddr: [u8; 16],
    rport: u16,
    proto: u16,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RawFlow {
    tx: u64,
    rx: u64,
    start_ns: u64,
    last_ns: u64,
    pid: u32,
    lport: u16,
    closed: u16,
    comm: [u8; 16],
}

// SAFETY: both are repr(C), have no implicit padding, and accept any bit pattern.
unsafe impl Pod for RawKey {}
unsafe impl Pod for RawFlow {}

pub struct EbpfSource {
    flows: HashMap<MapData, RawKey, RawFlow>,
    /// Dropping this detaches the programs.
    _ebpf: Ebpf,
}

impl EbpfSource {
    pub fn load() -> Result<Self> {
        let btf = Btf::from_sys_fs().context("this kernel has no BTF type information")?;
        let mut ebpf =
            Ebpf::load(include_bytes_aligned!(concat!(env!("OUT_DIR"), "/sockscope.bpf.o")))
                .context("could not load the eBPF object")?;

        for (program, function, required) in [
            ("on_tcp_send", "tcp_sendmsg", true),
            ("on_tcp_recv", "tcp_recvmsg", true),
            ("on_udp_send", "udp_sendmsg", true),
            ("on_udp_recv", "udp_recvmsg", true),
            // Missing when IPv6 is disabled or built as a module.
            ("on_udp6_send", "udpv6_sendmsg", false),
            ("on_udp6_recv", "udpv6_recvmsg", false),
        ] {
            let prog: &mut FExit = ebpf
                .program_mut(program)
                .with_context(|| format!("{program} missing from object"))?
                .try_into()?;
            match prog.load(function, &btf) {
                Err(ProgramError::Btf(_)) if !required => continue,
                other => other.with_context(|| format!("kernel rejected {program}"))?,
            }
            prog.attach().with_context(|| format!("could not attach to {function}"))?;
        }

        let state: &mut BtfTracePoint =
            ebpf.program_mut("on_state").context("on_state missing from object")?.try_into()?;
        state.load("inet_sock_set_state", &btf).context("kernel rejected on_state")?;
        state.attach()?;

        let flows = HashMap::try_from(ebpf.take_map("flows").context("flows map missing")?)?;
        Ok(Self { flows, _ebpf: ebpf })
    }
}

impl Source for EbpfSource {
    fn label(&self) -> &'static str {
        "eBPF"
    }

    fn poll(&mut self) -> Result<Vec<Sample>> {
        // Eviction during iteration can restart it, so bound the walk and
        // collapse duplicates.
        let raw: StdHashMap<RawKey, RawFlow> =
            self.flows.iter().take(MAX_FLOWS * 2).filter_map(|entry| entry.ok()).collect();

        let now = monotonic_ns();
        let mut out = Vec::with_capacity(raw.len());
        for (key, flow) in raw {
            let proto = if key.proto == 6 { Proto::Tcp } else { Proto::Udp };
            let idle = proto == Proto::Udp && now.saturating_sub(flow.last_ns) > UDP_IDLE_NS;
            let closed = flow.closed != 0 || idle;
            if closed {
                // Already gone if the kernel evicted it, which is fine.
                let _ = self.flows.remove(&key);
            }
            out.push(Sample {
                id: FlowId {
                    socket: key.socket,
                    start_ns: flow.start_ns,
                    remote: unmap(key.raddr),
                    remote_port: key.rport,
                    proto,
                },
                pid: flow.pid,
                comm: comm_to_string(&flow.comm),
                local_port: flow.lport,
                tx: flow.tx,
                rx: flow.rx,
                closed,
                exe: None,
                host: None,
                country: None,
            });
        }
        Ok(out)
    }
}

fn unmap(raw: [u8; 16]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(raw)).to_canonical()
}

fn comm_to_string(raw: &[u8; 16]) -> String {
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    crate::enrich::printable(&String::from_utf8_lossy(&raw[..end]))
}

/// Same clock as `bpf_ktime_get_ns`.
fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: `ts` is a valid, writable timespec.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn struct_sizes_match_c() {
        assert_eq!(size_of::<RawKey>(), 32);
        assert_eq!(size_of::<RawFlow>(), 56);
    }

    #[test]
    fn mapped_ipv4_is_shown_as_ipv4() {
        let mut raw = [0u8; 16];
        raw[10] = 0xff;
        raw[11] = 0xff;
        raw[12..].copy_from_slice(&[1, 2, 3, 4]);
        assert_eq!(unmap(raw).to_string(), "1.2.3.4");
    }

    #[test]
    fn comm_drops_escape_sequences() {
        let mut raw = [0u8; 16];
        raw[..5].copy_from_slice(b"a\x1b[2J");
        assert!(!comm_to_string(&raw).contains('\x1b'));
    }
}
