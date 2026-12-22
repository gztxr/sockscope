# sockscope

See which process is talking to whom, live. A terminal network monitor for
Linux, built with Rust and eBPF.

![sockscope showing connections, bandwidth and a flagged process](docs/screenshot.svg)

*Screenshot of `sockscope --demo`, which shows simulated traffic.*

- Traffic per connection and per process, for TCP and UDP over IPv4 and IPv6
- Catches connections that open and close between two screen updates
- Flags connections worth a second look, such as a program running from `/tmp`
- Optional hostnames and countries
- JSON output for scripts

## Install

You need clang, the libbpf headers and Rust 1.98 or newer.

```sh
sudo pacman -S --needed clang libbpf rust      # Arch
sudo apt install clang libbpf-dev              # Debian, Ubuntu

git clone https://github.com/gztxr/sockscope
cd sockscope
cargo build --release
sudo ./target/release/sockscope
```

It needs Linux 5.19 or newer with BTF, which mainstream distributions enable.
To look around without root, run `sockscope --demo`.

## Use

| Key | Action |
|---|---|
| `tab` | switch between connections and processes |
| `enter` / `esc` | open a process / go back |
| `j` `k` or arrows | move |
| `s` | sort by rate, total or name |
| `/` | filter by process, host, address, port or pid |
| `n` | look up hostnames |
| `p` | pause |
| `q` | quit |

```sh
sudo sockscope --geoip country.mmdb   # add countries from a MaxMind-format file
sudo sockscope --json 10              # record 10 seconds, print one JSON object per connection
```

Hostname lookup is off by default because it sends the addresses you contact
to your DNS resolver. Nothing else leaves your machine.

## How it works

```mermaid
flowchart LR
    A[process] -->|send / recv| B[kernel TCP and UDP]
    B -->|fexit hooks| C[eBPF programs]
    B -->|state tracepoint| C
    C -->|add bytes| D[(LRU hash map)]
    D -->|read every second| E[tracker: rates, alerts]
    E --> F[terminal UI]
    E --> G[JSON]
```

Small eBPF programs run each time the kernel finishes `tcp_sendmsg`,
`tcp_recvmsg` or their UDP versions. At that point the return value is the
number of bytes really moved, and the current process is the one that asked.
The programs add this to a map, and the Rust side only reads totals. No packets
are copied to user space.

Some details that took care to get right:

- **No generated `vmlinux.h`.** The C code declares only the few kernel fields
  it reads. CO-RE relocations fix the offsets for the running kernel at load time.
- **Unconnected UDP.** Such sockets do not store a peer, so the address comes from
  the message instead.
- **Double counting.** An IPv6 socket sending to an IPv4 peer passes through both
  UDP send functions, and `MSG_PEEK` returns the same bytes twice. Both are handled.
- **Reused sockets.** The kernel recycles socket memory, so an address alone does
  not identify a connection.

## Limits

- Counts are payload bytes, without TCP/IP headers or retransmissions.
- Connections that were already open appear once they next send or receive.
- Traffic that bypasses these functions is not seen: raw sockets, ICMP, and
  in-kernel users such as WireGuard and NFS.
- A socket shared by several processes is credited to the first one seen.
- Alerts are simple rules, not malware detection. Expect harmless matches.

## Test

```sh
cargo test
sudo python3 tests/e2e.py target/release/sockscope
```

The second command loads the real eBPF programs, sends known amounts of traffic
over loopback and checks that every byte is counted once.

## License

MIT. The eBPF program is dual-licensed MIT or GPL-2.0, because the kernel
requires a GPL-compatible license for the helpers it uses.
