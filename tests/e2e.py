#!/usr/bin/env python3
"""Sends known amounts of loopback traffic and checks what sockscope counted.

Needs root: sudo python3 tests/e2e.py target/release/sockscope
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time


def read_exactly(sock, count):
    while count:
        count -= len(sock.recv(min(count, 65536)))


def tcp(family, host, port):
    """Client sends 100000 bytes and gets 50000 back. Peeks must not count."""
    server = socket.create_server((host, port), family=family)

    def serve():
        conn, _ = server.accept()
        read_exactly(conn, 100_000)
        conn.sendall(b"y" * 50_000)
        conn.close()

    thread = threading.Thread(target=serve)
    thread.start()
    client = socket.create_connection((host, port))
    client.sendall(b"x" * 100_000)
    client.recv(1000, socket.MSG_PEEK)
    read_exactly(client, 50_000)
    client.close()
    thread.join()
    server.close()


def udp(family, bind, target, connected):
    """Client sends 10 datagrams of 100 bytes and gets 10 of 30 back."""
    server = socket.socket(socket.AF_INET if bind[0] == "127.0.0.1" else family, socket.SOCK_DGRAM)
    server.bind(bind)
    client = socket.socket(family, socket.SOCK_DGRAM)
    if connected:
        client.connect(target)
    for _ in range(10):
        client.send(b"x" * 100) if connected else client.sendto(b"x" * 100, target)
        _, peer = server.recvfrom(1000)
        server.sendto(b"y" * 30, peer)
        client.recvfrom(1000)


def refused(port):
    try:
        socket.create_connection(("127.0.0.1", port))
    except ConnectionRefusedError:
        return
    raise AssertionError("expected a refused connection")


def main():
    monitor = subprocess.Popen(
        [sys.argv[1], "--json", "6", "--interval", "200"], stdout=subprocess.PIPE, text=True
    )
    time.sleep(3)  # let the programs attach
    tcp(socket.AF_INET, "127.0.0.1", 7001)
    tcp(socket.AF_INET6, "::1", 7002)
    udp(socket.AF_INET, ("127.0.0.1", 7003), ("127.0.0.1", 7003), connected=True)
    udp(socket.AF_INET, ("127.0.0.1", 7004), ("127.0.0.1", 7004), connected=False)
    udp(socket.AF_INET6, ("::1", 7005), ("::1", 7005), connected=False)
    # An IPv6 socket talking to an IPv4 peer passes through both UDP hooks.
    udp(socket.AF_INET6, ("127.0.0.1", 7006), ("::ffff:127.0.0.1", 7006), connected=False)
    refused(7007)
    out, _ = monitor.communicate(timeout=30)
    assert monitor.returncode == 0, "sockscope failed"

    rows = [json.loads(line) for line in out.splitlines()]
    failed = False
    for port, proto, remote, tx, rx, closed in [
        (7001, "tcp", "127.0.0.1", 100_000, 50_000, True),
        (7002, "tcp", "::1", 100_000, 50_000, True),
        (7003, "udp", "127.0.0.1", 1000, 300, None),
        (7004, "udp", "127.0.0.1", 1000, 300, None),
        (7005, "udp", "::1", 1000, 300, None),
        (7006, "udp", "127.0.0.1", 1000, 300, None),
        (7007, "tcp", "127.0.0.1", 0, 0, True),
    ]:
        found = [r for r in rows if r["remote_port"] == port]
        ok = (
            len(found) == 1
            and (found[0]["proto"], found[0]["remote"]) == (proto, remote)
            and (found[0]["tx_bytes"], found[0]["rx_bytes"]) == (tx, rx)
            and found[0]["pid"] == os.getpid()
            and closed in (None, found[0]["closed"])
        )
        print("ok  " if ok else "FAIL", port, proto, "" if ok else found, flush=True)
        failed |= not ok
    sys.exit(failed)


if __name__ == "__main__":
    main()
