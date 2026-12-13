#!/usr/bin/env python3
"""Release-binary TCP smoke test for the Rust HSM simulator.

The script starts the release binary with a temporary synthetic-key config,
exercises the real wire protocol (including fragmented/coalesced frames,
errors, malformed lengths, a non-zero raw header, idle timeout and SIGTERM),
and verifies that the synthetic keys never appear in logs or the binary.
"""

import argparse
import os
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

KEYS = {
    "000": "000102030405060708090a0b0c0d0e0f",
    "001": "101112131415161718191a1b1c1d1e1f",
    "002": "505152535455565758595a5b5c5d5e5f",
    "003": "202122232425262728292a2b2c2d2e2f",
    "008": "303132333435363738393a3b3c3d3e3f",
    "00A": "404142434445464748494a4b4c4d4e4f",
}


def config_text(head_length, timeout_seconds):
    keys = "\n".join(f'"{code}" = "{value}"' for code, value in KEYS.items())
    return (
        "[server]\n"
        'listen = "127.0.0.1:0"\n'
        f"timeout_seconds = {timeout_seconds}\n"
        f"head_length = {head_length}\n\n"
        "[master_keys]\n"
        f"{keys}\n"
    )


class Server:
    def __init__(self, binary, head_length=0, timeout_seconds=1):
        self.binary = binary
        self.config = tempfile.NamedTemporaryFile(
            "w", suffix=".toml", prefix="racal-server-rust-", delete=False
        )
        self.config.write(config_text(head_length, timeout_seconds))
        self.config.close()
        self.output = []
        self.proc = subprocess.Popen(
            [binary, "--config", self.config.name],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        self.address = self._wait_started()

    def _wait_started(self):
        deadline = time.time() + 10
        while time.time() < deadline:
            if self.proc.poll() is not None:
                output = self.proc.stdout.read()
                raise RuntimeError(
                    f"server exited during startup ({self.proc.returncode}): {output}"
                )
            ready, _, _ = select.select([self.proc.stdout], [], [], 0.2)
            if not ready:
                continue
            line = self.proc.stdout.readline()
            if not line:
                continue
            self.output.append(line)
            if "server started listen=" in line:
                address = line.split("listen=", 1)[1].split()[0]
                host, port = address.rsplit(":", 1)
                return (host, int(port))
        raise RuntimeError("server did not report its listening address")

    def connect(self):
        sock = socket.create_connection(self.address, timeout=5)
        sock.settimeout(5)
        return sock

    def stop(self, signum=signal.SIGTERM):
        if self.proc.poll() is None:
            self.proc.send_signal(signum)
        try:
            code = self.proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            code = self.proc.wait(timeout=5)
            raise RuntimeError(f"server did not stop after signal {signum}")
        self.output.append(self.proc.stdout.read())
        os.unlink(self.config.name)
        return code

    def full_output(self):
        return "".join(self.output)


def frame(payload):
    if len(payload) > 32767:
        raise ValueError("payload too long")
    return len(payload).to_bytes(2, "big") + payload


def recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise EOFError("connection closed")
        data += chunk
    return data


def read_frame(sock):
    head = recv_exact(sock, 2)
    length = int.from_bytes(head, "big")
    return recv_exact(sock, length)


def expect_frame(sock, payload, want):
    sock.sendall(frame(payload))
    got = read_frame(sock)
    assert got == want, f"payload {payload!r}: got {got!r}, want {want!r}"


def expect_closed(sock):
    try:
        data = sock.recv(1)
    except (ConnectionResetError, BrokenPipeError):
        return
    assert data == b"", f"expected EOF, received {data!r}"


def test_wire_protocol(server):
    with server.connect() as sock:
        expect_frame(sock, b"NC", b"ND00")

        fragmented = frame(b"NC")
        for byte in fragmented:
            sock.sendall(bytes([byte]))
            time.sleep(0.005)
        assert read_frame(sock) == b"ND00"

        sock.sendall(frame(b"NC") + frame(b"NO"))
        assert read_frame(sock) == b"ND00"
        assert read_frame(sock) == b"NP00"

        expect_frame(sock, b"ZZ", b"Z[15")
        expect_frame(sock, b"A0", b"A115")
        expect_frame(sock, b"NC", b"ND00")

    with server.connect() as sock:
        sock.sendall(b"\x00\x00")
        expect_closed(sock)

    with server.connect() as sock:
        sock.sendall(b"\xff\xff")
        expect_closed(sock)

    with server.connect() as sock:
        sock.sendall(frame(b"N"))
        expect_closed(sock)

    with server.connect() as sock:
        sock.sendall(b"\x00\x04N")
        sock.shutdown(socket.SHUT_WR)
        expect_closed(sock)

    idle = server.connect()
    started = time.time()
    expect_closed(idle)
    idle.close()
    elapsed = time.time() - started
    assert 0.5 <= elapsed <= 5, f"idle connection closed after {elapsed:.2f}s"
    print("ok wire protocol, framing, error continuity and idle timeout")


def test_raw_header(server):
    head = b"\x00\xffAB"
    with server.connect() as sock:
        sock.sendall(frame(head + b"NC"))
        assert read_frame(sock) == head + b"ND00"
        sock.sendall(frame(head + b"ZZ"))
        assert read_frame(sock) == head + b"Z[15"
        sock.sendall(frame(head + b"NC"))
        assert read_frame(sock) == head + b"ND00"
    print("ok non-zero raw header echo")


def check_no_keys(server, binary):
    output = server.full_output().lower()
    binary_bytes = Path(binary).read_bytes()
    for code, key in KEYS.items():
        assert key.lower() not in output, f"synthetic key {code} leaked into logs"
        assert key.encode() not in binary_bytes, f"synthetic key {code} is embedded"
    print("ok synthetic keys absent from logs and binary")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--binary",
        default=str(Path(__file__).resolve().parent.parent / "target/release/racal-server-rust"),
    )
    args = parser.parse_args()
    binary = str(Path(args.binary).resolve())
    if not Path(binary).is_file():
        print(f"release binary not found: {binary}", file=sys.stderr)
        print("run: cargo build --release --locked", file=sys.stderr)
        return 2

    server = Server(binary)
    try:
        test_wire_protocol(server)
    finally:
        code = server.stop()
    assert code == 0, f"SIGTERM exit code {code}"
    check_no_keys(server, binary)

    header_server = Server(binary, head_length=4)
    try:
        test_raw_header(header_server)
    finally:
        header_code = header_server.stop()
    assert header_code == 0, f"SIGTERM exit code {header_code}"
    check_no_keys(header_server, binary)

    sigint_server = Server(binary)
    try:
        with sigint_server.connect() as sock:
            expect_frame(sock, b"NC", b"ND00")
    finally:
        sigint_code = sigint_server.stop(signal.SIGINT)
    assert sigint_code == 0, f"SIGINT exit code {sigint_code}"
    print("ok SIGINT graceful shutdown")

    print("release TCP smoke: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
