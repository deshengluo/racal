#!/usr/bin/env python3
"""发送 NC 握手帧并校验 ND00 响应。"""
import socket
import sys


def receive(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise RuntimeError("连接提前关闭")
        data += chunk
    return data


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 10081
    with socket.create_connection((host, port), timeout=5) as sock:
        sock.sendall(b"\x00\x02NC")
        length = int.from_bytes(receive(sock, 2), "big")
        body = receive(sock, length)
        print(body.hex())
        if body != b"ND00":
            raise SystemExit("握手响应不是 ND00")
    print("handshake ok")


if __name__ == "__main__":
    main()
