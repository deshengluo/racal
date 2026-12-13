#!/usr/bin/env python3
"""将 C++ 或 Go 服务的 TCP 响应与 Java 对照。

生成随机密钥的指令比较响应码、状态和长度，其余指令逐字节比较。
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
EXAMPLES = ROOT / "racal-client-gui" / "examples.json"

SYNTHETIC_KEYS = {
    "000": "000102030405060708090a0b0c0d0e0f",
    "001": "101112131415161718191a1b1c1d1e1f",
    "002": "505152535455565758595a5b5c5d5e5f",
    "003": "202122232425262728292a2b2c2d2e2f",
    "008": "303132333435363738393a3b3c3d3e3f",
    "00A": "404142434445464748494a4b4c4d4e4f",
}

RANDOM_PREFIXES = (
    "A0_", "IA_", "FI_", "HC_", "HA_",
    "CA_edge_iso1_", "CC_edge_iso1_",
)

E0_FIXTURE_KEY = bytes.fromhex("046ce32377e80657")
CC_FIXTURE_KEY = bytes.fromhex("d1a7abff9704dfe5")
TPK_FIXTURE_KEY = b"Ue066b8d23f96f4cf901ddb83b18527e7"
TPK_FIXTURE_PIN = b"22c22268523c48a4"
ZPK_FIXTURE_PIN = b"9b80942a471a545b"
MS_FIXTURE_KEY = bytes.fromhex("55ba7dcbe45b15c5")
ZAK_FIXTURE_KEY = b"X852b36d62cad5d11368615af5373915b"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_port(port: int, process: subprocess.Popen, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"服务提前退出，返回码 {process.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError(f"等待端口 {port} 超时")


def exchange(port: int, payload: bytes, timeout: float = 5.0):
    """返回响应负载；连接未写响应即关闭时返回 None。"""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(len(payload).to_bytes(2, "big") + payload)
            header = receive_exact(sock, 2)
            if header is None:
                return None
            length = int.from_bytes(header, "big")
            return receive_exact(sock, length)
    except (ConnectionResetError, BrokenPipeError):
        return None


def receive_exact(sock: socket.socket, size: int):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            return None
        data += chunk
    return data


class ServicePair:
    def __init__(self, java_jar: pathlib.Path, candidate_bin: pathlib.Path, candidate_name: str,
                 head_length: int, timeout_seconds: float):
        self.java_jar = java_jar
        self.candidate_bin = candidate_bin
        self.candidate_name = candidate_name
        self.head_length = head_length
        self.timeout_seconds = timeout_seconds
        self.processes = []
        self.ports = []
        self.temp_files = []

    def __enter__(self):
        java_env = os.environ.copy()
        candidate_env = os.environ.copy()
        key_prefix = "RACAL" if self.candidate_name == "Go" else "HSM"
        for code, value in SYNTHETIC_KEYS.items():
            java_env[f"HSM_MASTER_KEY_{code}"] = value
            candidate_env[f"{key_prefix}_MASTER_KEY_{code}"] = value

        java_port = free_port()
        candidate_port = free_port()
        java_common = [
            "--netty.server.host=127.0.0.1",
            f"--hsm.frame-timeout={self.timeout_seconds}s",
            f"--hsm.head-length={self.head_length}",
        ]
        if self.candidate_name == "Rust":
            candidate_common = [
                f"--timeout={int(self.timeout_seconds)}",
                f"--head-length={self.head_length}",
            ]
            candidate_command = [
                str(self.candidate_bin),
                f"--listen=127.0.0.1:{candidate_port}",
                *candidate_common,
            ]
        else:
            candidate_common = [
                "--host=127.0.0.1",
                f"--frame-timeout={self.timeout_seconds}s",
                f"--head-length={self.head_length}",
            ]
            candidate_command = [
                str(self.candidate_bin),
                f"--port={candidate_port}",
                *candidate_common,
            ]
        java_log = tempfile.NamedTemporaryFile(prefix="racal-java-", suffix=".log", delete=False)
        candidate_log = tempfile.NamedTemporaryFile(prefix="racal-candidate-", suffix=".log", delete=False)
        self.temp_files.extend([java_log.name, candidate_log.name])

        java_command = [
            "java",
            "-jar",
            str(self.java_jar),
            f"--netty.server.port={java_port}",
            *java_common,
        ]
        try:
            with java_log, candidate_log:
                for command, log, env in (
                    (java_command, java_log, java_env),
                    (candidate_command, candidate_log, candidate_env),
                ):
                    self.processes.append(
                        subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=env)
                    )
            self.ports = [java_port, candidate_port]
            for port, process in zip(self.ports, self.processes):
                wait_for_port(port, process)
        except BaseException:
            self._dump_logs()
            self.__exit__(*sys.exc_info())
            raise
        return self

    def __exit__(self, exc_type, exc, traceback):
        for process in self.processes:
            if process.poll() is None:
                process.terminate()
        for process in self.processes:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        for path in self.temp_files:
            try:
                os.unlink(path)
            except OSError:
                pass
        return False

    def _dump_logs(self):
        for path in self.temp_files:
            try:
                text = pathlib.Path(path).read_text(errors="replace")
            except OSError:
                continue
            print(f"--- {path} ---", file=sys.stderr)
            print(text[-4000:], file=sys.stderr)


def e0_request(direction: bool, key: bytes, input_encoding: bool, output_encoding: bool,
               padding: bool, fill: bytes, padding_marker: bool, data: bytes) -> bytes:
    declared_length = len(data) // 2 if input_encoding else len(data)
    return (
        b"E0"
        + b"0"
        + (b"1" if direction else b"0")
        + b"1"
        + b"0"
        + key
        + (b"1" if input_encoding else b"0")
        + (b"1" if output_encoding else b"0")
        + (b"1" if padding else b"0")
        + fill
        + (b"1" if padding_marker else b"0")
        + f"{declared_length:03x}".encode()
        + data
    )


def edge_requests():
    """构造不依赖随机密钥生成的边界请求，全部可逐字节对照。"""
    requests = []

    for length in (0, 1, 7, 8, 9, 16, 32):
        for padding in (0, 1):
            for marker in (0, 1):
                for output in (0, 1):
                    data = b"A" * length
                    name = f"E0_edge_n{length}_p{padding}_m{marker}_o{output}"
                    requests.append(
                        (
                            name,
                            e0_request(False, E0_FIXTURE_KEY, False, bool(output),
                                       bool(padding), b"1234", bool(marker), data),
                        )
                    )

    ciphertext = bytes.fromhex("8df6a7a3feae6d34")
    for marker in (0, 1):
        for output in (0, 1):
            requests.append(
                (
                    f"E0_edge_decrypt_m{marker}_o{output}",
                    e0_request(True, E0_FIXTURE_KEY, False, bool(output), False,
                               b"0000", bool(marker), ciphertext),
                )
            )

    requests.append(
        (
            "E0_edge_large_padding",
            e0_request(False, E0_FIXTURE_KEY, False, True, True, b"0000", False, b"A" * 4095),
        )
    )

    requests.extend(
        [
            ("CA_edge_iso0_exact",
             b"CA" + TPK_FIXTURE_KEY + CC_FIXTURE_KEY + b"12" + TPK_FIXTURE_PIN + b"0101" + b"345678901234"),
            ("CA_edge_iso1_target",
             b"CA" + TPK_FIXTURE_KEY + CC_FIXTURE_KEY + b"12" + TPK_FIXTURE_PIN + b"0105" + b"345678901234"),
            ("CA_edge_bad_pan_mismatch",
             b"CA" + TPK_FIXTURE_KEY + CC_FIXTURE_KEY + b"12" + TPK_FIXTURE_PIN + b"0101" + b"999999999999"),
            ("CC_edge_iso1_target",
             b"CC" + CC_FIXTURE_KEY + CC_FIXTURE_KEY + b"12" + ZPK_FIXTURE_PIN + b"0105" + b"345678901234"),
            ("CC_edge_bad_pin_length",
             b"CC" + CC_FIXTURE_KEY + CC_FIXTURE_KEY + b"13" + ZPK_FIXTURE_PIN + b"0101" + b"345678901234"),
            ("CC_edge_bad_format",
             b"CC" + CC_FIXTURE_KEY + CC_FIXTURE_KEY + b"12" + ZPK_FIXTURE_PIN + b"0901" + b"345678901234"),
            ("CC_edge_bad_pan_non_digit",
             b"CC" + CC_FIXTURE_KEY + CC_FIXTURE_KEY + b"12" + ZPK_FIXTURE_PIN + b"0101" + b"34567890ABCD"),
        ]
    )

    requests.extend(
        [
            ("MS_edge_block1_bad_length",
             b"MS" + b"1000" + MS_FIXTURE_KEY + b"0007" + b"ABCDEFG"),
            ("MS_edge_block0_zeropad",
             b"MS" + b"0000" + MS_FIXTURE_KEY + b"0007" + b"ABCDEFG"),
            ("MS_edge_trailing",
             b"MS" + b"0000" + MS_FIXTURE_KEY + b"0008" + b"ABCDEFGH" + b"Z"),
            ("MS_edge_hex",
             b"MS" + b"0001" + MS_FIXTURE_KEY + b"0008" + b"4142434445464748"),
            ("MS_edge_block0_empty",
             b"MS" + b"0000" + b"55ba7dcbe45b15c5" + b"0000"),
            ("MS_edge_block3_empty",
             b"MS" + b"3000" + b"55ba7dcbe45b15c5" + b"1122334455667788" + b"0000"),
            ("MS_edge_block3_valid",
             b"MS" + b"3000" + b"55ba7dcbe45b15c5" + b"1122334455667788" + b"0003" + b"ABC"),
            ("M6_edge_size1_4bytes",
             b"M6" + b"01131008" + ZAK_FIXTURE_KEY + b"0008" + b"4142434445464748"),
            ("M6_edge_chain_block1",
             b"M6" + b"11030008" + ZAK_FIXTURE_KEY + b"0008" + b"4142434445464748"),
            ("M6_edge_chain_block2",
             b"M6" + b"21030008" + ZAK_FIXTURE_KEY + b"1122334455667788" + b"0008" + b"4142434445464748"),
            ("M6_edge_chain_block3",
             b"M6" + b"31032008" + ZAK_FIXTURE_KEY + b"1122334455667788" + b"0003" + b"414243"),
            ("M8_edge_wrong_mac",
             b"M8" + b"01031008" + ZAK_FIXTURE_KEY + b"0008" + b"4142434445464748" + b"0000000000000000"),
            ("M8_edge_size1_valid",
             b"M8" + b"01131008" + ZAK_FIXTURE_KEY + b"0008" + b"4142434445464748" + b"425DE248"),
            ("M8_edge_size1_wrong_mac",
             b"M8" + b"01131008" + ZAK_FIXTURE_KEY + b"0008" + b"4142434445464748" + b"00000000"),
            ("M8_edge_mode3_valid",
             b"M8" + b"31032008" + ZAK_FIXTURE_KEY + b"1122334455667788" + b"0003" + b"414243" + b"54FA099636C030F8"),
            ("M8_edge_mode3_wrong_mac",
             b"M8" + b"31032008" + ZAK_FIXTURE_KEY + b"1122334455667788" + b"0003" + b"414243" + b"0000000000000000"),
            ("M8_edge_mode3_size1_valid",
             b"M8" + b"31132008" + ZAK_FIXTURE_KEY + b"1122334455667788" + b"0003" + b"414243" + b"54FA0996"),
            ("M0_edge_ecb",
             b"M0" + b"001100A" + E0_FIXTURE_KEY + b"0008" + b"0011223344556677"),
            ("M2_edge_ecb",
             b"M2" + b"001100A" + E0_FIXTURE_KEY + b"0008" + b"46d60e1f8f0f9700"),
            ("M0_edge_bad_type",
             b"M0" + b"0011003" + E0_FIXTURE_KEY + b"0008" + b"0011223344556677"),
            ("M0_edge_bad_len",
             b"M0" + b"001100A" + E0_FIXTURE_KEY + b"0007" + b"00112233445566"),
        ]
    )

    requests.extend(
        [
            ("A6_edge_bad_type",
             b"A6" + b"999" + b"1" + b"F3C95BFA6507BEC9" + b"55BA7DCBE45B15C5" + b"Z"),
            ("A8_edge_bad_type",
             b"A8" + b"999" + b"1" + b"F3C95BFA6507BEC9" + b"55BA7DCBE45B15C5" + b"Z"),
            ("MU_removed", b"MU"),
            ("SE_removed", b"SE"),
            ("L0_removed", b"L0"),
            ("L6_removed", b"L6"),
            ("SA_removed", b"SA"),
            ("CS_removed", b"CS"),
            ("SS_removed", b"SS"),
            ("M4_removed", b"M4"),
        ]
    )
    return requests


def compare(requests, pair: ServicePair, report):
    deterministic = 0
    structural = 0
    for name, payload in requests:
        java_response = exchange(pair.ports[0], payload)
        candidate_response = exchange(pair.ports[1], payload)
        if java_response is None or candidate_response is None:
            if java_response is not candidate_response:
                raise AssertionError(
                    f"{name}: 连接关闭行为不一致\n  Java: {java_response!r}\n"
                    f"  {pair.candidate_name}: {candidate_response!r}"
                )
            report.append(f"{name}\tclose\tclose")
            deterministic += 1
            continue

        if java_response != candidate_response and not name.startswith(RANDOM_PREFIXES):
            raise AssertionError(
                f"{name}: 响应不一致\n  Java: {java_response.hex()}\n"
                f"  {pair.candidate_name}: {candidate_response.hex()}"
            )

        if name.endswith("_removed"):
            status_slice = java_response[pair.head_length + 2:pair.head_length + 4]
            if status_slice != b"15" or len(java_response) != pair.head_length + 4:
                raise AssertionError(
                    f"{name}: 已删除指令应返回 15 且结果为空，实际 {java_response.hex()}"
                )

        if name.startswith(RANDOM_PREFIXES):
            status_end = pair.head_length + 4
            if (java_response[:status_end] != candidate_response[:status_end]
                    or len(java_response) != len(candidate_response)):
                raise AssertionError(
                    f"{name}: 随机指令结构不一致\n  Java: {java_response.hex()}\n"
                    f"  {pair.candidate_name}: {candidate_response.hex()}"
                )
            structural += 1
            status = java_response[status_end - 2:status_end].decode("ascii", "replace")
            report.append(f"{name}\tstatus={status}"
                          f"\tlength={len(java_response)}\tstructural")
        else:
            deterministic += 1
            report.append(f"{name}\texact\t{java_response.hex()}")
    return deterministic, structural


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--java-jar",
        type=pathlib.Path,
        default=ROOT / "racal-server-java" / "target" / "racal-server-java-1.0.0-SNAPSHOT.jar",
    )
    candidate = parser.add_mutually_exclusive_group()
    candidate.add_argument("--cpp-bin", type=pathlib.Path, help="默认使用 C++ 的 CMake 构建产物")
    candidate.add_argument("--go-bin", type=pathlib.Path, help="使用指定的 Go 构建产物")
    candidate.add_argument("--rust-bin", type=pathlib.Path, help="使用指定的 Rust 构建产物")
    parser.add_argument("--report", type=pathlib.Path, default=None)
    args = parser.parse_args()

    if not args.java_jar.exists():
        print(f"未找到 Java JAR: {args.java_jar}", file=sys.stderr)
        return 2
    if args.go_bin:
        candidate_name = "Go"
        candidate_bin = args.go_bin
    elif args.rust_bin:
        candidate_name = "Rust"
        candidate_bin = args.rust_bin
    else:
        candidate_name = "C++"
        candidate_bin = args.cpp_bin or ROOT / "racal-server-cpp/build/racal-server-cpp"
    if not candidate_bin.is_file():
        print(f"未找到 {candidate_name} 可执行文件: {candidate_bin}", file=sys.stderr)
        return 2

    examples = json.loads(EXAMPLES.read_text())
    requests = [(name, bytes.fromhex(value)) for name, value in examples.items()]
    requests.extend(
        [
            ("NC", b"NC"),
            ("NO", b"NO"),
            ("ZZ", b"ZZ"),
            ("A0_empty", b"A0"),
            ("A6999", b"A6999"),
        ]
    )
    requests.extend(edge_requests())

    report = []
    with ServicePair(args.java_jar, candidate_bin.resolve(), candidate_name, 0, 5) as pair:
        deterministic, structural = compare(requests, pair, report)
        print(f"报文头长度 0：逐字节一致 {deterministic} 项，结构一致 {structural} 项")

    head_requests = [("HEAD4_NC", b"HEADNC"), ("HEAD4_ZZ", b"HEADZZ")]
    with ServicePair(args.java_jar, candidate_bin.resolve(), candidate_name, 4, 5) as pair:
        deterministic_head, structural_head = compare(head_requests, pair, report)
        print(f"报文头长度 4：逐字节一致 {deterministic_head + structural_head} 项")

    if args.report:
        args.report.write_text(
            "name\tresult\tdetail\n" + "\n".join(report) + "\n", encoding="utf-8"
        )
    print(f"{candidate_name} 与 Java 的兼容性对照通过")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:  # noqa: BLE001
        print(f"兼容性对照失败: {error}", file=sys.stderr)
        raise
