"""Desktop debugger for the Racal TCP protocol used by the HSM simulator."""

import json
import queue
import secrets
import socket
import threading
import time
import tkinter as tk
from dataclasses import dataclass
from pathlib import Path
from tkinter import font, ttk

MAX_FRAME = 32767
COMMAND_NAMES = {
    "NC": "握手", "NO": "心跳",
    "A0": "生成 DES/3DES 密钥", "A6": "导入工作密钥", "A8": "导出工作密钥到 ZMK",
    "IA": "生成 ZPK", "FI": "生成 ZEK / ZAK",
    "HC": "TMK 下生成 TPK/TMK", "HA": "TMK 下生成 TAK",
    "CA": "TPK PIN 转 ZPK", "CC": "转换 DES PIN Block",
    "MS": "生成 DES/X9.19 MAC", "M6": "生成标准 MAC", "M8": "校验标准 MAC",
    "E0": "DES/3DES 数据加解密", "M0": "数据加密 (ECB/CBC)", "M2": "数据解密 (ECB/CBC)",
}


@dataclass(frozen=True)
class DataField:
    size: int
    is_hex: bool = False


# These fixtures carry plaintext/MAC input. Only their data tail is random.
RANDOM_FIELDS = {
    "E0_encrypt": DataField(8),
    "M0_cbc_encrypt": DataField(16, True),
    "MS_single": DataField(8),
    "MS_double": DataField(16, True),
    "M6_x919_generate": DataField(8, True),
}
SERVER_RANDOM = {"A0", "IA", "FI", "HC", "HA"}


def load_examples():
    with Path(__file__).with_name("examples.json").open(encoding="utf-8") as source:
        return {name: bytes.fromhex(data) for name, data in json.load(source).items()}


def randomize_payload(name, payload):
    field = RANDOM_FIELDS.get(name)
    if field is None:
        return payload
    sample = secrets.token_bytes(field.size)
    if field.is_hex:
        sample = sample.hex().encode("ascii")
    return payload[:-len(sample)] + sample


def encode_frame(header, command):
    if len(command) < 2:
        raise ValueError("指令负载至少需要 2 字节命令码")
    size = len(header) + len(command)
    if size > MAX_FRAME:
        raise ValueError(f"负载长度不能超过 {MAX_FRAME} 字节")
    return size.to_bytes(2, "big") + header + command


@dataclass(frozen=True)
class Exchange:
    response: bytes
    elapsed_ms: float
    error: str | None = None


def exchange(host, port, request, timeout):
    start = time.monotonic()
    deadline = start + timeout
    response = bytearray()

    def remaining_time():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("等待响应超时")
        return remaining

    def receive_until(connection, end):
        while len(response) < end:
            connection.settimeout(remaining_time())
            chunk = connection.recv(end - len(response))
            if not chunk:
                raise EOFError(f"服务端关闭连接，已收 {len(response)} 字节，期望至少 {end} 字节")
            response.extend(chunk)

    error = None
    try:
        with socket.create_connection((host, port), timeout=remaining_time()) as connection:
            connection.settimeout(remaining_time())
            connection.sendall(request)
            receive_until(connection, 2)
            size = int.from_bytes(response, "big")
            if not 1 <= size <= MAX_FRAME:
                raise ValueError(f"响应长度字段非法（{size}）")
            receive_until(connection, size + 2)
    except TimeoutError:
        error = f"连接或响应超时（{timeout:g} 秒）"
    except (OSError, EOFError, ValueError) as exc:
        error = str(exc)

    return Exchange(bytes(response), (time.monotonic() - start) * 1000, error)


def display_ascii(data):
    return "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in data)


def hex_dump(data, columns=16):
    lines = ["OFFSET  " + " ".join(f"{i:02X}" for i in range(columns)) + "  ASCII"]
    field_width = columns * 3 - 1
    for offset in range(0, len(data), columns):
        chunk = data[offset:offset + columns]
        lines.append(f"{offset:04X}    {chunk.hex(' ').upper():{field_width}}  {display_ascii(chunk)}")
    return "\n".join(lines)


def frame_summary(frame, header_size, response=False):
    if len(frame) < 2:
        return f"帧头不完整  ·  {len(frame)} 字节"
    size = int.from_bytes(frame[:2], "big")
    parts = [f"长度字段 {size}（0x{size:04X}）", f"实收负载 {len(frame) - 2} B" if response else f"完整帧 {len(frame)} B"]
    if header_size:
        parts.append(f"原始头 {frame[2:2 + header_size].hex(' ').upper()}")
    code_at = 2 + header_size
    if len(frame) >= code_at + 2:
        parts.append(f"{'响应码' if response else '命令码'} {display_ascii(frame[code_at:code_at + 2])}")
    if response and len(frame) >= code_at + 4:
        status = display_ascii(frame[code_at + 2:code_at + 4])
        label = {"00": "成功", "15": "指令失败"}.get(status)
        parts.append(f"状态 {status}" + (f" {label}" if label else ""))
    return "  ·  ".join(parts)


def response_issue(request, response, header_size):
    code_at = 2 + header_size
    if len(response) < code_at + 4:
        return "响应缺少原始头、响应码或状态码"
    if response[2:code_at] != request[2:code_at]:
        return "响应原始头与请求不一致"
    response_code = bytes((request[code_at], (request[code_at + 1] + 1) % 256))
    if response[code_at:code_at + 2] != response_code:
        return "响应码与请求命令不匹配"
    return None


class PacketPane(ttk.Frame):
    def __init__(self, parent, title, copy_packet):
        super().__init__(parent, padding=(0, 5))
        self.packet = b""
        self.columns = 16
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)

        title_row = ttk.Frame(self)
        title_row.grid(row=0, column=0, sticky="ew")
        ttk.Label(title_row, text=title, style="Section.TLabel").pack(side="left")
        self.copy_button = ttk.Button(
            title_row, text="复制 HEX", command=lambda: copy_packet(self.packet), state="disabled"
        )
        self.copy_button.pack(side="right")
        self.summary = tk.StringVar()
        ttk.Label(self, textvariable=self.summary, style="Meta.TLabel", wraplength=480).grid(
            row=1, column=0, sticky="ew", pady=(6, 8)
        )

        self.view = tk.Text(
            self, width=36, height=12, wrap="none", font="TkFixedFont",
            bg="#102038", fg="#d9ebfb", selectbackground="#305679",
            padx=12, pady=10, bd=0, state="disabled",
        )
        self.full_row_width = font.nametofont("TkFixedFont").measure("0" * 73) + 26
        self.view.tag_configure("column_names", foreground="#90b3d4")
        self.view.bind("<Configure>", self.resize)
        self.view.grid(row=2, column=0, sticky="nsew")
        vscroll = ttk.Scrollbar(self, orient="vertical", command=self.view.yview)
        vscroll.grid(row=2, column=1, sticky="ns")
        hscroll = ttk.Scrollbar(self, orient="horizontal", command=self.view.xview)
        hscroll.grid(row=3, column=0, sticky="ew")
        self.view.configure(yscrollcommand=vscroll.set, xscrollcommand=hscroll.set)

    def show(self, packet, summary):
        self.packet = packet
        self.summary.set(summary)
        self.copy_button.configure(state="normal" if packet else "disabled")
        self.draw()

    def resize(self, event):
        columns = 16 if event.width >= self.full_row_width else 8
        if columns != self.columns:
            self.columns = columns
            self.draw()

    def draw(self):
        self.view.configure(state="normal")
        self.view.delete("1.0", "end")
        if self.packet:
            self.view.insert("1.0", hex_dump(self.packet, self.columns))
            self.view.tag_add("column_names", "1.0", "1.end")
        self.view.configure(state="disabled")


class Debugger:
    def __init__(self, root):
        self.root = root
        self.examples = load_examples()
        self.commands = {
            f"{code}  {label}": code for code, label in COMMAND_NAMES.items()
        }
        self.results = queue.Queue()
        self.host = tk.StringVar(value="127.0.0.1")
        self.port = tk.StringVar(value="10081")
        self.timeout = tk.StringVar(value="3")
        self.header = tk.StringVar()
        self.command = tk.StringVar(value=next(iter(self.commands)))
        self.example = tk.StringVar()
        self.hint = tk.StringVar()
        self.status = tk.StringVar(value="就绪")
        self.preview_job = None
        self.build_ui()
        self.response_pane.show(b"", "等待发送请求")
        self.select_command()

    def build_ui(self):
        self.root.title("Racal 指令调试器")
        self.root.geometry("1120x740")
        self.root.minsize(760, 610)
        style = ttk.Style(self.root)
        style.configure("Title.TLabel", font=("TkDefaultFont", 20, "bold"))
        style.configure("Section.TLabel", font=("TkDefaultFont", 12, "bold"))
        style.configure("Meta.TLabel", padding=(0, 2))

        main = ttk.Frame(self.root, padding=(18, 14))
        main.pack(fill="both", expand=True)
        main.columnconfigure(0, weight=1)
        main.rowconfigure(4, weight=1)
        heading = ttk.Frame(main)
        heading.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        ttk.Label(heading, text="Racal 指令调试器", style="Title.TLabel").pack(side="left")
        ttk.Label(heading, text="Racal TCP").pack(side="right", anchor="s")

        connection = ttk.Frame(main)
        connection.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        self.entry(connection, "地址", self.host, 19)
        self.entry(connection, "端口", self.port, 6)
        self.entry(connection, "超时（秒）", self.timeout, 5)
        self.send_button = ttk.Button(connection, text="发送请求", command=self.send)
        self.send_button.pack(side="right")

        template = ttk.Frame(main)
        template.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        ttk.Label(template, text="指令").pack(side="left", padx=(0, 7))
        chooser = ttk.Combobox(
            template, textvariable=self.command, values=list(self.commands), state="readonly", width=20
        )
        chooser.pack(side="left", padx=(0, 14))
        chooser.bind("<<ComboboxSelected>>", self.select_command)
        ttk.Label(template, text="样例").pack(side="left", padx=(0, 7))
        self.example_box = ttk.Combobox(template, textvariable=self.example, state="readonly", width=20)
        self.example_box.pack(side="left")
        self.example_box.bind("<<ComboboxSelected>>", lambda _: self.apply_example(randomize=True))
        self.random_button = ttk.Button(template, text="重新随机", command=lambda: self.apply_example(randomize=True))
        self.random_button.pack(side="left", padx=(10, 6))
        ttk.Button(template, text="恢复原样例", command=lambda: self.apply_example(randomize=False)).pack(side="left")

        editor = ttk.Frame(main)
        editor.grid(row=3, column=0, sticky="ew", pady=(0, 12))
        editor.columnconfigure(1, weight=1)
        ttk.Label(editor, text="原始头 HEX").grid(row=0, column=0, sticky="w", padx=(0, 9), pady=(0, 5))
        ttk.Entry(editor, textvariable=self.header).grid(row=0, column=1, sticky="ew", pady=(0, 5))
        ttk.Label(editor, text="指令负载 HEX").grid(row=1, column=0, sticky="nw", padx=(0, 9))
        self.payload = tk.Text(editor, height=4, wrap="char", font="TkFixedFont", padx=8, pady=6, relief="solid", bd=1)
        self.payload.grid(row=1, column=1, sticky="ew")
        self.payload.bind("<<Modified>>", self.payload_modified)
        self.header.trace_add("write", lambda *_: self.schedule_preview())
        ttk.Label(editor, textvariable=self.hint, style="Meta.TLabel").grid(row=2, column=1, sticky="w", pady=(4, 0))

        packets = ttk.Panedwindow(main, orient="horizontal")
        packets.grid(row=4, column=0, sticky="nsew")
        self.request_pane = PacketPane(packets, "请求报文", self.copy_packet)
        self.response_pane = PacketPane(packets, "响应报文", self.copy_packet)
        packets.add(self.request_pane, weight=1)
        packets.add(self.response_pane, weight=1)
        ttk.Label(main, textvariable=self.status, style="Meta.TLabel").grid(
            row=5, column=0, sticky="ew", pady=(8, 0)
        )
        self.root.bind("<Control-Return>", lambda _: self.send())

    @staticmethod
    def entry(parent, label, value, width):
        ttk.Label(parent, text=label).pack(side="left", padx=(0, 7))
        ttk.Entry(parent, textvariable=value, width=width).pack(side="left", padx=(0, 14))

    def select_command(self, _event=None):
        code = self.commands[self.command.get()]
        names = [name for name, value in self.examples.items() if value[:2] == code.encode("ascii")]
        names.sort(key=lambda name: name not in RANDOM_FIELDS)
        self.example_box.configure(values=names)
        self.example.set(names[0])
        self.apply_example(randomize=True)

    def apply_example(self, randomize):
        name = self.example.get()
        code = self.commands[self.command.get()]
        original = self.examples[name]
        payload = randomize_payload(name, original) if randomize else original
        self.payload.delete("1.0", "end")
        self.payload.insert("1.0", payload.hex(" ").upper())
        field = RANDOM_FIELDS.get(name)
        self.random_button.configure(state="normal" if field else "disabled")
        if field:
            activity = "已随机生成" if randomize else "样例包含"
            encoding = "HEX 文本" if field.is_hex else "原始字节"
            encoded_size = field.size * (2 if field.is_hex else 1)
            data = payload[-encoded_size:]
            value = data.decode("ascii").upper() if field.is_hex else data.hex().upper()
            self.hint.set(f"{activity} {field.size} B 测试数据（{encoding}） · {value}")
        elif code in SERVER_RANDOM and name != "MALFORMED_A0":
            self.hint.set("工作密钥由服务端随机生成，请求使用固定样例参数")
        else:
            self.hint.set("此样例使用固定参数，支持直接编辑 HEX")
        self.refresh_preview()

    def payload_modified(self, _event):
        if self.payload.edit_modified():
            self.payload.edit_modified(False)
            self.schedule_preview()

    def schedule_preview(self):
        if self.preview_job is None:
            self.preview_job = self.root.after_idle(self.refresh_preview)

    def read_request(self):
        try:
            header = bytes.fromhex(self.header.get())
            payload = bytes.fromhex(self.payload.get("1.0", "end"))
        except ValueError as exc:
            raise ValueError("原始头和指令负载应为完整的十六进制字节") from exc
        return encode_frame(header, payload), len(header)

    def refresh_preview(self):
        self.preview_job = None
        if self.send_button.instate(["disabled"]):
            return
        try:
            request, header_size = self.read_request()
        except ValueError as exc:
            self.request_pane.show(b"", str(exc))
            return
        self.request_pane.show(request, frame_summary(request, header_size))

    def send(self):
        if self.send_button.instate(["disabled"]):
            return
        try:
            host = self.host.get().strip()
            port = int(self.port.get())
            timeout = float(self.timeout.get())
            if not host or not 1 <= port <= 65535 or not 0 < timeout <= 300:
                raise ValueError("请填写地址、有效端口和 0–300 秒内的超时")
            request, header_size = self.read_request()
        except ValueError as exc:
            self.status.set(f"请求未发送  ·  {exc}")
            return

        self.send_button.configure(state="disabled")
        self.request_pane.show(request, frame_summary(request, header_size))
        self.response_pane.show(b"", "等待服务端响应")
        self.status.set(f"已提交请求  ·  {host}:{port}")
        threading.Thread(
            target=lambda: self.results.put(exchange(host, port, request, timeout)),
            daemon=True,
        ).start()
        self.root.after(25, self.complete, header_size)

    def complete(self, header_size):
        try:
            result = self.results.get_nowait()
        except queue.Empty:
            self.root.after(25, self.complete, header_size)
            return
        summary = (
            frame_summary(result.response, header_size, response=True)
            if result.response else "未收到响应字节"
        )
        self.response_pane.show(result.response, summary)
        outcome = result.error or response_issue(self.request_pane.packet, result.response, header_size) or "收发完成"
        self.status.set(f"{outcome}  ·  {result.elapsed_ms:.1f} ms")
        self.send_button.configure(state="normal")

    def copy_packet(self, packet):
        self.root.clipboard_clear()
        self.root.clipboard_append(packet.hex(" ").upper())
        self.status.set(f"已复制完整报文  ·  {len(packet)} 字节")


def main():
    root = tk.Tk()
    Debugger(root)
    root.mainloop()


if __name__ == "__main__":
    main()
