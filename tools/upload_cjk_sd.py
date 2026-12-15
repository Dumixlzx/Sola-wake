#!/usr/bin/env python3
"""
Upload a local file (default: CJK16.BIN) onto SolaWake's microSD card over USB
serial using >sola.sd.put.* with end-to-end CRC32 verification and atomic rename.

Example:
    python3 tools/upload_cjk_sd.py --port COM3 --file ./CJK16.BIN --dest FONTS/CJK16.BIN
"""
import argparse
import base64
import time
import zlib
import serial

CHUNK = 540  # 540 raw bytes -> 720 base64 chars (< 1024-byte console line limit)


def main():
    ap = argparse.ArgumentParser(description="Upload a file to /sola_sd over USB serial")
    ap.add_argument("--port", required=True, help="Serial port (e.g. COM3 or /dev/ttyACM0)")
    ap.add_argument("--file", default="CJK16.BIN", help="Local input file")
    ap.add_argument("--dest", default="FONTS/CJK16.BIN", help="Destination path relative to /sola_sd")
    ap.add_argument("--baud", type=int, default=115200, help="Baud rate (default: 115200)")
    args = ap.parse_args()

    with open(args.file, "rb") as f:
        data = f.read()
    crc = zlib.crc32(data) & 0xFFFFFFFF
    print(f"Uploading {len(data)} bytes (crc=0x{crc:08x}) -> /sola_sd/{args.dest}")

    ser = serial.Serial(args.port, args.baud, timeout=0.5)
    time.sleep(0.2)
    ser.reset_input_buffer()

    def send_and_wait(cmd, expect_prefix, timeout=10.0):
        ser.write((cmd + "\n").encode("ascii"))
        t0 = time.time()
        while time.time() - t0 < timeout:
            raw = ser.readline()
            if not raw:
                continue
            line = raw.decode("utf-8", "replace").strip()
            if line.startswith(expect_prefix):
                return line
            if line.startswith("@sola.sd.put err"):
                raise RuntimeError(f"Device error: {line}")
        raise TimeoutError(f"Timeout waiting for {expect_prefix}")

    print(send_and_wait(f">sola.sd.put.begin={args.dest}", "@sola.sd.put ready"))
    t0 = time.time()
    sent = 0
    chunks = 0
    while sent < len(data):
        chunk = data[sent:sent + CHUNK]
        b64 = base64.b64encode(chunk).decode("ascii")
        send_and_wait(f">sola.sd.put.data={b64}", "@sola.sd.put ok")
        sent += len(chunk)
        chunks += 1
        if chunks % 250 == 0 or sent == len(data):
            dt = max(time.time() - t0, 0.001)
            print(f"  {sent}/{len(data)} ({sent * 100 // len(data)}%) in {dt:.1f}s ({sent / 1024 / dt:.1f} KB/s)")
    print(send_and_wait(f">sola.sd.put.end={crc:08x}", "@sola.sd.put done", timeout=15.0))
    ser.close()


if __name__ == "__main__":
    main()
