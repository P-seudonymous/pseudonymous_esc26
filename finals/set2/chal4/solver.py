#!/usr/bin/env python

# python solver.py --port /dev/ttyUSB0

import argparse, re, sys, time
import requests
from PIL import Image
import numpy as np

PIN_RE = re.compile(rb"PIN:(\d{4})")
GREY_RE = re.compile(r'id="g"\s*>\s*([0-9a-fA-F]{8,})\s*<')
CMD_RE = re.compile(r"(diag_dump\s+\S+)")
FLAG_RE = re.compile(r"(esc_2026\{[^}]*\})", re.I)


def log(m):
    print(f"[*] {m}", file=sys.stderr)


def _flip(bits):
    n = (len(bits) // 8) * 8
    return bits[:n].reshape(-1, 8)[:, ::-1].reshape(-1)


def recover_pin(png_bytes):
    import io

    a = np.array(Image.open(io.BytesIO(png_bytes)).convert("RGB"))
    orders = {"row": a.reshape(-1, 3), "col": np.transpose(a, (1, 0, 2)).reshape(-1, 3)}
    for pname, px in orders.items():
        for chans in ([0], [1], [2], [0, 1, 2], [2, 1, 0]):
            for bit in (0, 1):
                bits = ((px[:, chans] >> bit) & 1).reshape(-1).astype(np.uint8)
                for msb in (True, False):
                    b = bits if msb else _flip(bits)
                    by = np.packbits(b).tobytes()
                    m = PIN_RE.search(by[:64])
                    if m:
                        log(f"PIN found via {pname} ch={chans} bit={bit} msb={msb}")
                        return m.group(1).decode()
    raise RuntimeError("no PIN recovered from carrier")


def gray_decode(hexstr):
    out = bytearray()
    for x in bytes.fromhex(hexstr):
        x ^= x >> 1
        x ^= x >> 2
        x ^= x >> 4
        out.append(x & 0xFF)
    return out.decode("latin1")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ip", default="192.168.4.1", help="gateway IP")
    ap.add_argument("--port", required=True, help="serial port, e.g. /dev/ttyUSB0")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument(
        "--retries", type=int, default=5, help="re-pull on reroll/wrong_pin"
    )
    ap.add_argument(
        "--carrier", default="admin.png", help="path to save the carrier PNG"
    )
    args = ap.parse_args()
    base = f"http://{args.ip}"
    s = requests.Session()
    s.trust_env = False  # ignore any proxy; it's a LAN host

    for attempt in range(1, args.retries + 1):
        log(f"attempt {attempt}: pulling carrier /api/admin?raw=1")
        img = s.get(f"{base}/api/admin?raw=1", timeout=10).content
        with open(args.carrier, "wb") as f:
            f.write(img)
        log(f"carrier saved -> {args.carrier} ({len(img)} bytes)")
        pin = recover_pin(img)
        log(f"PIN = {pin}")
        seq = [int(c) for c in pin]
        r = s.post(f"{base}/api/verify-pin", json={"sequence": seq}, timeout=10).json()
        log(f"verify-pin -> {r}")
        if not r.get("ok"):
            log("wrong_pin/locked -> device likely rerolled; retrying")
            time.sleep(1)
            continue
        vault = s.get(f"{base}/vault", timeout=10).text
        g = GREY_RE.search(vault)
        if not g:
            raise RuntimeError("vault payload not found")
        plain = gray_decode(g.group(1))
        log(f"vault decoded: {plain!r}")
        cmd = CMD_RE.search(plain)
        if not cmd:
            raise RuntimeError(f"no diag_dump command in: {plain!r}")
        token_cmd = cmd.group(1)
        break
    else:
        raise SystemExit("failed to unlock vault after retries")

    import serial

    log(f"opening {args.port} @ {args.baud}")
    with serial.Serial(args.port, args.baud, timeout=1) as ser:
        time.sleep(0.5)
        ser.reset_input_buffer()
        log(f"sending: {token_cmd}")
        ser.write((token_cmd + "\r\n").encode())
        deadline = time.time() + 6
        buf = b""
        while time.time() < deadline:
            buf += ser.read(256)
            fm = FLAG_RE.search(buf.decode("latin1", "replace"))
            if fm:
                print(fm.group(1))
                return
        sys.stderr.write(buf.decode("latin1", "replace") + "\n")
        raise SystemExit("no flag seen in serial output (see dump above)")


if __name__ == "__main__":
    main()
