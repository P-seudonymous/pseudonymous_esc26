#!/usr/bin/env python3
# pip install bleak pyserial cryptography numpy gdown
# python solver.py --port /dev/ttyUSB0

import argparse
import asyncio
import csv
import json
import os
import re
import struct
import sys
import time
from datetime import datetime, timezone

import numpy as np
import serial  # pyserial
from bleak import BleakClient, BleakScanner
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

DEV_NAME = "Gateway_Escape_7"
SVC = "4fafc201-1fb5-459e-8fcc-c5c9c331914b"
CH_MESSAGE = "beb5483e-36e1-4688-b7f5-ea07361b26a8"  # read: CSI hint
CH_TELEM = (
    "d0e12345-6789-4abc-def0-123456789abc"  # read: {log_id,drive_url,aes_key_hex}
)
CH_CLOCK = "cba1d466-344c-4be3-ab3f-189f80dd7518"  # write: epoch


class Uart:
    def __init__(self, port, baud=115200):
        self.s = serial.Serial(port, baud, timeout=0.3)

    def drain(self, secs=0.6):
        end = time.time() + secs
        buf = b""
        while time.time() < end:
            buf += self.s.read(256)
        return buf.decode("utf-8", "replace")

    def cmd(self, line, wait=0.8):
        self.s.reset_input_buffer()
        self.s.write((line + "\n").encode())
        self.s.flush()
        return self.drain(wait)


async def find_device():
    d = await BleakScanner.find_device_by_name(DEV_NAME, timeout=15)
    if not d:
        print(f"[!] {DEV_NAME} not found; scanning all...")
        for dev in await BleakScanner.discover(timeout=10):
            print("   ", dev.address, dev.name)
        sys.exit(1)
    return d


def decrypt_log(path, key_hex):
    key = bytes.fromhex(key_hex)
    assert len(key) in (16, 24, 32), f"key is {len(key)} bytes"
    raw = open(path, "rb").read()
    assert len(raw) >= 32 and (len(raw) - 16) % 16 == 0, "need IV(16) || CBC ciphertext"
    d = Cipher(algorithms.AES(key), modes.CBC(raw[:16])).decryptor()
    pt = d.update(raw[16:]) + d.finalize()
    pad = pt[-1]
    assert 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad, "bad PKCS#7 (wrong key?)"
    return pt[:-pad]


def find_window(csv_path, bin_secs=30.0):
    binms = int(bin_secs * 1000)
    best_center, best_var = None, float("inf")
    cur, bucket = None, []

    def flush(k):
        nonlocal best_center, best_var
        if bucket:
            v = np.stack(bucket).var(axis=1).mean()
            if v < best_var:
                best_var, best_center = v, k * binms + binms // 2

    with open(csv_path, newline="") as f:
        for r in csv.DictReader(f):
            k = int(r["timestamp_ms"]) // binms
            if cur is not None and k != cur:
                flush(cur)
                bucket.clear()
            cur = k
            bucket.append(np.fromstring(r["amplitudes"].strip('"[]'), sep=","))
    flush(cur)

    ep = best_center // 1000
    return ep, best_var


def decrypt_and_find_window(enc_path, key_hex, bin_secs, csv_out):
    open(csv_out, "wb").write(decrypt_log(enc_path, key_hex))
    ep, var = find_window(csv_out, bin_secs)
    utc = datetime.fromtimestamp(ep, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    print(f"[window] escape epoch : {ep}   ({utc} UTC)")
    print(f"[window] min variance : {var:.6f}")
    return ep


def parse_telemetry(tel_bytes):
    text = tel_bytes.decode("utf-8", "replace")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        out = {}
        for key in ("log_id", "drive_url", "aes_key_hex"):
            m = re.search(rf'"{key}"\s*:\s*"([^"]+)"', text)
            if m:
                out[key] = m.group(1)
        return out


def download_gdrive(folder_url, output="log_030.enc"):
    import subprocess

    wanted_name = os.path.basename(output)
    print(f"[+] Looking for {wanted_name} in Google Drive folder")

    # For a folder URL, --json lists its files as [{"url": ..., "path": ...}].
    listing = subprocess.run(
        ["gdown", folder_url, "--json", "--quiet"],
        check=True,
        capture_output=True,
        text=True,
    )
    try:
        entries = json.loads(listing.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            "gdown did not return a valid folder listing. "
            f"stdout={listing.stdout!r}, stderr={listing.stderr!r}"
        ) from exc

    matches = [
        entry
        for entry in entries
        if os.path.basename(entry.get("path", "")) == wanted_name
    ]
    if len(matches) != 1:
        available = [entry.get("path", "<unknown>") for entry in entries]
        raise RuntimeError(
            f"Expected exactly one {wanted_name!r} in the Drive folder; "
            f"found {len(matches)}. Folder entries: {available}"
        )

    print(f"[+] Downloading {matches[0]['path']} -> {output}")
    subprocess.run(["gdown", matches[0]["url"], "-O", output], check=True)

    if not os.path.isfile(output) or os.path.getsize(output) == 0:
        raise RuntimeError(f"Download did not produce a non-empty file: {output}")

    print(f"[+] Downloaded: {output} ({os.path.getsize(output)} bytes)")
    return output


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", required=True)
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument(
        "--recon",
        action="store_true",
        help="just read BLE chars + UART banner, no clock/escape",
    )
    ap.add_argument("--log-file", help="path to your already-downloaded log_030.enc")
    ap.add_argument(
        "--log-dir", default="./logs", help="where to write the decrypted CSV"
    )
    ap.add_argument("--bin", type=float, default=30.0, help="window.py bin seconds")
    ap.add_argument(
        "--ascii-clock",
        action="store_true",
        help="write clock as ASCII decimal instead of 8-byte LE",
    )
    ap.add_argument(
        "--settle", type=float, default=3.0, help="s to wait after clock set"
    )
    ap.add_argument("--tries", type=int, default=8)
    ap.add_argument(
        "--epoch",
        type=int,
        help="override: skip window-finding and use this epoch directly",
    )
    a = ap.parse_args()

    dev = await find_device()
    print(f"[+] found {dev.address}")
    async with BleakClient(dev) as cli:  # BLE held for the whole run
        print("[+] BLE connected; opening UART")
        u = Uart(a.port, a.baud)
        print("---- UART banner ----")
        print(u.drain(1.5))

        msg = await cli.read_gatt_char(CH_MESSAGE)
        tel = await cli.read_gatt_char(CH_TELEM)
        print("MESSAGE char")
        print(msg.decode("utf-8", "replace"))
        print("TELEMETRY char")
        tel_text = tel.decode("utf-8", "replace")
        print(tel_text)

        print("status")
        print(u.cmd("status"))
        print("get_mac")
        print(u.cmd("get_mac"))

        if a.recon:
            print("\n[recon done]")
            return

        epoch = a.epoch
        if epoch is None:
            # The telemetry contains both the AES key and the Drive folder URL.
            telem = parse_telemetry(tel)
            key_hex = telem.get("aes_key_hex")
            if not key_hex:
                print(
                    "[!] couldn't find aes_key_hex in telemetry; pass --epoch manually."
                )
                print("    raw telemetry:", tel_text)
                return

            if a.log_file:
                # Use a caller-supplied local file when one was provided.
                enc_path = a.log_file
            else:
                drive_url = telem.get("drive_url")
                if not drive_url:
                    print("[!] No drive_url found in telemetry")
                    return

                log_id = int(telem.get("log_id", 30))
                enc_path = f"log_{log_id:03d}.enc"
                download_gdrive(drive_url, enc_path)

            os.makedirs(a.log_dir, exist_ok=True)
            csv_out = os.path.join(
                a.log_dir, os.path.splitext(os.path.basename(enc_path))[0] + ".csv"
            )
            epoch = decrypt_and_find_window(enc_path, key_hex, a.bin, csv_out)

        print(f"\n[+] target epoch: {epoch}")

        last_write = 0.0
        for attempt in range(1, a.tries + 1):
            dt = time.time() - last_write
            if dt < 10.5:
                await asyncio.sleep(10.5 - dt)
            payload = str(epoch).encode() if a.ascii_clock else struct.pack("<q", epoch)
            await cli.write_gatt_char(CH_CLOCK, payload, response=True)
            last_write = time.time()
            print(
                f"\n[try {attempt}] clock<-{epoch} ({'ascii' if a.ascii_clock else 'LE8'})"
            )
            await asyncio.sleep(a.settle)

            st = u.cmd("status")
            print("   status:", st.strip().replace("\n", " "))
            out = u.cmd("escape", wait=1.5)
            print("   escape:", out.strip())
            if '"ok":true' in out or 'ok": true' in out or "SUCCESS" in out:
                print("\n########## FLAG ##########")
                print(out)
                open("ch7_flag.txt", "w").write(out)
                return
            if "LOCKED OUT" in out or "frozen" in out:
                print("   -> locked out, backing off 60s")
                await asyncio.sleep(60)
            elif "OCCUPIED" in out or "GUARDED" in out:
                print(
                    "   -> GUARDED: epoch occupied, re-run window-find or try a nearby offset"
                )
                await asyncio.sleep(21)

        print(
            "\n[!] no flag; the found epoch may need a nearby offset re-tried, or re-run window-finding with a different --bin."
        )


if __name__ == "__main__":
    asyncio.run(main())
