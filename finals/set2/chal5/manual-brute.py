#!/usr/bin/env python3

import argparse
import itertools
import json
import sys
import time
from pathlib import Path
import termios
import tty

import serial


BELL = "\a"


# ============================================================
# JSON PARSING
# ============================================================


def extract_json(data):
    text = data.decode("latin1", "replace")
    decoder = json.JSONDecoder()

    for i, char in enumerate(text):
        if char != "{":
            continue

        try:
            obj, _ = decoder.raw_decode(text[i:])
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass

    return None


def read_json(esp, timeout):
    buf = bytearray()
    deadline = time.monotonic() + timeout

    while time.monotonic() < deadline:
        c = esp.read(256)

        if c:
            buf.extend(c)
            obj = extract_json(buf)

            if obj is not None and "status" in obj:
                return obj

    obj = extract_json(buf)

    return obj if obj is not None else {"raw": buf.decode("latin1", "replace")}


# ============================================================
# TERMINAL INPUT
# ============================================================


def get_char():
    """Read exactly one keypress without requiring Enter."""
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)

    try:
        tty.setcbreak(fd)
        return sys.stdin.read(1)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


# ============================================================
# INITIAL SYNCHRONIZATION
# ============================================================


def anchor(esp):
    print(f"\n{BELL}>>> Press EN/RESET on ESP (waiting for UART CLI active)...")

    esp.reset_input_buffer()
    buf = bytearray()
    deadline = time.monotonic() + 30

    while time.monotonic() < deadline:
        c = esp.read(256)

        if c:
            buf.extend(c)

            if b"UART CLI active" in buf:
                print("\n[i] ESP boot detected.\n")
                return True

    print("\n[!] Boot banner not detected.")
    return False


# ============================================================
# UART TRANSACTION
# ============================================================


def send_command(esp, n1, n2, timeout):
    esp.reset_input_buffer()

    command = f"unlock_key {n1}-{n2}\n"

    esp.write(command.encode())
    esp.flush()

    return read_json(esp, timeout)


# ============================================================
# DISPLAY
# ============================================================


def banner(msg):
    print(f"\n{BELL}{'=' * 54}\n   {msg}\n{'=' * 54}")


# ============================================================
# CANDIDATE FILE
# ============================================================


def load_names(filename):
    path = Path(filename).expanduser()

    if not path.is_file():
        raise FileNotFoundError(f"Candidate file not found: {path}")

    with path.open("r", encoding="utf-8") as f:
        names = [
            line.strip()
            for line in f
            if line.strip() and not line.lstrip().startswith("#")
        ]

    if not names:
        raise ValueError("Candidate file is empty.")

    return names


# ============================================================
# MAIN
# ============================================================


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument("--port", required=True, help="Serial port, e.g. /dev/ttyUSB0")

    parser.add_argument("--baud", type=int, default=115200)

    parser.add_argument("--timeout", type=float, default=0.5)

    parser.add_argument(
        "--names-file",
        default=str(Path(__file__).with_name("names.txt")),
        help="Candidate text file (default: names.txt beside script)",
    )

    args = parser.parse_args()

    # --------------------------------------------------------
    # Load candidates
    # --------------------------------------------------------

    try:
        names = load_names(args.names_file)
    except (OSError, ValueError) as e:
        print(f"[-] {e}")
        return 1

    pairs = list(itertools.product(names, repeat=2))

    total = len(pairs)

    print(f"[i] Loaded {len(names)} names")
    print(f"[i] Total pairs: {total}")
    print(f"[i] Candidate file: {args.names_file}")

    # --------------------------------------------------------
    # Serial initialization
    # --------------------------------------------------------

    esp = serial.Serial(port=None)

    esp.port = args.port
    esp.baudrate = args.baud
    esp.timeout = 0.02
    esp.write_timeout = 1

    esp.dtr = False
    esp.rts = False

    try:
        esp.open()

        print(f"[i] Connected to {args.port}")

        if not anchor(esp):
            return 1

        # ----------------------------------------------------
        # Manual interaction
        # ----------------------------------------------------

        i = 0
        done = 0

        banner("MANUAL MODE\nPress a key to proceed.\nPress Q to quit.")

        while i < total:
            n1, n2 = pairs[i]

            print(f"\n[{i + 1}/{total}] Next pair: {n1}-{n2}")

            print("[ENTER ANY KEY] Send next candidate | [Q] Quit", end=" ", flush=True)

            key = get_char()

            print()

            if key.lower() == "q":
                break

            # ------------------------------------------------
            # One transaction per keypress
            # ------------------------------------------------

            print(f"[>] Sending: unlock_key {n1}-{n2}")

            response = send_command(esp, n1, n2, args.timeout)

            print("[<] Response:")
            print(json.dumps(response, indent=2))

            status = response.get("status")

            if status == "unlocked":
                banner(f"UNLOCKED: {n1}-{n2}\nFLAG: {response.get('flag')}")

                return 0

            if status == "denied":
                i += 1
                done += 1

                print(f"[i] Candidate rejected. Progress: {i}/{total}")

            else:
                # Do not advance automatically on an
                # unexpected response. Operator decides
                # when to retry.
                print(
                    "[!] Candidate index unchanged. Inspect response before proceeding."
                )

        banner(f"STOPPED\nProcessed: {done}\nNext index: {i}/{total}")

        return 0

    except KeyboardInterrupt:
        print("\n[!] Interrupted.")
        return 130

    except serial.SerialException as e:
        print(f"\n[-] Serial error: {e}")
        return 1

    finally:
        if esp.is_open:
            esp.close()
            print("[i] Serial port closed.")


if __name__ == "__main__":
    sys.exit(main())
