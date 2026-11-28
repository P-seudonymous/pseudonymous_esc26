#!/usr/bin/env python
# sudo python solver.py   # auto everything (tap the card twice when prompted)
# sudo python solver.py --answer "Richard Clarke" --port /dev/ttyUSB0
#
# The UART answer gate only opens once the badge's progress (the OLED bar) is full:
#   master enrolled + card read + vault listed + authenticated BLE bond.
# So: open the UART once, hit the three UART milestones, break the BLE passkey via the
# SMP abort-round oracle (ble_passkey_solver), then submit the answer on the same port.

import argparse, re, sys, time

import ble_passkey_solver as bps

try:
    import serial
    from serial.tools import list_ports
except ImportError:
    sys.exit("need pyserial:  pip install pyserial")

FLAGRE = re.compile(r"(?:esc_2026|try-harder|flag)\{[^}]{0,80}\}")
JFLAG = re.compile(r'"flag"\s*:\s*"([^"]+)"')


def find_port():
    cands = list(list_ports.comports())
    for p in cands:
        blob = f"{p.description or ''} {p.manufacturer or ''} {p.product or ''}".lower()
        if any(
            x in blob
            for x in (
                "cp210",
                "ch340",
                "ch910",
                "silicon labs",
                "espressif",
                "usb-serial",
                "usb serial",
                "ft232",
            )
        ):
            return p.device
    for p in cands:
        if any(x in p.device for x in ("ttyUSB", "ttyACM", "usbserial", "usbmodem")):
            return p.device
    return None


def uart_cmd(ser, line, eol, wait, ok_re, prompt=None):
    ser.reset_input_buffer()
    ser.write((line + eol).encode())
    ser.flush()
    if prompt:
        print(f"    >>> {prompt}")
    text, end = "", time.time() + wait
    while time.time() < end:
        n = ser.in_waiting
        text += ser.read(n if n else 1).decode("utf-8", "replace")
        if ok_re.search(text):
            return True, text
    return False, text


def submit_and_grab(ser, answer, eol, wait):
    ser.reset_input_buffer()
    ser.write((answer + eol).encode())
    ser.flush()
    text, end = "", time.time() + wait
    while time.time() < end:
        n = ser.in_waiting
        text += ser.read(n if n else 1).decode("utf-8", "replace")
        real = [
            h
            for h in FLAGRE.findall(text) + JFLAG.findall(text)
            if h.startswith("esc_2026")
        ]
        if real:
            return real[0], text
    hits = FLAGRE.findall(text) + JFLAG.findall(text)
    real = [h for h in hits if h.startswith("esc_2026")]
    return (real[0] if real else (hits[0] if hits else None)), text


def main():
    ap = argparse.ArgumentParser(
        description="Ch6 end-to-end: UART milestones -> BLE passkey (SMP) -> answer on UART -> flag."
    )
    # BLE side (passed through to ble_passkey_solver.recover)
    ap.add_argument("--mac", default=None)
    ap.add_argument("--char", default=None)
    ap.add_argument("--name", default="Silicon_Badge_6")
    ap.add_argument("--hci", type=int, default=0)
    ap.add_argument("--scan", type=float, default=4.0)
    ap.add_argument("--debug", action="store_true")
    # UART side
    ap.add_argument(
        "--answer", default="Richard Clarke", help="text to type at the UART gate"
    )
    ap.add_argument("--port", default=None, help="serial port (default: auto-detect)")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--eol", choices=["crlf", "cr", "lf"], default="crlf")
    ap.add_argument(
        "--card-timeout", type=int, default=20, help="seconds to wait for a card tap"
    )
    ap.add_argument(
        "--uart-wait", type=int, default=6, help="seconds to read the answer reply"
    )
    ap.add_argument(
        "--boot-wait",
        type=float,
        default=4.0,
        help="seconds to wait after opening the UART (covers an auto-reset + boot)",
    )
    args = ap.parse_args()
    eol = {"crlf": "\r\n", "cr": "\r", "lf": "\n"}[args.eol]

    # 0) open the UART ONCE and keep it open for the whole run (opening can reset the
    #    ESP32, which would wipe progress -- so do it first, then wait out the boot)
    port = args.port or find_port()
    if not port:
        sys.exit("[!] no serial port found -- pass --port /dev/ttyUSBx")
    print(f"[*] opening {port} @ {args.baud} (held open for the whole run)")
    ser = serial.Serial(port, args.baud, timeout=0.2)
    time.sleep(args.boot_wait)
    ser.reset_input_buffer()

    try:
        # 1) UART milestones: enroll a master badge, read a block, list the vault
        ok, txt = uart_cmd(
            ser,
            "enroll_master",
            eol,
            args.card_timeout,
            re.compile(r'"event":"enroll_master","ok":true'),
            "TAP THE CARD (enroll_master)",
        )
        if not ok:
            sys.exit("[!] enroll_master failed:\n" + txt[-400:])
        print("[+] master enrolled")
        ok, txt = uart_cmd(
            ser,
            "read_block 8",
            eol,
            args.card_timeout,
            re.compile(r'"event":"read_block","ok":true'),
            "TAP THE CARD (read_block 8)",
        )
        if not ok:
            sys.exit("[!] read_block failed:\n" + txt[-400:])
        print("[+] card block read")
        ok, txt = uart_cmd(
            ser, "my_keys", eol, 5, re.compile(r'"event":"my_keys","ok":true')
        )
        if not ok:
            sys.exit("[!] my_keys failed:\n" + txt[-400:])
        print("[+] vault listed")

        # 2) BLE: recover the passkey via the SMP abort-round oracle -> authenticated bond
        try:
            res = bps.recover(
                mac=args.mac,
                char=args.char,
                name=args.name,
                hci=args.hci,
                scan=args.scan,
                debug=args.debug,
            )
        except PermissionError as e:
            sys.exit(f"[!] {e}  -- run with sudo")
        if not res:
            sys.exit("[!] BLE recovery failed; cannot continue.")
        print(f"\n[+] passkey = {res['passkey']}")

        # 3) answer on the SAME open UART -> flag
        print(f"[*] submitting {args.answer!r} on {port}")
        flag, raw = submit_and_grab(ser, args.answer, eol, args.uart_wait)
        if flag:
            print(f"\n[+][+][+] FLAG: {flag}")
        else:
            print("[!] no flag in UART reply. Full reply:\n" + raw)
    finally:
        ser.close()


if __name__ == "__main__":
    main()
