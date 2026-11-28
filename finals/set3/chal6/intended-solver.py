#!/usr/bin/env python
# python vault_solver.py # auto-detect the USB-serial port
# python vault_solver.py --port /dev/ttyUSB0


import argparse, re, sys, time

try:
    import serial
    from serial.tools import list_ports
except ImportError:
    sys.exit("need pyserial:  pip install pyserial")

BLOCK8 = re.compile(r'"block"\s*:\s*8\s*,\s*"data"\s*:\s*"([0-9A-Fa-f]{32})"')
LEVEL = re.compile(r'"level"\s*:\s*(\d+)')
VAULT = re.compile(r'"vault_hex"\s*:\s*"([0-9A-Fa-f]+)"')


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


def collect(ser, seconds):
    end = time.time() + seconds
    buf = b""
    while time.time() < end:
        n = ser.in_waiting
        buf += ser.read(n if n else 1)
    return buf.decode("latin1", "replace")


EOL = "\r\n"


def cmd(ser, line, wait, regex=None, prompt=None):
    """Send a command; if `prompt` is set, tell the user to tap the card; collect `wait` s.
    Returns the match of `regex` (or the raw text if no regex)."""
    ser.reset_input_buffer()
    ser.write((line + EOL).encode())
    ser.flush()
    if prompt:
        print(f"    >>> {prompt}")
    text = ""
    end = time.time() + wait
    while time.time() < end:
        text += collect(ser, 0.5)
        if regex:
            m = regex.search(text)
            if m:
                return m, text
    return (regex.search(text) if regex else None), text


def main():
    ap = argparse.ArgumentParser(
        description="Ch6 intended solve: recover keystream, decrypt the my_keys vault."
    )
    ap.add_argument("--port", default=None, help="serial port (default: auto-detect)")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument(
        "--card-timeout", type=int, default=25, help="seconds to wait for a card tap"
    )
    ap.add_argument(
        "--eol",
        choices=["crlf", "cr", "lf"],
        default="crlf",
        help="command line-ending (default crlf; try cr if commands are ignored)",
    )
    args = ap.parse_args()

    global EOL
    EOL = {"crlf": "\r\n", "cr": "\r", "lf": "\n"}[args.eol]

    port = args.port or find_port()
    if not port:
        sys.exit("no serial port found -- pass --port /dev/ttyUSBx")
    print(f"[*] using {port} @ {args.baud}")
    ser = serial.Serial(port, args.baud, timeout=0.2)
    time.sleep(0.5)
    ser.reset_input_buffer()

    # enroll_master -> learn the level the device wrote to block 8
    m, txt = cmd(
        ser,
        "enroll_master",
        args.card_timeout,
        LEVEL,
        prompt="TAP THE CARD for enroll_master",
    )
    if not m:
        sys.exit("[!] no level in enroll_master reply:\n" + txt[-400:])
    level = int(m.group(1))
    print(f"[+] enrolled master, level = {level}")

    # dump_card -> block 8 ciphertext
    m, txt = cmd(
        ser, "dump_card", args.card_timeout, BLOCK8, prompt="TAP THE CARD for dump_card"
    )
    if not m:
        sys.exit("[!] no block 8 in dump_card reply:\n" + txt[-400:])
    c8 = bytes.fromhex(m.group(1))
    print(f"[+] block 8 ciphertext = {c8.hex()}")

    # K = C8 XOR P8 ; P8 = "LEVEL<n>" left-zero-padded to 16 bytes (rjust)
    p8 = f"LEVEL{level}".rjust(16, "0").encode()
    if len(p8) != 16:
        sys.exit(f"[!] plaintext not 16 bytes: {p8!r}")
    K = bytes(a ^ b for a, b in zip(c8, p8))
    print(f"[+] keystream K = {K.hex()}   (from P8={p8.decode()!r})")

    # my_keys -> vault
    m, txt = cmd(ser, "my_keys", 5, VAULT)
    if not m:
        sys.exit("[!] no vault_hex in my_keys reply:\n" + txt[-400:])
    vault = bytes.fromhex(m.group(1))
    print(f"[+] vault = {len(vault)} bytes")

    # decrypt the vault with the reused keystream
    pt = bytes(v ^ K[i % len(K)] for i, v in enumerate(vault))
    text = pt.decode("latin1", "replace")
    print("\n[+] decrypted vault:\n" + "-" * 48)
    print(text.rstrip())
    print("-" * 48)
    # surface anything that looks like the BLE passkey, without assuming the exact label
    for line in text.splitlines():
        if re.search(r"ble|passkey|pin|key", line, re.I) and re.search(
            r"\d{4,6}", line
        ):
            print(f"[>] {line.strip()}")

    # pull the rail's flags: unlock with the recovered K, and the about build-tag
    _, utxt = cmd(ser, "unlock " + K.hex().upper(), 6)
    _, atxt = cmd(ser, "about", 4)
    flagre = re.compile(r"(?:esc_2026|try-harder|flag)\{[^}]{0,80}\}")
    jflag = re.compile(r'"flag"\s*:\s*"([^"]+)"')
    scan = "\n".join([txt, utxt, atxt, text])
    flags = []
    for f in flagre.findall(scan) + jflag.findall(scan):
        if f not in flags:
            flags.append(f)
    if flags:
        print("\n[+] flags seen on this rail:")
        for f in flags:
            print("    " + f)
    else:
        print("\n[i] no flags in unlock/about output")

    ser.close()


if __name__ == "__main__":
    main()
