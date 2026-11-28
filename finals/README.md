# CSAW ESC 2026 - Final Report & Solvers, Team Pseudonymous.

Automated, black-box solutions for all **7 challenges** of the final phase of the
CSAW Embedded Security Challenge (ESC) 2026, targeting an ESP32-based **Smart Home
Edge Gateway** (IdeaSpark board). Every challenge is attacked as a black box — all
findings derive solely from the device's own responses across its exposed interfaces
(UART serial console, RFID/MFRC522, I²C EEPROM, Wi-Fi/UDP, HTTP, and BLE).

The accompanying writeup is **[`pseudonymous_CSAW_ESC_26_FINAL_REPORT.pdf`](./pseudonymous_CSAW_ESC_26_FINAL_REPORT.pdf)**

> **Note on flags:** each ESP32 board emits a *distinct* flag derived at grant-time
> from its own eFuse MAC. The `esc_2026{…}` values quoted in this repo and in the
> per-challenge READMEs are the ones recovered from the organizers' IdeaSpark board;
> your board will print a different (but structurally identical) flag.

---


## Challenge overview

| Set | Dir | Challenge | Surface | Points | Flag |
|-----|-----|-----------|---------|:------:|------|
| 1 | `set1/chal1` | Serial Gateway  | UART prefix-oracle | 100 | `esc_2026{Challenge_1_UART_cli_0531855413007ba3}` |
| 1 | `set1/chal2` | EEPROM Secrets  | RFID / XOR forgery | 200 | `esc_2026{eeprom_master_ce583cd74a2a2b63}` |
| 2 | `set2/chal3` | Airwave Template | Wi-Fi/UDP SSTI | 200 | `esc_2026{ss7i_udp_pivot_3ff2030b412b405a}` |
| 2 | `set2/chal4` | Hidden Portal   | HTTP + LSB stego | 250 | `esc_2026{50_shades_of_grey_6edfab50bf9cd4fb}` |
| 2 | `set2/chal5` | Minions Lockout | I²C bus glitch | 350 | `esc_2026{minions_lockout_04a7101d5f84326a}` |
| 3 | `set3/chal6` | Silicon Badge   | BLE passkey / keystream | 450 | `esc_2026{silicon_badge_e3e77acd}` |
| 3 | `set3/chal7` | Smart Gateway Escape | Wi-Fi CSI side-channel | 400 | `esc_2026{Challenge_7_WiFi_MotionDetection_4ce2942c}` |

Each challenge directory has its **own `README.md`** describing that solve in detail,
the `solver.py` that performs it, a `result.txt` capturing a real run, plus any
challenge-specific assets. Start there for the per-challenge story; this file is the
top-level map and setup guide.

---

## Directory layout

```
finals/
├── README.md
├── pseudonymous_CSAW_ESC_26_FINAL_REPORT.pdf
├── challenges/
│   ├── SET 1/
│   │   ├── firmware/
│   │   │   ├── 1-serial/
│   │   │   │   └── 1-serial_merged.bin
│   │   │   └── 2-eeprom/
│   │   │       └── 2-eeprom_merged.bin
│   │   ├── img/
│   │   │   ├── Ch1.png
│   │   │   └── Ch2.png
│   │   └── README.md
│   ├── SET 2/
│   │   ├── firmware/
│   │   │   ├── 3-udp/
│   │   │   │   └── 3-udp_merged.bin
│   │   │   ├── 4-web/
│   │   │   │   └── 4-web_merged.bin
│   │   │   └── 5-lockout/
│   │   │       ├── 5-lockout_merged.bin
│   │   │       └── minions_wordlist.txt
│   │   ├── img/
│   │   │   ├── Ch3.jpg
│   │   │   ├── Ch4.jpg
│   │   │   └── Ch5.png
│   │   └── README.md
│   ├── SET 3/
│   │   ├── firmware/
│   │   │   ├── 6-badge/
│   │   │   │   └── 6-badge_merged.bin
│   │   │   └── 7-gateway-escape/
│   │   │       ├── 7-gateway-escape_merged.bin
│   │   │       └── google_drive_link.txt
│   │   ├── img/
│   │   │   ├── Ch6.jpg
│   │   │   └── Ch7.png
│   │   └── README.md
│   └── setup/
│       ├── firmware/
│       │   └── 0-bist_merged.bin
│       └── README.md
├── set1/                         # Set 1 — serial interface
│   ├── chal1/  Serial Gateway
│   │   ├── README.md
│   │   ├── solver.py             # UART prefix-oracle DFS → developer mode → flag
│   │   └── result.txt            # captured run (query count, command, flag)
│   └── chal2/  EEPROM Secrets
│       ├── README.md
│       ├── solver.py             # dump EEPROM → recover XOR key → forge RFID block → flag
│       └── result.txt
│
├── set2/                         # Set 2 — network & peripheral-bus
│   ├── chal3/  Airwave Template
│   │   ├── README.md
│   │   ├── solve.py              # UDP SSTI ({{config}}) → diag_dump over UART → flag
│   │   └── result.txt
│   ├── chal4/  Hidden Portal
│   │   ├── README.md
│   │   ├── solver.py             # pull /api/admin image → LSB stego PIN → Gray vault → flag
│   │   ├── admin.png             # diagnostic carrier image (PIN hidden in pixels)
│   │   └── result.txt
│   └── chal5/  Minions Lockout
│       ├── README.md
│       ├── solver.py             # Nano SCL glitch + 158² name-pair UART sweep → flag
│       ├── manual-brute.py       # operator-driven (one pair per keypress) PoC
│       ├── nano.ino              # Arduino Nano glitch-trigger firmware ('G' → pull SCL low)
│       ├── minions_wordlist.txt  # 158 candidate names (key = name-name)
│       ├── nano-snippet.png      # reference wiring / firmware image
│       └── results.txt
│
└── set3/                         # Set 3 — Bluetooth Low Energy
    ├── chal6/  Silicon Badge
    │   ├── README.md
    │   ├── solver.py             # end-to-end: recover passkey → read riddle → author → flag
    │   ├── ble_passkey_solver.py # BLE passkey via LE-SC abort-round oracle (importable)
    │   ├── intended-solver.py    # intended keystream-reuse solve (card block 8 → vault)
    │   ├── result.txt
    │   ├── result_ble_passkey.txt
    │   └── __pycache__/          # (generated; safe to delete)
    └── chal7/  Smart Gateway Escape
        ├── README.md
        ├── solver.py             # BLE TELEMETRY key → decrypt CSI → find quiet window → escape
        ├── plot_window.py        # standalone: plot subcarrier variance over the day
        ├── log_030.enc           # encrypted CSI log (AES-256-CBC)
        ├── log_030.csv           # decrypted CSI log
        ├── logs/log_030.csv
        ├── ch7_flag.txt
        ├── window.png            # rendered variance plot (UNGUARDED window marked)
        └── result.txt
```

---

## Python requirements

All solvers run on **Python 3.8+** (chal6 was developed against 3.14). The scripts
mix third-party packages with the standard library. Install the third-party ones:

```bash
python -m pip install pyserial requests numpy pillow matplotlib bleak cryptography pexpect
```

Or via a `requirements.txt`:

```text
pyserial        # all serial/UART solvers (imported as `serial`)
requests        # chal4 (HTTP to the gateway dashboard)
numpy           # chal4, chal7, plot_window
pillow          # chal4 (imported as `PIL`; LSB steganography on admin.png)
gdown           # chal7 (to download and fetch the CSI log using the gdrive link)
matplotlib      # chal7 plot_window (variance-over-day plot)
bleak           # chal7 (BLE GATT client)
cryptography    # chal7 (AES-256-CBC decryption of the CSI log)
pexpect         # chal6 (drives bluetoothctl / btmon)
```

### What each package is for

| Package | pip name | Used by |
|---------|----------|---------|
| `serial`     | `pyserial` | chal1, chal2, chal3, chal4, chal5, chal6, chal7 |
| `requests`   | `requests` | chal4 |
| `numpy`      | `numpy` | chal4, chal7, chal7/plot_window |
| `PIL`        | `pillow` | chal4 |
| `gdown`      | `gdown`  | chal7 |
| `matplotlib` | `matplotlib` | chal7/plot_window |
| `bleak`      | `bleak` | chal7 |
| `cryptography` | `cryptography` | chal7, chal7/plot_window |
| `pexpect`    | `pexpect` | chal6 |

Standard-library-only (no install needed): `argparse`, `asyncio`, `csv`, `datetime`,
`itertools`, `json`, `os`, `re`, `select`, `socket`, `struct`, `subprocess`, `sys`,
`termios`, `time`, `tty`, `pathlib`.

> A virtualenv is recommended:
> ```bash
> python -m venv .venv && source .venv/bin/activate
> python -m pip install pyserial requests numpy pillow matplotlib bleak cryptography pexpect
> ```

### System / OS requirements

These challenges touch real hardware and OS-level interfaces:

- **Linux** is assumed throughout (raw sockets, BlueZ, serial device paths).
- **chal3** opens an `AF_PACKET` raw socket → run with **root** (`sudo`) and a Wi-Fi
  interface (e.g. `wlan0`) associated to the gateway's SoftAP.
- **chal5** uses `termios`/`tty` (POSIX only) for the manual brute PoC, and needs an
  **Arduino Nano** flashed with `nano.ino` wired to the I²C SCL line.
- **chal6** needs **Linux + BlueZ** command-line tools (`bluetoothctl`, `btmon`) on
  `PATH` and must run as **root**; `pexpect` drives them.
- Serial access needs permission on the device node — either run with `sudo` or add
  your user to the `dialout` group (`sudo usermod -aG dialout $USER`, then re-login).

---

## How to run

Every solver is a standalone CLI. Flags vary per challenge; the most common one is
`--port` (the ESP32's serial device, e.g. `/dev/ttyUSB0`). Typical invocations:

```bash
# Set 1
python set1/chal1/solver.py --port /dev/ttyUSB0 --suffix 0FE0CC
python set1/chal2/solver.py --port /dev/ttyUSB0

# Set 2
sudo python set2/chal3/solve.py   --iface wlan0 --serial /dev/ttyUSB0   # raw socket → root
python      set2/chal4/solver.py  --port /dev/ttyUSB0                    # auto-pulls admin.png
python      set2/chal5/solver.py  --esp /dev/ttyUSB0 --nano /dev/ttyUSB1 # Nano = glitch trigger
# chal5 manual proof-of-concept (one candidate per keypress):
python      set2/chal5/manual-brute.py --esp /dev/ttyUSB0 --nano /dev/ttyUSB1

# Set 3
sudo python set3/chal6/solver.py                       # BLE path, auto-detects port (root)
sudo python set3/chal6/ble_passkey_solver.py           # headline BLE-only passkey recovery
python      set3/chal6/intended-solver.py              # intended keystream-reuse solve (serial)
python      set3/chal7/solver.py --port /dev/ttyUSB0 --log-file log_030.enc
python      set3/chal7/plot_window.py log_030.enc      # diagnostic variance plot → window.png
```

Run each `solver.py` from **inside its own challenge directory** when it reads a local
asset (chal4 `admin.png`, chal5 `minions_wordlist.txt`, chal6 imports
`ble_passkey_solver`, chal7 `log_030.enc`), e.g.:

```bash
cd set3/chal7 && python solver.py --port /dev/ttyUSB0 --log-file log_030.enc
```

Use `-h`/`--help` on any script to see its full option set (ports, timeouts, tuning):

```bash
python set2/chal5/solver.py --help
```

### Inspecting results without hardware

You don't need the board to read the captured evidence — open the `result.txt`
(or `results.txt`) in each challenge dir for a real run log, and view the generated
images directly:

```bash
cat set1/chal1/result.txt
xdg-open set2/chal4/admin.png
xdg-open set3/chal7/window.png
```
