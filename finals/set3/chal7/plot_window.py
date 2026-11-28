#!/usr/bin/env python3
# pip install cryptography numpy matplotlib
# python plot_window.py log_030.enc --no-title


import argparse
import csv
from datetime import datetime, timedelta, timezone

import matplotlib.dates as mdates
import matplotlib.pyplot as plt
import numpy as np
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

AES_KEY_HEX = "33d61634edf43e6e3a60391f112a9ed519a06c1fae6e15b4ac6b18b83cb762be"

plt.rcParams["font.family"] = "serif"
plt.rcParams["font.serif"] = ["CMU Serif", "Times New Roman", "DejaVu Serif", "Georgia"]
plt.rcParams["mathtext.fontset"] = "cm"


def decrypt(path, key_hex):
    key = bytes.fromhex(key_hex)
    assert len(key) in (16, 24, 32), f"key is {len(key)} bytes"
    raw = open(path, "rb").read()
    assert len(raw) >= 32 and (len(raw) - 16) % 16 == 0, "need IV(16) || CBC ciphertext"
    d = Cipher(algorithms.AES(key), modes.CBC(raw[:16])).decryptor()
    pt = d.update(raw[16:]) + d.finalize()
    pad = pt[-1]
    assert 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad, "bad PKCS#7 (wrong key?)"
    return pt[:-pad]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("enc")
    ap.add_argument(
        "key_hex",
        nargs="?",
        default=AES_KEY_HEX,
        help=f"default: hardcoded key ({AES_KEY_HEX[:8]}...)",
    )
    ap.add_argument("--bin", type=float, default=30.0, help="bin seconds")
    ap.add_argument(
        "--csv", default="log_030.csv", help="where to write the decrypted csv"
    )
    ap.add_argument("--out", default="window.png", help="output plot file")
    ap.add_argument(
        "--threshold", type=float, default=1e-2, help="UNGUARDED threshold line (var)"
    )
    ap.add_argument(
        "--no-marker",
        action="store_true",
        help="skip the marker, just plot raw variance",
    )
    ap.add_argument(
        "--no-title",
        action="store_true",
        help="omit the title (e.g. for a LaTeX figure with its own caption)",
    )
    a = ap.parse_args()

    open(a.csv, "wb").write(decrypt(a.enc, a.key_hex))

    binms = int(a.bin * 1000)
    cur, bucket = None, []
    centers, variances = [], []

    def flush(k):
        if bucket:
            v = (
                np.stack(bucket).var(axis=1).mean()
            )  # var across subcarriers, mean over samples in bin
            centers.append(k * binms + binms // 2)
            variances.append(v)

    with open(a.csv, newline="") as f:
        for r in csv.DictReader(f):
            k = int(r["timestamp_ms"]) // binms
            if cur is not None and k != cur:
                flush(cur)
                bucket.clear()
            cur = k
            bucket.append(np.fromstring(r["amplitudes"].strip('"[]'), sep=","))
    flush(cur)

    centers = np.array(centers)  # ms
    variances = np.array(variances)
    epochs_s = centers // 1000
    times = [datetime.fromtimestamp(int(e), timezone.utc) for e in epochs_s]

    best_idx = int(np.argmin(variances))
    best_epoch = int(epochs_s[best_idx])
    best_var = variances[best_idx]
    best_dt = times[best_idx]
    best_time_str = best_dt.strftime("%H:%M:%S")
    day_str = best_dt.strftime("%Y-%m-%d")

    print(
        f"escape epoch : {best_epoch}   ({best_dt.strftime('%Y-%m-%d %H:%M:%S')} UTC)"
    )
    print(f"min variance : {best_var:.6f}")

    fig, ax = plt.subplots(figsize=(14, 5))
    ax.plot(times, variances, linewidth=0.8, color="#3b82f6")
    ax.set_yscale("log")

    ax.axhline(
        a.threshold,
        color="#ef4444",
        linestyle="--",
        linewidth=1.3,
        label="UNGUARDED threshold (var → 0)",
    )

    if not a.no_marker:
        ax.annotate(
            f"{best_time_str} UTC\nepoch {best_epoch}",
            xy=(best_dt, best_var * 1.3),
            xytext=(40, 55),
            textcoords="offset points",
            ha="left",
            va="bottom",
            fontsize=10,
            color="#ef4444",
            fontweight="bold",
            arrowprops=dict(
                arrowstyle="-|>", color="#ef4444", linewidth=1.3, mutation_scale=14
            ),
        )

    ax.xaxis.set_major_locator(mdates.HourLocator(interval=2))
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
    fig.autofmt_xdate(rotation=0, ha="center")

    day_start = datetime(best_dt.year, best_dt.month, best_dt.day, tzinfo=timezone.utc)
    day_end = day_start + timedelta(days=1)
    ax.set_xlim(day_start, day_end)

    ax.set_xlabel(f"time of day — {day_str} UTC")
    ax.set_ylabel("subcarrier variance (log)")
    if not a.no_title:
        span_hours = (times[-1] - times[0]).total_seconds() / 3600.0
        ax.set_title(
            f"Ch7: Wi-Fi CSI subcarrier variance over {span_hours:.0f} h (log_030) — motion energy vs time"
        )
    ax.legend(loc="upper right")
    ax.grid(alpha=0.3, which="both")
    fig.tight_layout()
    fig.savefig(a.out, dpi=600, bbox_inches="tight")
    print(f"saved plot -> {a.out}")


if __name__ == "__main__":
    main()
