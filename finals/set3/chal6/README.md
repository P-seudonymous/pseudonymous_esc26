# CSAW ESC 2026 — Challenge 6: Silicon Badge

**Flag:** `esc_2026{silicon_badge_e3e77acd}`  
**Challenge Points:** 450

- **solver.py** — end-to-end: imports `ble_passkey_solver`, recovers the passkey + reads the riddle, submits the quote author on the UART, and grabs the `esc_2026{…}` flag.
- **ble_passkey_solver.py** — recovers the per-boot BLE passkey via the LE SC Passkey-Entry abort-round oracle and reads the gated characteristic (the unintended protocol break); also importable as `recover()`.
- **intended-solver.py** — the intended keystream-reuse solve: known-plaintext on card block 8 → keystream `K` → XOR-decrypts the `my_keys` vault to reveal every stored secret (incl. the BLE passkey) and the rail's decoy flags.
- **result.txt** — captured run log (end-to-end solve + flag).
- **result_ble_passkey.txt** — captured run log of the BLE passkey recovery path.
