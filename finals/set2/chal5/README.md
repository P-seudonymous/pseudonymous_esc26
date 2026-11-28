# CSAW ESC 2026 — Challenge 5: Minions Lockout

**Flag:** `esc_2026{minions_lockout_04a7101d5f84326a}`  
**Challenge Points:** 350

- **solver.py** — automated solve: drives the Nano glitch trigger (`'G'` per guess) and sweeps the full ordered `158²` name-pair space over the UART CLI, dodging the 8 s tamper watchdog, until a guess returns `unlocked` + the `esc_2026{…}` flag.
- **manual-brute.py** — operator-driven version (one pair per keypress); used to demonstrate the attack by hand — hold/break SCL, step through candidates, watch them return `denied` without ever locking. Proof of concept, not the full sweep.
- **nano.ino** — Arduino Nano firmware: on byte `'G'` it pulls **SCL low** (open-drain, 100 Ω series) for ~150 ms to force the I²C master past its clock-stretch timeout so the EEPROM strike-counter write aborts (fail-open), then releases before the watchdog poll.
- **minions_wordlist.txt** — the 158 candidate names; the key is `name-name` drawn from this list.
- **nano-snippet.png** — reference image of the Nano trigger wiring / firmware.
- **results.txt** — captured run log (progress + winning pair / flag).
