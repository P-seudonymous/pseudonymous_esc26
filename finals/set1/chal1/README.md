# CSAW ESC 2026 — Challenge 1: Serial Gateway

**Flag:** `esc_2026{Challenge_1_UART_cli_0531855413007ba3}`  
**Challenge Points:** 100

- **solver.py** — end-to-end black-box solve: reads the MAC suffix from `get_mac`, walks the UART command parser as a prefix oracle (DFS over Σ) to recover the gated command `mode developer --help`, unlocks developer mode with the device-disclosed suffix, harvests `log1..log100`, extracts the runtime-named flag command `claim_flag_uart_s1`, and prints the `esc_2026{…}` flag; pulses `DTR/RTS` between dead probes to curb the doubling rate-limit penalty.
- **result.txt** — captured run output: discovery query count, recovered command + suffix, and the final `esc_2026{…}` flag.
