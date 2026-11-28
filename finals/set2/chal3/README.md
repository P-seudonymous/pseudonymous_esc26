# CSAW ESC 2026 — Challenge 3: Airwave Template

**Flag:** `esc_2026{ss7i_udp_pivot_3ff2030b412b405a}`  
**Challenge Points:** 200

- **solve.py** — automated solve: confirms SSTI via the `{{7*7}}` result, sends `{{config}}` to receive `{{secret_cmd}}` which yields the cmd `diag_dump` and token `e5pmXS`, then submits it over UART and grabs the flag. (Opens an `AF_PACKET` raw socket — run with `sudo` and a Wi-Fi interface associated to the gateway SoftAP.)
- **result.txt** — captured run log (progress + winning pair / flag).
