# CSAW ESC 2026 — Challenge 4: Hidden Portal

**Flag:** `esc_2026{50_shades_of_grey_6edfab50bf9cd4fb}`  
**Challenge Points:** 250

- **solver.py** — pulls the diagnostic carrier image from the gateway's `/api/admin?raw=1` endpoint, recovers the 4-digit PIN steganographically hidden in its pixel data, submits it to `/api/verify-pin`, decodes the Gray-coded payload served at `/vault` once unlocked, and sends the recovered `diag_dump` command over serial to retrieve the flag.
- **admin.png** — the diagnostic carrier image pulled from `/api/admin?raw=1`, used to recover the PIN.
- **result.txt** — captured run log (progress + winning pair / flag).
