# CSAW ESC 2026 — Challenge 7: Smart Gateway Escape

**Flag:** `esc_2026{Challenge_7_WiFi_MotionDetection_4ce2942c}`  
**Challenge Points:** 400

- **solver.py** — end-to-end orchestrator: holds the BLE connection open (required: disconnecting relocks the UART), reads the `TELEMETRY` characteristic for the AES key, fetches and decrypts the CSI log from the google drive, bins subcarrier variance to find the UNGUARDED (quiet) window, then drives `CLOCK_SET` on the UART into that window and submits `escape` to grab the flag.
- **plot_window.py** — standalone diagnostic: decrypts the CSI log and plots subcarrier variance over the full day (log scale), with the UNGUARDED window marked, for sanity-checking the window-finding logic before trusting it in the live solve.
- **window.png** — rendered variance-over-day plot with the UNGUARDED window marked.
- **ch7_flag.txt** — recovered flag.
- **result.txt** — captured run log (window selection + flag).
