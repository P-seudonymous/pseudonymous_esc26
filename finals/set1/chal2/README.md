# CSAW ESC 2026 — Challenge 2: EEPROM Secrets

**Flag:** `esc_2026{eeprom_master_ce583cd74a2a2b63}`  
**Challenge Points:** 200

- **solver.py** — over serial, dumps the gateway's EEPROM config DB (`dump_eeprom`), auto-recovers the per-byte XOR key from the guaranteed-null padding in each record's name field, decodes the gateway table to find `Master_GW`'s MAC suffix and status byte, forges an RFID block with the master's value, writes it to the card via `write_block` while the card is tapped, then taps again to trigger the access check and capture the `esc_2026{…}` flag from the gateway's response.
- **result.txt** — captured run log (XOR key recovery, decoded gateway table, forged block write, and the granted-access response containing the flag).
