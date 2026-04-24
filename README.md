# Securing the Grid

**Simulated Modbus SCADA Environments and Replay Attack Mitigation**

A hands-on talk and lab for the **2026 Midwest OT Cybersecurity Summit**. Attendees spin up a simulated data center SCADA environment on a laptop, perform Modbus reconnaissance against virtual BMS / CRAC / EPMS devices, and execute a replay-style attack against a running Ignition SCADA — then walk through the detection and mitigation levers that stop these attacks in the real world.

- **Speaker:** Neil Brandon
- **Session length:** 45 minutes (talk + guided lab)
- **Audience:** Students and OT / ICS practitioners
- **Depth:** Intermediate, hands-on

---

## What's in this repo

| Path | Purpose |
|------|---------|
| `Presentation/` | Talk materials — outline, slide deck (PDF/PPTX), and speaker sketches. Source outline is maintained in markdown for Gamma import. |
| `env/` | The full lab environment — `docker-compose.yml`, simulated Modbus devices (`virtual_device/`), and the attacker host payloads (`netshoot/`). |
| `ModbusMaps/` | Register maps for the simulated BMS, cooling, and EPMS devices in both markdown and PDF form. Used during the recon portion of the lab. |
| `gateway_backup/` | Ignition gateway backup (`.gwbk`) with the pre-built Perspective SCADA project the lab points at. |

---

## Lab prerequisites

Attendees need:

- **Docker Desktop** (Windows / macOS) or Docker Engine (Linux)
- **Git**
- A laptop that can run ~6 containers comfortably (Ignition is the heaviest)

---

## Quick start

```bash
git clone https://github.com/NeilBrandon/MOCS_2026
cd MOCS_2026/env
docker compose up -d
docker compose ps
```

You should see `bms`, `cooling`, `epms`, `ignition`, `redis`, and `netshoot` running.

Then open the SCADA client:

```
http://localhost:8088/data/perspective/client/DataCenterSCADA
```

To drop into the attacker host:

```bash
docker exec -it netshoot bash
```

From there the lab scripts live in `/root` (mounted from `env/netshoot/`):

- `ping_scan.sh` — network sweep for TCP/502 listeners
- `modbus_identity.py` — Function 43 device identification
- `console_scada.py` — a parallel "shadow SCADA" built from recon output
- `write_bms.py` — overwrite BMS setpoints to demonstrate control-level mismatch
- `pwn_cool.py` — a FrostyGoop-style impact example against the cooling controller

---

## Lab architecture

The `env/` compose stack builds a self-contained OT segment on a single `backend-net` bridge:

- **Three simulated Modbus servers** (`bms`, `cooling`, `epms`) — Python `pymodbus` servers backed by Redis, each loaded with a realistic register map for its device class.
- **Ignition 8.3** — the "real" SCADA the operator sees, already wired to the three devices via the Modbus driver, with the `DataCenterSCADA` Perspective project restored from `gateway_backup/backup.gwbk`.
- **Redis** — shared state for the virtual devices so setpoint writes ripple across process variables the way they would in a real plant.
- **netshoot** — the attacker foothold. No Modbus tooling is pre-installed beyond what the scripts bring; this is the box a red-teamer would land on after pivoting from IT.

---

## Session outline

1. Speaker intro (2 min)
2. Lab setup and prerequisites (5 min)
3. Data center OT primer — BMS, CRAC/CRAH, EPMS, critical metrics, target-value analysis (5 min)
4. Modbus primer — RTU and TCP history, function codes, why it still matters in 2026 (10 min)
5. Recon — how a controls engineer (and an attacker) builds register-map context (10 min)
6. Live recon demo — enumeration, Function 43 identity, shadow SCADA, setpoint write, cooling knockdown (5 min)
7. Detection, mitigation, and takeaways — passive monitoring, segmentation, vendor pressure (10 min)
8. Q&A (2 min)

The authoritative version is in [`Presentation/outline.md`](Presentation/outline.md).

---

## Safety and scope

Everything in this repo targets the **simulated** devices in `env/virtual_device/`. Do not point any of these scripts at equipment you do not own and have explicit written authorization to test. Modbus has no authentication — "it worked" is not evidence that you were allowed to do it.

---

## References

- Modbus Application Protocol Specification V1.1b3 — Modbus Organization
- Modbus/TCP Security Specification (2018) — Modbus Organization
- MITRE ATT&CK for ICS — T0855 (Unauthorized Command Message), T0856 (Spoof Reporting Message)
- NIST SP 800-82r3 — Guide to Operational Technology (OT) Security
- pymodbus — https://pymodbus.readthedocs.io

---

## Contact

Questions, corrections, or want to run this lab at your own event? Reach out on LinkedIn or file an issue on this repo.
