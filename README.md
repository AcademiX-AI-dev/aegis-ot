# 🛡️ Aegis-OT (v0.3)
**Lightweight SCADA/ICS Cybersecurity & Modbus TCP Simulation Lab**  
*Developed by [AcademiX](https://github.com) — Licensed under GNU GPL v3.0*

---

## 📖 Overview
**Aegis-OT** is a zero-bloat, containerized Industrial Control System (ICS) and Operational Technology (OT) security lab designed for cybersecurity students, researchers, and educators. 

Unlike heavy industrial suites, **v0.2** features a native **10 KB HTML5/Canvas SCADA HMI** backed by a pure Bash Modbus-to-JSON telemetry bridge and a virtual Modbus TCP PLC.

### Architecture
* **Virtual PLC (`aegis_plc`):** Exposes unauthenticated Modbus TCP on `127.0.0.1:5020` (`172.28.0.10` internal).
* **SCADA Web HMI (`aegis_hmi`):** Lightweight `nginx:alpine` container serving a real-time dark-mode control room on `http://localhost:1881`.
* **Telemetry & Physics Engine (`aegis-ot.sh`):** Pure Bash CLI (`nc`, `od`, `printf`) handling packet crafting, register decoding, live monitoring, and optional reactor physics drift.

---

## 🚀 Quick Start

```bash
git clone https://github.com/AcademiX-AI-dev/aegis-ot.git
cd aegis-ot
chmod +x aegis-ot.sh
./aegis-ot.sh install
```

Open **`http://localhost:1881`** in your browser to access the SCADA Control Room.

---

## 🛠️ CLI Commands

| Command | Description |
| :--- | :--- |
| `./aegis-ot.sh install` | Builds the isolated OT network, starts PLC & HMI containers, and launches the telemetry bridge. |
| `./aegis-ot.sh guide` | Displays the interactive lab manual, register map, and progressive attack hints. |
| `./aegis-ot.sh read` | Queries Modbus Holding Registers (`FC 0x03`) and decodes hex values to decimal. |
| `./aegis-ot.sh watch` | Opens a live terminal telemetry dashboard synchronized with the Web HMI. |
| `./aegis-ot.sh sim-start` | Enables realistic reactor physics (sensor drift every 2s + automated relief valve logic). |
| `./aegis-ot.sh sim-stop` | Pauses the physical process simulation. |
| `./aegis-ot.sh inject [reg] [val]` | Crafts and sends a raw Modbus TCP `FC 0x06` (*Write Single Register*) packet. |
| `./aegis-ot.sh sniff` | Captures cleartext Modbus TCP packets on port `5020` using `tcpdump`. |
| `./aegis-ot.sh status` | Shows container states and background daemon status. |
| `./aegis-ot.sh destroy` | Stops all background processes and removes containers and networks. |
| `./aegis-ot.sh defend [ids\|failsafe\|off]` | Switches the Blue Team IDS engine between passive anomaly logging (`ids`), active auto-mitigation (`failsafe`), or `off`. |


---

## 🎯 Lab Scenarios (PLC Register Map)

| Register | Modbus Address | Process Variable | Safe Range | Critical Threshold |
| :--- | :--- | :--- | :--- | :--- |
| **Reg 0** | `400001` | Reactor Pressure (`Bar`) | `20 – 100` | `> 100 Bar` |
| **Reg 1** | `400002` | Core Temperature (`°C`) | `30 – 85` | `> 85 °C` |
| **Reg 2** | `400003` | Emergency Relief Valve | `0` (Closed) | `1` (Open / Active) |

1. **Reconnaissance:** Run `./aegis-ot.sh read` to enumerate registers without credentials.
2. **Alarm Spoofing:** Run `./aegis-ot.sh inject 0 999` to trigger a critical pressure alert on the HMI.
3. **Safety Logic Override:** Enable `./aegis-ot.sh sim-start`, overheat the core (`./aegis-ot.sh inject 1 95`), observe the PLC automatically opening Relief Valve `Reg 2 = 1`, then force-close it (`./aegis-ot.sh inject 2 0`).
4. **Packet Inspection:** Run `./aegis-ot.sh sniff` while injecting payloads to inspect raw MBAP headers in cleartext.
5. **Active Defense & Auto-Mitigation (Blue Team):** Enable `./aegis-ot.sh defend failsafe` and repeat `./aegis-ot.sh inject 0 999` — watch the IDS engine neutralize the spike back to `45 Bar` within 1 second and log the event in the Web HMI.


---

## ⚠️ Disclaimer
This tool is intended strictly for **educational and authorized laboratory testing** inside isolated environments.

## Credits & Attribution
- **Concept, Philosophy & Project Lead:** Developer of **AcademiX GNU/Linux** (originator of the *"cyberpolitician"* term and the anti-bloat, UNIX-first design vision).
- **CLI Engine Architecture & Bash Implementation:** Co-designed and generated with **Google AI (Gemini)**.
