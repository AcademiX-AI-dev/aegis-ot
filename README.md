# 🛡️ Aegis-OT (v0.1)

![License: GPL v3](https://shields.io/Domain-ICS%20%2F%20SCADA%20Security-red.svg/Written%20in-Bash-121011.svg?logo=gnu-bash/License-GPLv3-blue.svg/Domain-ICS%20%2F%20SCADA%20Security-red.svg/Written%20in-Bash-121011.svg?logo=gnu-bash/License-GPLv3-blue.svg)
![Shell Script](https://shields.io/Domain-ICS%20%2F%20SCADA%20Security-red.svg/Written%20in-Bash-121011.svg?logo=gnu-bash/License-GPLv3-blue.svg/Domain-ICS%20%2F%20SCADA%20Security-red.svg/Written%20in-Bash-121011.svg?logo=gnu-bash/License-GPLv3-blue.svg)
![Domain](https://shields.io/Domain-ICS%20%2F%20SCADA%20Security-red.svg/Written%20in-Bash-121011.svg?logo=gnu-bash/License-GPLv3-blue.svg/Domain-ICS%20%2F%20SCADA%20Security-red.svg/Written%20in-Bash-121011.svg?logo=gnu-bash/License-GPLv3-blue.svg)

**Aegis-OT** is a lightweight, zero-bloat SCADA/ICS cybersecurity lab orchestrated entirely via **pure Bash** and Docker. Built under the **AcademiX** initiative alongside *gordian-sec*, it provides an instant, browser-accessible Operational Technology (OT) environment to demonstrate, test, and analyze industrial protocol vulnerabilities (Modbus TCP) without heavy dependencies.

---

## 🏗️ Architecture

The lab spins up an isolated Docker subnet (`172.28.0.0/16`) containing:
1. **Virtual PLC (`aegis_plc`):** A Modbus TCP server (`172.28.0.10:502`, mapped locally to `127.0.0.1:5020`) holding simulated industrial registers.
2. **SCADA Web HMI (`aegis_hmi`):** A [FUXA](https://github.com) web-based Human-Machine Interface (`http://localhost:1881`) for real-time browser visualization and control.
3. **Pure-Bash Attack CLI:** Native `printf` + `nc` raw hexadecimal packet injection—no Python or external exploit frameworks required.

---

## 🚀 Quick Start

### Prerequisites
* Linux / WSL2
* `docker`
* `netcat` (`nc`)
* `tcpdump` *(optional, for packet sniffing)*

### Installation
```bash
git clone https://github.com/AcademiX-AI-dev/aegis-ot.git
cd aegis-ot
chmod +x aegis-ot.sh
./aegis-ot.sh install

```

Once installed, open your browser and navigate to:
👉 **`http://localhost:1881`**

---

## ⚔️ Lab Scenarios (Attack & Analysis)

### 1. Unauthenticated Register Injection (`Function Code 0x06`)
Modbus TCP lacks built-in authentication. Anyone with network access to port `502` can overwrite PLC registers.

Pre-configured registers:
* **Register `0`**: Reactor Pressure (Default: `45` Bar)
* **Register `1`**: Core Temperature (Default: `60` °C)
* **Register `2`**: Emergency Valve State (Default: `0` - Closed)

Simulate an attacker forcing the Reactor Pressure to a critical level (`999`):
```bash
./aegis-ot.sh inject 0 999

```
Watch the value update in real time inside your browser HMI.

### 2. Cleartext Traffic Interception
Modbus TCP transmits all commands and sensor readings in cleartext. Capture and inspect the raw hexadecimal payloads:
```bash
./aegis-ot.sh sniff

```

### 3. Teardown
Remove all containers and the isolated OT network cleanly:
```bash
./aegis-ot.sh destroy

```

---

## ⚠️ Disclaimer
This tool is created strictly for **educational purposes, authorized security research, and OT/ICS training**. Never run offensive Modbus payloads against production industrial equipment.

## 📄 License
Distributed under the **GNU General Public License v3.0 (GPL-3.0)**. See `LICENSE` for more information.

## Credits & Attribution
- **Concept, Philosophy & Project Lead:** Developer of **AcademiX GNU/Linux** (originator of the *"cyberpolitician"* term and the anti-bloat, UNIX-first design vision).
- **CLI Engine Architecture & Bash Implementation:** Co-designed and generated with **Google AI (Gemini)**.
