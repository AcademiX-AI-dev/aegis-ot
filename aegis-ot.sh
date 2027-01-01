#!/usr/bin/env bash
# ==============================================================================
# Project: Aegis-OT (SCADA/ICS Cybersecurity Lab)
# Organization: AcademiX
# Version: 0.2
# License: GNU General Public License v3.0 (GPL-3.0)
# ==============================================================================

set -e

VERSION="0.2"
NET_NAME="aegis_ot_net"
SUBNET="172.28.0.0/16"
PLC_NAME="aegis_plc"
PLC_IP="172.28.0.10"
HMI_NAME="aegis_hmi"
HMI_IP="172.28.0.20"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WEB_DIR="${SCRIPT_DIR}/web"
BRIDGE_PID_FILE="/tmp/aegis_bridge.pid"
SIM_FLAG_FILE="/tmp/aegis_sim.active"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

banner() {
    echo -e "${CYAN}"
    echo "    ___               _            ____  ______"
    echo "   /   |  ___  ____ _(_)____      / __ \/_  __/"
    echo "  / /| | / _ \/ __ \`/ / ___/_____/ / / / / /   "
    echo " / ___ |/  __/ /_/ / (__  )_____/ /_/ / / /    "
    echo "/_/  |_|\___/\__, /_/____/      \____/ /_/     "
    echo "            /____/   v${VERSION} | by AcademiX (GPL-3.0)"
    echo -e "${NC}"
}

check_deps() {
    for cmd in docker nc printf od tr nohup; do
        if ! command -v "$cmd" &> /dev/null; then
            echo -e "${RED}[!] Error: '$cmd' is missing from your system.${NC}"
            exit 1
        fi
    done
    if ! docker info &> /dev/null; then
        echo -e "${RED}[!] Error: Docker daemon is not running or requires sudo permissions.${NC}"
        exit 1
    fi
}

# Write Single Register (FC 0x06) with automatic retry
send_modbus() {
    local reg=${1:-0}
    local val=${2:-0}
    local silent=${3:-false}

    local hex_reg=$(printf "%04x" "$reg")
    local hex_val=$(printf "%04x" "$val")
    local rc=1

    if [ "$silent" = false ]; then
        echo -e "${RED}[⚡] Modbus TCP Injection (Function Code 0x06 - Write Single Register)${NC}"
        echo -e "${YELLOW}[*] Target: 127.0.0.1:5020 | Reg: ${reg} (0x${hex_reg}) | Val: ${val} (0x${hex_val})${NC}"
    fi

    for attempt in 1 2 3; do
        printf "\x00\x01\x00\x00\x00\x06\x01\x06\x${hex_reg:0:2}\x${hex_reg:2:2}\x${hex_val:0:2}\x${hex_val:2:2}" | nc -w 1 127.0.0.1 5020 > /dev/null 2>&1
        rc=$?
        [ $rc -eq 0 ] && break
        sleep 0.1
    done

    if [ "$silent" = false ]; then
        if [ $rc -eq 0 ]; then
            echo -e "${GREEN}[✓] Payload successfully injected!${NC}"
        else
            echo -e "${RED}[!] Connection failed. Is the virtual PLC running?${NC}"
        fi
    fi
}

# Write Multiple Registers (FC 0x10) in a single TCP transaction
send_modbus_multi() {
    local h0=$(printf "%04x" "$1")
    local h1=$(printf "%04x" "$2")
    local h2=$(printf "%04x" "$3")

    for attempt in 1 2 3; do
        printf "\x00\x01\x00\x00\x00\x0d\x01\x10\x00\x00\x00\x03\x06\x${h0:0:2}\x${h0:2:2}\x${h1:0:2}\x${h1:2:2}\x${h2:0:2}\x${h2:2:2}" | nc -w 1 127.0.0.1 5020 > /dev/null 2>&1 && break
        sleep 0.1
    done
}

# Read Holding Registers (FC 0x03) with automatic retry
fetch_registers_raw() {
    local start_reg=${1:-0}
    local count=${2:-3}
    local hex_reg=$(printf "%04x" "$start_reg")
    local hex_cnt=$(printf "%04x" "$count")
    local raw_hex=""

    for attempt in 1 2 3; do
        raw_hex=$(printf "\x00\x01\x00\x00\x00\x06\x01\x03\x${hex_reg:0:2}\x${hex_reg:2:2}\x${hex_cnt:0:2}\x${hex_cnt:2:2}" | nc -w 1 127.0.0.1 5020 2>/dev/null | od -An -tx1 | tr -d ' \n')
        [ ${#raw_hex} -ge 22 ] && break
        sleep 0.15
    done

    [ ${#raw_hex} -lt 22 ] && return 1

    local data_hex=${raw_hex:18}
    local out=""
    for (( i=0; i<count; i++ )); do
        local offset=$((i * 4))
        local reg_hex=${data_hex:$offset:4}
        [ -n "$reg_hex" ] && out+="$((16#$reg_hex)) "
    done
    echo "$out"
}

read_registers() {
    local vals=($(fetch_registers_raw 0 3))
    if [ ${#vals[@]} -lt 3 ]; then
        echo -e "${RED}[!] No response from PLC (127.0.0.1:5020).${NC}"
        return 1
    fi
    echo -e "${CYAN}[*] PLC Telemetry (127.0.0.1:5020):${NC}"
    echo -e "  -> [Reg 0] Reactor Pressure       : ${GREEN}${vals[0]} Bar${NC} (Critical: >100)"
    echo -e "  -> [Reg 1] Core Temperature       : ${GREEN}${vals[1]} °C${NC}  (Critical: >85)"
    echo -e "  -> [Reg 2] Emergency Relief Valve : ${GREEN}${vals[2]}${NC}      (0=Closed, 1=Open)"
}

watch_plc() {
    echo -e "${YELLOW}[*] Live PLC Telemetry Monitor (Press Ctrl+C to exit)...${NC}"
    while true; do
        clear
        banner
        read_registers || true
        echo -e "\n${CYAN}[i] Web HMI: http://localhost:1881 | Physics Sim: $([ -f "$SIM_FLAG_FILE" ] && echo "ACTIVE" || echo "STOPPED")${NC}"
        sleep 1
    done
}

# Unified background loop: Modbus->JSON Bridge + Optional Physical Process Sim
run_bridge_loop() {
    local tick=0
    while true; do
        local vals=($(fetch_registers_raw 0 3))
        if [ ${#vals[@]} -ge 3 ]; then
            local p=${vals[0]}
            local t=${vals[1]}
            local v=${vals[2]}

            if [ -f "$SIM_FLAG_FILE" ] && [ $((tick % 2)) -eq 0 ]; then
                if [ "$p" -lt 120 ] && [ "$t" -lt 110 ]; then
                    p=$(( p + (RANDOM % 3) - 1 ))
                    t=$(( t + (RANDOM % 3) - 1 ))
                    [ "$p" -lt 35 ] && p=35
                    [ "$t" -lt 50 ] && t=50
                    if [ "$t" -gt 85 ] || [ "$p" -gt 100 ]; then v=1; else v=0; fi
                    send_modbus_multi "$p" "$t" "$v"
                fi
            fi

            local ts=$(date +"%H:%M:%S")
            printf '{\n  "reg0": %s,\n  "reg1": %s,\n  "reg2": %s,\n  "timestamp": "%s"\n}\n' "$p" "$t" "$v" "$ts" > "${WEB_DIR}/status.json"
        fi
        tick=$((tick + 1))
        sleep 1
    done
}

start_sim() {
    touch "$SIM_FLAG_FILE"
    echo -e "${GREEN}[✓] Physical process simulation ENABLED (2s sensor drift + auto-relief).${NC}"
}

stop_sim() {
    rm -f "$SIM_FLAG_FILE"
    echo -e "${YELLOW}[*] Physical process simulation STOPPED.${NC}"
}

show_guide() {
    banner
    echo -e "${BOLD}${CYAN}=== AEGIS-OT LAB MANUAL & ATTACK SCENARIOS ===${NC}\n"

    echo -e "${YELLOW}[1] PLC REGISTER MAP (Modbus Holding Registers)${NC}"
    echo -e "  • Reg 0 (400001) : Reactor Pressure (Bar)  | Normal: 20-100 | Critical: >100"
    echo -e "  • Reg 1 (400002) : Core Temperature (°C)   | Normal: 30-85  | Critical: >85"
    echo -e "  • Reg 2 (400003) : Emergency Relief Valve  | 0 = Closed     | 1 = Open\n"

    echo -e "${YELLOW}[2] PROGRESSIVE LAB SCENARIOS${NC}"
    echo -e "  ${GREEN}Level 1 — Reconnaissance (Unauthenticated Read):${NC}"
    echo -e "    Read live holding registers: ${CYAN}./aegis-ot.sh read${NC}"
    echo -e "    ${BOLD}Hint:${NC} Modbus TCP uses Function Code 0x03 to query registers in cleartext.\n"

    echo -e "  ${GREEN}Level 2 — False Data Injection (Alarm Spoofing):${NC}"
    echo -e "    Overwrite pressure sensor:   ${CYAN}./aegis-ot.sh inject 0 999${NC}"
    echo -e "    ${BOLD}Hint:${NC} Watch the Web HMI (http://localhost:1881) — values >100 Bar trigger a critical alert.\n"

    echo -e "  ${GREEN}Level 3 — Physical Process Sabotage (Safety Override):${NC}"
    echo -e "    1. Enable physics loop:      ${CYAN}./aegis-ot.sh sim-start${NC}"
    echo -e "    2. Overheat reactor core:    ${CYAN}./aegis-ot.sh inject 1 95${NC} (PLC automatically opens Relief Valve Reg 2 = 1)"
    echo -e "    3. Force-close safety valve: ${CYAN}./aegis-ot.sh inject 2 0${NC}  (Defeat automated safety logic!)\n"

    echo -e "  ${GREEN}Level 4 — Network Sniffing & Deep Packet Inspection:${NC}"
    echo -e "    Capture cleartext traffic:   ${CYAN}./aegis-ot.sh sniff${NC}"
    echo -e "    ${BOLD}Hint:${NC} Look for hex bytes ${CYAN}00 01 00 00 00 06 01 06 00 00 03 e7${NC} (0x03e7 = 999).\n"
}

install_lab() {
    banner
    check_deps

    if [ ! -f "${WEB_DIR}/index.html" ]; then
        echo -e "${RED}[!] Error: Missing ${WEB_DIR}/index.html!${NC}"
        exit 1
    fi

    if [ -d "${SCRIPT_DIR}/.git" ] && ! grep -q "web/status.json" "${SCRIPT_DIR}/.gitignore" 2>/dev/null; then
        echo "web/status.json" >> "${SCRIPT_DIR}/.gitignore"
    fi

    echo -e "${YELLOW}[*] Configuring isolated OT network (${NET_NAME} -> ${SUBNET})...${NC}"
    docker network create --subnet=${SUBNET} ${NET_NAME} > /dev/null 2>&1 || true

    echo -e "${YELLOW}[*] Starting Virtual PLC (Modbus TCP on port 5020)...${NC}"
    docker rm -f ${PLC_NAME} > /dev/null 2>&1 || true
    docker run -d --name ${PLC_NAME} --network ${NET_NAME} --ip ${PLC_IP} -p 127.0.0.1:5020:5020 oitc/modbus-server:latest > /dev/null

    echo -e "${YELLOW}[*] Starting Lightweight Web HMI (nginx:alpine on port 1881)...${NC}"
    docker rm -f ${HMI_NAME} > /dev/null 2>&1 || true
    docker run -d --name ${HMI_NAME} --network ${NET_NAME} --ip ${HMI_IP} -p 127.0.0.1:1881:80 -v "${WEB_DIR}:/usr/share/nginx/html:ro" nginx:alpine > /dev/null

    sleep 2
    send_modbus_multi 45 60 0

    if [ -f "$BRIDGE_PID_FILE" ]; then
        kill "$(cat "$BRIDGE_PID_FILE")" 2>/dev/null || true
    fi
    nohup "$0" _bridge > /dev/null 2>&1 &
    echo $! > "$BRIDGE_PID_FILE"

    echo -e "\n${GREEN}================================================================${NC}"
    echo -e "${GREEN}[✓] Aegis-OT v${VERSION} is ONLINE (Zero-Bloat Edition)!${NC}"
    echo -e "${GREEN}================================================================${NC}"
    echo -e " -> ${CYAN}SCADA Web HMI:${NC}      http://localhost:1881"
    echo -e " -> ${CYAN}PLC Modbus TCP:${NC}     127.0.0.1:5020 (Internal: ${PLC_IP}:5020)"
    echo -e "\n${YELLOW}Quick Commands:${NC}"
    echo -e " ${CYAN}./aegis-ot.sh guide${NC}         Open interactive lab manual & attack hints"
    echo -e " ${CYAN}./aegis-ot.sh read${NC}          Read PLC holding registers in decimal"
    echo -e " ${CYAN}./aegis-ot.sh watch${NC}         Live terminal telemetry monitor"
    echo -e " ${CYAN}./aegis-ot.sh sim-start${NC}     Enable realistic reactor physics drift"
    echo -e " ${CYAN}./aegis-ot.sh inject 0 999${NC}  Simulate Modbus injection attack\n"
}

sniff_traffic() {
    banner
    if ! command -v tcpdump &> /dev/null; then
        echo -e "${RED}[!] Error: 'tcpdump' is not installed.${NC}"
        exit 1
    fi
    echo -e "${YELLOW}[*] Sniffing cleartext Modbus TCP traffic on port 5020 (Ctrl+C to stop)...${NC}"
    sudo tcpdump -i any port 5020 -X -n
}

status_lab() {
    banner
    docker ps -a --filter "name=aegis_" --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}"
    echo ""
    if [ -f "$BRIDGE_PID_FILE" ] && kill -0 "$(cat "$BRIDGE_PID_FILE")" 2>/dev/null; then
        echo -e "Telemetry Bridge: ${GREEN}ACTIVE (PID $(cat "$BRIDGE_PID_FILE"))${NC}"
    else
        echo -e "Telemetry Bridge: ${RED}STOPPED${NC}"
    fi
    if [ -f "$SIM_FLAG_FILE" ]; then
        echo -e "Physics Simulator: ${GREEN}ACTIVE${NC}"
    else
        echo -e "Physics Simulator: ${YELLOW}STOPPED${NC}"
    fi
}

destroy_lab() {
    banner
    echo -e "${RED}[!] Stopping background daemons and removing Aegis-OT containers...${NC}"
    rm -f "$SIM_FLAG_FILE"
    if [ -f "$BRIDGE_PID_FILE" ]; then
        kill "$(cat "$BRIDGE_PID_FILE")" 2>/dev/null || true
        rm -f "$BRIDGE_PID_FILE"
    fi
    rm -f "${WEB_DIR}/status.json"
    docker rm -f ${PLC_NAME} ${HMI_NAME} > /dev/null 2>&1 || true
    docker network rm ${NET_NAME} > /dev/null 2>&1 || true
    echo -e "${GREEN}[✓] Environment completely cleaned up.${NC}"
}

case "$1" in
    install|start) install_lab ;;
    read)          read_registers ;;
    watch)         watch_plc ;;
    inject)        send_modbus "$2" "$3" false ;;
    sim-start)     start_sim ;;
    sim-stop)      stop_sim ;;
    guide|hints)   show_guide ;;
    sniff)         sniff_traffic ;;
    status)        status_lab ;;
    destroy|clean) destroy_lab ;;
    _bridge)       run_bridge_loop ;;
    *)
        banner
        echo "Usage: $0 {install|guide|read|watch|inject [reg] [val]|sim-start|sim-stop|sniff|status|destroy}"
        exit 1
        ;;
esac
