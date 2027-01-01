#!/usr/bin/env bash
# ==============================================================================
# Project: Aegis-OT (SCADA/ICS Cybersecurity & Active Defense Lab)
# Organization: AcademiX
# Version: 0.3
# License: GNU General Public License v3.0 (GPL-3.0)
# ==============================================================================

set -e

VERSION="0.3"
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
DEFENSE_FILE="/tmp/aegis_defense.mode"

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

log_incident() {
    local level="$1"
    local msg="$2"
    local ts=$(date +"%H:%M:%S")
    local inc_file="${WEB_DIR}/incidents.json"

    [ ! -f "$inc_file" ] && echo "[]" > "$inc_file"
    python3 -c '
import json, sys
f = sys.argv[1]
try:
    with open(f, "r") as fp: data = json.load(fp)
except Exception:
    data = []
data.append({"time": sys.argv[2], "level": sys.argv[3], "msg": sys.argv[4]})
data = data[-25:]
with open(f, "w") as fp: json.dump(data, fp)
' "$inc_file" "$ts" "$level" "$msg" 2>/dev/null || true
}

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

send_modbus_multi() {
    local h0=$(printf "%04x" "$1")
    local h1=$(printf "%04x" "$2")
    local h2=$(printf "%04x" "$3")

    for attempt in 1 2 3; do
        printf "\x00\x01\x00\x00\x00\x0d\x01\x10\x00\x00\x00\x03\x06\x${h0:0:2}\x${h0:2:2}\x${h1:0:2}\x${h1:2:2}\x${h2:0:2}\x${h2:2:2}" | nc -w 1 127.0.0.1 5020 > /dev/null 2>&1 && break
        sleep 0.1
    done
}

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
    local def_mode=$(cat "$DEFENSE_FILE" 2>/dev/null || echo "off")
    echo -e "${CYAN}[*] PLC Telemetry (127.0.0.1:5020) | Defense: ${YELLOW}${def_mode^^}${NC}"
    echo -e "  -> [Reg 0] Reactor Pressure       : ${GREEN}${vals[0]} Bar${NC} (Critical: >100)"
    echo -e "  -> [Reg 1] Core Temperature       : ${GREEN}${vals[1]} °C${NC}  (Critical: >85)"
    echo -e "  -> [Reg 2] Emergency Relief Valve : ${GREEN}${vals[2]}${NC}      (0=Closed, 1=Open)"
}

watch_plc() {
    echo -e "${YELLOW}[*] Live PLC Telemetry Monitor (Press Ctrl+C to exit)...${NC}"
    while true; do
        clear
        banner
        if [ -f "${WEB_DIR}/status.json" ]; then
            local p=$(grep '"reg0"' "${WEB_DIR}/status.json" | tr -dc '0-9')
            local t=$(grep '"reg1"' "${WEB_DIR}/status.json" | tr -dc '0-9')
            local v=$(grep '"reg2"' "${WEB_DIR}/status.json" | tr -dc '0-9')
            local ts=$(grep '"timestamp"' "${WEB_DIR}/status.json" | cut -d'"' -f4)
            local def=$(grep '"defense"' "${WEB_DIR}/status.json" | cut -d'"' -f4)
            echo -e "${CYAN}[*] Telemetry Stream (${ts}) | Defense Mode: ${YELLOW}${def^^}${NC}"
            echo -e "  -> [Reg 0] Reactor Pressure       : ${GREEN}${p} Bar${NC} (Critical: >100)"
            echo -e "  -> [Reg 1] Core Temperature       : ${GREEN}${t} °C${NC}  (Critical: >85)"
            echo -e "  -> [Reg 2] Emergency Relief Valve : ${GREEN}${v}${NC}      (0=Closed, 1=Open)"
        else
            echo -e "${RED}[!] Waiting for telemetry bridge...${NC}"
        fi
        echo -e "\n${CYAN}[i] Web HMI: http://localhost:1881 | Physics Sim: $([ -f "$SIM_FLAG_FILE" ] && echo "ACTIVE" || echo "STOPPED")${NC}"
        sleep 1
    done
}

run_bridge_loop() {
    local tick=0
    local prev_p=45
    local prev_t=60

    while true; do
        local vals=($(fetch_registers_raw 0 3))
        if [ ${#vals[@]} -ge 3 ]; then
            local p=${vals[0]}
            local t=${vals[1]}
            local v=${vals[2]}
            local def_mode=$(cat "$DEFENSE_FILE" 2>/dev/null || echo "off")

            # IDS Anomaly Detection
            if [ "$def_mode" != "off" ]; then
                local diff_p=$(( p > prev_p ? p - prev_p : prev_p - p ))
                local diff_t=$(( t > prev_t ? t - prev_t : prev_t - t ))

                if [ "$diff_p" -gt 25 ] || [ "$p" -gt 100 ]; then
                    log_incident "ALERT" "Anomalous pressure spike detected on Reg 0 (${p} Bar)"
                    if [ "$def_mode" = "failsafe" ]; then
                        p=45
                        send_modbus 0 "$p" true
                        log_incident "MITIGATED" "Failsafe restored Reg 0 to safe baseline (45 Bar)"
                    fi
                fi

                if [ "$diff_t" -gt 15 ] || [ "$t" -gt 85 ]; then
                    log_incident "ALERT" "Thermal threshold exceeded on Reg 1 (${t} C)"
                    if [ "$def_mode" = "failsafe" ]; then
                        t=60
                        v=1
                        send_modbus_multi "$p" "$t" "$v"
                        log_incident "MITIGATED" "Failsafe cooled core (60 C) and opened Relief Valve"
                    fi
                fi

                if [ "$t" -gt 85 ] && [ "$v" -eq 0 ]; then
                    log_incident "ALERT" "Safety valve forced closed during high temperature!"
                    if [ "$def_mode" = "failsafe" ]; then
                        v=1
                        send_modbus 2 1 true
                        log_incident "MITIGATED" "Failsafe re-engaged Emergency Relief Valve (Reg 2 = 1)"
                    fi
                fi
            fi

            # Optional Physical Process Drift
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

            prev_p=$p
            prev_t=$t
            local ts=$(date +"%H:%M:%S")
            printf '{\n  "reg0": %s,\n  "reg1": %s,\n  "reg2": %s,\n  "defense": "%s",\n  "timestamp": "%s"\n}\n' "$p" "$t" "$v" "$def_mode" "$ts" > "${WEB_DIR}/status.json"
        fi
        tick=$((tick + 1))
        sleep 1
    done
}

set_defense() {
    local mode="${1:-ids}"
    case "$mode" in
        ids|passive)
            echo "ids" > "$DEFENSE_FILE"
            log_incident "MITIGATED" "IDS switched to PASSIVE detection mode"
            echo -e "${YELLOW}[*] IDS Mode: PASSIVE DETECTION (Logs anomalies without altering PLC registers).${NC}"
            ;;
        failsafe|active)
            echo "failsafe" > "$DEFENSE_FILE"
            log_incident "MITIGATED" "IDS switched to ACTIVE FAILSAFE mitigation mode"
            echo -e "${GREEN}[✓] IDS Mode: ACTIVE FAILSAFE (Detects & automatically neutralizes register tampering).${NC}"
            ;;
        off|disable)
            echo "off" > "$DEFENSE_FILE"
            echo -e "${RED}[!] IDS Defense Engine DISABLED.${NC}"
            ;;
        *)
            echo "Usage: $0 defend {ids|failsafe|off}"
            exit 1
            ;;
    esac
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
    echo -e "${BOLD}${CYAN}=== AEGIS-OT v0.3 LAB MANUAL & BLUE TEAM SCENARIOS ===${NC}\n"
    echo -e "${YELLOW}[1] PLC REGISTER MAP${NC}"
    echo -e "  • Reg 0 (400001) : Reactor Pressure (Bar)  | Safe: 20-100 | Critical: >100"
    echo -e "  • Reg 1 (400002) : Core Temperature (°C)   | Safe: 30-85  | Critical: >85"
    echo -e "  • Reg 2 (400003) : Emergency Relief Valve  | 0 = Closed   | 1 = Open\n"
    echo -e "${YELLOW}[2] RED TEAM vs BLUE TEAM WORKFLOW${NC}"
    echo -e "  1. Enable Passive IDS:     ${CYAN}./aegis-ot.sh defend ids${NC}"
    echo -e "  2. Inject Pressure Spike:  ${CYAN}./aegis-ot.sh inject 0 999${NC} (Watch IDS log the alert in Web HMI)"
    echo -e "  3. Enable Active Failsafe: ${CYAN}./aegis-ot.sh defend failsafe${NC}"
    echo -e "  4. Re-test Injection:      ${CYAN}./aegis-ot.sh inject 0 999${NC} (Watch Failsafe auto-restore 45 Bar!)\n"
}

install_lab() {
    banner
    check_deps

    if [ ! -f "${WEB_DIR}/index.html" ]; then
        echo -e "${RED}[!] Error: Missing ${WEB_DIR}/index.html!${NC}"
        exit 1
    fi

    if [ -d "${SCRIPT_DIR}/.git" ]; then
        grep -q "web/status.json" "${SCRIPT_DIR}/.gitignore" 2>/dev/null || echo "web/status.json" >> "${SCRIPT_DIR}/.gitignore"
        grep -q "web/incidents.json" "${SCRIPT_DIR}/.gitignore" 2>/dev/null || echo "web/incidents.json" >> "${SCRIPT_DIR}/.gitignore"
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
    echo "ids" > "$DEFENSE_FILE"
    echo "[]" > "${WEB_DIR}/incidents.json"
    send_modbus_multi 45 60 0

    if [ -f "$BRIDGE_PID_FILE" ]; then
        kill "$(cat "$BRIDGE_PID_FILE")" 2>/dev/null || true
    fi
    nohup "$0" _bridge > /dev/null 2>&1 &
    echo $! > "$BRIDGE_PID_FILE"

    echo -e "\n${GREEN}================================================================${NC}"
    echo -e "${GREEN}[✓] Aegis-OT v${VERSION} is ONLINE (Blue Team & IDS Edition)!${NC}"
    echo -e "${GREEN}================================================================${NC}"
    echo -e " -> ${CYAN}SCADA Web HMI:${NC}      http://localhost:1881"
    echo -e " -> ${CYAN}PLC Modbus TCP:${NC}     127.0.0.1:5020 | ${YELLOW}IDS Engine: PASSIVE${NC}"
    echo -e "\n${YELLOW}Quick Commands:${NC}"
    echo -e " ${CYAN}./aegis-ot.sh defend ids${NC}       Passive anomaly detection & logging"
    echo -e " ${CYAN}./aegis-ot.sh defend failsafe${NC}  Active auto-mitigation mode"
    echo -e " ${CYAN}./aegis-ot.sh inject 0 999${NC}     Simulate Modbus register tampering"
    echo -e " ${CYAN}./aegis-ot.sh watch${NC}            Live terminal telemetry monitor\n"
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
    echo -e "\nDefense Mode: $(cat "$DEFENSE_FILE" 2>/dev/null || echo "off")"
}

destroy_lab() {
    banner
    echo -e "${RED}[!] Stopping background daemons and removing Aegis-OT containers...${NC}"
    rm -f "$SIM_FLAG_FILE" "$DEFENSE_FILE"
    if [ -f "$BRIDGE_PID_FILE" ]; then
        kill "$(cat "$BRIDGE_PID_FILE")" 2>/dev/null || true
        rm -f "$BRIDGE_PID_FILE"
    fi
    rm -f "${WEB_DIR}/status.json" "${WEB_DIR}/incidents.json"
    docker rm -f ${PLC_NAME} ${HMI_NAME} > /dev/null 2>&1 || true
    docker network rm ${NET_NAME} > /dev/null 2>&1 || true
    echo -e "${GREEN}[✓] Environment completely cleaned up.${NC}"
}

case "$1" in
    install|start) install_lab ;;
    defend)        set_defense "$2" ;;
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
        echo "Usage: $0 {install|defend [ids|failsafe|off]|guide|read|watch|inject [reg] [val]|sim-start|sim-stop|sniff|status|destroy}"
        exit 1
        ;;
esac
