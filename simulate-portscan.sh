#!/bin/bash
#
# simulate-portscan.sh
# Triggers a port scan from the Ubuntu VM to the Windows endpoint.
# Intended for lab testing only — confirms rule 100010 fires in Wazuh.
#
# Usage: bash simulate-portscan.sh [target_ip]
# Default target: 192.168.56.10 (Windows VM)
#
# Requirements: nmap (sudo apt install nmap)

TARGET=${1:-192.168.56.10}

echo ""
echo "[*] Port Scan Simulation — Lab Use Only"
echo "[*] Target: $TARGET"
echo "[*] Scan type: SYN scan (-sS), top 1000 ports"
echo ""

# Check nmap is installed
if ! command -v nmap &>/dev/null; then
    echo "[!] nmap not found. Install with: sudo apt install nmap"
    exit 1
fi

echo "[*] Starting scan..."
sudo nmap -sS -p 1-1000 --max-rate 500 "$TARGET" -oN /tmp/scan-results.txt

echo ""
echo "[+] Scan complete. Results saved to /tmp/scan-results.txt"
echo "[+] Check Wazuh dashboard for rule 100010 (port scan detection)"
echo "[*] Dashboard filter: rule.id:100010 AND data.win.eventdata.sourceIp:$(hostname -I | awk '{print $1}')"
echo ""
