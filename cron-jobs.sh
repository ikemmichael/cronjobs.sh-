#!/bin/bash

#########################################
# PROFESSIONAL LINUX IR TOOLKIT
#########################################

REPORT_TXT="ir_report_$(date +%F_%H-%M-%S).txt"
REPORT_JSON="ir_report_$(date +%F_%H-%M-%S).json"

HIGH_RISK=0
MEDIUM_RISK=0
LOW_RISK=0

RED='\033[0;31m'
YELLOW='\033[1;33m'
GREEN='\033[0;32m'
NC='\033[0m'

echo "Starting IR Investigation..."
echo "" > $REPORT_TXT

JSON_OUTPUT="{"

#########################################
# 1. Suspicious High CPU Processes
#########################################

echo "Checking high CPU processes..."
HIGH_CPU=$(ps aux --sort=-%cpu | awk 'NR<=10')

echo "$HIGH_CPU" >> $REPORT_TXT
JSON_OUTPUT+="\"high_cpu_processes\":\"$(echo "$HIGH_CPU" | tr '\n' ' ')\" ,"

if echo "$HIGH_CPU" | grep -qE "/tmp|/dev/shm"; then
    echo -e "${RED}[HIGH] Process running from temp directory detected${NC}"
    HIGH_RISK=$((HIGH_RISK+1))
fi

#########################################
# 2. Network Connections (IOC Extraction)
#########################################

echo "Checking active connections..."
CONNECTIONS=$(ss -antp 2>/dev/null)
echo "$CONNECTIONS" >> $REPORT_TXT

IPS=$(echo "$CONNECTIONS" | grep -Eo '([0-9]{1,3}\.){3}[0-9]{1,3}' | sort -u)
JSON_OUTPUT+="\"external_ips\":\"$(echo $IPS)\" ,"

#########################################
# 3. Cron Persistence Check
#########################################

CRON_SUSPICIOUS=$(grep -RiE "curl|wget|base64|/tmp|/dev/shm" /etc/cron* 2>/dev/null)

if [ ! -z "$CRON_SUSPICIOUS" ]; then
    echo -e "${YELLOW}[MEDIUM] Suspicious cron entries detected${NC}"
    MEDIUM_RISK=$((MEDIUM_RISK+1))
    echo "$CRON_SUSPICIOUS" >> $REPORT_TXT
fi

JSON_OUTPUT+="\"cron_findings\":\"$(echo "$CRON_SUSPICIOUS" | tr '\n' ' ')\" ,"

#########################################
# 4. Crypto Miner Detection
#########################################

MINER_PATTERN=$(ps aux | grep -Ei "xmrig|minerd|cryptonight|stratum" | grep -v grep)

if [ ! -z "$MINER_PATTERN" ]; then
    echo -e "${RED}[HIGH] Crypto-miner process detected${NC}"
    HIGH_RISK=$((HIGH_RISK+1))
    echo "$MINER_PATTERN" >> $REPORT_TXT
fi

JSON_OUTPUT+="\"crypto_miner\":\"$(echo "$MINER_PATTERN" | tr '\n' ' ')\" ,"

#########################################
# 5. Suspicious Recent Files
#########################################

RECENT_FILES=$(find / -type f -mtime -1 2>/dev/null | head -20)
echo "$RECENT_FILES" >> $REPORT_TXT
JSON_OUTPUT+="\"recent_files\":\"$(echo "$RECENT_FILES" | tr '\n' ' ')\" ,"

#########################################
# 6. Hash & VirusTotal Check (Optional)
#########################################

if [ ! -z "$VT_API_KEY" ]; then
    for file in $RECENT_FILES; do
        if [ -f "$file" ]; then
            HASH=$(sha256sum "$file" | awk '{print $1}')
            VT_RESULT=$(curl -s -H "x-apikey: $VT_API_KEY" \
              "https://www.virustotal.com/api/v3/files/$HASH" | grep malicious)

            if [ ! -z "$VT_RESULT" ]; then
                echo -e "${RED}[HIGH] VirusTotal flagged $file${NC}"
                HIGH_RISK=$((HIGH_RISK+1))
            fi
        fi
    done
fi

#########################################
# 7. MITRE ATT&CK Tagging
#########################################

ATTACK_TAGS=""

if [ $HIGH_RISK -gt 0 ]; then
    ATTACK_TAGS+="T1053.003 (Cron Persistence), "
fi

if [ ! -z "$MINER_PATTERN" ]; then
    ATTACK_TAGS+="T1496 (Resource Hijacking), "
fi

JSON_OUTPUT+="\"mitre_attack\":\"$ATTACK_TAGS\" ,"

#########################################
# 8. Auto Quarantine (Optional)
#########################################

if [ $HIGH_RISK -gt 1 ]; then
    echo -e "${RED}Multiple high-risk findings detected.${NC}"
    echo "Do you want to kill suspicious processes? (y/n)"
    read ANSWER
    if [ "$ANSWER" == "y" ]; then
        pkill -f xmrig
        echo "Suspicious miner process terminated."
    fi
fi

#########################################
# Final Risk Score
#########################################

TOTAL_RISK=$((HIGH_RISK*3 + MEDIUM_RISK*2 + LOW_RISK))

JSON_OUTPUT+="\"risk_score\":\"$TOTAL_RISK\""
JSON_OUTPUT+="}"

echo "$JSON_OUTPUT" > $REPORT_JSON

echo ""
echo -e "${GREEN}Investigation Complete${NC}"
echo "Text Report: $REPORT_TXT"
echo "JSON Report: $REPORT_JSON"
echo "Risk Score: $TOTAL_RISK"
