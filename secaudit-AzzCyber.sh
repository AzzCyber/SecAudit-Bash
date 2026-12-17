#!/bin/bash

## Main sec-audit automated host security auditing ultility for enterprise Ubuntu LTS deployments. For use for security
## and Incident reponse teams while ultilisation can be primed for nightly cron jobs. 


# ---------------- START OF SCRIPT USAGE HELP FILE #

# Usage information

usage_info() {

echo "-----------------------------------------------------------------------------------------------------------"
echo "Usage: secaudit-AzzCyber.sh [OPTIONS]"
echo
echo "Options:"
echo "	        -h 		    Display usage information and 'exit' cleanly"
echo
echo "	        -d		    Simulate audit without modifying baseline state files"
echo "	        -v		    Enable detailed diagnostic output to stderr"
echo "          -f URL 		Remote threat feed URL"
echo "          -S PATH		Override default path for auth.log (testing)"
echo "          -A PATH		Override default path for access.log (testing)"
echo "------------------------------------------------------------------------------------------------------------"
}

# Command-line options

while getopts "hdvf:S:A:" opt; do
    if [ "$opt" = "h" ]; then
        usage_info
        exit 0
    elif [ "$opt" = "d" ]; then
        DRY_RUN=1
    elif [ "$opt" = "v" ]; then
        VERBOSE=1
    elif [ "$opt" = "f" ]; then
        URL="$OPTARG"
    elif [ "$opt" = "S" ]; then
        AUTH_LOG="$OPTARG"
    elif [ "$opt" = "A" ]; then
        ACCESS_LOG="$OPTARG"
    else
        echo "Invalid option" >&2
        exit 1
    fi
done


# Splitting dry run and normal mode

if [ "$DRY_RUN" == 1 ]; then
    AUDIT_DIR="/tmp/secdaily"
    
else 
    AUDIT_DIR="/var/run/secdaily" 
    
    
fi

if [ "$VERBOSE" = "1" ]; then
    echo "Verbose mode enabled" >&2
    echo "Threat feed: $URL" >&2
    echo "Authentication log: ${AUTH_LOG:-/var/log/auth.log}" >&2
fi

echo "Security audit has started"

# E2 - Write END, date/time and exit code to log

script_term_log() {

    exit_code=$?
    termin_time=$(date -u)

 if [ "$DRY_RUN" != 1 ]; then
    if echo "$termin_time END $exit_code" >> /var/log/secaudit.log; then
        echo "Termination information sent to secaudit.log"
    else
        echo "Termination information error" >&2
  
    fi
 fi  
}

trap 'script_term_log' EXIT

# E3 - Rotation of logs

if [ "$DRY_RUN" != 1 ]; then
    if [ -f /var/log/secaudit.log ]; then
        file_size=$(stat -c %s /var/log/secaudit.log)
        if [ "$file_size" -gt 102400 ]; then

            mv /var/log/secaudit.log /var/log/secaudit.log-$(date +%Y%m%d)

            touch /var/log/secaudit.log

        fi
    fi
fi   


# E1 - Write START, date/time, options and user to log



    current_date=$(date)
    current_user=$(whoami)
    
    if [ "$DRY_RUN" != 1 ]; then
      if ! echo "$current_date START User: $current_user Options: $*" >> /var/log/secaudit.log; then
        echo "Warning: Cannot write to log" >&2   
      fi 
    fi



# Section A ----- Threats -----

echo "------------------------------"
echo "SECTION A - THREATS           "
echo "------------------------------"
#### A1 - FETCH DAILY THREAT RULES PACKAGE, HOST VERIFICATION FILES AND SIGNATURES

HOST=$(echo -n "$(hostname)" | md5sum | awk '{print $1}')

mkdir -p "$AUDIT_DIR"
cd "$AUDIT_DIR" || exit 1
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " A1 - FETCHING THREAT FEED FILES..." >&2
fi


curl -fsS -O "$URL/daily-rules.tar.gz" || exit 1               #curl -fsS -O "$URL/daily-rules.tar.gz" || exit 1
curl -fsS -O "$URL/daily-rules.tar.gz.gpg" || exit 1
curl -fsS -O "$URL/$HOST-verify.tar.gz" || exit 1
curl -fsS -O "$URL/$HOST-verify.tar.gz.gpg" || exit 1

# A2 & A3 - Verify signatures
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " A2-A3 - VERIFYING DOWNLOADED FILE SIGNATURES..." >&2
fi


if ! gpg --verify daily-rules.tar.gz.gpg daily-rules.tar.gz ||
   ! gpg --verify "$HOST-verify.tar.gz.gpg" "$HOST-verify.tar.gz"
then
    if [ "$DRY_RUN" != 1 ]; then
        logger -p local0.emerg "Security Audit: GPG signature verification failed"

        mkdir -p /var/lib/sec-audit/quarantine
        mv ./*.tar.gz ./*.tar.gz.gpg /var/lib/sec-audit/quarantine/
    fi

    echo "Signature verification failed!"
    exit 3
fi

echo "Both signatures verified successfully."

# A4 - Verify file integrity

echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " A4 - VERIFYING DOWNLOADED THREAT FILES" >&2
fi


if ! tar -xOzf ${HOST}-verify.tar.gz | head -1 | grep -q "$(date -d yesterday +%Y-%m-%d)"; then
    echo "WARNING: Checksum file is outdated!"
fi

if ! tar -xOzf ${HOST}-verify.tar.gz | (cd /var/lib/sec-audit && sha256sum -c); then
    echo "ERROR: File integrity check failed!"
    exit 66
fi

echo "File integrity verified."

# A5 - THREATIP AND BADHASH MATCHES IN LOGS 

echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " A5 - CHECKING FOR THREAT IP MATCHES IN LOGS" >&2
fi


# THREAT IP 

tar -xzf daily-rules.tar.gz THREATIP || exit 1

# A5 - Search logs for threat IPs - THREATIP

for file in $(find /var/log -type f -mmin -2880); do
    grep -nHFf THREATIP "$file"
done

# BADHASH

echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " A5 - CHECKING FOR BAD HASHES MATCHES IN LOGS" >&2
fi



tar -xzf daily-rules.tar.gz BADHASH || exit 1

# Remove the whitespace and comments

sed 's/#.*//' BADHASH | awk '{print $1}' | grep -v '^$' > cleanhash.txt

for file in /bin/* /sbin/* /usr/bin/* /usr/sbin/*; do
    if sha1sum "$file" | awk '{print $1}' | grep -Fxf cleanhash.txt; then
        echo "Suspicious file found: $file"
        stat "$file"
        
        if [ "$DRY_RUN" != 1 ]; then
        
          HASH=$(sha256sum "$file" | awk '{print $1}')
        
          mkdir -p /var/lib/sec-audit/quarantine
          cp "$file" /var/lib/sec-audit/quarantine/"$HASH" || exit 1
          chown root:root /var/lib/sec-audit/quarantine/"$HASH" || exit 1
          chmod 400 /var/lib/sec-audit/quarantine/"$HASH" || exit 1

          chown root:root "$file" || exit 1
          chmod 000 "$file" || exit 1
        
        fi
    fi
done


echo "Threats section has completed."




# SECTION B - CORE LOG AUDIT: SSH

echo "--------------------------------"
echo "SECTION B - CORE LOG AUDIT : SSH"
echo "--------------------------------"

# B1 - Process local SSH logs
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " B1 - PROCESSING LOCAL SSH LOGS..." >&2
fi
mkdir -p $AUDIT_DIR

cat "${AUTH_LOG:-/var/log/auth.log}" > $AUDIT_DIR/daily.authlog

# B2 - Report total count of failed authentication attempts and top 10 invalid users

echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " B2 - FAILED AUTHENTICATION REPORT WITH TOP 10 INVALID USERS " >&2
fi

echo "Total failed SSH authentication entries:"
grep -a "Failed password" $AUDIT_DIR/daily.authlog | wc -l
echo "Top 10 invalid usernames:"
awk '$7=="invalid" {print $9}' $AUDIT_DIR/daily.authlog | sort | uniq -c | sort -rn | head -10
echo "Repeated SSH authentication attempts:"
awk '$4=="message" && $5=="repeated" {print $6}' $AUDIT_DIR/daily.authlog


# B3 - Source IP count for failed attempts
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " B3 - COUNTING FAILED ATTEMPT SOURCE IPS..." >&2
fi

echo " IP		Count" > $AUDIT_DIR/daily_failed.txt
echo "Analysing failed SSH logins by source IP..."
{
awk '$4=="Failed" && $5=="password" && $7=="invalid" {print $11}'  $AUDIT_DIR/daily.authlog
awk '$4=="Failed" && $5=="password" && $7!="invalid" {print $9}'  $AUDIT_DIR/daily.authlog
} | sort |  uniq -c | sort -rn | awk '{print $2, $1}' >> $AUDIT_DIR/daily_failed.txt

# B4 - Update /var/run/secdaily/sships.today with observed ip addresses.
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " B4 - UPDATING SSHIPS.TODAY WITH OBSERVED IPS..." >&2
fi

mv $AUDIT_DIR/daily_failed.txt $AUDIT_DIR/sships.today

# B5 - Extract and compare the Top 20 IPs with yesterdays collection
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " B5 - COMPARING TOP 20 SOURCE IPS WITH TOP 20 IPS FROM YESTERDAY..." >&2
fi


tail -n +2 $AUDIT_DIR/sships.today | head -20 | awk '{print $1}'  > $AUDIT_DIR/top_20ips.today
awk '{print $1}' /var/lib/sec-audit/sships.yesterday  > $AUDIT_DIR/top_20ips.yesterday
grep -Fxf $AUDIT_DIR/top_20ips.yesterday $AUDIT_DIR/top_20ips.today > $AUDIT_DIR/top20ips.compared

if [[ ! -s $AUDIT_DIR/top20ips.compared ]];
then
	echo "No IP matches found!"
else
	echo "IP Matches found! Continuing..."
fi 

# B6 - Report the Top 10 IP addresses from the comparison analysis
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " B6 - TOP 10 SOURCE IPS FROM COMPARISON ANALYSIS" >&2
fi


tail -n +2 $AUDIT_DIR/sships.today | head -10 | while read -r name count; do
if grep -Fqx "$name" $AUDIT_DIR/top20ips.compared
then
echo "$name - $count attempts [REPEAT]"
else
echo "$name - $count attempts"

fi

done

# B7 - For the root user, list any ssh keys that do not have execution restrictions
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " B7 - CHECKING ROOT SSH KEYS FOR EXECUTION RESTRICTIONS..." >&2
fi


# B7 - Check root SSH keys for execution restrictions

if [ ! -s /root/.ssh/authorized_keys ]; then
    echo "No SSH keys found for root."
else
    grep -v 'command=' /root/.ssh/authorized_keys
fi


# SECTION C - NETWORK AUDIT

echo "------------------------------"
echo " SECTION C - NETWORK AUDIT    "
echo "------------------------------"

mkdir -p $AUDIT_DIR

# C1 - State of networking on system and list of physical network interfaces including IPs and status
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " C1 - CURRENT SYSTEM NETWORK STATUS..." >&2
fi

echo "Network State:"
for device in /sys/class/net/*; do
    if [ -e "$device/device" ]; then
        ip -br addr show "$(basename "$device")"
    fi
done

# C2 - List of established connections for each TCP port
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " C2 - ESTABLISHED CONNECTIONS FOR TCP PORTS..." >&2
fi

echo "Number of establised TCP connections:"
 ss -Htn state established | awk '{print $3}' | sort | uniq -c | sort -rn

# C3 - Current listening ports
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " C3 - CURRENT LISTENING TCP/UDP PORTS..." >&2
fi

# TCP/UDP listening ports

# TCP only 

ss -Htln | awk '{print $4}' | awk -F':' '{print $NF}' | sort -u | awk '{print $1 "/tcp"}' > $AUDIT_DIR/ports.today

# UDP only 

ss -Huln | awk '{print $4}' | awk -F':' '{print $NF}' | sort -u | awk '{print $1 "/udp"}' >> $AUDIT_DIR/ports.today

# Compare ports.today with ports.allowed file

echo "Unauthorised listening ports:"
grep -Fxvf /var/lib/sec-audit/ports.allowed $AUDIT_DIR/ports.today


# C4 - Detecting if Promiscuous mode detected
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo "C4 - SCANNING FOR PROMISCUOUS MODE DETECTION..."
fi

if ip link show | grep -q 'PROMISC'; then
  echo "Promiscuous mode detected:"
  ip link show | grep 'PROMISC'
else
  echo "No interfaces in promiscuous mode found."
fi

# C5 - Detecting if Static ARP entry detected
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " C5 - SCANNING FOR STATIC ARP ENTRY DETECTION..." >&2
fi


if ip neigh show | grep -q "PERMANENT"; then
  echo "Static ARP entry detected:"
  ip neigh show | grep "PERMANENT"
else
  echo "No static ARP entries found."
fi

# C6 - Verify MAC address for the default gateway is in the permitted list /var/lib/sec-audit/gateway.allowed

# Find current default gateway for user

# C6 - Find the default gateway MAC
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " C6 - VERIFYING MAC ADDRESS FOR DEFAULT GATEWAY IS IN PERMITTED LIST..." >&2
fi

for gateway in $(ip route | grep default | awk '{print $3}'); do
    ip neigh show "$gateway" | awk '{print $5}'
done > $AUDIT_DIR/gateway.today

echo "Gateway MAC Audit:"

if grep -Fxiqf /var/lib/sec-audit/gateway.allowed $AUDIT_DIR/gateway.today; then
  echo "Gateway MAC authorised."
else
  echo "Unauthorised gateway MAC!"
  cat $AUDIT_DIR/gateway.today

fi

# SECTION D - SYSTEM AUDIT

echo "------------------------------"
echo "SECTION D - SYSTEM AUDIT      "
echo "------------------------------"

# D1 - Find SUID and GUID binaries
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " D1 - SCANNING LOCAL FILESYSTEM FOR SUID AND GUID BINARIES... " >&2
fi


mkdir -p $AUDIT_DIR

find / -xdev -type f -perm -4000 2>/dev/null > $AUDIT_DIR/suid.txt
find / -xdev -type f -perm -2000 2>/dev/null > $AUDIT_DIR/guid.txt

# D2 - SHA256 hashes and ownership
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " D2 - LOGGING SUID FILE SHA256 HASHES & OWNERSHIP TO /var/run/secdaily/suid.today" >&2
fi

while read -r file; do
    HASH=$(sha256sum "$file" | awk '{print $1}')
    OWNER=$(stat -c '%U:%G' "$file")
    echo "$file $HASH $OWNER"
done < $AUDIT_DIR/suid.txt > $AUDIT_DIR/suid.today

if [ "$VERBOSE" == 1 ] ; then
    echo " D2 - LOGGING GUID FILE SHA256 HASHES & OWNERSHIP TO /var/run/secdaily/guid.today" >&2
fi

while read -r file; do
    HASH=$(sha256sum "$file" | awk '{print $1}')
    OWNER=$(stat -c '%U:%G' "$file")
    echo "$file $HASH $OWNER"
done < $AUDIT_DIR/guid.txt > $AUDIT_DIR/guid.today

# D3 - Compare SUID and GUID binaries
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " D3 - COMPARING SUID AND GUID BINARY FILES..." >&2
fi

for binaries in suid guid; do

    TODAY="$AUDIT_DIR/$binaries.today"
    YESTERDAY="/var/lib/sec-audit/$binaries.yesterday"

    # Added and changed
    grep -Fvxf "$YESTERDAY" "$TODAY" |
    while read -r file hash owner; do

        if grep -Fq "$file " "$YESTERDAY"; then
            MARK="*"
        else
            MARK="+"
        fi

        TIME=$(stat -c '%y' "$file" | cut -d'.' -f1)
        PACKAGE=$(dpkg -S "$file" 2>/dev/null | cut -d':' -f1)

        echo "[$TIME] [$MARK] $file $hash $PACKAGE"
    done

    # Removed
    grep -v '^#' "$YESTERDAY" | grep -Fvxf "$TODAY" |
    while read -r file hash owner; do

        if ! grep -Fq "$file " "$TODAY"; then
            echo "[$(date '+%Y-%m-%d %H:%M:%S')] [-] $file $hash"
        fi
    done

done

# D4 - Check UID security
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " D4 - CHECKING UID SECURITY..." >&2
fi

# Check for accounts other than root with UID 0
echo "Unexpected UID 0 accounts:"
awk -F: '$3 == 0 && $1 != "root" {print $1, $3}' /etc/passwd

# Check for duplicate UIDs
echo "Duplicate UIDs:"
cut -d: -f3 /etc/passwd | sort | uniq -d


# D5 - Files older than 48 hours
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " D5 - SCANNING FOR FILES OLDER THAN 48 HRS IN /tmp..." >&2
fi

echo "Files older than 48 hrs: "
find /tmp -type f -mmin +2880 2>/dev/null |
while read -r file; do
    ls -al "$file" | awk '{print $9, $5/1024 " KB"}'
done

# E3 -Create the UPDATE file
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " E3 - CREATING UPDATE FILE IN /var/run/secdaily/UPDATE..." >&2
fi

echo "---------------------------------"
echo "SECTION E - ADMIN AND TERMINATION"
echo "---------------------------------"

# Remove previous UPDATE file if it exists

rm -f $AUDIT_DIR/UPDATE

# Check Ports

if grep -Fxqvf /var/lib/sec-audit/ports.allowed $AUDIT_DIR/ports.today; then
    echo "PORTS" >> $AUDIT_DIR/UPDATE
fi

# Check MAC

if ! grep -Fxiqf /var/lib/sec-audit/gateway.allowed $AUDIT_DIR/gateway.today; then
    echo "MAC" >> $AUDIT_DIR/UPDATE
fi
  
# Check SUID

if grep -Fxqvf /var/lib/sec-audit/suid.yesterday $AUDIT_DIR/suid.today || grep -Fxqvf $AUDIT_DIR/suid.today /var/lib/sec-audit/suid.yesterday; then
    echo "SUID" >> $AUDIT_DIR/UPDATE
fi
# Check GUID

if grep -Fxqvf /var/lib/sec-audit/guid.yesterday $AUDIT_DIR/guid.today || grep -Fxqvf $AUDIT_DIR/guid.today /var/lib/sec-audit/guid.yesterday; then
    echo "GUID" >> $AUDIT_DIR/UPDATE
fi



# Generate SHA256 checksums
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " E3 - GENERATING FILE SHA256 CHECKSUMS TO /tmp/secdaily.sha256 ..." >&2
fi

# E3 - Generate daily checksums
  
rm -f $AUDIT_DIR/$(date +%Y%m%d)-secdaily.sha256
rm -f $AUDIT_DIR/secdaily.sha256
sha256sum $AUDIT_DIR/* > $AUDIT_DIR/secdaily.sha256
mv $AUDIT_DIR/secdaily.sha256 $AUDIT_DIR/$(date +%Y%m%d)-secdaily.sha256


# E3 - Create archive
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " E3 - CREATING AND DETACH SIGNING SSH KEY ARCHIVE..." >&2
fi


HOST=$(echo -n "$(hostname)" | md5sum | awk '{print $1}')
DATE=$(date +%Y%m%d)

read USERID SSH_KEY < "/var/lib/sec-audit/keys/$HOST.id"

tar -czf "/tmp/$HOST-$DATE.tgz" $AUDIT_DIR/*

tar -tzf "/tmp/$HOST-$DATE.tgz"

rm -f "/tmp/$HOST-$DATE.tgz.sig"
    
gpg --yes --detach-sign "/tmp/$HOST-$DATE.tgz"
    
gpg --verify "/tmp/$HOST-$DATE.tgz.sig" "/tmp/$HOST-$DATE.tgz"
    


# E4 - Completion record with file "COMPLETE"
echo "-----------------------------------------------------------------------------------"

if [ "$VERBOSE" == 1 ] ; then
    echo " E5 - COMPLETION FILE CREATED TO $AUDIT_DIR/COMPLETE" >&2
fi

echo "$(date)" > $AUDIT_DIR/COMPLETE
sha256sum "/tmp/$HOST-$DATE.tgz" >> $AUDIT_DIR/COMPLETE
echo "$(hostname)" >> $AUDIT_DIR/COMPLETE

echo "------------------------------"
echo "SECURITY AUDIT COMPLETE                "
echo "------------------------------"