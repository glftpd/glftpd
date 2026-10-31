#!/bin/sh
#
#   Multi-Stat Section 
#	Credit XChanger
#
#	For glftpd
#
#        by: ip@efnet
#
#	ipfreely@internet-protocol.org
#		ip*@#glftpd
#
#	$1 Section Credit Will Be Transfered From
#	$2 Amount of MB that will be transfered	
#	$3 Section Credit will be transfered to
#
#	WARNING: USE THIS CODE AT YOUR OWN RISK
#
#	BACKUP YOUR USER DATABASE BEFORE TESTING!!!!!!!
#
#	NEEDS: expr,grep,test,awk,cat,cut,wc
#

###### CONFIGURATION
sections=3
SECTIONS="Default 0Day Mp3"
#Path to user directory
PUSER="${PUSER:-$USER}"
######### END CONFIGURATION

if [ $# -lt 3 ]; then
    echo "Usage: $0 [from_section] [amount_mb] [to_section]"
    exit 1
fi

from_sec="$1"
amount_mb="$2"
to_sec="$3"

if [ ! -f "$PUSER" ]; then
    echo "ERROR ... Userfile '$PUSER' not found"
    exit 1
fi

# Retrieve CREDITS line from userfile
credits_line=`grep '^CREDITS ' "$PUSER" 2>/dev/null`
if [ -z "$credits_line" ]; then
    echo "ERROR ... CREDITS line not found in $PUSER"
    exit 1
fi

# Map sections and extract credits
CFrom=""
CTo=""
idx=0
for s in $SECTIONS; do
    idx=`expr $idx + 1`
    field=`expr $idx + 1`
    val=`echo "$credits_line" | awk -v f="$field" '{print $f}'`
    val="${val:-0}"
    eval "credit_${idx}=\"$val\""
    eval "section_${idx}=\"$s\""

    if [ "$s" = "$from_sec" ]; then
        CFrom=$idx
    fi
    if [ "$s" = "$to_sec" ]; then
        CTo=$idx
    fi
done

if [ -z "$CFrom" ]; then
    echo "ERROR ... $from_sec - No Such Section"
    exit 1
fi

if [ -z "$CTo" ]; then
    echo "ERROR ... $to_sec - No Such Section"
    exit 1
fi

# Transfer Credit (amount in MB converted to KB: MB * 1024)
MB2=`expr "$amount_mb" \* 1024`
eval "from_val=\$credit_${CFrom}"
eval "to_val=\$credit_${CTo}"

if [ "$MB2" -gt "$from_val" ]; then
    echo "ERROR ... Insufficient Credit"
    exit 1
fi

new_from=`expr "$from_val" - "$MB2"`
new_to=`expr "$to_val" + "$MB2"`
eval "credit_${CFrom}=\"$new_from\""
eval "credit_${CTo}=\"$new_to\""

# Construct new CREDITS line
new_credits="CREDITS"
i=1
while [ "$i" -le "$sections" ]; do
    eval "cv=\$credit_${i}"
    new_credits="$new_credits $cv"
    i=`expr $i + 1`
done

# Replace CREDITS line in userfile atomically
awk -v new_cr="$new_credits" '{
    if ($1 == "CREDITS") {
        print new_cr
    } else {
        print $0
    }
}' "$PUSER" > "$PUSER.NEW" && mv "$PUSER.NEW" "$PUSER"

echo "$amount_mb Mb Transfered From $from_sec to $to_sec"
exit 0
