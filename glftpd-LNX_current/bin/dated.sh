#!/bin/sh
# simple script to create dated dirs
# run this script as root. change paths if you're not using standard.

GLDIR="${GLDIR:-/glftpd}"
date=`date +%m%d`
#date2=`date --date '1 days ago' +%m%d`  # this is just an example

# the following will make sure people can't upload to old dated dirs
chmod o-w "$GLDIR/site/incoming"/* 2>/dev/null

# this will create a new dated dir
mkdir -p "$GLDIR/site/incoming/$date"
chmod 777 "$GLDIR/site/incoming/$date"

# This will create a 'today' link to today's dated directory
cd "$GLDIR/site" 2>/dev/null || exit 1
rm -f today
ln -s "./incoming/$date" today
