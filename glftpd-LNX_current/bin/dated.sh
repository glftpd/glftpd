#!/bin/sh
# simple script to create dated dirs
# run this script as root. change paths if you're not using standard.

GLDIR="${GLDIR:-/glftpd}"
date=`date +%m%d`
# Example for calculating yesterday's date portably (FreeBSD uses -v-1d, Linux uses --date):
# date2=`date -v-1d +%m%d 2>/dev/null || date --date '1 days ago' +%m%d 2>/dev/null || date -d '1 day ago' +%m%d 2>/dev/null`

# the following will make sure people can't upload to old dated dirs
chmod o-w "$GLDIR/site/incoming"/* 2>/dev/null

# this will create a new dated dir
mkdir -p "$GLDIR/site/incoming/$date"
chmod 777 "$GLDIR/site/incoming/$date"

# This will create a 'today' link to today's dated directory
cd "$GLDIR/site" 2>/dev/null || exit 1
rm -f today
ln -s "./incoming/$date" today
