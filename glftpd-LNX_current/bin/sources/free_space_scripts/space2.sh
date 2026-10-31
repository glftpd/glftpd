#!/bin/sh
#  deleter routine written by barkeep
#  edited by Oliwa
#
#  
#  Full directories are deleted when free space
#  falls below a certain amount
#
#  ver 1.0
#
#
#  Run this manually at first to make sure its working fine.  Then if all
#  is ok, set it up in your crontab.
#
##########################  VARIABLES #############################

freespace=2000           # megs of space in uploads to keep free.

uploads=/glftpd/site/Incoming
			 # your upload directory
                         # This is the directory where files
                         # are removed from when not enough space

uploaddev=/dev/hdb1      # upload drive device or directory path.
                         # Linux: /dev/sdb1, /dev/hdb1, etc.
                         # FreeBSD: /dev/ada0p1, /dev/da0p1, etc.
                         # (or specify the directory path $uploads directly)


########################## Do not modify below #####################

echo " "
echo " ********************************************** "
echo " * Space Creator Created by Barkeep and Oliwa * "
echo " ********************************************** "
echo " "

# Helper to query available free space in megabytes portably on Linux and FreeBSD
get_free_space() {
    dev="$1"
    dir="$2"
    avail=""
    if [ -n "$dev" ] && df -m 2>/dev/null | grep -q "$dev"; then
        avail=`df -m 2>/dev/null | grep "$dev" | awk '{print $4}' | head -n1`
    elif [ -d "$dir" ]; then
        avail=`df -m "$dir" 2>/dev/null | tail -n1 | awk '{print $4}'`
    fi
    echo "${avail:-0}"
}

# Calculate free space on upload device
    curr_free=`get_free_space "$uploaddev" "$uploads"`
    if [ "$curr_free" -gt "$freespace" ]; then
       echo "More than $freespace megs free ($curr_free MB available)"
       exit 0
    else
       echo "Not enough free space remaining ($curr_free MB available, need $freespace MB). Freeing space."
    fi
 
    echo " "

    until [ `get_free_space "$uploaddev" "$uploads"` -gt "$freespace" ]; do
        # Find oldest dir in uploads (portable POSIX filter excluding *.txt files)
        OLDUP=`ls -t "$uploads" 2>/dev/null | grep -v '\.txt$' | tail -n1`
        if [ -z "$OLDUP" ]; then
            echo "No more directories in $uploads to remove!"
            break
        fi
        echo "$OLDUP  -  is being removed."
        rm -rf "$uploads/$OLDUP"

    done
