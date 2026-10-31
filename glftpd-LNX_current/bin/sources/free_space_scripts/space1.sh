#!/bin/sh
#  Free space routine written by barkeep
#  Modified by Oliwa (this version WORKS more efficiently)
#
#  This script will move a whole directory to an archive drive
#  to help keep space available on your incoming drive.  When
#  the archive drive gets filled, it deletes the directories off
#  that drive to make space for the newer dir's.
#
#  ver 1.0
#
#
#  Run this manually at first to make sure its working fine.  Then if all
#  is ok, set it up in your crontab.
#
##########################  VARIABLES #############################

freespace=1500           # megs of space in uploads to keep free.
			 # Judge according to your site traffic

uploads=/glftpd/site/Incoming     
			 # your upload directory
                         # This is the directory where you
                         # would like your directories moved
                         # to the archives.

archives=/glftpd/site/Archive   
			 # your archive dir.  The place where
                         # your old uploads are moved to as well
                         # as where old archives are removed to
                         # clear up space.

movedir=/glftpd/site/Archive    
			 # dir where you want stuff moved to.
                         # This should generally be the same as
                         # your archive dir unless you have a
                         # special case.

uploaddev=/dev/hdb1      # upload drive device or directory path.
                         # Linux: /dev/sdb1, /dev/hdb1, etc.
                         # FreeBSD: /dev/ada0p1, /dev/da0p1, etc.
                         # (or specify the directory path $uploads directly)

archivedev=/dev/hdc1     # archive drive device or directory path.
                         # Linux: /dev/sdc1, /dev/hdc1, etc.
                         # FreeBSD: /dev/ada1p1, /dev/da1p1, etc.
                         # (or specify the directory path $archives directly)


########################## Do not modify below #####################
echo " "
echo " ************************************** "
echo " * Space Creator by Barkeep and Oliwa * "
echo " ************************************** "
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
        # Find oldest dir in uploads
        OLDUP=`ls -r "$uploads" 2>/dev/null | tail -n1`
        if [ -z "$OLDUP" ]; then
            echo "No more directories in $uploads to move!"
            break
        fi
        echo "$OLDUP will be moved to $movedir"

        # Calculate SPACENEEDED
        SPACENEEDED=`du -ms "$uploads/$OLDUP" 2>/dev/null | awk '{print $1}'`
        SPACENEEDED="${SPACENEEDED:-0}"
        echo " " 
        until [ `get_free_space "$archivedev" "$archives"` -gt "$SPACENEEDED" ]; do
             # Find oldest dir in archives
             OLDARCH=`ls -r "$archives" 2>/dev/null | tail -n1`
             if [ -z "$OLDARCH" ]; then
                 echo "No more directories in $archives to remove!"
                 break
             fi
             echo "Removing the $OLDARCH directory"
             rm -rf "$archives/$OLDARCH"
        done  

        # Move the Files to the Archives dir.
        echo "Moving $OLDUP to $movedir... "
        mv "$uploads/$OLDUP" "$movedir"
        echo " "
    done
