#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include <units.h>
#include <util.h>
#include <acl.h>
#include <extensions.h>

/* For displaying purposes */
const char *speedunits[] = {
 "KiB/s",
 "MiB/s",
 "GiB/s",
 "TiB/s",
 "PiB/s",
 "EiB/s",
 "ZiB/s",
 "YiB/s",
 NULL
 };
const char *sizeunits[] = {
 "KiB",
 "MiB",
 "GiB",
 "TiB",
 "PiB",
 "EiB",
 "ZiB",
 "YiB",
 NULL
 };

unsigned int speedindex = 0;
unsigned int sizeindex = 1;

void getunits(void)
{
    struct aclmember *entry;

    readacl(config_file);

    entry = NULL;
    if (getaclentry("display_speed_unit", &entry) && ARG0) {
        int i = 0;
        while (speedunits[i] && toupper(ARG0[0]) != speedunits[i][0])
            ++i;
        /* No hit, use default K */
        if (!speedunits[i])
            i = 0;
        speedindex = i;
    }
    entry = NULL;
    if (getaclentry("display_size_unit", &entry) && ARG0) {
        int i = 0;
        while (sizeunits[i] && toupper(ARG0[0]) != sizeunits[i][0])
            ++i;
        /* No hit, use default M */
        if (!sizeunits[i])
            i = 1;
        sizeindex = i;
    }
}

/* Will always return at least KiB */
float calc_display_val(unsigned long long kbytes, unsigned int index) {
    if (index) {
        unsigned long long subresult = kbytes;
        unsigned int i = 1;
        /* fast bitshift for all but final value, don't need precision for subresults */
        while (i < index) {
            subresult >>= 10;
            ++i;
        }
        return (float) (subresult / 1024.0);
    } else
        return (float) kbytes;
}


