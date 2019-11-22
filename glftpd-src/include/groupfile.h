#ifndef GROUPFILE_H
#define GROUPFILE_H

#include <sys/param.h>

#define MAX_GARGS        6
#define MAX_GKYLEN       20

struct GF {
    char name[24];              /* group name */
    char custom[64];            /* group comments */
    short int slots;            /* available slots */
    short int leech_slots;      /* available leech slots */
    short int allot_slots;      /* available allot slots */
    unsigned long allot_amount; /* max allot amount */
    char groupinfo[64];         /* group info */
    short int max_login;        /* max simul. logins */
};

struct GROUPRECORD {
    char keyword[MAX_GKYLEN];
    char *arg[MAX_GARGS];
};
#endif
