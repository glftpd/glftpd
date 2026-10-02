#ifndef _GL_ONLINE_H
#define _GL_ONLINE_H

#include <sys/param.h>
#include <sys/time.h>

#include "gl_globals.h"

extern struct ONLINE *online;

enum sort_mode_t {
    SORT_DEFAULT = 0,   /* Raw slot order */
    SORT_USERNAME,      /* Alphabetical (A-Z) */
    SORT_GROUP,         /* Alphabetical by Group (A-Z) */
    SORT_PID,           /* By process ID */
    SORT_ACTIVITY,      /* By activity (UL > DL > Active > Idle) */
    SORT_SPEED,         /* By transfer speed (highest speed first) */
    SORT_IDLE_TIME,     /* By idle time (most recently active first) */
    SORT_MAX
};

extern int sort_mode;
extern int hide_empty;
extern int sort_reverse;

char *get_group_name(gid_t gid, char *buf, size_t buflen);
void cleanup_menu(void);

#endif
