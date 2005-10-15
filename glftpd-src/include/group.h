#ifndef _GROUP_H
#define _GROUP_H

struct UF;

struct gl_group {
    char *gr_name;
    char *gr_passwd;
    gid_t gr_gid;
    int gr_slots;
};

struct gr_file_entry {
    char *grf_line;
    int grf_changed;
    struct gl_group *grf_entry;
    struct gr_file_entry *grf_next;
};

int isgadmin(struct UF *user, char *whichgrp);
int isgroup(char *whichgrp, char check_private, char check_priv_restrict, int check_case);
int ch_usergrp(int msgcode, gid_t grpid, struct UF *user);
int is_gadmin_of(struct UF *gadmin, struct UF *user, int lockload_group);
#endif
