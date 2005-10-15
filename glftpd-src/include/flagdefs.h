#ifndef FLAGDEFS_H
#define FLAGDEFS_H

enum {
    _SITEOP_,
    _GADMIN_,
    _GLOCK_,
    _EXEMPT_,
    _COLOR_,
    _DELETED_,
    _NUKE_,
    _UNNUKE_,
    _UNDUPE_,
    _IDLER_,
    _KICK_,
    _KILL_,
    _TAKE_,
    _GIVE_,
    _USEREDIT_,
    _USERS_,
    _ANONYMOUS_,
    _CUST1_,
    _CUST2_,
    _CUST3_,
    _CUST4_,
    _CUST5_
};


struct levels_struct {
    int type;
    char flag;
};

#define TOTAL_FLAGS 22

#endif
