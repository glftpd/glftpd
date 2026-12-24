#include <config.h>
#include <userfile.h>
#include <groupfile.h>
#include <extensions.h>
#include <online.h>
#include <flagdefs.h>

#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <errno.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <dirent.h>
#include <signal.h>
#include <fcntl.h>
#include <ctype.h>

#include "headers.h"

void list_user_groups(int msgcode, int sysop);

void load_groups(void)
{
    gr_open(O_RDONLY);
    return;
}

void setgroup(int msgcode, char *args)
{
    struct gr_file_entry *grf;
    int cnt, ct, ok = 0, member = 0, added = 0;
    char realgroup[24];
    uid_t oldid = geteuid();

    trim(args);


    gl_trunc_strcpy(realgroup, args, sizeof(realgroup));
    ok = isgroup(realgroup, 0, 0, 0);
    if (!ok) {
        stringreply(msgcode, 339, 0, args);
        /*reply(msgcode, "!H'!D%.15s!H' is not a valid group. SITE GROUPS for a list.!0", args); */
        return;
    }

    if (lockload_userfile(uf.name)) {
        unlock_userfile(uf.name);
        stringreply(msgcode, 370, 0, uf.name);
        /*reply(msgcode, "!HError loading userfile for %s!0", uf.name); */
        return;
    }
    /* Is the user currently a member of this group? */
    for (ct = 0; ct < 10 && uf.group_user[ct][0] != '\0'; ct++)
        if (!strcmp(realgroup, uf.group_user[ct]))
            member = 1;

    /* Are they already in a group? */
    for (ct = 0; ct < 10 && uf.group_user[ct][0] != '\0'; ct++);
    if (ct && !member) {
        unlock_userfile(uf.name);
        stringreply(msgcode, 340, 0, uf.group_user[0], realgroup);
        /*reply(msgcode, "!HYou must leave \"!D%.15s!H\" before you may join \"!D%.15s!H\".!0", uf.group_user[0], realgroup); */
        return;
    }

    /* Toggle group membership & update user */
    if (!member) {              /* Add new group */
        for (ct = 0; ct < 10; ct++) {
            if (uf.group_user[ct][0] == '\0') {
                gl_auto_check_strcpy(uf.group_user[ct], realgroup, sizeof(uf.group_user[ct]));
                stringreply(msgcode, 341, 0, uf.group_user[ct]);
                /*reply(msgcode, "!HYou have been successfully added to '!D%.15s!H'!0", uf.group_user[ct]); */
                added = 1;
                sysoplog("'%.23s': has joined group %.15s.", uf.name, uf.group_user[ct]);
                break;
            }
        }

        if (!added) {
            unlock_userfile(uf.name);
            stringreply(msgcode, 342, 0);
            /*reply(msgcode, "!HYou may only be a member in 10 groups.!0"); */
            return;
        }
    } else {                    /* Remove from group */
        for (ct = 0; ct < 10; ct++) {
            if (!strcmp(uf.group_user[ct], realgroup)) {
                bzero(uf.group_user[ct], sizeof(uf.group_user[ct]));
                stringreply(msgcode, 343, 0, realgroup);
                /*reply(msgcode, "!HYou have been successfully removed from '!D%s!H'!0", realgroup); */
                sysoplog("'%.23s': has been removed from group '%.15s'", uf.name, realgroup);
                break;
            }
        }
    }
    for (ct = 0; ct < 9; ct++) {
        for (cnt = 0; cnt < 9; cnt++) {
            if (uf.group_user[cnt][0] == '\0') {
                gl_auto_check_strcpy(uf.group_user[cnt], uf.group_user[cnt + 1], sizeof(uf.group_user[cnt]));
                bzero(uf.group_user[cnt + 1], sizeof(uf.group_user[cnt + 1]));
            }
        }
    }

    update_user(&uf);

    delay_signaling();
    seteuid(0);
    if (uf.group_user[0][0] == '\0') {
        ch_usergrp(msgcode, (gid_t) 100, &uf);
        setegid((gid_t) 100);
        setgid((gid_t) 100);
        groupid = (gid_t) 100;
    } else {
        grf = __grf_head;
        while (grf != NULL) {
            if (!strcmp(uf.group_user[0], grf->grf_entry->gr_name)) {
                groupid = (gid_t) grf->grf_entry->gr_gid;
                ch_usergrp(msgcode, (gid_t) groupid, &uf);
                groupid = (gid_t) groupid;
                setegid((gid_t) groupid);
                setgid((gid_t) groupid);
                break;
            }
            grf = grf->grf_next;
        }
    }
    seteuid(oldid);
    enable_signaling();
    online[PID].groupid = groupid;
    load_environ(1);
}

void sgroup(int msgcode, char *argus)
{
    struct gr_file_entry *grf;
    int cnt, ct, ct2, ok = 0, member = 0;
    int added = 0;
    char *tokptr, *saveptr = 0;
    char user_name[24];
    char group_name[24];

    trim(argus);
    tokptr = strtok_r(argus, " ", &saveptr);
    argus = saveptr;
    if (tokptr == NULL) {
        stringreply(msgcode, 202, 0);
        /*reply(msgcode, "!HYou must supply a username.!0"); */
        return;
    }
    gl_trunc_strcpy(user_name, tokptr, sizeof(user_name));
    if (invaliduser(user_name, 0)) {
        stringreply(msgcode, 344, 0, user_name);
        /*reply(msgcode, "!H'!D%.23s!H': user not found.!0", user_name); */
        return;
    }
    tokptr = strtok_r(argus, " ", &saveptr);
    argus = saveptr;
    if (!tokptr) {
        load_userfile(user_name);
        list_user_groups(msgcode, 1);
        stringreply(msgcode, 345, 0);
        /*reply(msgcode, "!HUse SITE CHGRP <username> <group> to toggle groups.!0"); */
        return;
    }

    do {
        argus = saveptr;
        ok = 0;
        member = 0;
        added = 0;
        gl_trunc_strcpy(group_name, tokptr, sizeof(group_name));

        /* Is the requested group a legitimate group? */
        ok = isgroup(group_name, 1, 1, 0);

        if (!ok) {
            stringreply(msgcode, 339, 1, group_name);
            /*reply(msgcode, "!H'!D%.15s!H' is not a valid group. SITE GROUPS for a list.!0", args); */
            continue;
        }

        if (lockload_userfile(user_name)) {
            unlock_userfile(user_name);
            stringreply(msgcode, 370, 0, user_name);
            /*reply(msgcode, "!HError loading userfile for %s!0", user_name); */
            return;
        }

        /* Is the user currently a member of this group? */
        if (ok == 1) {          /* regular group */
            for (ct = 0; ct < 10; ct++)
                if (!strcasecmp(group_name, ug.group_user[ct]))
                    member = 1;
        } else                  /* private group */
            for (ct = 0; ct < 10; ct++)
                if (!strcasecmp(group_name, ug.group_priv[ct]))
                    member = 1;
        /* Toggle group membership & update user */

        if (ok == 1) {          /* If it's a regular group */
            if (!member) {
                /* Add new group */
                for (ct = 0; ct < 10; ct++)
                    if (ug.group_user[ct][0] == '\0') {
                        gl_auto_check_strcpy(ug.group_user[ct], group_name, sizeof(ug.group_user[ct]));
                        if (lockload_groupfile(group_name)) {
                            /*
                             * failed to load group file 
                             */
                            continue;
                        }
                        if (gf.slots == 0) {
                            unlock_userfile(uf.name);
                            unlock_groupfile(group_name);
                            stringreply(msgcode, 374, 0);
                            /*reply(msgcode, "!HSorry, no more open slots available.!0"); */
                            return;
                        }
                        if (gf.slots > 0)
                            gf.slots--;
                        update_groupfile(gf);

                        stringreply(msgcode, 346, 1, user_name, ug.group_user[ct]);
                        /*lreply(msgcode, "!H'!D%.23s!H' has been successfully added to '!D%.15s!H'!0", user_name, ug.group_user[ct]); */
                        sysoplog("'%.23s': successfully added to '%.15s' by %.23s", user_name, ug.group_user[ct], uf.name);
                        added = 1;
                        break;
                    }
                if (!added) {
                    unlock_userfile(uf.name);
                    stringreply(msgcode, 347, 0);
                    /*reply(msgcode, "A user may only be a member in 10 groups."); */
                    return;
                }
            } else              /* is a member - remove from group */
                for (ct = 0; ct < 10; ct++)
                    if (!strcmp(ug.group_user[ct], group_name)) {
                        if (lockload_groupfile(group_name)) {
                            /*
                             * failed to load group file 
                             */
                            continue;
                        }
                        if (gf.slots >= 0)
                            gf.slots++;
                        update_groupfile(gf);

                        sysoplog("'%.23s': successfully removed from '%.15s' by %.23s", user_name, ug.group_user[ct], uf.name);
                        bzero(ug.group_user[ct], sizeof(ug.group_user[ct]));
                        stringreply(msgcode, 348, 1, user_name, group_name);
                        /*lreply(msgcode, "!H'!D%.23s!H' has been successfully removed from '!D%.15s!H'!0", user_name, group_name); */
                        break;
                    }
        } else {                /* if it's a private group */
            if (!member) {
                /* Add new group */
                for (ct = 0; ct < 10; ct++)
                    if (ug.group_priv[ct][0] == '\0') {
                        gl_auto_check_strcpy(ug.group_priv[ct], group_name, sizeof(ug.group_priv[ct]));
                        stringreply(msgcode, 346, 1, user_name, ug.group_priv[ct]);
                        /*lreply(msgcode, "!H'!D%.23s!H' has been successfully added to '!D%.15s!H'!0", user_name, ug.group_priv[ct]); */
                        sysoplog("'%.23s': successfully added to '%.15s' by %.23s", user_name, ug.group_priv[ct], uf.name);
                        added = 1;
                        break;
                    }
                if (!added) {
                    unlock_userfile(uf.name);
                    stringreply(msgcode, 347, 0);
                    /*reply(msgcode, "A user may only be a member in 10 groups."); */
                    return;
                }
            } else              /* is a member - Remove from group */
                for (ct = 0; ct < 10; ct++)
                    if (!strcmp(ug.group_priv[ct], group_name)) {
                        sysoplog("'%.23s': successfully removed from '%.15s' by %.23s", user_name, ug.group_priv[ct], uf.name);
                        bzero(ug.group_priv[ct], sizeof(ug.group_priv[ct]));
                        stringreply(msgcode, 348, 1, user_name, group_name);
                        /*lreply(msgcode, "!H'!D%.23s!H' has been successfully removed from '!D%.15s!H'!0", user_name, group_name); */
                        break;
                    }
        }                       /* else */
        for (ct = 0; ct < 9; ct++)
            for (cnt = 0; cnt < 9; cnt++) {
                if (ug.group_user[cnt][0] == '\0') {
                    gl_auto_check_strcpy(ug.group_user[cnt], ug.group_user[cnt + 1], sizeof(ug.group_user[cnt]));
                    ug.group_admin[cnt] = ug.group_admin[cnt + 1];
                    bzero(ug.group_user[cnt + 1], sizeof(ug.group_user[cnt + 1]));
                    ug.group_admin[cnt + 1] = 0;
                }
                if (ug.group_priv[cnt][0] == '\0') {
                    gl_auto_check_strcpy(ug.group_priv[cnt], ug.group_priv[cnt + 1], sizeof(ug.group_priv[cnt]));
                    bzero(ug.group_priv[cnt + 1], sizeof(ug.group_priv[cnt + 1]));
                }
            }                   /* second for */
        if (ug.group_user[0][0] == '\0')
            ch_usergrp(msgcode, (gid_t) 100, &ug);
        else {
            grf = __grf_head;
            while (grf != NULL) {
                if (!strcmp(ug.group_user[0], grf->grf_entry->gr_name)) {
                    ch_usergrp(msgcode, grf->grf_entry->gr_gid, &ug);
                    break;
                }
                grf = grf->grf_next;
            }
        }

        /* check if user is gadmining any group, and fix his +2 flag */
        ct2 = 0;
        for (ct = 0; ct < 10 && ug.group_user[(int) ct][0] != '\0'; ct++) {
            if (ug.group_admin[(int) ct]) {
                ct2 = 1;
            }
        }

        if (!ct2) {
            if (has_type(ug.flags, _GADMIN_))
                change_flags(ug.flags, "-2");
        } else {
            if (!has_type(ug.flags, _GADMIN_))
                change_flags(ug.flags, "+2");
        }

        update_user(&ug);       /* Update user */
        if (!strcmp(user_name, uf.name))
            load_environ(1);    /* Reload the env if we chgrp'd ourselves */
    } while ((tokptr = strtok_r(argus, " ", &saveptr)));
    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand Successful.!0"); */
}

void chpgroup(int msgcode, char *argus)
{
    char *tokptr;
    char *saveptr = 0;
    char user_name[24];
    char group_name[24];
    struct gr_file_entry *grf;
    int idx;

    trim(argus);
    tokptr = strtok_r(argus, " ", &saveptr);
    argus = saveptr;
    if (tokptr == NULL) {
        stringreply(msgcode, 202, 0);
        /*reply(msgcode, "!HYou must supply a username.!0"); */
        return;
    }

    gl_trunc_strcpy(user_name, tokptr, sizeof(user_name));
    if (invaliduser(user_name, 0)) {
        stringreply(msgcode, 344, 0, user_name);
        /*reply(msgcode, "!H'!D%.23s!H': user not found.!0", user_name); */
        return;
    }

    tokptr = strtok_r(argus, " ", &saveptr);
    argus = saveptr;
    if (!tokptr) {
        stringreply(msgcode, 592, 0);
        /*reply(msgcode, "!HUse SITE CHPGRP <username> <group> to set primary group!0"); */
        return;
    }

    gl_trunc_strcpy(group_name, tokptr, sizeof(group_name));
    if (!isgroup(group_name, 0, 0, 0)) {
        stringreply(msgcode, 339, 0, group_name);
        /*reply(msgcode, "!H'!D%.15s!H' is not a valid group. SITE GROUPS for a list.!0", group_name); */
        return;
    }

    if (lockload_userfile(user_name)) {
        unlock_userfile(user_name);
        stringreply(msgcode, 370, 0, user_name);
        /*reply(msgcode, "!HError loading userfile for %s!0", user_name); */
        return;
    }

    if (!strcasecmp(group_name, ug.group_user[0])) {
        unlock_userfile(user_name);
        stringreply(msgcode, 7, 0);
        /*reply(msgcode, "!HCommand Successful.!0"); */
        return;
    }

    if (isingroup(group_name)) {
        short int tmp_group_admin;

        for (idx = 1; idx < 10 && strcmp(group_name, ug.group_user[idx]); idx++);

        tmp_group_admin = ug.group_admin[idx];

        for (; idx > 0; idx--) {
            gl_auto_check_strcpy(ug.group_user[idx], ug.group_user[idx - 1], sizeof(ug.group_user[idx]));
            ug.group_admin[idx] = ug.group_admin[idx - 1];
        }

        gl_auto_check_strcpy(ug.group_user[0], group_name, sizeof(ug.group_user[0]));
        ug.group_admin[0] = tmp_group_admin;

    } else {
        if (ug.group_user[9][0] != '\0') {
            unlock_userfile(user_name);
            stringreply(msgcode, 347, 0);
            /*reply(msgcode, "A user may only be a member in 10 groups."); */
            return;
        }

        if (lockload_groupfile(group_name)) {
            unlock_userfile(user_name);
            unlock_groupfile(group_name);
            stringreply(msgcode, 488, 0);
            /*reply(msgcode, "!DFailed to lock and load the groupfile.!0"); */
            return;
        }

        if (gf.slots == 0) {
            unlock_userfile(user_name);
            unlock_groupfile(group_name);
            stringreply(msgcode, 374, 0);
            /*reply(msgcode, "!HSorry, no more open slots available.!0"); */
            return;
        } else if (gf.slots > 0) {
            gf.slots--;
        }
        update_groupfile(gf);

        for (idx = 9; idx > 0; idx--) {
            gl_auto_check_strcpy(ug.group_user[idx], ug.group_user[idx - 1], sizeof(ug.group_user[idx]));
            ug.group_admin[idx] = ug.group_admin[idx - 1];
        }

        gl_auto_check_strcpy(ug.group_user[0], group_name, sizeof(ug.group_user[0]));
        ug.group_admin[0] = 0;
    }

    grf = __grf_head;
    while (grf != NULL) {
        if (!strcmp(ug.group_user[0], grf->grf_entry->gr_name)) {
            ch_usergrp(msgcode, grf->grf_entry->gr_gid, &ug);
            break;
        }
        grf = grf->grf_next;
    }

    update_user(&ug);           /* Update user */

    if (!strcmp(user_name, uf.name)) {
        setegid(grf->grf_entry->gr_gid);
        setgid(grf->grf_entry->gr_gid);
        online[PID].groupid = grf->grf_entry->gr_gid;
        load_environ(1);        /* Reload the env if we chpgrp'd ourselves */
    }

    sysoplog("'%.23s': changed primary group of %.23s to %.23s.", uf.name, user_name, group_name);
    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand Successful.!0"); */
}

void list_available_groups(int msgcode)
{
    struct gr_file_entry *grf;
    struct aclmember *entry = NULL;
    int group_total = 0, priv_total = 0, ct;
    char outbuf[100], temppath[MAXPATHLEN], username[24];
    DIR *dirf;
    struct dirent *dn;

    stringreply(msgcode, 349, 1);
    /*lreply(msgcode, "!C#users  !FGroup Abbr.      !dGroup Description!0"); */
    stringreply(msgcode, 356, 1);
    /*lreply(msgcode, "----------------------------------------------------------------------"); */
    bzero(outbuf, 100);
    grf = __grf_head;

    while (grf != NULL) {
        grf->grf_entry->gr_slots = 0;
        grf = grf->grf_next;
    }
    gl_auto_check_sprintf(temppath, MAXPATHLEN, "%s/users", datapath);
    dirf = opendir(temppath);
    if (!dirf) {
        stringreply(msgcode, 299, 0, temppath);
        /*reply(msgcode, "!HCan't read user directory %s.!0", temppath); */
        return;
    }

    while ((dn = readdir(dirf))) {
        if (invaliduser(dn->d_name, 1))
            continue;
        gl_auto_check_sprintf(temppath, MAXPATHLEN, "%s/users/%s", datapath, dn->d_name);
        gl_auto_check_strcpy(username, dn->d_name, sizeof(username));
        if (load_userfile(username) != 0)
            continue;
        if (has_type(ug.flags, _DELETED_))
            continue;

        grf = __grf_head;
        while (grf != NULL) {
            for (ct = 0; ct < 10 && ug.group_user[ct][0] != '\0'; ct++)
                if (strcmp(grf->grf_entry->gr_name, ug.group_user[ct]) == 0)
                    grf->grf_entry->gr_slots++;
            grf = grf->grf_next;
        }
    }

    grf = __grf_head;
    while (grf != NULL) {
        stringreply(msgcode, 350, 1, grf->grf_entry->gr_slots, grf->grf_entry->gr_name, grf->grf_entry->gr_passwd);
        /*lreply(msgcode, "!G(!C%4d!G)  !F%-15.15s  !d%s!0", grf->grf_entry->gr_slots, grf->grf_entry->gr_name, grf->grf_entry->gr_passwd); */
        grf = grf->grf_next;
        group_total++;
    }
    (void) closedir(dirf);

    lreply(msgcode, "%s", "");

    if (has_access("-chgrp-priv", 1, 0, NULL)) {
        entry = NULL;
        while (getaclentry("privgroup", &entry) && ARG0) {
            priv_total++;
            stringreply(msgcode, 351, 1, ARG0, (ARG1 != NULL) ? ARG1 : "");
            /*lreply(msgcode, " *%-15.15s %s", ARG0, (ARG1 != NULL) ? ARG1 : ""); */
        }

        stringreply(msgcode, 352, 0, group_total, priv_total);
        /*reply(msgcode, " \n!EA '!g*!E' denotes a private group.  Type SITE CHGRP to add !0
           !Eor remove users from these groups.  !0
           \n!G%d !guser groups, !G%d !gprivileged groups.!0", group_total, priv_total ); */
    } else
        stringreply(msgcode, 353, 0, group_total);
    /*reply(msgcode, "!G%d !ggroups listed.!0", group_total); */
    gr_close();
    load_groups();
}

void list_user_groups(int msgcode, int sysop)
{
    int shown = 0, ct, total = 0;
    char outbuf[BUFSIZ], namebuf[20];

    if (sysop)
        stringreply(msgcode, 354, 1, ug.name);
    /*lreply(msgcode, "!D%.23s !gis a member of the following groups!G:!0", ug.name); */
    else
        stringreply(msgcode, 355, 1);
    /*lreply(msgcode, "!gYou are a member of the following groups!G:!0"); */
    stringreply(msgcode, 356, 1);
    /*lreply(msgcode, "----------------------------------------------------------------------"); */
    bzero(outbuf, sizeof(outbuf));

    for (ct = 0; ct < 10 && ug.group_user[ct][0] != '\0'; ct++) {
        shown++;
        total++;

        if (shown > 4) {
            lreply(msgcode, "%s", outbuf);
            bzero(outbuf, sizeof(outbuf));
            shown = 0;
        }
        if (ug.group_admin[ct])
            snprintf(namebuf, sizeof(namebuf), " @%-15.15s ", ug.group_user[ct]);
        else
            snprintf(namebuf, sizeof(namebuf), " %-15.15s ", ug.group_user[ct]);
        {
            size_t olen = strlen(outbuf);
            if (olen < sizeof(outbuf) - 1)
                snprintf(outbuf + olen, sizeof(outbuf) - olen, "%s", namebuf);
        }
    }
    if (outbuf[0] != '\0')
        lreply(msgcode, "%s", outbuf);
    if (sysop) {
        stringreply(msgcode, 357, 1, ug.name);
        /*lreply(msgcode, " \n!D%.23s !gis a member of the following private groups!G:!0", ug.name); */
        stringreply(msgcode, 356, 1);
        /*lreply(msgcode, "----------------------------------------------------------------------"); */
    }
    shown = 0;
    bzero(outbuf, sizeof(outbuf));

    for (ct = 0; ct < 10 && ug.group_priv[ct][0] != '\0'; ct++) {
        shown++;
        total++;

        if (shown > 4) {
            lreply(msgcode, "%s", outbuf);
            bzero(outbuf, sizeof(outbuf));
            shown = 0;
        }

        snprintf(namebuf, sizeof(namebuf), " *%-15.15s ", ug.group_priv[ct]);
        {
            size_t olen = strlen(outbuf);
            if (olen < sizeof(outbuf) - 1)
                snprintf(outbuf + olen, sizeof(outbuf) - olen, "%s", namebuf);
        }
    }
    if (outbuf[0] != '\0')
        lreply(msgcode, "%s", outbuf);

    lreply(msgcode, "%s", "");
}

void list_groups(int msgcode)
{
    copy_user(&ug, &uf);
    list_user_groups(msgcode, 0);
    return;
}

int isingroup(char *whichgrp)
{
    char ct;

    for (ct = 0; ct < 10 && ug.group_user[(int) ct][0] != '\0'; ct++)
        if (strcmp(whichgrp, ug.group_user[(int) ct]) == 0)
            return 1;

    for (ct = 0; ct < 10 && ug.group_priv[(int) ct][0] != '\0'; ct++)
        if (strcmp(whichgrp, ug.group_priv[(int) ct]) == 0)
            return 1;

    return 0;
}

int maxingroup(int grpid, char *whichgroup)
{
    int num = 0;

    /* Load the groupfile, if it did not work, assume its oke and return 0 */
    if (load_groupfile(whichgroup))
        return 0;

    /* If there is no limit, return 0 */
    if (gf.max_login <= 0)
        return 0;

    /* Get the number of logged in people from this group */
    num = howmanygrp(grpid);

    /* Check if the number minus self is >= the max */
    if ((num - 1) >= gf.max_login)
        return (gf.max_login);

    return 0;
}

/* Return value's: 0 = no group, 1 = normal group, 2 = private group */
int isgroup(char *whichgrp, char check_private, char check_priv_restrict, int check_case)
{
    struct gr_file_entry *grf;
    struct aclmember *entry = NULL;

    grf = __grf_head;
    while (grf != NULL) {
        if (!check_case) {
            if (!strcasecmp(whichgrp, grf->grf_entry->gr_name)) {
                memcpy(whichgrp, grf->grf_entry->gr_name, strlen(whichgrp) + 1);
                /* replace group name in case capitalization differed */
                return 1;
            }
        } else {
            if (!strcmp(whichgrp, grf->grf_entry->gr_name)) {
                return 1;
            }
        }
        grf = grf->grf_next;
    }

    if (!check_private)
        return 0;

    if (check_priv_restrict && !has_access("-chgrp-priv", 1, 0, NULL))
        return 0;

    entry = NULL;
    while (getaclentry("privgroup", &entry) && ARG0) {
        if (!check_case) {
            if (!strcasecmp(whichgrp, ARG0)) {
                memcpy(whichgrp, ARG0, strlen(whichgrp) + 1);
                return 2;
            }
        } else {
            if (!strcmp(whichgrp, ARG0)) {
                return 2;
            }
        }
    }

    return 0;
}

void groupinfo(int msgcode, char *args)
{
    struct dirent **dn_list;
    int userfile_count;
    char temppath[MAXPATHLEN], whichgrp[BUFSIZ];
    unsigned long total_bytes_dn = 0UL, total_bytes_up = 0UL;
    char tempbuf[BUFSIZ], username[24];
    int numusers = 0, leeches = 0;
    int total_files_up = 0, total_files_dn = 0, ratio;

    gl_trunc_strcpy(whichgrp, args, sizeof(whichgrp));
    trim(whichgrp);

    if (!isgroup(whichgrp, 1, 0, 0)) {
        /* Not a valid group */
        stringreply(msgcode, 339, 0, whichgrp);
        /*reply(msgcode, "!H'!D%.15s!H' is not a valid group. SITE GROUPS for a list.", whichgrp); */
        return;
    }
    if (!show_text(msgcode, "ginfo.head"))
        stringreply(msgcode, 358, 1, "ginfo.head");
    /*lreply(msgcode, "Couldn't find file %s.", "ginfo.head"); */


    gl_auto_check_sprintf(temppath, MAXPATHLEN, "%s/users", datapath);
    userfile_count = scandir(temppath, &dn_list, NULL, alphasort);
    if (userfile_count < 0) {
        stringreply(msgcode, 299, 0, temppath);
        /*reply(msgcode, "!HCan't read user directory %s.!0", temppath); */
        return;
    }

    for (int current_user = 0; current_user < userfile_count; current_user++) {
        struct dirent *dn = dn_list[current_user];

        if (invaliduser(dn->d_name, 1))
            continue;
        gl_auto_check_sprintf(temppath, MAXPATHLEN, "%s/users/%s", datapath, dn->d_name);
        gl_auto_check_strcpy(username, dn->d_name, sizeof(username));
        if (load_userfile(username))
            continue;

        if ((ratio = ug.statsection[SECTION].ratio) == -1)
            ratio = ug.statsection[0].ratio;
        if (ratio)
            sprintf(tempbuf, " 1:%1d ", ratio);
        else
            strcpy(tempbuf, "leech");

        if (isingroup(whichgrp)) {
            char tagline[80];
            char uname[26];

            if (ratio == 0)
                leeches++;
            numusers++;

            if (has_type(ug.flags, _DELETED_))
                strcpy(tagline, "   ***DELETED***\0");
            else
                gl_auto_check_strcpy(tagline, ug.tagline, sizeof(tagline));

            snprintf(uname, sizeof(uname), " %s", ug.name);
            if (has_type(ug.flags, _SITEOP_))
                uname[0] = '*';
            else if (isgadmin(&ug, whichgrp))
                uname[0] = '+';

            gl_auto_check_strcpy(cc.cookie_temp1, uname, sizeof(cc.cookie_temp1));
            sprintf(cc.cookie_temp2, "%d", ug.statsection[SECTION].files_up);
            sprintf(cc.cookie_temp3, "%f", calc_display_val(ug.statsection[SECTION].bytes_up, sizeindex));
            sprintf(cc.cookie_temp4, "%d", ug.statsection[SECTION].files_down);
            sprintf(cc.cookie_temp5, "%f", calc_display_val(ug.statsection[SECTION].bytes_down, sizeindex));
            gl_auto_check_strcpy(cc.cookie_temp6, tempbuf, sizeof(cc.cookie_temp6));
            gl_auto_check_strcpy(cc.cookie_temp7, tagline, sizeof(cc.cookie_temp7));
            if (ug.wkly_sec == SECTION)
                sprintf(cc.cookie_temp8, "%f", calc_display_val(ug.weekly_allotment, sizeindex));
            else
                sprintf(cc.cookie_temp8, "%f", (float) 0);

            if (!show_text(msgcode, "ginfo.body"))
                stringreply(msgcode, 358, 1, "ginfo.body");
            /*lreply(msgcode, "Couldn't find file %s.", "ginfo.body"); */

            total_bytes_dn += ug.statsection[SECTION].bytes_down;
            total_bytes_up += ug.statsection[SECTION].bytes_up;
            total_files_dn += ug.statsection[SECTION].files_down;
            total_files_up += ug.statsection[SECTION].files_up;
        }
    }

    sprintf(cc.cookie_temp1, "%f", calc_display_val(total_bytes_up, sizeindex));
    sprintf(cc.cookie_temp2, "%f", calc_display_val(total_bytes_dn, sizeindex));
    sprintf(cc.cookie_temp3, "%d", total_files_up);
    sprintf(cc.cookie_temp4, "%d", total_files_dn);
    sprintf(cc.cookie_temp5, "%d", numusers);
    sprintf(cc.cookie_temp6, "%d", leeches);
    load_groupfile(whichgrp);
    sprintf(cc.cookie_temp8, "%d", gf.slots);
    sprintf(cc.cookie_temp9, "%d", gf.leech_slots);
    sprintf(cc.cookie_temp10, "%d", gf.allot_slots);
    if (!show_text(msgcode, "ginfo.foot"))
        stringreply(msgcode, 358, 1, "ginfo.foot");
    /*lreply(msgcode, "Couldn't find file %s.", "ginfo.foot"); */

    free_dnlist(dn_list, userfile_count);

    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand Successful.!0"); */

    return;
}

const char *expand_privpath_rule(const char *raw, char *buf, size_t bufsize)
{
    char tmp[MAXPATHLEN];
    const char *src, *hit;
    size_t out_len;

    if (raw == NULL || buf == NULL || bufsize == 0)
        return "";
    if (strstr(raw, "[:") == NULL)
        return raw;

    out_len = 0;
    src = raw;
    if (strstr(src, "[:username:]") != NULL) {
        size_t ulen = strlen(uf.name);
        while ((hit = strstr(src, "[:username:]")) != NULL && out_len + 1 < sizeof(tmp)) {
            size_t chunk = (size_t) (hit - src);
            if (chunk > sizeof(tmp) - 1 - out_len)
                chunk = sizeof(tmp) - 1 - out_len;
            memcpy(tmp + out_len, src, chunk);
            out_len += chunk;
            if (ulen > 0 && out_len + 1 < sizeof(tmp)) {
                size_t copy_u = ulen;
                if (copy_u > sizeof(tmp) - 1 - out_len)
                    copy_u = sizeof(tmp) - 1 - out_len;
                memcpy(tmp + out_len, uf.name, copy_u);
                out_len += copy_u;
            }
            src = hit + 12;
        }
        if (*src && out_len + 1 < sizeof(tmp)) {
            size_t rem = strlen(src);
            if (rem > sizeof(tmp) - 1 - out_len)
                rem = sizeof(tmp) - 1 - out_len;
            memcpy(tmp + out_len, src, rem);
            out_len += rem;
        }
        tmp[out_len] = '\0';
        src = tmp;
    }

    out_len = 0;
    {
        size_t glen = strlen(uf.group_user[0]);
        while ((hit = strstr(src, "[:groupname:]")) != NULL && out_len + 1 < bufsize) {
            size_t chunk = (size_t) (hit - src);
            if (chunk > bufsize - 1 - out_len)
                chunk = bufsize - 1 - out_len;
            memcpy(buf + out_len, src, chunk);
            out_len += chunk;
            if (glen > 0 && out_len + 1 < bufsize) {
                size_t copy_g = glen;
                if (copy_g > bufsize - 1 - out_len)
                    copy_g = bufsize - 1 - out_len;
                memcpy(buf + out_len, uf.group_user[0], copy_g);
                out_len += copy_g;
            }
            src = hit + 13;
        }
        if (*src && out_len + 1 < bufsize) {
            size_t rem = strlen(src);
            if (rem > bufsize - 1 - out_len)
                rem = bufsize - 1 - out_len;
            memcpy(buf + out_len, src, rem);
            out_len += rem;
        }
        buf[out_len] = '\0';
    }

    return buf;
}

int check_gpath(const char *checkpath)
{
    struct aclmember *entry = NULL;
    char tempbuf[MAXPATHLEN];

    while (getaclentry("privpath", &entry) && ARG1) {
        const char *rule = expand_privpath_rule(ARG0, tempbuf, sizeof(tempbuf));
        size_t len = strlen(rule);
        if (strncmp(rule, checkpath, len) == 0) {
            char c = checkpath[len];
            if (c == '/' || c == '\0')
                return has_access("privpath", 1, 1, entry);
        }
    }

    return 1;                   /* access to all by default */
}

int isgadmin(struct UF *user, char *whichgrp)
{
    char ct;

    assert(user);
    for (ct = 0; ct < 10 && user->group_user[(int) ct][0] != '\0'; ct++) {
        if (strcmp(whichgrp, user->group_user[(int) ct]) == 0) {
            if (user->group_admin[(int) ct] == 1)
                return 1;
            else
                return 0;
        }
    }

    return 0;
}

void changegroupadmin(int msgcode, char *argus)
{
    char user_name[24], group_name[24];
    char ct, ct2 = 0;
    char *tokptr;

    trim(argus);
    tokptr = strtok(argus, " ");
    if (!tokptr) {
        stringreply(msgcode, 202, 0);
        /*reply(msgcode, "!HYou must supply a username.!0"); */
        return;
    } else
        gl_trunc_strcpy(user_name, tokptr, sizeof(user_name));

    if (invaliduser(user_name, 0)) {
        stringreply(msgcode, 344, 0, user_name);
        /*reply(msgcode, "!H'!D%.23s!H': user not found.!0", user_name); */
        return;
    }

    tokptr = strtok(NULL, " ");
    if (!tokptr) {
        load_userfile(user_name);
        list_user_groups(msgcode, 1);
        stringreply(msgcode, 481, 0);
        /*reply(msgcode, "!HUse SITE CHGADMIN <username> <group> to toggle group admin for a group.!0"); */
        return;
    } else
        gl_trunc_strcpy(group_name, tokptr, sizeof(group_name));

    if (!isgroup(group_name, 0, 0, 0)) {
        stringreply(msgcode, 339, 0, group_name);
        /*reply(msgcode, "!H'!D%.15s!H' is not a valid group. SITE GROUPS for a list.!0", group_name); */
        return;
    }

    if (lockload_userfile(user_name)) {
        unlock_userfile(user_name);
        stringreply(msgcode, 370, 0, user_name);
        /*reply(msgcode, "!HError loading userfile for %s!0", user_name); */
        return;
    }
    if (!isingroup(group_name)) {
        unlock_userfile(user_name);
        stringreply(msgcode, 482, 0);
        /*reply(msgcode, "!HUser is not a member of the group.!0"); */
        return;
    }

    for (ct = 0; ct < 10 && ug.group_user[(int) ct][0] != '\0'; ct++) {
        if (strcmp(group_name, ug.group_user[(int) ct]) == 0) {
            if (ug.group_admin[(int) ct]) {
                ug.group_admin[(int) ct] = 0;
                stringreply(msgcode, 483, 1, user_name, group_name);
                /*lreply(msgcode, "!H'!D%.23s!H' has been successfully removed as gadmin for '!D%.15s!H'!0", user_name, group_name); */
                sysoplog("'%.23s' removed gadmin rights of %.23s for group %.23s", uf.name, user_name, group_name);
            } else {
                ug.group_admin[(int) ct] = 1;
                stringreply(msgcode, 484, 1, user_name, group_name);
                /*lreply(msgcode, "!H'!D%.23s!H' has been successfully added as gadmin for '!D%.15s!H'!0", user_name, group_name); */
                sysoplog("'%.23s' added gadmin rights to %.23s for group %.23s", uf.name, user_name, group_name);
                ct2++;
            }
        } else if (ug.group_admin[(int) ct])
            ct2++;
    }

    if (!ct2) {
        if (has_type(ug.flags, _GADMIN_))
            change_flags(ug.flags, "-2");
    } else {
        if (!has_type(ug.flags, _GADMIN_))
            change_flags(ug.flags, "+2");
    }
    update_user(&ug);
    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand Successful.!0"); */
}

/* returns -1 if not gadmin, 0 if not gadmin of the user, 
 * 1 if gadmin of the user, 2 if gadmin of the user but lockload
 * of the groupfile failed 
 * special case returns: 3 not gadmin, lockload failed */
int is_gadmin_of(struct UF *gadmin, struct UF *user, int lockload_group)
{
    char ct, ct2;

    /*special case, only compare users primary group
       and load the groupfile even is user is not gadmin
       this is for adduser/deluser/readd when we need to
       update the right slots of the user */
    if (lockload_group == 2) {
        //if he is not gadmin but had access to this command
        if (!has_type(gadmin->flags, _GADMIN_)) {
            //just load the groupfile of first group
            if (lockload_groupfile(user->group_user[0]))
                return 3;       /* found a match but lockload of groupfile failed */
            return 1;

        }
        //if he is gadmin, go thru his gadmin groups and check if one is user primary group
        for (ct = 0; ct < 10; ct++) {
            if (gadmin->group_admin[(int) ct] == 1) {
                if (strcmp(gadmin->group_user[(int) ct], user->group_user[0]) == 0) {
                    if (lockload_group) {
                        if (lockload_groupfile(gadmin->group_user[(int) ct]))
                            return 3;   /* found a match but lockload of groupfile failed */
                    }
                    return 1;   /* found a match */
                }
            }
        }
        return 0;               /* no match found */
    }


    if (!has_type(gadmin->flags, _GADMIN_))
        return -1;              /* he's not a gadmin */

    for (ct = 0; ct < 10; ct++) {
        if (gadmin->group_admin[(int) ct] == 1) {
            for (ct2 = 0; ct2 < 10; ct2++) {
                if (strcmp(gadmin->group_user[(int) ct], user->group_user[(int) ct2]) == 0) {
                    if (lockload_group) {
                        if (lockload_groupfile(gadmin->group_user[(int) ct]))
                            return 2;   /* found a match but lockload of groupfile failed */
                    }
                    return 1;   /* found a match */
                }
            }
        }
    }
    return 0;                   /* no match found */
}

int first_gadmin_group(char *groupname)
{
    char ct;

    for (ct = 0; ct < 10 && uf.group_user[(int) ct][0] != '\0'; ct++) {
        if (uf.group_admin[(int) ct] == 1) {
            snprintf(groupname, sizeof(uf.group_user[0]), "%s", uf.group_user[(int) ct]);       /* replace groupname with the first gadmin group */
            return 1;           /* found the first match */
        }
    }

    return 0;                   /* no match, guess he aint a gadmin afterall */
}
