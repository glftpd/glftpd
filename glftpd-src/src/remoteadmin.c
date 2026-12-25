#include <config.h>
#include "headers.h"
#include <userfile.h>
#include <groupfile.h>
#include <extensions.h>
#include <flagdefs.h>
#include <online.h>
#include <stdio.h>
#include <sys/time.h>
#include <time.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <stdarg.h>
#include <dirent.h>
#include <signal.h>
#include <fcntl.h>
#include <ctype.h>

//so we dont have to include it
char *strptime(const char *s, const char *format, struct tm *tm);

void addip(int msgcode, char *args);
int ufchange(int msgcode, char *args, int quiet);
int gfchange(int msgcode, char *args, int quiet);

char newusername[24];

int renuser(int msgcode, char *args)
{
    struct passwd *pw;
    char *tokptr, sysbuff[BUFSIZ];
    char oldusername[24];
    uid_t oldid = geteuid();
    int i;

    tokptr = strtok(args, " ");
    if (!tokptr) {              /* impossible? */
        stringreply(msgcode, 251, 0);
        /*reply(msgcode, "!GInvalid User.!0"); */
        return 1;
    }
    gl_trunc_strcpy(oldusername, tokptr, sizeof(oldusername));
    if (invaliduser(oldusername, 0)) {
        stringreply(msgcode, 311, 0, oldusername);
        /*reply(msgcode, "!GUser '%s' does not exist.!0", oldusername); */
        return 1;
    }
    for (i = 0; i < max_users; i++)
        if (!strcmp(oldusername, online[i].username)) {
            stringreply(msgcode, 366, 0, oldusername);
            /*reply(msgcode, "!GUser %s is currently online, can't rename!0", oldusername); */
            return 1;
        }

    tokptr = strtok(NULL, " ");
    if (tokptr == NULL) {
        stringreply(msgcode, 367, 0);
        /*reply(msgcode, "!GNew username not provided!0"); */
        return 1;
    }

    gl_trunc_strcpy(newusername, tokptr, sizeof(newusername));
    i = invaliduser(newusername, 0);
    if (i == 1) {
        stringreply(msgcode, 377, 0);
        /*reply(msgcode, "!GIllegal characters in username!0"); */
        return 1;
    } else if (i == 2) {
        stringreply(msgcode, 369, 0);
        /*reply(msgcode, "!GIllegal part in username!0"); */
        return 1;
    } else if (i == 5) {
        stringreply(msgcode, 638, 0);
        /*reply(msgcode, "!GCannot use %s as username because it already exists and is not a regular file!0"); */
        return 1;
    } else if (!i) {
        stringreply(msgcode, 368, 0, newusername);
        /*reply(msgcode, "!GUser %s already exists!0", newusername); */
        return 1;
    }
    if (strlen(newusername) > 23) {
        stringreply(msgcode, 52, 0);
        /*reply(msgcode, "Username too long! Must be <= 23 chars."); */
        return 1;
    }
    if (lockload_userfile(oldusername)) {
        unlock_userfile(oldusername);
        stringreply(msgcode, 370, 0, oldusername);
        /*reply(msgcode, "!HError loading userfile for %s!0", oldusername); */
        return 1;
    }
    gl_trunc_strcpy(ug.name, newusername, sizeof(ug.name));
    delay_signaling();
    seteuid(0);
    if (!pw_lock()) {
        stringreply(msgcode, 93, 0);
        /*reply(msgcode, "!HLock on passwd file failed.!0"); */
        goto failure;
    }
    if (!pw_open(O_RDWR)) {
        stringreply(msgcode, 94, 0);
        /*reply(msgcode, "!HFailed to open passwd file.!0"); */
        pw_unlock();
        goto failure;
    }
    if ((pw = pw_locate(oldusername)) == NULL) {
        stringreply(msgcode, 371, 0, oldusername);
        /*reply(msgcode, "!HUser %s not found in the password file.!0", oldusername); */
        pw_close();
        pw_unlock();
        goto failure;
    }
/*   strcpy(pw->pw_name, newusername); */
    free(pw->pw_name);          /* this is the 11 character bug, now fixed */
    pw->pw_name = strdup(newusername);
    if (!pw_update(pw)) {
        stringreply(msgcode, 96, 0);
        /*reply(msgcode, "!HFailed to update passwd entry.!0"); */
        pw_close();
        pw_unlock();
        goto failure;
    }
    pw_close();
    pw_unlock();
    close_files();
    update_user(&ug);
    load_groups();
    snprintf(sysbuff, sizeof(sysbuff), "%s/users/%s", datapath, oldusername);
    unlink(sysbuff);
    unlock_userfile(oldusername);
    seteuid(oldid);
    enable_signaling();
    sysoplog("'%.23s' renamed user '%.23s' to '%.23s'.", uf.name, oldusername, newusername);
    stringreply(msgcode, 372, 0, oldusername);
    /*reply(msgcode, "!GUser (!H%.23s!G) successfully renamed!0.", oldusername); */
    return 0;
  failure:
    unlock_userfile(oldusername);
    seteuid(oldid);
    enable_signaling();
    return 1;
}

int adduser(int msgcode, char *grpname, char *args)
{
    struct gl_group *grp;
    struct aclmember *entry = NULL;
    struct stat st;
    char *tokptr, *password;
    char sysbuff[BUFSIZ], tempbuf[BUFSIZ];
    /* ipv6 with each halfbyte a meta ([a-f]) is max 167, leaves 89 for usermask + @ + \0 for a nice 256 */
    char userpath[MAXPATHLEN], adduserip[5][256];
    char groupname[24];
    int cnt, groupadd = 0, i;
    uid_t oldid = geteuid();

    memset(groupname, 0, sizeof(groupname));

    if (grpname) {
        gl_trunc_strcpy(groupname, grpname, sizeof(groupname));
        groupadd = 1;

        if (!isgroup(groupname, 0, 0, 0)) {
            stringreply(msgcode, 323, 0, groupname);
            /*reply(msgcode, "!HGroup (!B%.15s!H) does not exist.!0", groupname); */
            return 1;
        }
    }

    /* if gadmin, find his group */
    if (has_type(uf.flags, _GADMIN_)) {
        groupadd = 1;
        if (!grpname) {
            if (!first_gadmin_group(groupname)) {
                stringreply(msgcode, 22, 0);
                /*reply(msgcode, "You do not have access to this command."); */
                return 1;
            }
        } else {
            if (!isgadmin(&uf, groupname)) {
                stringreply(msgcode, 485, 0, groupname);
                /*reply(msgcode, "!HYou are not allowed to add users to group %s.!0", groupname); */
                return 1;
            }
        }
    }


    /* check for gadmin max adduser limits */
    /* NOTE:we now check for slots also for nongadmin */
    /* is this gadmin-like adding ? */
    if (groupadd) {
        if (lockload_groupfile(groupname)) {
            stringreply(msgcode, 486, 0);
            /*reply(msgcode, "!HUnable to load your group file!!0"); */
            return 1;
        }

        if (gf.slots == 0) {
            stringreply(msgcode, 374, 0);
            /*reply(msgcode, "!HSorry, no more open slots available.!0"); */
            unlock_groupfile(groupname);
            return 1;
        }
    }

    if (getaclentry("total_users", &entry) && ARG0) {
        if (total_users() >= atoi(ARG0)) {
            stringreply(msgcode, 375, 0);
            /*reply(msgcode, "!HSorry, no more users allowed on site.!0"); */
            if (groupadd)
                unlock_groupfile(groupname);
            return 1;
        }
    }
    for (cnt = 0; cnt < 5; cnt++)
        adduserip[cnt][0] = '\0';

    /*
     * Get username to add
     */
    tokptr = strtok(args, " ");
    gl_trunc_strcpy(newusername, tokptr, sizeof(newusername));

    entry = NULL;
    while (getaclentry("banned_users", &entry) && ARG0) {
        for (i = 0; entry->arg[i] != NULL; i++) {
            if (strcasecmp(entry->arg[i], newusername) == 0) {
                show_help(200, "site.adduser.banned");
                stringreply(msgcode, 376, 0);
                /*reply(msgcode, "!GAdduser attempt denied!0"); */
                if (groupadd)
                    unlock_groupfile(groupname);
                return 1;
            }                   /* if */
        }                       /* for */
    }                           /* while */

    i = invaliduser(newusername, 0);
    if (i == 1) {
        stringreply(msgcode, 377, 0);
        /*reply(msgcode, "!GIllegal characters in username!0"); */
        if (groupadd)
            unlock_groupfile(groupname);
        return 1;
    } else if (i == 2) {
        stringreply(msgcode, 369, 0);
        /*reply(msgcode, "!GIllegal part in username!0"); */
        if (groupadd)
            unlock_groupfile(groupname);
        return 1;
    } else if (!i) {
        stringreply(msgcode, 368, 0, newusername);
        /*reply(msgcode, "!GUser %s already exists!0", newusername); */
        if (groupadd)
            unlock_groupfile(groupname);
        return 1;
    }

    /*
     * Get password
     */
    tokptr = strtok(NULL, " ");
    if (tokptr == NULL) {
        stringreply(msgcode, 378, 0);
        /*reply(msgcode, "!GYou forgot a password!0"); */
        if (groupadd)
            unlock_groupfile(groupname);
        return 1;
    } else
        password = tokptr;

    if (strlen(password) > MAX_PASS_SIZ) {
        stringreply(msgcode, 100, 1, MAX_PASS_SIZ);
        /*lreply(msgcode, "Be advised only the first %d characters of that password matter", MAX_PASS_SIZ); */
        password[MAX_PASS_SIZ] = '\0';
    }

    entry = NULL;
    cnt = 0;
    for (i = 0; i < 20; i++)
        errmsgs[i] = 0;

    while (getaclentry("secure_pass", &entry) && ARG1) {
        if (has_access("secure_pass", 1, 1, entry)) {
            if ((tokptr = secure_pass(password, entry)) != NULL) {
                cnt = 1;
                for (i = 0; i < 20; i++)
                    if (errmsgs[i] == 0) {
                        errmsgs[i] = tokptr;
                        i = 20;
                    }
            } else {
                cnt = 0;
                break;
            }
        }
    }                           /* while */
    if (cnt) {
        stringreply(msgcode, 101, 1);
        /*lreply(msgcode, "Password not secure enough. It has to have at least:"); */
        lreply(msgcode, "%s", errmsgs[0]);
        free(errmsgs[0]);
        for (i = 1; i < 20; i++)
            if (errmsgs[i]) {
                lreply(msgcode, "OR %s", errmsgs[i]);
                free(errmsgs[i]);
            }
        stringreply(msgcode, 379, 0);
        /*reply(msgcode, "User not added."); */
        if (groupadd)
            unlock_groupfile(groupname);
        return 1;
    }
    for (cnt = 0; cnt < 5; cnt++) {
        tokptr = strtok(NULL, " ");
        if (tokptr == NULL)
            break;
        gl_trunc_strcpy(adduserip[cnt], tokptr, sizeof(adduserip[cnt]));
    }

    strcpy(tempbuf, "default.user");
    if (groupadd) {
        gl_auto_check_sprintf(userpath, MAXPATHLEN, "%s/users/default.%s", datapath, groupname);
        if (stat(userpath, &st) > -1)
            gl_auto_check_sprintf(tempbuf, sizeof(tempbuf), "default.%s", groupname);
    }

    if (load_userfile(tempbuf)) {
        stringreply(msgcode, 380, 0, tempbuf);
        /*reply(msgcode, "!HThe %s file couldn't be loaded.!0", tempbuf); */
        if (groupadd)
            unlock_groupfile(groupname);
        return 1;
    }

    if (pw_adduser(msgcode, newusername, password)) {
        stringreply(msgcode, 381, 0);
        /*reply(msgcode, "!HUnable to add user to passwd file.!0"); */
        if (groupadd)
            unlock_groupfile(groupname);
        return 1;
    }
    gl_auto_check_strcpy(ug.name, newusername, sizeof(ug.name));
    ug.last_on = time(NULL);

    /* gadmin stuff */
    if (groupadd) {
        gl_auto_check_strcpy(ug.group_user[0], groupname, sizeof(ug.group_user[0]));
        change_flags(ug.flags, "+3");
    }
    snprintf(ug.custom, sizeof(ug.custom), "Added by %s", uf.name);
    ug.added_on = time(NULL);
    gl_auto_check_strcpy(ug.added_by, uf.name, sizeof(ug.added_by));
    delay_signaling();
    seteuid(0);
    close_files();
    if (open_files() == 0) {
        if ((grp = gr_locate(ug.group_user[0])))
            ch_usergrp(msgcode, (gid_t) grp->gr_gid, &ug);
        else
            ch_usergrp(msgcode, (gid_t) 100, &ug);
        close_files();
    } else {
        errorlog("adduser: failed to open group file for '%s', keeping default passwd GID", newusername);
    }
    seteuid(oldid);
    enable_signaling();
    load_groups();

    update_user(&ug);           /* create new user, no lock needed */

    snprintf(sysbuff, sizeof(sysbuff), "%s/users/%s", datapath, newusername);
    chmod(sysbuff, S_IROTH | S_IRGRP | S_IRUSR | S_IWUSR);

    if (adduserip[0][0] != '\0') {
        stringreply(msgcode, 382, 1);
        /*lreply(msgcode, "!GUser created, now adding IPs...!0"); */
        for (cnt = 0; cnt < 5; cnt++) {
            if (adduserip[cnt][0] != '\0') {
                snprintf(tempbuf, sizeof(tempbuf), "%s %s", newusername, adduserip[cnt]);
                addip(msgcode, tempbuf);
            }
        }
        lreply(msgcode, "%s", "");
    }
    if (groupadd) {
        stringreply(msgcode, 383, 0, newusername, groupname);
        /*reply(msgcode, "!GUser (!H%.23s!G) successfully added to group %s!0.", newusername, groupname); */
        sysoplog("'%s' added user '%s' to group '%s'.", uf.name, newusername, groupname);
    } else {
        stringreply(msgcode, 384, 0, newusername);
        /*reply(msgcode, "!GUser (!H%.23s!G) successfully added!0.", newusername); */
        sysoplog("'%.23s' added user '%.23s'.", uf.name, newusername);
    }

    if (groupadd) {
        if (gf.slots > 0)
            gf.slots--;
        update_groupfile(gf);   /* update gadmin himself */
    }
    connection_adduser = 1;
    return 0;
}

int deluser(int msgcode, char *args)
{
    char *tokptr, username[24], sysbuff[BUFSIZ];
    int noaccess = 0, i;
    FILE *byefile;
    struct aclmember *entry = NULL;
    uid_t oldid = geteuid();

    /* Get username to add */

    tokptr = strtok(args, " ");
    if (!tokptr) {              /* impossible? */
        stringreply(msgcode, 251, 0);
        /*reply(msgcode, "!GInvalid User!0"); */
        return 1;
    }
    gl_trunc_strcpy(username, tokptr, sizeof(username));
    if (invaliduser(username, 0)) {     /* Does user exist? */
        stringreply(msgcode, 311, 0, username);
        /*reply(msgcode, "!GUser '%s' does not exist.!0", username); */
        return 1;
    }

    if (load_userfile(username)) {
        stringreply(msgcode, 370, 0, username);
        /*reply(msgcode, "!HError loading userfile for %s!0", username); */
        return 1;
    }
    if (has_type(ug.flags, _DELETED_)) {
        stringreply(msgcode, 312, 0, ug.name);
        /*reply(msgcode, "User %s is already deleted.", ug.name); */
        return 1;
    }

    if (has_type(ug.flags, _SITEOP_)) {
        if (strcmp(username, uf.name) != 0) {
            if (!has_type(uf.flags, _SITEOP_))
                noaccess++;
            else {
                noaccess++;
                if (getaclentry("master", &entry) && ARG0 != NULL) {
                    for (i = 0; entry->arg[i]; i++) {
                        if (strcmp(entry->arg[i], uf.name) == 0) {
                            noaccess = 0;
                            break;
                        }
                    }
                }
            }
        }
    }
    if (noaccess) {
        stringreply(msgcode, 385, 0);
        /*reply(msgcode, "!DInvalid Access. !GYou cannot delete a SITEOP.!0"); */
        return 1;
    }
    /* gadmin check , lockload the groupfile is true */
    if ((i = is_gadmin_of(&uf, &ug, 2)) == 0) {
        stringreply(msgcode, 623, 0);
        /*reply(msgcode, "!DInvalid Access. !GUsers primary group is not your gadmin group.!0"); */
        return 1;
    } else if (i == 2) {
        stringreply(msgcode, 488, 0);
        /*reply(msgcode, "!DFailed to lock and load the groupfile.!0"); */
        return 1;
    }

    /* now that the user is gonna be deleted it's enough to lock the userfile here 
       and not above. */

    lock_userfile(ug.name);
    change_flags(ug.flags, "+6");
    if (update_user(&ug) == 1) {        /* couldn't update the user */
        unlock_userfile(ug.name);
        unlock_groupfile(gf.name);
        stringreply(550, 59, 0, ug.name);
        /*reply(550, "Error updating userfile for %s.", ug.name); */
        return 1;
    }

    /*    snprintf(sysbuff, sizeof(sysbuff), "%s/users/%s", datapath, username); */
    delay_signaling();
    seteuid(0);
/*   chown( sysbuff, (uid_t)99, (gid_t)99 ); */

    snprintf(sysbuff, sizeof(sysbuff), "%s/byefiles/%s.bye", datapath, username);
    {
        int bfd = open(sysbuff, O_CREAT | O_WRONLY | O_TRUNC, 0644);
        byefile = (bfd >= 0) ? fdopen(bfd, "w") : NULL;
        if (bfd >= 0 && byefile == NULL)
            close(bfd);
    }
    if (byefile) {
        snprintf(sysbuff, sizeof(sysbuff), "%%!%s/byefiles/default.bye\n", datapath);
        fputs(sysbuff, byefile);
        fclose(byefile);
    }
    seteuid(oldid);
    enable_signaling();
    sysoplog("'%.23s' deleted user '%.23s'.", uf.name, username);

    /* Update the groupfile stuff if needed */
    if (i == 1) {
        i = 0;
        if (gf.leech_slots >= 0 && ug.statsection[0].ratio == 0) {
            gf.leech_slots++;
            i++;
        }
        if (gf.allot_slots >= 0 && ug.wkly_sec == 0 && ug.weekly_allotment > 0) {
            gf.allot_slots++;
            i++;
        }
        if (gf.slots >= 0) {
            gf.slots++;
            i++;
        }
        if (i)                  /* if we got some extra slots update the groupfile */
            update_groupfile(gf);
        else
            unlock_groupfile(gf.name);
    }

    if (strcmp(username, uf.name) == 0) {
        stringreply(msgcode, 387, 0);
        /*reply(msgcode, "!GThank you for deleting yourself.!0"); */
        dologout(1);
    } else
        stringreply(msgcode, 388, 0, username);
    /*reply(msgcode, "!GUser (!H%.23s!G) deleted.!0", username); */

    return 0;
}

int readd(int msgcode, char *args)
{
    char *tokptr;
    char username[24];
    char workbuf[BUFSIZ];
    int i;
    uid_t oldid = geteuid();

    if (load_userfile(uf.name)) {
        stringreply(msgcode, 373, 0);
        /*reply(msgcode, "!HUnable to load your own user file!.!0"); */
        return 1;
    }

    tokptr = strtok(args, " ");
    if (!tokptr) {
        stringreply(msgcode, 251, 0);
        /*reply(msgcode, "!GInvalid User.!0"); */
        return 1;
    }
    gl_trunc_strcpy(username, tokptr, sizeof(username));

    if (strcmp(uf.name, username) == 0) {
        stringreply(msgcode, 389, 0);
        /*reply(msgcode, "!BCan't readd yourself.!0"); */
        return 1;
    }

    if (lockload_userfile(username)) {
        unlock_userfile(username);
        stringreply(msgcode, 370, 0, username);
        /*reply(msgcode, "!HError loading userfile for %s!0", username); */
        return 1;
    }

    if ((i = is_gadmin_of(&uf, &ug, 2)) == 0) {
        unlock_userfile(username);
        stringreply(msgcode, 623, 0);
        /*reply(msgcode, "!DInvalid Access. !GUsers primary group is not your gadmin group.!0"); */
        return 1;
    } else if (i == 2) {
        unlock_userfile(username);
        stringreply(msgcode, 488, 0);
        /*reply(msgcode, "!DFailed to lock and load the groupfile.!0"); */
        return 1;
    }

    if (!has_type(ug.flags, _DELETED_)) {
        unlock_userfile(username);
        unlock_groupfile(gf.name);
        stringreply(msgcode, 390, 0, username);
        /*reply(msgcode, "!BUser %.23s has not been deleted.!0", username); */
        return 1;
    }


    if (i == 1) {
        /* if gadmin does not have enough slots */
        if (gf.slots == 0) {
            unlock_userfile(username);
            unlock_groupfile(gf.name);
            stringreply(msgcode, 374, 0);
            /*reply(msgcode, "!HSorry, no more open slots available.!0"); */
            return 1;
        }
        /* if user has leech but gadmin doesn't have enough leech slots */
        if (gf.leech_slots == 0 && ug.statsection[0].ratio == 0) {
            unlock_userfile(username);
            unlock_groupfile(gf.name);
            stringreply(msgcode, 392, 0);
            /*reply(msgcode, "!DCan't readd user: ratio is 0 and you don't have enough leech slots.!0"); */
            return 1;
        }
        /* if user has an allot but gadmin doesn't have enough allot slots */
        if (gf.allot_slots == 0 && ug.wkly_sec == 0 && ug.weekly_allotment > 0) {
            unlock_userfile(username);
            unlock_groupfile(gf.name);
            stringreply(msgcode, 489, 0);
            /*reply(msgcode, "!DCan't readd user: he has an allot and you don't have enough allot slots.!0"); */
            return 1;
        }

        if (gf.slots > 0)
            gf.slots--;
        if (gf.leech_slots > 0 && ug.statsection[0].ratio == 0)
            gf.leech_slots--;
        if (gf.allot_slots > 0 && ug.wkly_sec == 0 && ug.weekly_allotment > 0)
            gf.allot_slots--;

        update_groupfile(gf);
    }


    change_flags(ug.flags, "-6");

    update_user(&ug);
    delay_signaling();
    seteuid(0);
    snprintf(workbuf, sizeof(workbuf), "%s/byefiles/%s.bye", datapath, ug.name);
    unlink(workbuf);

    snprintf(workbuf, sizeof(workbuf), "%s/users/%s", datapath, ug.name);
    chown(workbuf, (uid_t) 0, (gid_t) 0);
    seteuid(oldid);
    enable_signaling();
    sysoplog("'%.23s' readded '%.23s'.", uf.name, username);
    stringreply(msgcode, 393, 0, username);
    /*reply(msgcode, "!GUser (!H%.23s!G) readded.!0", username); */
    return 0;
}


int ip_warning(int msgcode, int ipcheck)
{
    switch (ipcheck) {
    case 1:                    /* IP OK */
        break;
    case 2:                    /* Needs a Usermask */
        stringreply(msgcode, 394, 1);
        /*lreply(msgcode, "!BIP not added: it must contain an ident. !HType !DSITE ADDIP !Hfor help.!0"); */
        return 1;
    case 3:                    /* Needs a Hostmask */
        stringreply(msgcode, 395, 1);
        /*lreply(msgcode, "!BIP not added: it must contain a valid hostname. !HType !DSITE ADDIP !Hfor help.!0"); */
        return 1;
    case 4:                    /*Risky Usermask */
        stringreply(msgcode, 396, 1);
        /*lreply(msgcode, "!BIP not added: that ident is invalid.!0"); */
        return 1;
    case 5:                    /* Hostname not allowed */
        stringreply(msgcode, 397, 1);
        /*lreply(msgcode, "!BIP not added: you can't add hostnames (check secure_ip in glftpd.conf).!0"); */
        return 1;
    case 6:                    /* IP too vague */
        stringreply(msgcode, 398, 1);
        /*lreply(msgcode, "!BIP not added: it is not specific enough.!0"); */
        return 1;
    case 7:                    /* Too few CIDR bits */
        stringreply(msgcode, 400, 1);
        /*lreply(msgcode, "!BIP not added: the CIDR does not include enough bits.!0"); */
        return 1;
    case 40:                   /*8+32: Bad CIDR format: 4 non-vague + 1 / and CIDR between 0 and 32 including */
    case 136:                  /*8+128 Bad CIDR format: 8 non-vague + 1 / and CIDR between 0 and 128 including */
        stringreply(msgcode, 435, 1, ipcheck - 8);
        /*lreply(msgcode, "!BIP not added: bad IP/CIDR format: needs all numeric fields, 1 / and a CIDR between 0 and %d including.!0", ipcheck - 8); */
        return 1;
    }                           /* switch */
    return 0;
}

void free_normalized_ips(char *ips[][2], int numips)
{
    for (--numips; numips >= 0; --numips) {
        if (ips[numips][0] && free(ips[numips][0]))
            ips[numips][0] = NULL;
    }
}

void addip(int msgcode, char *args)
{
    struct IPS *ip_ptr;
    char *tokptr, username[24], *ip_to_add[10][2];
    int ct, ct2, numips, badip;

    /* Get username to change */
    tokptr = strtok(args, " ");
    if (!tokptr) {
        stringreply(msgcode, 251, 1);
        /*lreply(msgcode, "!GInvalid User.!0"); */
        return;
    }
    gl_trunc_strcpy(username, tokptr, sizeof(username));
    if (invaliduser(username, 0)) {
        stringreply(msgcode, 311, 1, username);
        /*lreply(msgcode, "!GUser '%s' does not exist.!0", username); */
        return;
    }

    for (ct = 0; ct < 10; ct++) {
        unsigned int ressize = 0;
        if ((tokptr = strtok(NULL, " ")) == NULL)
            break;
        /* normalize the ip to be able to match with metas, but keep original to
         * store in the userfile; if valid ipv6, max extra chars added is when going
         * from :: to 0000:0000:0000:0000:0000:0000:0000:0000 which adds 37 chars
         */
        ressize = strlen(tokptr) + 38;
        ip_to_add[ct][0] = malloc(ressize);
        normalize_addr(tokptr, ip_to_add[ct][0], ressize);
        ip_to_add[ct][1] = tokptr;
    }
    numips = ct;
    if (numips == 0) {
        stringreply(msgcode, 399, 1);
        /*lreply(msgcode, "!BYou need to specify a username@IP to add.!0"); */
        return;
    }
    if (lockload_userfile(username)) {
        unlock_userfile(username);
        free_normalized_ips(ip_to_add, ct);
        stringreply(msgcode, 370, 1, username);
        /*lreply(msgcode, "!HError loading userfile for %s!0", username); */
        return;
    }
    if (is_gadmin_of(&uf, &ug, 0) == 0) {
        unlock_userfile(username);
        free_normalized_ips(ip_to_add, ct);
        stringreply(msgcode, 386, 1, uf.group_user[0]);
        /*lreply( msgcode, "!DInvalid Access. !GUser is not in group (!D%.15s!G).", uf.group_user[0]); */
        return;
    }

    for (ct2 = 0; ct2 < numips; ct2++) {
        int dns_ip;
        long maxcidrbits;
        char userip[256];
        char *original_host = strrchr(ip_to_add[ct2][1], '@');
        /* normalize_addr may shorten ::ffff: masks, but we store the original. */
        if (original_host && strlen(original_host + 1) >= IP_HOSTMASK_SIZE) {
            ip_warning(msgcode, 3);
            continue;
        }
        if (ip_warning(msgcode, check_ip(ip_to_add[ct2][0], &dns_ip, &maxcidrbits)))
            continue;
        ip_ptr = ug.ip;
        badip = 0;
        while (ip_ptr != NULL) {
            if (ip_ptr->host[0] == '\0') {
                ip_ptr = ip_ptr->next;
                continue;
            }

            normalize_addr(ip_ptr->host, userip, sizeof(userip));
            /* only check match() if the IP's have no / */
            if (matchidentcidr(ip_to_add[ct2][0], userip, maxcidrbits) ||
                (!(strchr(strrchr(ip_to_add[ct2][0], '@') + 1, '/')) && !(strchr(strrchr(userip, '@') + 1, '/')) && match(ip_to_add[ct2][0], userip))) {
                stringreply(msgcode, 103, 1, ip_to_add[ct2][1]);
                /*lreply(msgcode, "IP '%s' not added: an equal or broader mask already exists.", ip_to_add[ct2][1]); */
                badip = 1;
                break;
            } else if (matchidentcidr(userip, ip_to_add[ct2][0], maxcidrbits) ||
                       (!(strchr(strrchr(ip_to_add[ct2][0], '@') + 1, '/')) && !(strchr(strrchr(userip, '@') + 1, '/')) && match(userip, ip_to_add[ct2][0]))) {
                stringreply(msgcode, 334, 1, ip_ptr->host);
                /*lreply(msgcode, "Auto-removing useless IP '%s'...", ip_ptr->host); */
                sysoplog("'%.23s' auto-removed ip '%s' from '%.23s'", uf.name, ip_ptr->host, username);
                ip_ptr->host[0] = '\0';
            }
            ip_ptr = ip_ptr->next;
        }
        if (badip)
            continue;           /* bad ip, skip adding */

        /* Add the ip */
        if (ug.ip == NULL) {    /* First ip */
            ug.ip = (struct IPS *) malloc(sizeof(struct IPS));
            ip_ptr = ug.ip;
        } else {
            ip_ptr = ug.ip;
            while (ip_ptr->next != NULL)
                ip_ptr = ip_ptr->next;
            ip_ptr->next = (struct IPS *) malloc(sizeof(struct IPS));
            ip_ptr = ip_ptr->next;
        }
        ip_ptr->is_dns = dns_ip;
        gl_auto_check_strcpy(ip_ptr->host, ip_to_add[ct2][1], sizeof(ip_ptr->host));
        ip_ptr->next = NULL;
        trim(ip_ptr->host);

        sysoplog("'%.23s' added ip '%s' to '%.23s'", uf.name, ip_to_add[ct2][1], username);
        stringreply(msgcode, 401, 1, ip_to_add[ct2][1], username);
        /*lreply(msgcode, "!GIP '!H%s!G' successfully added to !H%.23s.!0", ip_to_add[ct2][1], username); */
    }                           /* for */
    free_normalized_ips(ip_to_add, ct);
    update_user(&ug);
}

void delip(int msgcode, char *args)
{
    struct IPS *ip_ptr;
    char *tokptr;
    char username[24];
    char *ip_to_del[10];
    int whichip = 999;
    char old_ip[BUFSIZ];
    int numips = 1;
    int i, j, found;

    tokptr = strtok(args, " ");
    if (!tokptr) {
        stringreply(msgcode, 251, 0);
        /*reply(msgcode, "!GInvalid User.!0"); */
        return;
    }
    gl_trunc_strcpy(username, tokptr, sizeof(username));
    if (invaliduser(username, 0)) {
        stringreply(msgcode, 311, 0, username);
        /*reply(msgcode, "!GUser '%s' does not exist.!0", username); */
        return;
    }

    if (!has_access("-delip", 1, 0, NULL)) {
        if (!has_access("-delownip", 1, 0, NULL) || strcmp(username, uf.name) != 0) {
            /* Access denied */
            nareply("-delip");
            /* stringreply(msgcode, 22, 0); */
            return;
        }
    }

    tokptr = strtok(NULL, " ");
    if (tokptr == NULL) {
        stringreply(msgcode, 402, 0);
        /*reply(msgcode, "!GSpecify which IP(s) to delete (!g0-9 or user@host!G)!0"); */
        return;
    }
    ip_to_del[0] = tokptr;
    for (i = 1; i < 10; i++) {
        if ((ip_to_del[i] = strtok(NULL, " ")))
            numips++;
        else
            break;
    }
    if (lockload_userfile(username)) {
        unlock_userfile(username);
        stringreply(msgcode, 370, 0, username);
        /*reply(msgcode, "!HError loading userfile for %s!0", username); */
        return;
    }
    if (is_gadmin_of(&uf, &ug, 0) == 0) {
        unlock_userfile(username);
        stringreply(msgcode, 386, 0, uf.group_user[0]);
        /*reply(msgcode, "!DInvalid Access. !GUser is not in group (!D%.15s!G).!0", uf.group_user[0]); */
        return;
    }

    for (i = 0; i < numips; i++) {      /* main loop starts here */
        ip_ptr = ug.ip;
        found = 0;
        if ((ip_to_del[i][0] && ip_to_del[i][1]) || !isdigit(ip_to_del[i][0])) {        /* It is a host */
            while (ip_ptr != NULL) {
                if (strcmp(ip_ptr->host, ip_to_del[i]) == 0) {  /* Found the host */
                    gl_auto_check_strcpy(old_ip, ip_ptr->host, sizeof(old_ip));
                    ip_ptr->host[0] = '\0';
                    found = 1;
                    break;
                }
                ip_ptr = ip_ptr->next;
            }
            if (!found) {
                stringreply(msgcode, 403, 1, ip_to_del[i]);
                /*lreply(msgcode, "!GIP %s not found.!0", ip_to_del[i]); */
                continue;
            }
        } else {                /* It is a pos. number */
            j = 0;
            whichip = atoi(ip_to_del[i]);
            while (ip_ptr != NULL) {
                if (j == whichip) {     /* Found the ip */
                    gl_auto_check_strcpy(old_ip, ip_ptr->host, sizeof(old_ip));
                    ip_ptr->host[0] = '\0';
                    found = 1;
                    break;
                }
                j++;
                ip_ptr = ip_ptr->next;
            }
            if (!found) {
                stringreply(msgcode, 404, 1, whichip);
                /*lreply(msgcode, "!GUser does not have that IP (%i)!0", whichip); */
                continue;
            }
        }

        if (found) {
            sysoplog("'%.23s' removed ip '%s' from '%.23s'", uf.name, old_ip, username);
            stringreply(msgcode, 405, 1, old_ip, username);
            /*lreply(msgcode, "!GIP (!H%s!G) removed from !H%.23s!G.!0", old_ip, username); */
        }
    }                           /* end of main loop (for)  */
    update_user(&ug);
    stringreply(msgcode, 406, 0);
    /*reply(msgcode, "!GDone!0"); */
}

#define NUM_FIELDS 18

char *fields[NUM_FIELDS] = { "ratio",
    "sratio",
    "max_dlspeed",
    "max_ulspeed",
    "max_sim_down",
    "max_sim_up",
    "wkly_allotment",
    "idle_time",
    "tagline",
    "comment",
    "num_logins",
    "time_limit",
    "timeframe",
    "credits",
    "flags",
    "homedir",
    "startup_dir",
    "expires"
};

char *field_help[NUM_FIELDS] = { "[0-9] The user's ratio",
    "[Str] [0-9] User's section ratio",
    "[Str] User's max download speed in KiloBytes/sec",
    "[Str] User's max upload speed in KiloBytes/sec",
    "[Num] User's max simultaneous downloads",
    "[Num] User's max simultaneous uploads",
    "[Num,Num] Section,Weekly credit allotment",
    "[Str] The user's default idle time",
    "[Str] The user's tagline",
    "[Str] The user's comment",
    "[Num] [Num] Max concurrent connections [ from same IP ] (0=unlimited)",
    "[Str] User's time limit",
    "[0-23 0-23] The hours between which the user can log in",
    "[Kb]  User's Credits (use SITE GIVE to ADD)",
    "[Str] User's Flags",
    "[Str] User's Home Directory",
    "[Str] User's Start-up Directory",
    "[Date] Date after which a user expires (yyyy-mm-dd}"
};


int ufchange_grp(char *incoming)
{
    struct dirent *dn;
    DIR *dirg;
    char userpath[MAXPATHLEN];
    char ufchangetext[2048];
    char *changetext, *gname;
    int usercount = 0, i;

    gname = strtok(incoming, " ");
    if (gname == NULL) {
        stringreply(200, 407, 0);
        /*reply(200, "Error: group name not specified"); */
        return 1;
    }
    changetext = strtok(NULL, "\0");
    if (changetext == NULL) {
        stringreply(200, 408, 0);
        /*reply(200, "Error: no change text specified"); */
        return 1;
    }
    gl_auto_check_sprintf(userpath, sizeof(userpath), "%s/users", datapath);
    dirg = opendir(userpath);
    if (!dirg) {
        stringreply(200, 299, 0, userpath);
        /*reply(200, "!HCan't read user directory %s.!0", userpath); */
        return 1;
    }
    while ((dn = readdir(dirg))) {
        gl_auto_check_sprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, dn->d_name);
        if (invaliduser(dn->d_name, 0))
            continue;
        if (load_userfile(dn->d_name))
            continue;
        for (i = 0; i < 10; i++) {
            if ((ug.group_user[i][0] != '\0' && !strcmp(ug.group_user[i], gname)) || (ug.group_priv[i][0] != '\0' && !strcmp(ug.group_priv[i], gname)))
                break;
        }
        if (i == 10)
            continue;
        gl_auto_check_sprintf(ufchangetext, sizeof(ufchangetext), "%s %s", dn->d_name, changetext);
        if (ufchange(200, ufchangetext, 1) == 0)
            usercount++;
    }
    if (dirg)
        closedir(dirg);
    stringreply(200, 409, 0, usercount);
    /*reply(200, "Change command applied to %d users.", usercount); */
    if (usercount)
        return 0;
    return 1;
}

int ufchange_all(char *incoming)
{
    struct dirent *dn;
    DIR *dirg;
    char userpath[MAXPATHLEN];
    char ufchangetext[2048];
    int usercount = 0;

    gl_auto_check_sprintf(userpath, sizeof(userpath), "%s/users", datapath);
    dirg = opendir(userpath);
    if (!dirg) {
        stringreply(200, 299, 0, userpath);
        /*reply(200, "!HCan't read user directory %s.!0", userpath); */
        return 1;
    }
    while ((dn = readdir(dirg))) {
        gl_auto_check_sprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, dn->d_name);
        if (invaliduser(dn->d_name, 0))
            continue;
        if (load_userfile(dn->d_name))
            continue;
        gl_auto_check_sprintf(ufchangetext, sizeof(ufchangetext), "%s %s", dn->d_name, incoming);
        if (ufchange(200, ufchangetext, 1) == 0)
            usercount++;
    }
    if (dirg)
        closedir(dirg);
    stringreply(200, 409, 0, usercount);
    /*reply(200, "Change command applied to %d users.", usercount); */
    if (usercount)
        return 0;
    return 1;
}

int ufchange_mult(char *incoming)
{
    char *nameptr;
    char *names[30];
    int i = 0, exitcode = 1;
    char changetext[2048];

    nameptr = strtok(&incoming[2], " ");
    while (nameptr && nameptr[0] != '}' && i < 30) {
        names[i++] = nameptr;
        nameptr = strtok(NULL, " ");
    }
    if (nameptr == NULL || nameptr[0] != '}') {
        stringreply(530, 410, 0);
        /*reply(530, "} not found in list of usernames."); */
        return 1;
    }
    {
        /* the text after "}"; NULL when "}" ended the command, where
           &nameptr[2] would read past the end of the buffer */
        char *rest = strtok(NULL, "");
        if (rest == NULL)
            rest = "";
        for (; --i >= 0;) {
            gl_auto_check_sprintf(changetext, sizeof(changetext), "%s %s", names[i], rest);
            if (ufchange(200, changetext, 1))
                stringreply(200, 411, 1, names[i]);
            /*lreply(200, "Error modifying %s", names[i]); */
            else {
                stringreply(200, 412, 1, names[i]);
                /*lreply(200, "Successfully modified %s", names[i]); */
                exitcode = 0;       /* if at least one was successful, we return success */
            }
        }
    }
    stringreply(200, 406, 0);
    /*reply(200, "!GDone!0"); */
    return exitcode;
}

void ufchange_help(int msgcode)
{
    int ct;

    stringreply(msgcode, 413, 1);
    /*lreply(msgcode, "Valid fields & descriptions:\n "); */
    for (ct = 0; ct < NUM_FIELDS; ct++)
        stringreply(msgcode, 414, 1, fields[ct], field_help[ct]);
    /*lreply(msgcode, "!G%-17.17s !g%s!0", fields[ct], field_help[ct]); */
    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand Successful.!0"); */
}

int parse_size(const char *value, unsigned long *output)
{
    ASSERT(value);
    ASSERT(output);

    *output = 0;

    log_debug(DEBUGLEVEL_USERFILE, "parse_size %s", value);

    int multiplier = 1;

    // Parse M/G/T
    int i = strlen(value) - 1;
    if (i > 0) {
        if (value[i] == 'm' || value[i] == 'M') {
            multiplier = 1024;
        } else if (value[i] == 'g' || value[i] == 'G') {
            multiplier = 1024 * 1024;
        } else if (value[i] == 't' || value[i] == 'T') {
            multiplier = 1024 * 1024 * 1024;
        }
    }
    char *e;
    errno = 0;
    unsigned long base = strtoul(value, &e, 0);
    if ((errno == ERANGE) || (errno == EINVAL)) {
        return 0;
    }
    /* reject a multiplier overflow instead of wrapping mod 2^64 */
    if (multiplier != 1 && base > ULONG_MAX / (unsigned long) multiplier) {
        return 0;
    }
    unsigned long res = base * (unsigned long) multiplier;
    ASSERT(e);
    if (multiplier == 1) {
        if (*e != '\0') {
            return 0;
        }
    } else {
        if (e != &value[i]) {
            return 0;
        }
    }

    *output = res;
    log_debug(DEBUGLEVEL_USERFILE, "parse_size parsed %lu", res);
    return 1;
}

static int parse_strict_int(const char *s, int minv, int maxv, int *out)
{
    char *endp = NULL;
    long val;

    if (s == NULL || *s == '\0' || isspace((unsigned char) *s))
        return 0;
    errno = 0;
    val = strtol(s, &endp, 10);
    if (errno == ERANGE || endp == s || *endp != '\0' || val < (long) minv || val > (long) maxv)
        return 0;
    *out = (int) val;
    return 1;
}

int ufchange(int msgcode, char *args, int quiet)
{
    char *tokptr, user_name[24];
    char field[BUFSIZ], value[BUFSIZ];
    int ct, i, okay = 0;

    /* Get/check user_name */
    tokptr = strtok(args, " ");
    if (!tokptr) {
        stringreply(msgcode, 251, 0);
        /*reply(msgcode, "!GInvalid User.!0"); */
        return 1;
    }
    gl_trunc_strcpy(user_name, tokptr, sizeof(user_name));

    /* Get <field> value or show user info */
    if ((tokptr = strtok(NULL, " ")) == NULL) {
        //no parameter=show help
        if (!quiet && has_access("-change", quiet, 0, NULL))
            ufchange_help(msgcode);
        return 1;
    }

    /* check if user has axx to special fields first */
    gl_auto_check_strcpy(field, tokptr, sizeof(field));
    if (!strcmp(field, "flags")) {
        if (!has_access("-changeflags", quiet, 0, NULL))
            return 1;
    } else if (!strcmp(field, "ratio")) {
        if (!has_access("-changeratio", quiet, 0, NULL))
            return 1;
    } else if (!strcmp(field, "sratio")) {
        if (!has_access("-changesratio", quiet, 0, NULL))
            return 1;
    } else if (!strcmp(field, "homedir")) {
        if (!has_access("-changehomedir", quiet, 0, NULL))
            return 1;
    } else if (!strcmp(field, "wkly_allotment")) {
        if (!has_access("-changeallot", quiet, 0, NULL))
            return 1;
    } else if (!has_access("-change", quiet, 0, NULL))
        return 1;

    /* check if user exists, may not need to continue */
    i = invaliduser(user_name, 0);
    if (i == 2 && strncmp(user_name, "default.", 8) == 0) {
        if (!quiet)
            stringreply(msgcode, 415, 0);
        /*reply(msgcode, "Modifying default.* files this way is bad. Use vi."); */
        return 1;
    } else if (i) {
        if (!quiet)
            stringreply(msgcode, 311, 0, user_name);
        /*reply(msgcode, "!GUser '%s' does not exist.!0", user_name); */
        return 1;
    }

    /* Get <value> or show field help */
    value[0] = '\0';
    do {
        if ((tokptr = strtok(NULL, " "))) {
            if (strlen(tokptr) + 2 > sizeof(value) - strlen(value)) {
                if (!quiet)
                    stringreply(msgcode, 430, 0);
                return 1;
            }
            strcat(value, tokptr);
            strcat(value, " ");
        }
    } while (tokptr);

    trim(value);

    if (value[0] == '\0' && strcmp(field, "homedir") != 0) {
        /* No <value>, show help on field */
        for (ct = 0; ct < NUM_FIELDS; ct++) {
            if (strcmp(field, fields[ct]) == 0) {
                if (!quiet)
                    stringreply(msgcode, 416, 0, fields[ct], field_help[ct]);
                /*reply(msgcode, "!G%s  !g%s!0", fields[ct], field_help[ct]); */
                return 1;
            }
        }
        if (!quiet)
            ufchange_help(msgcode);
        return 1;
    }

    /* check for valid field */
    for (ct = 0; ct < NUM_FIELDS; ct++)
        if (strcmp(field, fields[ct]) == 0)
            okay = 1;

    /* field not valid */
    if (okay == 0) {
        if (!quiet) {
            stringreply(msgcode, 417, 1);
            /*lreply(msgcode, "!GInvalid Field!0\n "); */
            ufchange_help(msgcode);
        }
        return 1;
    }

    /* These values are copied into fixed-size userfile fields below. */
    size_t value_len = strlen(value);
    if ((strcmp(field, "startup_dir") == 0 && value_len >= sizeof(ug.startup_dir)) ||
        (strcmp(field, "tagline") == 0 && value_len >= sizeof(ug.tagline)) ||
        (strcmp(field, "comment") == 0 && value_len >= sizeof(ug.custom))) {
        if (!quiet)
            stringreply(msgcode, 430, 0);
        return 1;
    }

    /* save old values and load in values for the user we're modding */
    if (load_userfile(uf.name)) {
        if (!quiet)
            stringreply(msgcode, 373, 0);
        /*reply(msgcode, "!BUnable to load your own user file!.!0"); */
        return 1;
    }

    if (lockload_userfile(user_name)) {
        unlock_userfile(user_name);
        if (!quiet)
            stringreply(msgcode, 370, 0, user_name);
        /*reply(msgcode, "!HError loading userfile for %s!0", user_name); */
        return 1;
    }

    if (has_type(ug.flags, _DELETED_)) {
        unlock_userfile(user_name);
        if (!quiet)
            stringreply(msgcode, 590, 0, user_name);
        /*reply(msgcode, "!BYou can not modify deleted user '%s'.!0", user_name); */
        return 1;
    }

    if (strcmp(field, "flags") == 0) {
        int noaccess = 0;
        char oldflags[sizeof(uf.flags)];
        struct aclmember *entry = NULL;

        if (strcmp(uf.name, ug.name) != 0 && has_type(ug.flags, _SITEOP_)) {
            noaccess++;
            if (getaclentry("master", &entry) && ARG0 != NULL) {
                for (i = 0; entry->arg[i]; i++) {
                    if (strcmp(entry->arg[i], uf.name) == 0) {
                        noaccess = 0;
                        break;
                    }
                }
            }
        }
        if (noaccess) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 418, 0);
            /*reply(msgcode, "!DInvalid Access. !GCannot change flags for other SITEOPS.!0"); */
            return 1;
        }
        if (strchr(value, '1') && !has_type(uf.flags, _SITEOP_)) {
            unlock_userfile(user_name);
            if (!quiet)
                reply(msgcode, "!DInvalid Access. !GOnly a SITEOP can change flag '1'.!0");
            return 1;
        }
        if (strchr(value, '6')) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 419, 0);
            /*reply(msgcode, "!DFlag '6' : Use !HSITE DELUSER !Dor !HSITE READD !Dto change.!0"); */
            return 1;
        }
        if (strchr(value, '2')) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 624, 0);
            /*reply(msgcode, "!DFlag '2' : Use !HSITE CHGADMIN !Dto change.!0"); */
            return 1;
        }
        if (value[0] != '-' && value[0] != '+') {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 420, 0);
            /*reply(msgcode, "!DError: you need to use + or - in front of flags.!0"); */
            return 1;
        }

        strcpy(oldflags, ug.flags);
        if (!change_flags(ug.flags, value)) {
            if (!quiet)
                stringreply(msgcode, 421, 1);
            /*lreply(msgcode, "!DNo flags were changed.!0"); */
        } else
            sysoplog("'%.23s' changed flags for '%.23s' from '%s' to '%s'", uf.name, user_name, oldflags, ug.flags);
        if (!quiet && has_type(ug.flags, _SITEOP_) && has_type(ug.flags, _GADMIN_))
            stringreply(msgcode, 422, 1, ug.name);
        /*lreply(msgcode, "!DWARNING: %s is a SiteOp. Flag 2 will cripple a SiteOp, better remove it!!!0", ug.name); */
        if (has_type(ug.flags, _ANONYMOUS_) && (has_type(ug.flags, _SITEOP_) || has_type(ug.flags, _GADMIN_))) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 625, 1);
            /*lreply(msgcode, "!DError: cannot give both anonymous and admin flags.!0"); */
            strcpy(ug.flags, oldflags);
            return 1;
        }
    } else if (strcmp(field, "sratio") == 0) {
        int rat = -2;
        int sect = 0, found = 0;
        char *secname, *rati;
        struct aclmember *entry;

        secname = strtok(value, " ");
        if (!strcmp(secname, "DEFAULT")) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 423, 0);
            /*reply(msgcode, "Use 'site change user ratio' to change the default ratio"); */
            return 1;
        }
        entry = NULL;
        while (!found && getaclentry("stat_section", &entry) && ARG1)
            if (!strcmp(ARG0, secname))
                found++;
            else
                sect++;
        if (!found) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 424, 0);
            /*reply(msgcode, "Invalid section name"); */
            return 1;
        }
        rati = strtok(NULL, " ");
        if (rati == NULL) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 425, 0);
            /*reply(msgcode, "You forgot to supply the new ratio"); */
            return 1;
        }
        if (!parse_strict_int(rati, -1, 9, &rat) || strtok(NULL, " ") != NULL) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 426, 0, -1);
            /*reply(msgcode, "Ratio out of range (range is %d to 9)", -1); */
            return 1;
        }
        sysoplog("'%.23s' changed %s ratio for '%.23s' from '%d' to '%d'", uf.name, secname, user_name, ug.statsection[sect].ratio, rat);
        ug.statsection[sect].ratio = rat;
    }

    else if (strcmp(field, "ratio") == 0) {
        int itmp = 0;

        if (!parse_strict_int(value, 0, 9, &itmp)) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 426, 0, 0);
            /*reply(msgcode, "Ratio out of range (range is %d to 9)", 0); */
            return 1;
        }

        if (has_type(uf.flags, _GADMIN_)) {
            struct UF tempuser;
            int defratio;
            char defname[24];

            if (has_type(ug.flags, _SITEOP_) || has_type(ug.flags, _USEREDIT_)) {
                unlock_userfile(user_name);
                if (!quiet)
                    stringreply(msgcode, 479, 0);
                /*reply(msgcode, "GError: Gadmins can't modify siteops or user editors.!0"); */
                return 1;
            }
            if ((ct = is_gadmin_of(&uf, &ug, 1)) == 0) {
                unlock_userfile(user_name);
                if (!quiet)
                    stringreply(msgcode, 308, 0, user_name);
                /*reply(msgcode, "!GUser %s is not in your group!!!0", user_name); */
                return 1;
            } else if (ct == 2) {
                unlock_userfile(user_name);
                if (!quiet)
                    stringreply(msgcode, 488, 0);
                /*reply(msgcode, "!DFailed to lock and load the groupfile.!0"); */
                return 1;
            }
            if (gf.leech_slots == -2) {
                unlock_userfile(user_name);
                unlock_groupfile(gf.name);
                if (!quiet)
                    stringreply(msgcode, 427, 0);
                /*reply(msgcode, "!GError: Your leech slots setting is not enabled.!0"); */
                return 1;
            }

            init_user(&tempuser);
            copy_user(&tempuser, &ug);
            /* Get default.groupname or default.user file entries */
            gl_auto_check_sprintf(defname, sizeof(defname), "default.%s", gf.name);
            if (load_userfile(defname)) {
                if (load_userfile("default.user")) {
                    unlock_userfile(user_name);
                    unlock_groupfile(gf.name);
                    copy_user(&ug, &tempuser);
                    clear_user_struct(&tempuser);
                    if (!quiet)
                        stringreply(msgcode, 370, 0, "default.[user|group]");
                    /*reply(msgcode, "!HError loading userfile for %s!0", "default.[user|group]"); */
                    return 1;
                }
            }
            defratio = ug.statsection[0].ratio;
            copy_user(&ug, &tempuser);
            clear_user_struct(&tempuser);

            if (itmp != 0 && itmp != defratio) {
                unlock_userfile(user_name);
                unlock_groupfile(gf.name);
                if (!quiet)
                    stringreply(msgcode, 428, 0, defratio);
                /*reply(msgcode, "!GError: you can only change ratio to 0 or %d.!0", defratio); */
                return 1;
            }

            if (itmp == 0 && ug.statsection[0].ratio != 0 && gf.leech_slots < 1 && gf.leech_slots != -1) {
                unlock_userfile(user_name);
                unlock_groupfile(gf.name);
                if (!quiet)
                    stringreply(msgcode, 429, 0);
                /*reply(msgcode, "!GError: you can't add any more leech accounts.!0"); */
                return 1;
            }
            if (itmp == 0 && ug.statsection[0].ratio != 0 && gf.leech_slots > 0 && gf.leech_slots != -1) {
                gf.leech_slots--;
                update_groupfile(gf);
            } else if (itmp != 0 && ug.statsection[0].ratio == 0 && gf.leech_slots >= 0) {
                gf.leech_slots++;
                update_groupfile(gf);
            } else
                unlock_groupfile(gf.name);
        }
        /* gadmin block */
        sysoplog("'%.23s' changed ratio for '%.23s' from '%d' to '%d'", uf.name, user_name, ug.statsection[0].ratio, itmp);
        ug.statsection[0].ratio = itmp;
    } else if (strcmp(field, "max_dlspeed") == 0) {
        unsigned long ultmp;
        int res = parse_size(value, &ultmp);
        if (!res) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            return 1;
        }
        if (ultmp > ULONG_MAX / 1024) {    /* KB/s -> bytes/s below must not overflow */
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 430, 0);
            return 1;
        }
        if (!quiet)
            stringreply(msgcode, 431, 1, "download", ug.name, ultmp);
        /*lreply(msgcode, "Changed max %s speed for %s to %lu KB/s", "download", ug.name, ultmp); */
        ultmp = ultmp * 1024;
        sysoplog("'%.23s' changed max_dlspeed for '%.23s' from '%lu' to '%lu'", uf.name, user_name, ug.traffic_down, ultmp);
        ug.traffic_down = ultmp;
    } else if (strcmp(field, "max_ulspeed") == 0) {
        unsigned long ultmp;
        int res = parse_size(value, &ultmp);
        if (!res) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            return 1;
        }
        if (ultmp > ULONG_MAX / 1024) {    /* KB/s -> bytes/s below must not overflow */
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 430, 0);
            return 1;
        }
        if (!quiet)
            stringreply(msgcode, 431, 1, "upload", ug.name, ultmp);
        /*lreply(msgcode, "Changed max %s speed for %s to %lu KB/s", "upload", ug.name, ultmp); */
        ultmp = ultmp * 1024;
        sysoplog("'%.23s' changed max_ulspeed for '%.23s' from '%lu' to '%lu'", uf.name, user_name, ug.traffic_up, ultmp);
        ug.traffic_up = ultmp;
    } else if (strcmp(field, "max_sim_up") == 0) {
        int num = 0;
        if (!parse_strict_int(value, -1, 30000, &num)) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            return 1;
        }
        if (!quiet)
            stringreply(msgcode, 432, 1, "upload", ug.name, num);
        /*lreply(msgcode, "Changed max simultaneous %ss for %s to %d.", "upload", ug.name, num); */
        sysoplog("'%.23s' changed max_sim_up for '%.23s' from '%d' to '%d'", uf.name, user_name, ug.max_uploads, num);
        ug.max_uploads = num;
    } else if (strcmp(field, "max_sim_down") == 0) {
        int num = 0;
        if (!parse_strict_int(value, -1, 30000, &num)) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            return 1;
        }
        if (!quiet)
            stringreply(msgcode, 432, 1, "download", ug.name, num);
        /*lreply(msgcode, "Changed max simultaneous %ss for %s to %d.", "download", ug.name, num); */
        sysoplog("'%.23s' changed max_sim_down for '%.23s' from '%d' to '%d'", uf.name, user_name, ug.max_downloads, num);
        ug.max_downloads = num;
    } else if (strcmp(field, "homedir") == 0) {
        if (homedir(msgcode, quiet, user_name, value)) {
            if (!quiet)
                stringreply(msgcode, 433, 1, user_name, value);
            /*lreply(msgcode, "!HHomedir for %s changed to %s!0", user_name, value); */
            sysoplog("'%s' changed homedir for '%s' to %s", uf.name, user_name, value);
        } else {
            unlock_userfile(user_name);
            return 1;
        }
    } else if (strcmp(field, "startup_dir") == 0) {
        sysoplog("'%s' changed startup_dir for '%s' from '%.*s' to '%.*s'", uf.name, user_name, (int) (sizeof(ug.startup_dir) - 1), ug.startup_dir,
                 (int) (sizeof(ug.startup_dir) - 1), value);
        gl_trunc_strcpy(ug.startup_dir, value, sizeof(ug.startup_dir));
    } else if (strcmp(field, "tagline") == 0) {
        sysoplog("'%.23s' changed tagline for '%.23s' from '%.*s' to '%.*s'", uf.name, user_name, (int) (sizeof(ug.tagline) - 1), ug.tagline,
                 (int) (sizeof(ug.tagline) - 1), value);
        gl_trunc_strcpy(ug.tagline, value, sizeof(ug.tagline));
    } else if (strcmp(field, "comment") == 0) {
        sysoplog("'%.23s' changed comment for '%.23s' from '%.*s' to '%.*s'", uf.name, user_name, (int) (sizeof(ug.custom) - 1), ug.custom,
                 (int) (sizeof(ug.custom) - 1), value);
        gl_trunc_strcpy(ug.custom, value, sizeof(ug.custom));
    } else if (strcmp(field, "timeframe") == 0) {
        char *val, *val_end;
        int t1, t2;
        int val1 = 0, val2 = ug.outhour;
        t1 = ug.inhour;
        t2 = ug.outhour;
        val = strtok(value, " ");
        if (!parse_strict_int(val, 0, 23, &val1)) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 434, 0);
            /*reply(msgcode, "Invalid hour"); */
            return 1;
        }
        val_end = strtok(NULL, " ");
        if (val_end != NULL) {
            if (!parse_strict_int(val_end, 0, 23, &val2) || strtok(NULL, " ") != NULL) {
                unlock_userfile(user_name);
                if (!quiet)
                    stringreply(msgcode, 434, 0);
                /*reply(msgcode, "Invalid hour"); */
                return 1;
            }
        }
        ug.inhour = val1;
        ug.outhour = val2;
        sysoplog("%s changed timeframe for %s from '%d %d' to '%d %d'", uf.name, user_name, t1, t2, ug.inhour, ug.outhour);
    } else if (strcmp(field, "num_logins") == 0) {
        int itmp = 0, itmp2 = ug.num_logins_ip;
        tokptr = strtok(value, " ");
        if (!parse_strict_int(tokptr, 0, 30000, &itmp)) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            return 1;
        }
        if ((tokptr = strtok(NULL, " "))) {
            if (!parse_strict_int(tokptr, 0, 30000, &itmp2) || strtok(NULL, " ") != NULL) {
                unlock_userfile(user_name);
                if (!quiet)
                    stringreply(msgcode, 430, 0);
                /*reply(msgcode, "!GThe value specified is out of range.!0"); */
                return 1;
            }
        }
        sysoplog("'%s' changed num_logins for '%s' from '%d %d' to '%d %d'", uf.name, user_name, ug.num_logins, ug.num_logins_ip, itmp, itmp2);
        ug.num_logins = itmp;
        ug.num_logins_ip = itmp2;
    } else if (strcmp(field, "time_limit") == 0) {
        int itmp = 0;
        if (!parse_strict_int(value, 0, INT_MAX, &itmp)) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            return 1;
        }
        sysoplog("'%.23s' changed time_limit for '%.23s' from '%d' to '%d'", uf.name, user_name, ug.time_limit, itmp);
        ug.time_limit = itmp;
    } else if (strcmp(field, "wkly_allotment") == 0) {
        int sec = 0;
        char *val = value;

        if (val[1] == ',') {
            if (isdigit(val[0]))
                sec = val[0] - 48;
            val += 2;
        }

        unsigned long ultmp;
        int res = parse_size(val, &ultmp);
        if (!res) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            return 1;
        }

        /* handle gadmin */
        if (has_type(uf.flags, _GADMIN_)) {
            if (has_type(ug.flags, _SITEOP_) || has_type(ug.flags, _USEREDIT_)) {
                unlock_userfile(user_name);
                if (!quiet)
                    stringreply(msgcode, 479, 0);
                /*reply(msgcode, "!GError: Gadmins can't modify siteops or user editors.!0"); */
                return 1;
            }
            if ((ct = is_gadmin_of(&uf, &ug, 1)) == 0) {
                unlock_userfile(user_name);
                if (!quiet)
                    stringreply(msgcode, 308, 0, user_name);
                /*reply(msgcode, "!GUser %s is not in your group!!!0", user_name); */
                return 1;
            } else if (ct == 2) {
                unlock_userfile(user_name);
                if (!quiet)
                    stringreply(msgcode, 488, 0);
                /*reply(msgcode, "!DFailed to lock and load the groupfile.!0"); */
                return 1;
            }
            if (gf.allot_slots == -2) {
                unlock_userfile(user_name);
                unlock_groupfile(gf.name);
                if (!quiet)
                    stringreply(msgcode, 490, 0);
                /*reply(msgcode, "!GError: Your allotment slots setting is not enabled.!0"); */
                return 1;
            }
            if (sec != 0) {
                unlock_userfile(user_name);
                unlock_groupfile(gf.name);
                if (!quiet)
                    stringreply(msgcode, 491, 0);
                /*reply(msgcode, "!GError: You can only add global allotments.!0"); */
                return 1;
            }
            if (ultmp > 0 && gf.allot_slots == 0) {
                unlock_userfile(user_name);
                unlock_groupfile(gf.name);
                if (!quiet)
                    stringreply(msgcode, 492, 0);
                /*reply(msgcode, "!GError: you can't add any more allotments.!0"); */
                return 1;
            }
            if (ultmp > gf.allot_amount && gf.allot_amount != 0) {
                unlock_userfile(user_name);
                unlock_groupfile(gf.name);
                if (!quiet)
                    stringreply(msgcode, 493, 0, gf.allot_amount);
                /*reply(msgcode, "!GError: Allotment size is bigger than allowed max (%lu KB)", gf.allot_amount); */
                return 1;
            }
            if (ultmp == 0 && ug.weekly_allotment != 0 && gf.allot_slots >= 0 && gf.allot_slots != -1) {
                gf.allot_slots++;
                update_groupfile(gf);
            } else if (ultmp > 0 && ug.weekly_allotment == 0 && gf.allot_slots > 0) {
                gf.allot_slots--;
                update_groupfile(gf);
            } else
                unlock_groupfile(gf.name);
        }
        /* end of gadmin block */
        sysoplog("'%.23s' changed wkly_allotment for '%.23s' from '%d,%lu' to '%d,%lu'", uf.name, user_name, ug.wkly_sec, ug.weekly_allotment, sec, ultmp);
        ug.wkly_sec = sec;
        ug.weekly_allotment = ultmp;
        if (ug.statsection[sec].credits < (long long) ultmp)
            ug.statsection[sec].credits = ultmp;
    } else if (strcmp(field, "idle_time") == 0) {
        int newidletime = 0;

        if (!parse_strict_int(value, -1, INT_MAX, &newidletime)) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            return 1;
        }
        sysoplog("'%.23s' changed idle_time for '%.23s' from '%d' to '%d'", uf.name, user_name, ug.idle_time, newidletime);
        ug.idle_time = newidletime;
    } else if (strcmp(field, "credits") == 0) {
        char *e;
        errno = 0;
        long long lltmp = strtoll(value, &e, 0);
        if ((*e != '\0') || (errno == ERANGE) || (errno == EINVAL)) {
            unlock_userfile(user_name);
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            return 1;
        }
        sysoplog("'%.23s' changed credits for '%.23s' from '%lld' to '%lld'", uf.name, user_name, ug.statsection[CSECTION].credits, lltmp);
        ug.statsection[CSECTION].credits = lltmp;
    } else if (strcmp(field, "expires") == 0) {
        time_t old = ug.expires_on;
        struct tm tm;
        if (strcmp(value, "never") == 0 || strcmp(value, "0") == 0)
            ug.expires_on = 0;
        else {
            char *err = NULL;
            memset(&tm, 0, sizeof(tm));
            err = strptime(value, "%Y-%m-%d", &tm);
            if (err == NULL) {
                // wrong
                unlock_userfile(user_name);
                if (!quiet)
                    stringreply(msgcode, 626, 0);
                /*reply(msgcode, "The provided date should be in the format YYYY-M-D"); */
                return 1;
            }
            ug.expires_on = mktime(&tm);
        }
        sysoplog("'%.23s' changed expiry date for '%.23s' from '%ld' to '%ld'", uf.name, user_name, old, ug.expires_on);

    }
    /* save the updates */
    update_user(&ug);
    if (!quiet)
        stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!GCommand Successful.!0"); */
    return 0;
}


/* group handeling code */

#define NUM_GRP_FIELDS 6

char *grp_fields[NUM_GRP_FIELDS] = { "slots",
    "leech_slots",
    "allot_slots",
    "max_allot_size",
    "max_logins",
    "comment"
};

char *grp_field_help[NUM_GRP_FIELDS] = { "[Num] Group's max slots",
    "[Num] Group's max leech slots",
    "[Num] Group's max allotments",
    "[Kb]  Max size for the allotments given by gadmins to users from the group",
    "[Num] Group's max simultaneous logins",
    "[String] The groups comment"
};

int gfchange_all(char *incoming)
{
    struct dirent *dn;
    struct stat st;
    DIR *dirg;
    char grouppath[MAXPATHLEN];
    char gfchangetext[1024];
    int groupcount = 0;

    gl_auto_check_sprintf(grouppath, sizeof(grouppath), "%s/groups", datapath);
    dirg = opendir(grouppath);
    if (!dirg) {
        stringreply(200, 299, 0, grouppath);
        /*reply(200, "!HCan't read user directory %s.!0", grouppath); */
        return 1;
    }
    while ((dn = readdir(dirg))) {
        gl_auto_check_sprintf(grouppath, sizeof(grouppath), "%s/groups/%s", datapath, dn->d_name);
        if (stat(grouppath, &st) != 0)
            continue;
        if (!S_ISREG(st.st_mode))
            continue;
        if (strncasecmp("default.", dn->d_name, 8) == 0)
            continue;
        if (load_groupfile(dn->d_name))
            continue;
        snprintf(gfchangetext, sizeof(gfchangetext), "%s %s", dn->d_name, incoming);
        if (gfchange(200, gfchangetext, 1) == 0)
            groupcount++;
    }
    if (dirg)
        closedir(dirg);
    stringreply(200, 586, 0, groupcount);
    /*reply(200, "Change command applied to %d groups.", groupcount); */
    if (groupcount)
        return 0;
    return 1;
}

int gfchange_mult(char *incoming)
{
    char *nameptr;
    char *names[30];
    int i = 0, exitcode = 1;
    char changetext[1024];

    nameptr = strtok(&incoming[2], " ");
    while (nameptr && nameptr[0] != '}' && i < 30) {
        names[i++] = nameptr;
        nameptr = strtok(NULL, " ");
    }
    if (nameptr == NULL || nameptr[0] != '}') {
        stringreply(530, 587, 0);
        /*reply(530, "} not found in list of groups."); */
        return 1;
    }
    {
        /* the text after "}", as in ufchange_mult() */
        char *rest = strtok(NULL, "");
        if (rest == NULL)
            rest = "";
        for (; --i >= 0;) {
            snprintf(changetext, sizeof(changetext), "%s %s", names[i], rest);
            if (gfchange(200, changetext, 1)) {
                stringreply(200, 411, 1, names[i]);
                /*lreply(200, "Error modifying %s", names[i]); */
            } else {
                stringreply(200, 412, 1, names[i]);
                /*lreply(200, "Successfully modified %s", names[i]); */
                exitcode = 0;       /* if at least one was successful, we return success */
            }
        }
    }
    stringreply(200, 406, 0);
    /*reply(200, "!GDone!0"); */
    return exitcode;
}

void gfchange_help(int msgcode)
{
    int ct;

    stringreply(msgcode, 413, 1);
    /*lreply(msgcode, "Valid fields & descriptions:\n "); */
    for (ct = 0; ct < NUM_GRP_FIELDS; ct++)
        stringreply(msgcode, 414, 1, grp_fields[ct], grp_field_help[ct]);
    /*lreply(msgcode, "!G%-17.17s !g%s!0", fields[ct], field_help[ct]); */
    stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand Successful.!0"); */
}

int gfchange(int msgcode, char *args, int quiet)
{
    char *tokptr, group_name[24];
    char field[BUFSIZ], value[BUFSIZ];
    int ct, okay = 0;

    /* Get/check group_name */
    tokptr = strtok(args, " ");
    if (!tokptr) {
        stringreply(msgcode, 339, 0, group_name);
        /*reply(msgcode, "!H'!D%.15s!H' is not a valid group. SITE GROUPS for a list.!0", group_name); */
        return 1;
    }
    gl_trunc_strcpy(group_name, tokptr, sizeof(group_name));

    /* get field info or help */
    if ((tokptr = strtok(NULL, " ")) == NULL) {
        /* No <field>, show help */
        if (!quiet)
            gfchange_help(msgcode);
        return 1;
    }
    gl_auto_check_strcpy(field, tokptr, sizeof(field));

    /* check if group exists, otherwise there is no need to continue */
    if (!isgroup(group_name, 0, 0, 0)) {
        if (!quiet)
            stringreply(msgcode, 323, 0, group_name);
        /*reply(msgcode, "!HGroup (!B%.15s!H) does not exist.!0", group_name); */
        return 1;
    }
    /* check if we are trying to edit default.* files */
    if (strncmp(group_name, "default.", 8) == 0) {
        if (!quiet)
            stringreply(msgcode, 415, 0);
        /*reply(msgcode, "Modifying default.* files this way is bad. Use vi."); */
    }

    /* Get <value> or show field help */
    value[0] = '\0';
    do {
        if ((tokptr = strtok(NULL, " "))) {
            strncat(value, tokptr, sizeof(value) - strlen(value) - 1);
            strcat(value, " ");
        }
    } while (tokptr);
    trim(value);

    if (value[0] == '\0') {
        /* No <value>, show help on field */
        for (ct = 0; ct < NUM_GRP_FIELDS; ct++) {
            if (strcmp(field, grp_fields[ct]) == 0) {
                if (!quiet)
                    stringreply(msgcode, 416, 0, grp_fields[ct], grp_field_help[ct]);
                /*reply(msgcode, "!G%s  !g%s!0", fields[ct], field_help[ct]); */
                return 1;
            }
        }
        if (!quiet)
            gfchange_help(msgcode);
        return 1;
    }

    /* check for valid field */
    for (ct = 0; ct < NUM_GRP_FIELDS; ct++)
        if (strcmp(field, grp_fields[ct]) == 0)
            okay = 1;

    /* field not valid */
    if (okay == 0) {
        if (!quiet) {
            stringreply(msgcode, 417, 1);
            /*lreply(msgcode, "!GInvalid Field!0\n "); */
            gfchange_help(msgcode);
        }
        return 1;
    }

    /* save old values and load in values for the group we are modding */
    if (lockload_groupfile(group_name)) {
        stringreply(msgcode, 494, 0);
        /*reply(msgcode, "!GUnable to load group data.!0"); */
        unlock_groupfile(group_name);
        return 1;
    }

    /* now we will match the field we are changing and then update the group file */
    if (strcmp(field, "comment") == 0) {
        gl_trunc_strcpy(gf.custom, value, sizeof(gf.custom));
        sysoplog("'%.23s' changed comment for '%.23s' from '%.*s' to '%.*s'", uf.name, group_name, (int) (sizeof(gf.custom) - 1), gf.custom,
                 (int) (sizeof(gf.custom) - 1), gf.custom);
    } else if (strcmp(field, "slots") == 0) {
        char *e;
        errno = 0;
        long ltmp = strtol(value, &e, 0);
        if ((e == value) || isspace((unsigned char) *value) || (*e != '\0') || (errno == ERANGE) || (errno == EINVAL) || ltmp < SHRT_MIN || ltmp > SHRT_MAX) {
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            unlock_groupfile(group_name);
            return 1;
        }
        short int itmp = (short int) ltmp;
        sysoplog("'%.23s' changed group slots for '%.23s' from '%d' to '%d'", uf.name, group_name, gf.slots, itmp);
        gf.slots = itmp;
    } else if (strcmp(field, "leech_slots") == 0) {
        char *e;
        errno = 0;
        long ltmp = strtol(value, &e, 0);
        if ((e == value) || isspace((unsigned char) *value) || (*e != '\0') || (errno == ERANGE) || (errno == EINVAL) || ltmp < SHRT_MIN || ltmp > SHRT_MAX) {
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            unlock_groupfile(group_name);
            return 1;
        }
        short int itmp = (short int) ltmp;
        sysoplog("'%.23s' changed group leech_slots for '%.23s' from '%d' to '%d'", uf.name, group_name, gf.leech_slots, itmp);
        gf.leech_slots = itmp;
    } else if (strcmp(field, "allot_slots") == 0) {
        char *e;
        errno = 0;
        long ltmp = strtol(value, &e, 0);
        if ((e == value) || isspace((unsigned char) *value) || (*e != '\0') || (errno == ERANGE) || (errno == EINVAL) || ltmp < SHRT_MIN || ltmp > SHRT_MAX) {
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            unlock_groupfile(group_name);
            return 1;
        }
        short int itmp = (short int) ltmp;
        sysoplog("'%.23s' changed group allot_slots for '%.23s' from '%d' to '%d'", uf.name, group_name, gf.allot_slots, itmp);
        gf.allot_slots = itmp;
    } else if (strcmp(field, "max_allot_size") == 0) {
        unsigned long ultmp;
        int res = parse_size(value, &ultmp);
        if (!res) {
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            unlock_groupfile(group_name);
            return 1;
        }
        sysoplog("'%.23s' changed group max_allot_size for '%.23s' from '%lu' to '%lu'", uf.name, group_name, gf.allot_amount, ultmp);
        gf.allot_amount = ultmp;
    } else if (strcmp(field, "max_logins") == 0) {
        char *e;
        errno = 0;
        long ltmp = strtol(value, &e, 0);
        if ((e == value) || isspace((unsigned char) *value) || (*e != '\0') || (errno == ERANGE) || (errno == EINVAL) || ltmp < SHRT_MIN || ltmp > SHRT_MAX) {
            if (!quiet)
                stringreply(msgcode, 430, 0);
            /*reply(msgcode, "!GThe value specified is out of range.!0"); */
            unlock_groupfile(group_name);
            return 1;
        }
        short int itmp = (short int) ltmp;
        sysoplog("'%.23s' changed group max simult. logins for '%.23s' from '%d' to '%d'", uf.name, group_name, gf.max_login, itmp);
        gf.max_login = itmp;
    }

    /* we changed the value's lets update the groupfile */
    update_groupfile(gf);      /* also unlocks the groupfile */
    if (!quiet)
        stringreply(msgcode, 7, 0);
    /*reply(msgcode, "!HCommand Successful.!0"); */
    return 0;
}
