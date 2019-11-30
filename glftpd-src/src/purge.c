#include <config.h>
#include "headers.h"
#include <userfile.h>
#include <flagdefs.h>

#include <string.h>
#include <stdio.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <errno.h>
#include <online.h>

struct ONLINE *online;


static int delete_user(char *username);

void purge_users(int msgcode, char *username)
{
    char tempbuf[MAXPATHLEN];
    DIR *dirf;
    struct dirent *dn;
    int numusers = 0, i, isonline;
    uid_t oldid = geteuid();

    delay_signaling();
    seteuid(0);
    gl_auto_check_sprintf(tempbuf, sizeof(tempbuf), "%s/users", datapath);

    if (strcmp(username, "*") == 0) {
        dirf = opendir(tempbuf);
        if (!dirf) {
            stringreply(msgcode, 299, 0, tempbuf);
            /*reply(msgcode, "!HCan't read user directory %s.!0", tempbuf); */
            goto end;
        }
        while (1) {
            dn = readdir(dirf);
            if (!dn)
                break;
            gl_auto_check_sprintf(tempbuf, sizeof(tempbuf), "%s/users/%s", datapath, dn->d_name);
            if (!invaliduser(dn->d_name, 0)) {
                if (load_userfile(dn->d_name))
                    continue;
                if (has_type(ug.flags, _DELETED_)) {
                    isonline = 0;
                    for (i = 0; i < max_users; i++)
                        if (!strcmp(dn->d_name, online[i].username)) {
                            stringreply(msgcode, 300, 1, dn->d_name);
                            /*lreply(msgcode, "!GUser %s is currently online, skipping.!0", dn->d_name); */
                            isonline++;
                            break;
                        }
                    if (isonline)
                        continue;

                    if (is_gadmin_of(&uf, &ug, 0) == 0) {
                        stringreply(msgcode, 596, 1, dn->d_name);
                        /*lreply(msgcode, "!GUser %s is not in your group, skipping.!0", dn->d_name); */
                        continue;
                    }

                    if (delete_user(dn->d_name) == 0) {
                        unlink(tempbuf);
                        stringreply(msgcode, 301, 1, dn->d_name);
                        /*lreply(msgcode, "!GUser (!H%.23s!G) purged.!0", dn->d_name); */
                        sysoplog("'%.23s' purged '%.23s'", uf.name, dn->d_name);
                        gl_auto_check_sprintf(tempbuf, sizeof(tempbuf), "%s/byefiles/%s.bye", datapath, dn->d_name);
                        unlink(tempbuf);
                        gl_auto_check_sprintf(tempbuf, sizeof(tempbuf), "%s/msgs/%s", datapath, dn->d_name);
                        unlink(tempbuf);
                        numusers++;
                    } else
                        stringreply(msgcode, 302, 1, dn->d_name);
                    /*lreply(msgcode, "!GFailed purge - can't delete (!H%.23s!G) from the passwd file.!0", dn->d_name); */
                }
            }
        }
        stringreply(msgcode, 303, 0, numusers);
        /*reply(msgcode, " \n!HCommand successful.  (!C%d!H Users Purged)!0", numusers); */
        goto end;

    } else {                    /* purging just one user */
        gl_auto_check_sprintf(tempbuf, sizeof(tempbuf), "%s/users/%s", datapath, username);
        if (invaliduser(username, 0)) {
            stringreply(msgcode, 304, 0, username);
            /*reply(msgcode, "Failed purge: user '%s' doesn't exist.", username); */
            goto end;
        }
        for (i = 0; i < max_users; i++)
            if (!strcmp(username, online[i].username)) {
                stringreply(msgcode, 305, 0, username);
                /*reply(msgcode, "!GFailed purge: %s is currently online.!0", username); */
                goto end;
            }
        if (load_userfile(username)) {
            stringreply(msgcode, 306, 0, username);
            /*reply(msgcode, "!GFailed purge: unable to load userfile for %s.!0", username); */
            goto end;
        }
        if (is_gadmin_of(&uf, &ug, 0) == 0) {
            stringreply(msgcode, 308, 0, username);
            /*reply(msgcode, "!GUser %s is not in your group!!0", username); */
            goto end;
        }
        if (!has_type(ug.flags, _DELETED_)) {
            stringreply(msgcode, 307, 0, username);
            /*reply(msgcode, "!GFailed purge: %s has not been deleted.!0", username); */
            goto end;
        }
        if (delete_user(username) == 0) {
            unlink(tempbuf);
            gl_auto_check_sprintf(tempbuf, sizeof(tempbuf), "%s/byefiles/%s.bye", datapath, username);
            unlink(tempbuf);
            gl_auto_check_sprintf(tempbuf, sizeof(tempbuf), "%s/msgs/%s", datapath, username);
            unlink(tempbuf);
        } else {
            stringreply(msgcode, 302, 0, username);
            /*reply(msgcode, "!GFailed purge - can't delete (!H%.23s!G) from the passwd file.!0", username); */
            goto end;
        }
        sysoplog("'%.23s' purged '%.23s'", uf.name, username);
        stringreply(msgcode, 301, 0, username);
        /*reply(msgcode, "!GUser (!H%.23s!G) purged.!0", username); */
    }
  end:
    seteuid(oldid);
    enable_signaling();
    return;
}

static int delete_user(char *username)
{
    struct passwd *p;

    if ((p = (struct passwd *) getpwnam(username)) == NULL) {
        errorlog("Could not delete %s from passwd: can't find user", username);
        return (1);
    }

    if (!pw_lock()) {
        errorlog("Could not delete %s from passwd: can't lock passwd", username);
        return (1);
    }

    if (!pw_open(O_RDWR)) {
        pw_unlock();
        errorlog("Could not delete %s from passwd: can't open passwd", username);
        return (1);
    }
    if (!pw_remove(username)) {
        pw_close();
        pw_unlock();
        errorlog("Could not delete %s from passwd: remove failed", username);
        return (1);
    }
    endpwent();
    pw_close();
    pw_unlock();
    return (0);
}
