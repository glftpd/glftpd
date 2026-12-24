#include <config.h>
#include "headers.h"
#include <userfile.h>
#include <extensions.h>
#include <flagdefs.h>
#include <online.h>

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


char defhomedir[255];

void load_environ(int complete);

int in_timeframe(short int inh, short int outh)
{
    char cdatebuf[32];
    char *cdate;
    time_t tmptime;
    short int nowhour, inhour, outhour;

    if (inh < 0 || inh > 23 || outh < 0 || outh > 23)
        return 1;
    inhour = inh;
    outhour = outh;
    if (outhour == inhour)
        return 1;
    tmptime = time(NULL) + zonecorr;
    cdate = ctime_r(&tmptime, cdatebuf);
    if (!cdate)
        return 0;
    strtok(cdate, " ");
    strtok(NULL, " ");
    strtok(NULL, " ");
    cdate = strtok(NULL, " ");
    if (cdate[1] == ':')
        cdate[1] = '\0';
    else
        cdate[2] = '\0';
    nowhour = atoi(cdate);
    if (inhour > outhour) {
        if (nowhour >= inhour)
            nowhour -= 24;
        inhour -= 24;
    }
    if (nowhour < outhour && nowhour >= inhour)
        return 1;
    return 0;
}

int check_tagline(void)
{
    struct aclmember *entry = NULL;

    if (getaclentry("tagline", &entry) && ARG0 != NULL) {
        if (strcmp(ARG0, uf.tagline) == 0)
            return 1;
    }
    return 0;
}

int get_ulratio(struct UF *user, char *path, int section)
{
    int ratio = 0;
    struct aclmember *entry = NULL;
    struct UF uftemp;
    int uftempused = 0;

    if ((ratio = user->statsection[section].ratio) == -1)
        /* default ratio */
        ratio = user->statsection[0].ratio;

    /* needed for has_access which only works on uf */
    if (strcmp(user->name, uf.name)) {
        init_user(&uftemp);
        copy_user(&uftemp, &uf);
        copy_user(&uf, user);
        uftempused = 1;
    }

    while (getaclentry("creditcheck", &entry) && ARG1) {
        if (ARG2 && !has_access("creditcheck", 1, 2, entry))
            continue;
        if (comparedir(ARG0, path, 1)) {
            ratio = atoi(ARG1);
            break;
        }
    }

    if (uftempused) {
        copy_user(&uf, &uftemp);
        clear_user_struct(&uftemp);
    }

    return ratio;
}

/* returns the ratio by which one can download
 * Returns -1 if user has ratio 0 in the stat_section and matches a creditloss-option with "no"
 * Returns 0 if user has ratio 0 in the stat_section and matches no creditloss-option or a creditloss-option with "yes"
 * Returns 1 if user has any other ratio in the stat_section and matches no creditloss-option
 * Returns the creditloss-ratio in all other cases
 *
 */
int get_dlratio(struct UF *user, char *path, int section)
{
    int ratio = 0;
    struct aclmember *entry = NULL;
    struct UF uftemp;
    int uftempused = 0;

    if ((ratio = user->statsection[section].ratio) == -1)
        /* default ratio */
        ratio = user->statsection[0].ratio;
    /* don't use same ratio as for uploading */
    if (ratio)
        ratio = 1;

    /* needed for has_access which only works on uf */
    if (strcmp(user->name, uf.name)) {
        init_user(&uftemp);
        copy_user(&uftemp, &uf);
        copy_user(&uf, user);
        uftempused = 1;
    }

    /* check creditloss */
    while (getaclentry("creditloss", &entry) && ARG3) {
        if (compare(ARG2, path, 1)) {
            if (has_access("creditloss", 1, 3, entry)) {
                /* Check if allowed to download */
                if (ratio == 0 && !(strcasecmp(ARG1, "no"))) {
                    ratio = -1;
                } else if (ratio) {
                    ratio = atoi(ARG0);
                }
                break;
            }
        }
    }

    if (uftempused) {
        copy_user(&uf, &uftemp);
        clear_user_struct(&uftemp);
    }

    return ratio;
}

void load_environ(int p_complete)
{
    if (p_complete) {
        gl_auto_check_sprintf(g_environment.user, sizeof(g_environment.user), "USER=%s", uf.name);
        gl_auto_check_sprintf(g_environment.flags, sizeof(g_environment.flags), "FLAGS=%s", uf.flags);
        gl_auto_check_sprintf(g_environment.tagline, sizeof(g_environment.tagline), "TAGLINE=%s", uf.tagline);
        gl_auto_check_sprintf(g_environment.group, sizeof(g_environment.group), "GROUP=%s", uf.group_user[0]);
        gl_auto_check_sprintf(g_environment.pgroup, sizeof(g_environment.pgroup), "PGROUP=%s", uf.group_priv[0]);
        gl_auto_check_sprintf(g_environment.ratio, sizeof(g_environment.ratio), "RATIO=%d", uf.statsection[0].ratio);
        gl_trunc_sprintf(g_environment.host, sizeof(g_environment.host), "HOST=%s@%s", authuser, remoteip);
        gl_trunc_sprintf(g_environment.home, sizeof(g_environment.home), "HOME=%s", home);
        gl_trunc_sprintf(g_environment.glpid, sizeof(g_environment.glpid), "GLPID=%d", getpid());

        putenv(g_environment.user);
        putenv(g_environment.flags);
        putenv(g_environment.tagline);
        putenv(g_environment.group);
        putenv(g_environment.pgroup);
        putenv(g_environment.ratio);
        putenv(g_environment.host);
        putenv(g_environment.home);
        putenv(g_environment.glpid);

    }
    putenv(g_environment.section);
}

/*
 * Checks different things about a username
 * Returns 0 if the username exists in datapath/users/,
 * 1 if the username contains illegal characters (/:)
 * 2 if the username has an illegal part (*.lock, default.*, *.[0-9]+)
 * 3 if the username should be hidden from stats (when hideuser==1)
 * 4 if the username file failed to stat
 * 5 if the username file is not a regular file
 */
int invaliduser(char *checkname, int hideuser)
{
    struct stat st;
    char userpath[MAXPATHLEN];
    char *dot, *errdot;
    size_t len;

    if (checkname == NULL)
        return 1;
    len = strlen(checkname);

    /* Reject dot-prefixed names to prevent hidden users, DoS via '.' or '..',
     * and corrupted userfile/deluser handling. */
    if (len == 0 || checkname[0] == '.')
        return 1;

    if (len > 4 && strncasecmp(".lock", checkname + len - 5, 5) == 0)
        return 2;
    if (strncasecmp("default.", checkname, 8) == 0)
        return 2;
    /* check for a dot, convert the part after it to long
       and if there's no error, it's a valid long aka PID aka temp userfile */
    if ((dot = strrchr(checkname, '.')) && strtol(dot + 1, &errdot, 10) && !(*errdot))
        return 2;
    if (len >= sizeof(ug.name))
        return 1;
    /* check for ../ breaks and shit */
    if (strchr(checkname, '/') != NULL)
        return 1;
    if (strchr(checkname, ':') != NULL)
        return 1;
    /* Messes with colormodes and killghost and whatnot */
    if (strchr(checkname, '!') != NULL)
        return 1;
    gl_auto_check_sprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, checkname);
    if (stat(userpath, &st) == 0) {
        if (S_ISREG(st.st_mode)) {
            if (hideuser && st.st_uid == 99 && st.st_gid == 99)
                return 3;
            return 0;
        } else
            return 5;           /* maybe "." or ".." which are directories */
    }
    return 4;
}

time_t monthstart(void)
{
    struct tm timebuf;          /* "struct tm" time buffer */
    time_t curtime;             /* Current time */
    time_t midnight;            /* Time at midnight */

    time(&curtime);             /* Get current time */
    curtime += zonecorr;

    if (localtime_r(&curtime, &timebuf) == NULL)
        return 0;

    timebuf.tm_mday = 1;
    timebuf.tm_hour = 0;        /* Set tm struct to midnight */
    timebuf.tm_min = 0;
    timebuf.tm_sec = 0;

    midnight = mktime(&timebuf);        /* Get time_t from tm struct */
    return (midnight);
}

time_t weekstart(void)
{
    struct tm timebuf;          /* "struct tm" time buffer */
    time_t curtime;             /* Current time */
    time_t midnight;            /* Time at midnight */
    int offset;                 /* # of days since sunday */
    char daybuf[4];             /* Day of week expressed as a string */
    char cbuf[32];
    char *days[7] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    char *edays[7] = { "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" };


    time(&curtime);             /* Get current time */
    curtime += zonecorr;

    if (localtime_r(&curtime, &timebuf) == NULL)
        return 0;

    timebuf.tm_hour = 0;        /*set tm struct to midnight */
    timebuf.tm_min = 0;
    timebuf.tm_sec = 0;

    midnight = mktime(&timebuf);        /* Get time_t from tm struct */

    snprintf(daybuf, sizeof(daybuf), "%.3s", ctime_r(&midnight, cbuf) ? cbuf : "");     /* Get day of week as string */

    if (!euro)                  /* Get days since Sunday */
        for (offset = 0; strcmp(days[offset], daybuf) && offset < 7; offset++);
    else
        for (offset = 0; strcmp(edays[offset], daybuf) && offset < 7; offset++);

    return (midnight - (offset * 86400));
}


time_t daystart(void)
{
    struct tm timebuf;          /* "struct tm" time buffer */
    time_t curtime;             /* Current time */
    time_t midnight;            /* Time at midnight */



    time(&curtime);             /* Get current time */
    curtime += zonecorr;

    if (localtime_r(&curtime, &timebuf) == NULL)
        return 0;

    timebuf.tm_hour = 0;        /* Set tm struct to midnight */
    timebuf.tm_min = 0;
    timebuf.tm_sec = 0;

    midnight = mktime(&timebuf);        /* Get time_t from tm struct */

    return (midnight);
}

size_t commafmt(char *buf, int bufsize, unsigned long n)
{
    int len = 1, posn = 1, sign = 1;
    char *ptr = buf + bufsize - 1;

    if (2 > bufsize) {
      ABORT:
        *buf = '\0';
        return 0;
    }

    *ptr-- = '\0';
    --bufsize;

/* This can never be true, so why have it? 	
   if ( 0L > N ) {
   	sign = -1;
      N = -N;
   }
*/

    for (; len <= bufsize; ++len, ++posn) {
        *ptr-- = (char) ((n % 10L) + '0');
        if (0L == (n /= 10L))
            break;
        if (0 == (posn % 3)) {
            *ptr-- = ',';
            ++len;
        }
        if (len >= bufsize)
            goto ABORT;
    }

    if (0 > sign) {
        if (len >= bufsize)
            goto ABORT;
        *ptr-- = '-';
        ++len;
    }

    memmove(buf, ++ptr, len + 1);
    return (size_t) len;
}

char *trim(char *str)
{
    char *ibuf;
    char *obuf;

    if (str) {
        for (ibuf = obuf = str; *ibuf;) {
            while (*ibuf && (isspace(*ibuf)))
                ibuf++;
            if (*ibuf && (obuf != str))
                *(obuf++) = ' ';
            while (*ibuf && (!isspace(*ibuf)))
                *(obuf++) = *(ibuf++);
        }
        *obuf = '\0';
    }
    return (str);
}

int update_user(struct UF *user)
{
    register int ct, len;
    struct IPS *ip_ptr;
    struct stat st;
    struct aclmember *entry;
    int fdes = -1;              /* File descriptor */
    char work_buff[BUFSIZ];     /* Work buffer */
    char userfile[MAXPATHLEN], userlock[MAXPATHLEN];
    char *CREDITS, *RATIO, *ALLUP, *ALLDN, *WKUP, *WKDN;
    char *DAYUP, *DAYDN, *MONTHUP, *MONTHDN, *NUKE, *file_buff, *p;
    char result = 0;
    uid_t oldid = geteuid(), owner = (uid_t) 0;
    gid_t group = (gid_t) 0;
    off_t fsize = (off_t) 4096;
    mode_t fmode;

    /* Don't update userfile if user is flagged ANONYMOUS */
    if (logged_in && has_type(uf.flags, _ANONYMOUS_)) {
        unlock_userfile(user->name);
        return 0;
    }
    /* Ten sections can each contain three full-width decimal counters. */
#define LINEBUFF 1024

    CREDITS = (char *) alloca(LINEBUFF);
    if (!CREDITS) {
        unlock_userfile(user->name);
        return 1;
    }
    strcpy(CREDITS, "CREDITS ");
    RATIO = (char *) alloca(LINEBUFF);
    if (!RATIO) {
        unlock_userfile(user->name);
        return 1;
    }
    strcpy(RATIO, "RATIO ");
    ALLUP = (char *) alloca(LINEBUFF);
    if (!ALLUP) {
        unlock_userfile(user->name);
        return 1;
    }
    strcpy(ALLUP, "ALLUP ");
    ALLDN = (char *) alloca(LINEBUFF);
    if (!ALLDN) {
        unlock_userfile(user->name);
        return 1;
    }
    strcpy(ALLDN, "ALLDN ");
    WKUP = (char *) alloca(LINEBUFF);
    if (!WKUP) {
        unlock_userfile(user->name);
        return 1;
    }
    strcpy(WKUP, "WKUP ");
    WKDN = (char *) alloca(LINEBUFF);
    if (!WKDN) {
        unlock_userfile(user->name);
        return 1;
    }
    strcpy(WKDN, "WKDN ");
    DAYUP = (char *) alloca(LINEBUFF);
    if (!DAYUP) {
        unlock_userfile(user->name);
        return 1;
    }
    strcpy(DAYUP, "DAYUP ");
    DAYDN = (char *) alloca(LINEBUFF);
    if (!DAYDN) {
        unlock_userfile(user->name);
        return 1;
    }
    strcpy(DAYDN, "DAYDN ");
    MONTHUP = (char *) alloca(LINEBUFF);
    if (!MONTHUP) {
        unlock_userfile(user->name);
        return 1;
    }
    strcpy(MONTHUP, "MONTHUP ");
    MONTHDN = (char *) alloca(LINEBUFF);
    if (!MONTHDN) {
        unlock_userfile(user->name);
        return 1;
    }
    strcpy(MONTHDN, "MONTHDN ");
    NUKE = (char *) alloca(LINEBUFF);
    if (!NUKE) {
        unlock_userfile(user->name);
        return 1;
    }
    strcpy(NUKE, "NUKE ");

#undef LINEBUFF

    gl_auto_check_sprintf(userfile, sizeof(userfile), "%s/users/%s", datapath, user->name);
    gl_auto_check_sprintf(userlock, sizeof(userlock), "%s.%u", userfile, getpid());
    if (stat(userfile, &st) < 0) {
        fmode = (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
    } else {
        if (!S_ISREG(st.st_mode)) {
            unlock_userfile(user->name);
            errorlog("Error: userfile %s is not a regular file", userfile);
            return 1;
        }
        fsize = st.st_size * 4;
        if (fsize < 8192)
            fsize = 8192;
        owner = st.st_uid;
        group = st.st_gid;
        fmode = st.st_mode;
        if ((fmode & 0644) < 420) {
            errorlog("Permissions on userfile %s were %o instead of 644 or better", userfile, (fmode & 0777));
            fmode = (S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        }
    }

    file_buff = (char *) alloca(fsize);
    if (file_buff == NULL) {
        unlock_userfile(user->name);
        errorlog("Couldn't allocate %ld bytes while updating userfile %s", fsize, user->name);
        return 1;
    }
    memset(file_buff, '\0', fsize);
    p = file_buff;
    /*
     * General information fields:
     */

    {
        size_t rem = (size_t) fsize;
        len = snprintf(file_buff, rem, "USER %s\n", (user->custom[0] != '\0') ? user->custom : user->name);
        if (len > 0 && (size_t) len < rem) { file_buff += len; rem -= (size_t) len; }
        len = snprintf(file_buff, rem, "GENERAL %d,%lu %d %lu %lu\n", user->wkly_sec, user->weekly_allotment, user->idle_time, user->traffic_down, user->traffic_up);
        if (len > 0 && (size_t) len < rem) { file_buff += len; rem -= (size_t) len; }
        len = snprintf(file_buff, rem, "LOGINS %d %d %d %d\n", user->num_logins, user->num_logins_ip, user->max_downloads, user->max_uploads);
        if (len > 0 && (size_t) len < rem) { file_buff += len; rem -= (size_t) len; }
        len = snprintf(file_buff, rem, "TIMEFRAME %d %d\n", user->inhour, user->outhour);
        if (len > 0 && (size_t) len < rem) { file_buff += len; rem -= (size_t) len; }
        len = snprintf(file_buff, rem, "FLAGS %.100s\n", user->flags);
        if (len > 0 && (size_t) len < rem) { file_buff += len; rem -= (size_t) len; }
        len = snprintf(file_buff, rem, "TAGLINE %.64s\n", user->tagline);
        if (len > 0 && (size_t) len < rem) { file_buff += len; rem -= (size_t) len; }
        len = snprintf(file_buff, rem, "DIR %.64s\n", user->startup_dir);
        if (len > 0 && (size_t) len < rem) { file_buff += len; rem -= (size_t) len; }
        len = snprintf(file_buff, rem, "ADDED %ld %s\n", (long int) user->added_on, user->added_by);
        if (len > 0 && (size_t) len < rem) { file_buff += len; rem -= (size_t) len; }
        len = snprintf(file_buff, rem, "EXPIRES %ld\n", (long int) user->expires_on);
        if (len > 0 && (size_t) len < rem) { file_buff += len; }
    }

    /*
     * Xfer information fields:
     */
    ct = 0;
    entry = NULL;
    while (ct < 10 && getaclentry("stat_section", &entry) && ARG1 != NULL) {
        size_t cur;
        snprintf(work_buff, sizeof(work_buff), "%lld ", user->statsection[ct].credits);
        cur = strlen(CREDITS);
        if (cur < sizeof(CREDITS) - 1)
            snprintf(CREDITS + cur, sizeof(CREDITS) - cur, "%s", work_buff);
        sprintf(work_buff, "%d ", user->statsection[ct].ratio);
        strcat(RATIO, work_buff);
        sprintf(work_buff, "%u %llu %lu ", user->statsection[ct].files_up, user->statsection[ct].bytes_up, (long int) user->statsection[ct].seconds_up);
        strcat(ALLUP, work_buff);
        sprintf(work_buff, "%u %llu %lu ", user->statsection[ct].files_down, user->statsection[ct].bytes_down, (long int) user->statsection[ct].seconds_down);
        strcat(ALLDN, work_buff);
        sprintf(work_buff, "%u %llu %lu ", user->statsection[ct].files_up_wk, user->statsection[ct].bytes_up_wk,
                (long int) user->statsection[ct].seconds_up_wk);
        strcat(WKUP, work_buff);
        sprintf(work_buff, "%u %llu %lu ", user->statsection[ct].files_down_wk, user->statsection[ct].bytes_down_wk,
                (long int) user->statsection[ct].seconds_down_wk);
        strcat(WKDN, work_buff);
        sprintf(work_buff, "%u %llu %lu ", user->statsection[ct].files_up_day, user->statsection[ct].bytes_up_day,
                (long int) user->statsection[ct].seconds_up_day);
        strcat(DAYUP, work_buff);
        sprintf(work_buff, "%u %llu %lu ", user->statsection[ct].files_down_day, user->statsection[ct].bytes_down_day,
                (long int) user->statsection[ct].seconds_down_day);
        strcat(DAYDN, work_buff);
        sprintf(work_buff, "%u %llu %lu ", user->statsection[ct].files_up_month, user->statsection[ct].bytes_up_month,
                (long int) user->statsection[ct].seconds_up_month);
        strcat(MONTHUP, work_buff);
        sprintf(work_buff, "%u %llu %lu ", user->statsection[ct].files_down_month, user->statsection[ct].bytes_down_month,
                (long int) user->statsection[ct].seconds_down_month);
        strcat(MONTHDN, work_buff);
        sprintf(work_buff, "%lu %u %llu ", (long int) user->statsection[ct].last_nuked, user->statsection[ct].times_nuked, user->statsection[ct].bytes_nuked);
        strcat(NUKE, work_buff);
        ct++;
    }
    len = sprintf(file_buff, "%s\n", CREDITS);
    file_buff += len;
    len = sprintf(file_buff, "%s\n", RATIO);
    file_buff += len;
    len = sprintf(file_buff, "%s\n", ALLUP);
    file_buff += len;
    len = sprintf(file_buff, "%s\n", ALLDN);
    file_buff += len;
    len = sprintf(file_buff, "%s\n", WKUP);
    file_buff += len;
    len = sprintf(file_buff, "%s\n", WKDN);
    file_buff += len;
    len = sprintf(file_buff, "%s\n", DAYUP);
    file_buff += len;
    len = sprintf(file_buff, "%s\n", DAYDN);
    file_buff += len;
    len = sprintf(file_buff, "%s\n", MONTHUP);
    file_buff += len;
    len = sprintf(file_buff, "%s\n", MONTHDN);
    file_buff += len;
    len = sprintf(file_buff, "%s\n", NUKE);
    file_buff += len;
    len = sprintf(file_buff, "TIME %d %ld %d %ld\n", user->login_times, (long int) user->last_on, user->time_limit, user->time_on_today);
    file_buff += len;
    /*
     * GROUPS:
     */
    for (ct = 0; ct < 10 && user->group_user[ct][0] != '\0'; ct++) {
        len = sprintf(file_buff, "GROUP %.15s %d\n", user->group_user[ct], user->group_admin[ct]);
        file_buff += len;
    }
    for (ct = 0; ct < 10 && user->group_priv[ct][0] != '\0'; ct++) {
        len = sprintf(file_buff, "PRIVATE %.100s\n", user->group_priv[ct]);
        file_buff += len;
    }
    ip_ptr = user->ip;
    while (ip_ptr != NULL) {
        /* Skip empty and "@" lacking entries */
        if (ip_ptr->host[0] != '\0' && (strrchr(ip_ptr->host, '@') > ip_ptr->host)) {
            if (ip_ptr->is_dns) {
                len = sprintf(file_buff, "DNS %s\n", ip_ptr->host);
                file_buff += len;
            } else {
                len = sprintf(file_buff, "IP %s\n", ip_ptr->host);
                file_buff += len;
            }
        } else {
            errorlog("Tried to add an invalid IP or DNS entry to the userfile for %s: %s", user->name, ip_ptr->host);
        }
        ip_ptr = ip_ptr->next;
    }
    delay_signaling();
    seteuid(0);
    /* use 0644 to counter racing conditions between the rename and chmod
       As the file is final and meant to be used, there's no harm in it being worldreadable */
    fdes = open(userlock, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (fdes < 0) {
        errorlog("Unable to create userfile %s", userlock);
        result++;
        goto end;
    }

    lseek(fdes, 0, L_SET);
    len = strlen(p);
    if (write(fdes, p, len) != (ssize_t) len || close(fdes) != 0) {
        if (unlink(userlock) != 0)
            errorlog("Unable to remove temp userfile %s: %d", userlock, errno);
        errorlog("Creation of userfile for %s failed.", userfile);
    } else {
        /* We use rename so the inode changes */
        if (rename(userlock, userfile) != 0)
            errorlog("Couldn't update userfile for %s, rename error is %d", userfile, errno);
        if (chown(userfile, (uid_t) owner, (gid_t) group) != 0) /* Keep old owner and group info */
            errorlog("Chown on userfile %s failed", userfile);
        if (chmod(userfile, (mode_t) fmode) != 0)       /* Keep old permissions */
            errorlog("Chmod on userfile %s failed", userfile);
    }
  end:
    unlock_userfile(user->name);
    if (!strcmp(user->name, pw->pw_name) && user != &uf)
        copy_user(&uf, user);   /* Update our own struct */

    seteuid(oldid);
    enable_signaling();

    return result;
}

void clear_user_struct(struct UF *user)
{
    struct IPS *ip_ptr;
    register int ct;

    memset(user->name, '\0', sizeof(user->name));
    memset(user->flags, '\0', sizeof(user->flags));
    memset(user->custom, '\0', sizeof(user->custom));
    user->traffic_down = 0L;
    user->traffic_up = 0L;
    user->weekly_allotment = 0L;
    user->wkly_sec = 0;
    user->idle_time = -1;
    strcpy(user->tagline, "No TagLine Set");
    strcpy(user->startup_dir, "/\0");
    memset(user->added_by, '\0', sizeof(user->added_by));
    user->expires_on = 0;
    user->num_logins = 1;
    user->num_logins_ip = 0;
    user->max_downloads = -1;
    user->max_uploads = -1;
    user->inhour = 0;
    user->outhour = 0;

    for (ct = 0; ct < 10; ct++) {
        user->statsection[ct].credits = 0L;
        user->statsection[ct].ratio = -1;
        user->statsection[ct].files_up = 0;
        user->statsection[ct].bytes_up = 0U;
        user->statsection[ct].seconds_up = 0L;
        user->statsection[ct].files_down = 0;
        user->statsection[ct].bytes_down = 0U;
        user->statsection[ct].seconds_down = 0L;
        user->statsection[ct].files_up_wk = 0;
        user->statsection[ct].bytes_up_wk = 0U;
        user->statsection[ct].seconds_up_wk = 0L;
        user->statsection[ct].files_down_wk = 0;
        user->statsection[ct].bytes_down_wk = 0U;
        user->statsection[ct].seconds_down_wk = 0L;
        user->statsection[ct].files_up_day = 0;
        user->statsection[ct].bytes_up_day = 0U;
        user->statsection[ct].seconds_up_day = 0L;
        user->statsection[ct].files_down_day = 0;
        user->statsection[ct].bytes_down_day = 0U;
        user->statsection[ct].seconds_down_day = 0L;
        user->statsection[ct].files_up_month = 0;
        user->statsection[ct].bytes_up_month = 0U;
        user->statsection[ct].seconds_up_month = 0L;
        user->statsection[ct].files_down_month = 0;
        user->statsection[ct].bytes_down_month = 0U;
        user->statsection[ct].seconds_down_month = 0L;
        user->statsection[ct].last_nuked = (time_t) 0;
        user->statsection[ct].times_nuked = 0;
        user->statsection[ct].bytes_nuked = 0U;
        user->group_admin[ct] = 0;

//      user->group_user[ct][0]='\0';
//      user->group_priv[ct][0]='\0';

        memset(user->group_user[ct], '\0', sizeof(user->group_user[ct]));
        memset(user->group_priv[ct], '\0', sizeof(user->group_priv[ct]));
    }

    while (user->ip != NULL) {
        ip_ptr = user->ip;
        user->ip = ip_ptr->next;
        free(ip_ptr);
    }
//    user->ip = NULL;

    user->statsection[0].ratio = 3;
    user->login_times = 0;
    user->last_on = (time_t) 0;
    user->time_limit = 0;
    user->time_on_today = 0L;
}

void userfile_parseval(struct USERRECORD lvalue)
{
    register int ct, cnt;
    struct aclmember *entry;
    struct IPS *ip_ptr;

    if (!lvalue.arg[0])
        return;

    if (strcmp(lvalue.keyword, "GENERAL") == 0) {
        if (lvalue.arg[0][1] == ',') {
            if (isdigit(lvalue.arg[0][0]))
                ug.wkly_sec = lvalue.arg[0][0] - 48;
            lvalue.arg[0] += 2;
        }
        ug.weekly_allotment = strtoul(lvalue.arg[0], NULL, 0);
        if (lvalue.arg[1])
            ug.idle_time = atoi(lvalue.arg[1]);
        if (lvalue.arg[2])
            ug.traffic_down = strtoul(lvalue.arg[2], NULL, 0);
        if (lvalue.arg[3])
            ug.traffic_up = strtoul(lvalue.arg[3], NULL, 0);
        return;
    }

    if (strcmp(lvalue.keyword, "LOGINS") == 0) {
        ug.num_logins = atoi(lvalue.arg[0]);
        if (lvalue.arg[1])
            ug.num_logins_ip = atoi(lvalue.arg[1]);
        if (lvalue.arg[2])
            ug.max_downloads = atoi(lvalue.arg[2]);
        if (lvalue.arg[3])
            ug.max_uploads = atoi(lvalue.arg[3]);
        return;
    }

    if (strcmp(lvalue.keyword, "TIMEFRAME") == 0) {
        ug.inhour = atoi(lvalue.arg[0]);
        if (lvalue.arg[1])
            ug.outhour = atoi(lvalue.arg[1]);
        return;
    }
    if (strcmp(lvalue.keyword, "DIR") == 0) {
        gl_auto_check_strcpy(ug.startup_dir, lvalue.arg[0], sizeof(ug.startup_dir));
        trim(ug.startup_dir);
        return;
    }

    if (strcmp(lvalue.keyword, "ADDED") == 0) {
        ug.added_on = atol(lvalue.arg[0]);
        if (lvalue.arg[1]) {
            gl_auto_check_strcpy(ug.added_by, lvalue.arg[1], sizeof(ug.added_by));
            trim(ug.added_by);
        }
        return;
    }

    if (strcmp(lvalue.keyword, "EXPIRES") == 0) {
        ug.expires_on = atol(lvalue.arg[0]);
        return;
    }

    if (strcmp(lvalue.keyword, "FLAGS") == 0) {
        gl_auto_check_strcpy(ug.flags, lvalue.arg[0], sizeof(ug.flags));
        trim(ug.flags);
        return;
    }

    if (strcmp(lvalue.keyword, "CREDITS") == 0) {
        ct = 0;
        cnt = 0;
        entry = NULL;
        while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
            if (lvalue.arg[ct])
                ug.statsection[cnt].credits = strtoll(lvalue.arg[ct++], NULL, 0);
            cnt++;
        }
        return;
    }
    if (strcmp(lvalue.keyword, "RATIO") == 0) {
        ct = 0;
        entry = NULL;
        while (ct < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
            if (lvalue.arg[ct]) {
                ug.statsection[ct].ratio = atoi(lvalue.arg[ct]);
                ct++;
            }
        }
        return;
    }

    if (strcmp(lvalue.keyword, "ALLUP") == 0) {
        ct = 0;
        cnt = 0;
        entry = NULL;
        while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
            if (lvalue.arg[ct])
                ug.statsection[cnt].files_up = atoi(lvalue.arg[ct++]);
            if (lvalue.arg[ct])
                ug.statsection[cnt].bytes_up = strtoull(lvalue.arg[ct++], NULL, 0);
            if (lvalue.arg[ct])
                ug.statsection[cnt].seconds_up = strtoul(lvalue.arg[ct++], NULL, 0);
            cnt++;
        }
        return;
    }

    if (strcmp(lvalue.keyword, "ALLDN") == 0) {
        ct = 0;
        cnt = 0;
        entry = NULL;
        while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
            if (lvalue.arg[ct])
                ug.statsection[cnt].files_down = atoi(lvalue.arg[ct++]);
            if (lvalue.arg[ct])
                ug.statsection[cnt].bytes_down = strtoull(lvalue.arg[ct++], NULL, 0);
            if (lvalue.arg[ct])
                ug.statsection[cnt].seconds_down = strtoul(lvalue.arg[ct++], NULL, 0);
            cnt++;
        }
        return;
    }

    if (strcmp(lvalue.keyword, "WKUP") == 0) {
        ct = 0;
        cnt = 0;
        entry = NULL;
        while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
            if (lvalue.arg[ct])
                ug.statsection[cnt].files_up_wk = atoi(lvalue.arg[ct++]);
            if (lvalue.arg[ct])
                ug.statsection[cnt].bytes_up_wk = strtoull(lvalue.arg[ct++], NULL, 0);
            if (lvalue.arg[ct])
                ug.statsection[cnt].seconds_up_wk = strtoul(lvalue.arg[ct++], NULL, 0);
            cnt++;
        }
        return;
    }

    if (strcmp(lvalue.keyword, "WKDN") == 0) {
        ct = 0;
        cnt = 0;
        entry = NULL;
        while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
            if (lvalue.arg[ct])
                ug.statsection[cnt].files_down_wk = atoi(lvalue.arg[ct++]);
            if (lvalue.arg[ct])
                ug.statsection[cnt].bytes_down_wk = strtoull(lvalue.arg[ct++], NULL, 0);
            if (lvalue.arg[ct])
                ug.statsection[cnt].seconds_down_wk = strtoul(lvalue.arg[ct++], NULL, 0);
            cnt++;
        }
        return;
    }

    if (strcmp(lvalue.keyword, "DAYUP") == 0) {
        ct = 0;
        cnt = 0;
        entry = NULL;
        while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
            if (lvalue.arg[ct])
                ug.statsection[cnt].files_up_day = atoi(lvalue.arg[ct++]);
            if (lvalue.arg[ct])
                ug.statsection[cnt].bytes_up_day = strtoull(lvalue.arg[ct++], NULL, 0);
            if (lvalue.arg[ct])
                ug.statsection[cnt].seconds_up_day = strtoul(lvalue.arg[ct++], NULL, 0);
            cnt++;
        }
        return;
    }

    if (strcmp(lvalue.keyword, "DAYDN") == 0) {
        ct = 0;
        cnt = 0;
        entry = NULL;
        while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
            if (lvalue.arg[ct])
                ug.statsection[cnt].files_down_day = atoi(lvalue.arg[ct++]);
            if (lvalue.arg[ct])
                ug.statsection[cnt].bytes_down_day = strtoull(lvalue.arg[ct++], NULL, 0);
            if (lvalue.arg[ct])
                ug.statsection[cnt].seconds_down_day = strtoul(lvalue.arg[ct++], NULL, 0);
            cnt++;
        }
        return;
    }

    if (strcmp(lvalue.keyword, "MONTHUP") == 0) {
        ct = 0;
        cnt = 0;
        entry = NULL;
        while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
            if (lvalue.arg[ct])
                ug.statsection[cnt].files_up_month = atoi(lvalue.arg[ct++]);
            if (lvalue.arg[ct])
                ug.statsection[cnt].bytes_up_month = strtoull(lvalue.arg[ct++], NULL, 0);
            if (lvalue.arg[ct])
                ug.statsection[cnt].seconds_up_month = strtoul(lvalue.arg[ct++], NULL, 0);
            cnt++;
        }
        return;
    }

    if (strcmp(lvalue.keyword, "MONTHDN") == 0) {
        ct = 0;
        cnt = 0;
        entry = NULL;
        while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
            if (lvalue.arg[ct])
                ug.statsection[cnt].files_down_month = atoi(lvalue.arg[ct++]);
            if (lvalue.arg[ct])
                ug.statsection[cnt].bytes_down_month = strtoull(lvalue.arg[ct++], NULL, 0);
            if (lvalue.arg[ct])
                ug.statsection[cnt].seconds_down_month = strtoul(lvalue.arg[ct++], NULL, 0);
            cnt++;
        }
        return;
    }

    if (strcmp(lvalue.keyword, "NUKE") == 0) {
        ct = 0;
        cnt = 0;
        entry = NULL;
        while (cnt < 10 && getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
            if (lvalue.arg[ct])
                ug.statsection[cnt].last_nuked = atol(lvalue.arg[ct++]);
            if (lvalue.arg[ct])
                ug.statsection[cnt].times_nuked = atoi(lvalue.arg[ct++]);
            if (lvalue.arg[ct])
                ug.statsection[cnt].bytes_nuked = strtoull(lvalue.arg[ct++], NULL, 0);
            cnt++;
        }
        return;
    }

    if (strcmp(lvalue.keyword, "TIME") == 0) {
        ug.login_times = atoi(lvalue.arg[0]);
        if (lvalue.arg[1])
            ug.last_on = atol(lvalue.arg[1]);
        if (lvalue.arg[2])
            ug.time_limit = atoi(lvalue.arg[2]);

        if (lvalue.arg[3] && ug.last_on) {
            char datethen[30];
            char datenow[30];
            char cbuf1[32], cbuf2[32];
            time_t timenow = time(NULL) + zonecorr;

            snprintf(datethen, sizeof(datethen), "%-24.24s", ctime_r(&ug.last_on, cbuf1) ? cbuf1 : "");
            snprintf(datenow, sizeof(datenow), "%-24.24s", ctime_r(&timenow, cbuf2) ? cbuf2 : "");
            if (!memcmp(datenow, datethen, 10))
                ug.time_on_today = atol(lvalue.arg[3]);
            else
                ug.time_on_today = 0L;
        } else
            ug.time_on_today = 0L;
        return;
    }

    if (strcmp(lvalue.keyword, "GROUP") == 0) {
        for (ct = 0; ct < 10; ct++)
            if (ug.group_user[ct][0] == '\0') {
                gl_trunc_strcpy(ug.group_user[ct], lvalue.arg[0], sizeof(ug.group_user[ct]));
                trim(ug.group_user[ct]);
                if (lvalue.arg[1])
                    ug.group_admin[ct] = atoi(lvalue.arg[1]);
                else
                    ug.group_admin[ct] = 0;
                return;
            }
    }

    if (strcmp(lvalue.keyword, "PRIVATE") == 0) {
        for (ct = 0; ct < 10; ct++)
            if (ug.group_priv[ct][0] == '\0') {
                gl_trunc_strcpy(ug.group_priv[ct], lvalue.arg[0], sizeof(ug.group_priv[ct]));
                trim(ug.group_priv[ct]);
                return;
            }
    }

    if ((strcmp(lvalue.keyword, "IP") == 0) || (strcmp(lvalue.keyword, "DNS") == 0)) {
        /* Skip empty and "@" lacking entries */
        if (lvalue.arg[0][0] != '\0' && (strrchr(lvalue.arg[0], '@') > lvalue.arg[0])) {
            if (ug.ip == NULL) {
                ug.ip = (struct IPS *) malloc(sizeof(struct IPS));
                ip_ptr = ug.ip;
            } else {
                ip_ptr = ug.ip;
                while (ip_ptr->next != NULL)
                    ip_ptr = ip_ptr->next;
                ip_ptr->next = (struct IPS *) malloc(sizeof(struct IPS));
                ip_ptr = ip_ptr->next;
            }

            ip_ptr->is_dns = 0;
            if (strcmp(lvalue.keyword, "DNS") == 0) {
                ip_ptr->is_dns = 1;
            }

            gl_auto_check_strcpy(ip_ptr->host, lvalue.arg[0], sizeof(ip_ptr->host));
            ip_ptr->next = NULL;
            trim(ip_ptr->host);
            return;
        } else {
            errorlog("Found an invalid IP or DNS entry while loading userfile for %s: %s", ug.name, lvalue.arg[0]);
        }
    }
    /* this is for default.group files */
    if (strcmp(lvalue.keyword, "HOMEDIR") == 0) {
        char *tmpptr;
        if ((tmpptr = strstr(lvalue.arg[0], "$gluser"))) {
            *tmpptr++ = '\0';
            gl_auto_check_strcpy(defhomedir, lvalue.arg[0], sizeof(defhomedir));        /* copy 1st part */
            gl_auto_check_strcat(defhomedir, newusername, sizeof(defhomedir));  /* append username */
            tmpptr = strchr(tmpptr, '/');       /* check if there are more directories */
            if (tmpptr)         /* if so */
                gl_auto_check_strcat(defhomedir, tmpptr, sizeof(defhomedir));   /* append them */
        } else
            gl_auto_check_strcpy(defhomedir, lvalue.arg[0], sizeof(defhomedir));
        trim(defhomedir);
        return;
    }

}

int load_userfile(char *username)
{                               /* returns: 1 on failure, 0 on success */
    char *ptr, *aclptr;
    FILE *userfile;
    int cnt;
    char *aclbuf, *line;
    struct stat finfo;
    char fname_buff[MAXPATHLEN + 1];
    struct USERRECORD record;

    ASSERT(username != ug.name);        // if this happens we will clear up the data of username parameter too

    clear_user_struct(&ug);
    gl_auto_check_strcpy(ug.name, username, sizeof(ug.name));

    gl_auto_check_sprintf(fname_buff, sizeof(fname_buff), "%s/users/%s", datapath, ug.name);
    if ((userfile = fopen(fname_buff, "r")) == NULL) {
        errorlog("Err: Userfile for %s could not be opened.", ug.name);
        return 1;
    }
    if (fstat(fileno(userfile), &finfo) != 0) {
        errorlog("Err: Userfile for %s is bad.", ug.name);
        fclose(userfile);
        return 1;
    }
    if (finfo.st_size == 0) {
        fclose(userfile);
        errorlog("Err: Userfile for %s is null size.", ug.name);
        return 1;
    }

    if (!(aclbuf = (char *) malloc((unsigned) finfo.st_size + 1))) {
        fclose(userfile);
        errorlog("Err: Userfile for %s failed malloc.", ug.name);
        return 1;
    }
    if (!fread(aclbuf, (size_t) finfo.st_size, 1, userfile)) {
        fclose(userfile);
        free(aclbuf);
        errorlog("Err: Userfile for %s failed to read.", ug.name);
        return 1;
    }

    aclbuf[finfo.st_size] = '\0';
    (void) fclose(userfile);

    if (!aclbuf || !(*aclbuf)) {
        free(aclbuf);
        errorlog("Err: Userfile for %s has zero pointer to buff or has zero buffsize.", ug.name);
        return 1;
    }
    aclptr = aclbuf;
    while (*aclptr != '\0') {
        line = aclptr;
        while (*aclptr && *aclptr != '\n')
            aclptr++;

        //if not at the end of file mark end of line and go to next char
        if (aclptr[0] != '\0') {
            *aclptr++ = '\0';
        }

        if ((ptr = strchr(line, '#')) != NULL)
            *ptr = '\0';

        ptr = strtok(line, " \t");
        if (ptr) {
            if (strcmp(ptr, "TAGLINE") == 0) {
                char *val = strtok(NULL, "");   /* GL-38: value after keyword, not a fixed offset past NUL */
                gl_auto_check_strcpy(ug.tagline, val ? val : "", sizeof(ug.tagline));
                trim(ug.tagline);
                continue;
            }
            if (strcmp(ptr, "USER") == 0) {
                char *val = strtok(NULL, "");   /* GL-38 */
                gl_auto_check_strcpy(ug.custom, val ? val : "", sizeof(ug.custom));
                trim(ug.custom);
                continue;
            }
            gl_auto_check_strcpy(record.keyword, ptr, sizeof(record.keyword));
            cnt = 0;
            while ((ptr = strtok(NULL, " \t")) != NULL) {
                if (cnt >= MAX_ARGS) {  /* GL-38: off-by-one; arg[MAX_ARGS] is OOB */
                    ASSERT(0);
                    break;
                }
                record.arg[cnt++] = ptr;
            }
            for (; cnt < MAX_ARGS; cnt++)
                record.arg[cnt] = NULL;
            if ((strcmp(record.keyword, "GROUP") == 0 || strcmp(record.keyword, "PRIVATE") == 0) && record.arg[0]) {
                if (strlen(record.arg[0]) > 14) {
                    errorlog("Err: %s name '%s' in userfile '%s' exceeds max length of 14 characters.",
                             record.keyword, record.arg[0], ug.name);
                    free(aclbuf);
                    return 1;
                }
            }
            userfile_parseval(record);
        }
    }
    if (has_type(ug.flags, _ANONYMOUS_) && (has_type(ug.flags, _SITEOP_) || has_type(ug.flags, _GADMIN_))) {
        errorlog("Err : tried to load userfile for \"%s\" with both anonymous and siteop or gadmin flag", username);
        free(aclbuf);
        return 1;
    }
    /* don't load anonymous users' userfiles because their stats
       would reset, and we don't want that */
    if (!strcmp(username, uf.name) && !has_type(uf.flags, _ANONYMOUS_))
        copy_user(&uf, &ug);
    free(aclbuf);
    return 0;
}

void init_user(struct UF *user)
{
    user->ip = NULL;
    clear_user_struct(user);
}

int copy_user(struct UF *dst, struct UF *src)
{
    struct IPS *ip_ptr, *ip_ptr2;

    assert(dst);
    assert(src);
    assert(src != dst);

    /* clear the dest struct */
    clear_user_struct(dst);

    *dst = *src;

    if (src->ip != NULL) {
        ip_ptr = src->ip;
        dst->ip = NULL;
        while (ip_ptr != NULL) {
            if (ip_ptr->host[0] != '\0') {      /* Skip empty entries */
                if (dst->ip == NULL) {
                    dst->ip = (struct IPS *) malloc(sizeof(struct IPS));
                    ip_ptr2 = dst->ip;
                } else {
                    ip_ptr2 = dst->ip;
                    while (ip_ptr2->next != NULL)
                        ip_ptr2 = ip_ptr2->next;
                    ip_ptr2->next = (struct IPS *) malloc(sizeof(struct IPS));
                    ip_ptr2 = ip_ptr2->next;
                }
                if (ip_ptr2 == NULL)    /* GL-52: malloc NULL-check (both branches) */
                    break;
                ip_ptr2->is_dns = ip_ptr->is_dns;
                gl_auto_check_strcpy(ip_ptr2->host, ip_ptr->host, sizeof(ip_ptr2->host));
                ip_ptr2->next = NULL;
            }
            ip_ptr = ip_ptr->next;
        }
    }

    return 0;
}

/* userfile lock stuff */

/*
 * Lockfile helpers shared by the user- and groupfile locks. A lockfile holds
 * its owner's PID. Checking and claiming it runs under the glftpd semaphore
 * and creates with O_EXCL, so two sessions never both get the lock. A live
 * holder's lock is never taken: we reclaim only our own, one whose holder is
 * gone (kill(pid, 0) fails with ESRCH), or, once the wait times out, one with
 * no PID in it (not written by glftpd). If a live holder keeps it past the
 * wait, locking fails instead of the old forced unlock that lost updates.
 */
#define LOCK_TRIES      20
#define LOCK_DELAY      200000  /* in microseconds */

/* PID stored in the lockfile, 0 if it has none, -1 if the file is gone */
static pid_t lockfile_owner(const char *path)
{
    char buf[50] = "";
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return -1;
    if (fgets(buf, sizeof(buf), f) == NULL)
        buf[0] = '\0';
    fclose(f);
    return atoi(buf) > 0 ? (pid_t) atoi(buf) : 0;
}

/* one attempt, as root; 0 = the lock is ours, 1 = someone else holds it */
static int lockfile_claim(const char *path, int timed_out)
{
    int fd, rv = 1, own_sem = !is_glftpd_locked();
    pid_t pid;

    if (own_sem)
        glftpd_lock();
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd < 0 && errno == EEXIST) {
        pid = lockfile_owner(path);
        if (pid == getpid()) {
            rv = 0;             /* already ours (nested lock) */
        } else if (pid < 0 || (pid > 0 && kill(pid, 0) == -1 && errno == ESRCH) || (pid == 0 && timed_out)) {
            if (pid >= 0)
                errorlog(" --> WARNING: Reclaiming stale lock %s (pid %d) <--- ", path, (int) pid);
            unlink(path);
            fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644);
        }
    }
    if (fd >= 0) {
        dprintf(fd, "%d", (int) getpid());
        close(fd);
        rv = 0;
    }
    if (own_sem)
        glftpd_unlock();
    return rv;
}

/* returns 0 on success, 1 if the lock could not be taken */
int gl_lock_file(const char *path)
{
    uid_t oldid = geteuid();
    int tries, rv;

    for (tries = 0;; tries++) {
        /* the lock dirs are writable by root only */
        delay_signaling();
        seteuid(0);
        rv = lockfile_claim(path, tries == LOCK_TRIES);
        seteuid(oldid);
        enable_signaling();
        if (rv == 0 || tries == LOCK_TRIES)
            break;
        usleep(LOCK_DELAY);
    }
    if (rv)
        errorlog(" --> WARNING: %s is held by pid %d, giving up <--- ", path, (int) lockfile_owner(path));
    return rv;
}

/* remove the lockfile, but only if it is ours */
void gl_unlock_file(const char *path)
{
    uid_t oldid = geteuid();

    delay_signaling();
    seteuid(0);
    if (lockfile_owner(path) == getpid())
        unlink(path);
    seteuid(oldid);
    enable_signaling();
}

void unlock_userfile(char *username)
{
    char lockfilename[MAXPATHLEN];

    gl_auto_sprintf(lockfilename, "%s/users/%s.lock", datapath, username);
    gl_unlock_file(lockfilename);
}

int lock_userfile(char *username)
{
    char lockfilename[MAXPATHLEN];

    if (invaliduser(username, 0))
        return 1;               /* failure */

    gl_auto_sprintf(lockfilename, "%s/users/%s.lock", datapath, username);
    return gl_lock_file(lockfilename);
}

int lockload_userfile(char *username)
{
    /* now this one is the same as load_userfile() except that it's locking
       the userfile before reading it. Use this function if and just if you're
       calling update_user() after reading and modifying the userfile, for
       example after a file transfer is finished and stats get updated. */

    /* lock_userfile() already does invaliduser() */
    if (lock_userfile(username))
        return 1;               /* couldn't lock */
    return load_userfile(username);     /* wow, now that's a surprise =) */
}
