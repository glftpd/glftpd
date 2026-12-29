#include <config.h>
#include "headers.h"
#include <userfile.h>
#include <extensions.h>
#include <flagdefs.h>

#include <sys/types.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <fcntl.h>
#include <sys/time.h>
#include <time.h>
#include <ctype.h>



int pw_adduser(int msgcode, char *username, char *pass);
static void new_pwent(struct passwd *pwent);

char user_shell[20];
char user_home[255];
char user_name[24];
char user_auth[SHA_HEX_DIGEST];
char user_comment[255];
uid_t user_id = 100;
gid_t user_gid = 100;
char *errmsgs[20];

int pw_adduser(int msgcode, char *username, char *pass)
{
    struct passwd *pwd;
    struct passwd pwent;
    struct tm *ptr;
    char comment[20];
    time_t timenow = time(NULL);
    uid_t oldid = geteuid();

    if (strlen(username) > 23) {
        stringreply(msgcode, 52, 1);
        /*lreply(msgcode, "Username too long! Must be <= 23 chars."); */
        return 1;
    }
    delay_signaling();
    seteuid(0);
    if (!pw_lock()) {
        stringreply(msgcode, 93, 1);
        /*lreply(msgcode, "!HLock on passwd file failed.!0"); */
        goto bad;
    }

    if (!pw_open(O_RDWR)) {
        stringreply(msgcode, 94, 1);
        /*lreply(msgcode, "!HFailed to open passwd file.!0"); */
        pw_unlock();
        goto bad;
    }

    user_id = 100;
    for (pw_rewind(), pwd = (void *) pw_next(); pwd; pwd = (void *) pw_next()) {
        if (strcmp(username, pwd->pw_name) == 0) {
            stringreply(msgcode, 95, 1);
            /*lreply(msgcode, "!HUsername already exists in the passwd file.!0"); */
            pw_close();
            pw_unlock();
            goto bad;
        }
        if ((unsigned long) pwd->pw_uid >= (unsigned long) user_id) {
            if ((unsigned long) pwd->pw_uid >= 65535UL) {
                errorlog("UID space exhausted while adding user '%s' (max 65535).", username);
                stringreply(msgcode, 96, 1);
                pw_close();
                pw_unlock();
                goto bad;
            }
            user_id = pwd->pw_uid + 1;
        }
    }

    gl_auto_check_strcpy(user_name, username, sizeof(user_name));

    {
        struct tm tm_buf;
        ptr = localtime_r(&timenow, &tm_buf);
        if (ptr)
            strftime(comment, 10, "%m-%d-%y", ptr);
        else
            snprintf(comment, sizeof(comment), "01-01-70");
    }
    gl_auto_sprintf(user_comment, "%.10s", comment);

    if (!pw_encrypt(pass, user_auth, NULL)) {
        pw_close();
        pw_unlock();
        goto bad;
    }

/*	This did not make much sense to us (8-9-2004)
	if (has_type(uf.flags, _GADMIN_)) 
		gl_strncpy(user_home, pw->pw_dir, sizeof(user_home));
	else */

    if (defhomedir[0])          /* must have just read it from default.user */
        gl_auto_check_strcpy(user_home, defhomedir, sizeof(user_home));
    else
        strcpy(user_home, "/");
    defhomedir[0] = '\0';

    strcpy(user_shell, "/bin/false");

    (void) new_pwent(&pwent);

    if (!pw_update(&pwent)) {
        pw_close();
        pw_unlock();
        stringreply(msgcode, 96, 1);
        /*lreply(msgcode, "!HFailed to update passwd entry.!0"); */
        goto bad;
    }
    if (endpwent() != 0) {
        stringreply(msgcode, 610, 1);
        /*lreply(msgcode, "Failed endpwent()."); */
        pw_close();
        pw_unlock();
        goto bad;
    }
    if (pw_close() != 1) {
        stringreply(msgcode, 611, 1);
        /*lreply(msgcode, "Failed pw_close()."); */
        pw_close();
        pw_unlock();
        goto bad;
    }
    pw_unlock();
    seteuid(oldid);
    enable_signaling();
    return 0;
  bad:
    seteuid(oldid);
    enable_signaling();
    return 1;
}

void new_pwent(struct passwd *pwent)
{
    bzero(pwent, sizeof *pwent);
    pwent->pw_name = user_name;
    pwent->pw_passwd = strdup(user_auth);
    pwent->pw_uid = user_id;
    pwent->pw_gid = user_gid;
    pwent->pw_gecos = user_comment;
    pwent->pw_dir = user_home;
    pwent->pw_shell = user_shell;
}

/* Lexically resolve "." and ".." in a path against "/", with no filesystem
 * access, to confine SITE CHANGE homedir to min_homedir. Also drops repeated
 * and trailing slashes. A non-absolute input is copied through unchanged (it
 * then fails the min_homedir prefix test as before). */
static void homedir_canon(const char *in, char *out, size_t outsz)
{
    const char *p = in;

    if (outsz == 0)
        return;
    out[0] = '\0';
    if (in[0] != '/') {
        size_t n = strlen(in);
        if (n >= outsz)
            n = outsz - 1;
        memcpy(out, in, n);
        out[n] = '\0';
        return;
    }
    while (*p) {
        const char *seg;
        size_t len, cur;

        while (*p == '/')
            p++;
        if (!*p)
            break;
        seg = p;
        while (*p && *p != '/')
            p++;
        len = (size_t) (p - seg);
        if (len == 1 && seg[0] == '.')
            continue;
        if (len == 2 && seg[0] == '.' && seg[1] == '.') {
            char *slash = strrchr(out, '/');
            if (slash)
                *slash = '\0';
            else
                out[0] = '\0';
            continue;
        }
        cur = strlen(out);
        if (cur + 1 + len + 1 > outsz)   /* '/' + seg + NUL: truncate, fails closed */
            break;
        out[cur] = '/';
        memcpy(out + cur + 1, seg, len);
        out[cur + 1 + len] = '\0';
    }
    if (out[0] == '\0' && outsz >= 2) { /* everything collapsed to root */
        out[0] = '/';
        out[1] = '\0';
    }
}

/* Resolve the longest existing prefix of an absolute canonical path via
 * realpath() and append any remaining non-existent components, so symlinks
 * inside min_homedir cannot redirect homedir outside min_homedir (S5). */
static int homedir_resolve_existing(const char *canon, char *out, size_t outsz)
{
    char probe[MAXPATHLEN];
    char resolved[PATH_MAX];
    const char *tail = "";
    char *slash;

    if (canon == NULL || canon[0] != '/')
        return 0;
    gl_trunc_strcpy(probe, canon, sizeof(probe));

    for (;;) {
        if (realpath(probe, resolved) != NULL) {
            int n;
            if (tail[0] == '\0') {
                n = snprintf(out, outsz, "%s", resolved);
            } else if (strcmp(resolved, "/") == 0) {
                n = snprintf(out, outsz, "/%s", tail);
            } else {
                n = snprintf(out, outsz, "%s/%s", resolved, tail);
            }
            return (n >= 0 && (size_t) n < outsz);
        }
        slash = strrchr(probe, '/');
        if (slash == NULL)
            return 0;
        if (slash == probe) {
            if (probe[1] == '\0')
                return 0;
            tail = canon + 1;
            probe[1] = '\0';
        } else {
            tail = canon + (slash - probe) + 1;
            *slash = '\0';
        }
    }
}

int homedir(int msgcode, int quiet, char *user, char *value)
{
    struct passwd *p;
    struct aclmember *entry = NULL;
    uid_t oldid = geteuid();
    int action = 0;             /* 0 = change homedir, 1 = show homedir */

    if (value[0] == '\0')
        action = 1;
    if (!getaclentry("min_homedir", &entry) || !ARG0) {
        if (!quiet)
            stringreply(msgcode, 97, 0);
        /*reply(msgcode, "!GError: min_homedir not found, can't change users' homedirs!0"); */
        return 0;
    }
    if (!action) {
        char canon[MAXPATHLEN], minhome[MAXPATHLEN];
        size_t mlen;
        const char *seg;

        /* compare canonical forms on a path-component boundary, so neither
         * "/site/../etc" nor "/site2" passes for min_homedir "/site" */
        homedir_canon(value, canon, sizeof(canon));
        homedir_canon(ARG0, minhome, sizeof(minhome));
        mlen = strlen(minhome);
        if (strncmp(minhome, canon, mlen) != 0 ||
            (strcmp(minhome, "/") != 0 && canon[mlen] != '/' && canon[mlen] != '\0')) {
            if (!quiet)
                stringreply(msgcode, 98, 0);
            /*reply(msgcode, "!GError: homedir outside of min_homedir, aborting!0"); */
            return 0;
        }
        {
            char real_val[MAXPATHLEN], real_min[MAXPATHLEN];
            if (homedir_resolve_existing(canon, real_val, sizeof(real_val)) &&
                homedir_resolve_existing(minhome, real_min, sizeof(real_min))) {
                size_t rmlen = strlen(real_min);
                if (strncmp(real_min, real_val, rmlen) != 0 ||
                    (strcmp(real_min, "/") != 0 && real_val[rmlen] != '/' && real_val[rmlen] != '\0')) {
                    if (!quiet)
                        stringreply(msgcode, 98, 0);
                    /*reply(msgcode, "!GError: homedir outside of min_homedir, aborting!0"); */
                    return 0;
                }
            }
        }
        /* store the checked form if "." or ".." was used, so the kernel
         * cannot resolve the stored path somewhere else via a symlink */
        for (seg = value; *seg;) {
            size_t len;
            while (*seg == '/')
                seg++;
            len = strcspn(seg, "/");
            if ((len == 1 && seg[0] == '.') || (len == 2 && seg[0] == '.' && seg[1] == '.')) {
                gl_trunc_strcpy(value, canon, strlen(value) + 1);
                break;
            }
            seg += len;
        }
    }
    delay_signaling();
    seteuid(0);
    if (!pw_lock()) {
        if (!quiet)
            stringreply(msgcode, 93, 0);
        /*reply(msgcode, "!HLock on passwd file failed.!0"); */
        goto bad;
    }

    if (!pw_open(O_RDWR)) {
        if (!quiet)
            stringreply(msgcode, 94, 0);
        /*reply(msgcode, "!HFailed to open passwd file.!0"); */
        pw_unlock();
        goto bad;
    }
    if ((p = pw_locate(user)) == NULL) {
        if (!quiet)
            stringreply(msgcode, 99, 0);
        /*reply(msgcode, "!HUser Unknown.!0"); */
        pw_close();
        pw_unlock();
        goto bad;
    }
    if (action) {
        if (!quiet)
            stringreply(msgcode, 53, 0, user, p->pw_dir);
        /*reply(msgcode,"%s's homedir is set to %s", user, p->pw_dir); */
        pw_close();
        pw_unlock();
        goto bad;
    }
    p->pw_dir = strdup(value);
    if (!pw_update(p)) {
        pw_close();
        pw_unlock();
        if (!quiet)
            stringreply(msgcode, 96, 0);
        /*reply(msgcode, "!HFailed to update passwd entry.!0"); */
        goto bad;
    }
    endpwent();
    pw_close();
    pw_unlock();
    seteuid(oldid);
    enable_signaling();
    return 1;
  bad:
    seteuid(oldid);
    enable_signaling();
    return 0;
}

int userpass(int msgcode, int chpass, char *args)
{
    struct passwd *p;
    uid_t oldid = geteuid();
    char epasswd[SHA_HEX_DIGEST], *ptr = NULL;
    char user[24], pass[MAX_PASS_SIZ + 1];
    int i, resultcode;
    char *secure_pass(char *, struct aclmember *);

    ptr = strtok(args, " ");
    if (ptr == NULL) {
        stringreply(msgcode, 240, 1);
        /*lreply(msgcode, "!HMissing username.!0"); */
        return 1;
    }
    gl_trunc_strcpy(user, ptr, sizeof(user));
    if ((ptr = strtok(NULL, " ")) == NULL) {
        stringreply(msgcode, 241, 1);
        /*lreply(msgcode, "!HMissing password entry.!0"); */
        return 1;
    }
    gl_trunc_strcpy(pass, ptr, sizeof(pass));
    if (strlen(pass) > MAX_PASS_SIZ) {
        stringreply(msgcode, 100, 1, MAX_PASS_SIZ);
        /*lreply(msgcode, "Be advised only the first %d characters of that password matter", MAX_PASS_SIZ); */
    }

    /* below we check if passwords are secure */
    if (chpass && (pass[0] == '*' || pass[0] == '@') && !pass[1] && has_type(uf.flags, _SITEOP_)) {
        /* skip anonymous passwords if the user is
           a siteop and using the chpass command   */
        stringreply(msgcode, 242, 1);
        /*lreply(msgcode, "Anonymous password detected"); */
    } else {
        struct aclmember *entry = NULL;
        resultcode = 0;
        for (i = 0; i < 20; i++)
            errmsgs[i] = 0;
        while (getaclentry("secure_pass", &entry) && ARG1) {
            if (has_access("secure_pass", 1, 1, entry)) {       /* if this rule applies to this user */
                if ((ptr = secure_pass(pass, entry)) != NULL) { /* if password isn't secure */
                    resultcode = 1;
                    for (i = 0; i < 20; i++)
                        if (errmsgs[i] == 0) {
                            errmsgs[i] = ptr;
                            i = 20;
                        }
                } else {
                    resultcode = 0;
                    break;
                }
            }
        }                       /* while */
        if (resultcode) {
            stringreply(msgcode, 101, 1);
            /*lreply(msgcode, "Password not secure enough. It has to have at least:"); */
            lreply(msgcode, "%s", errmsgs[0]);
            free(errmsgs[0]);
            for (i = 1; i < 20; i++)
                if (errmsgs[i]) {
                    lreply(msgcode, "OR %s", errmsgs[i]);
                    free(errmsgs[i]);
                }
            return 1;
        }
    }                           /* else */

    if (invaliduser(user, 0) || load_userfile(user)) {
        stringreply(msgcode, 370, 1, user);
        /*lreply(msgcode, "!HError loading userfile for %s!0", user); */
        return 1;
    }
    if (is_gadmin_of(&uf, &ug, 0) == 0) {
        stringreply(msgcode, 308, 1, user);
        /*lreply(msgcode, "!HUser %S is not in your group!!!0", user); */
        return 1;
    }
    delay_signaling();
    seteuid(0);
    if (!pw_lock()) {
        stringreply(msgcode, 93, 1);
        /*lreply(msgcode, "!HLock on passwd file failed.!0"); */
        goto bad;
    }

    if (!pw_open(O_RDWR)) {
        stringreply(msgcode, 94, 1);
        /*lreply(msgcode, "!HFailed to open passwd file.!0"); */
        pw_unlock();
        goto bad;
    }
    if ((p = pw_locate(user)) == NULL) {
        stringreply(msgcode, 99, 1);
        /*lreply(msgcode, "!HUser Unknown.!0"); */
        pw_close();
        pw_unlock();
        goto bad;
    }
    if (has_type(uf.flags, _SITEOP_) && (pass[0] == '*' || pass[0] == '@') && !pass[1])
        gl_auto_check_strcpy(epasswd, pass, sizeof(epasswd));
    else if (!pw_encrypt(pass, epasswd, NULL)) {
        pw_close();
        pw_unlock();
        goto bad;
    }
    p->pw_passwd = strdup(epasswd);
    if (!pw_update(p)) {
        pw_close();
        pw_unlock();
        stringreply(msgcode, 96, 1);
        /*lreply(msgcode, "!HFailed to update passwd entry.!0"); */
        goto bad;
    }
    endpwent();
    pw_close();
    pw_unlock();
    seteuid(oldid);
    enable_signaling();
    if (chpass) {
        sysoplog("'%.23s' changed pasword for user '%.23s'.", uf.name, user);
    }
    stringreply(msgcode, 54, 1);
    /*lreply(msgcode, "!HPassword Changed...!0"); */
    return (0);
  bad:
    seteuid(oldid);
    enable_signaling();
    return 1;
}

int ch_usergrp(int msgcode, gid_t grpid, struct UF *user)
{
    struct passwd *p;
    uid_t oldid = geteuid();

    assert(user);
    delay_signaling();
    seteuid(0);
    if (!pw_lock()) {
        stringreply(msgcode, 93, 1);
        /*lreply(msgcode, "!HLock on passwd file failed.!0"); */
        goto bad;
    }

    if (!pw_open(O_RDWR)) {
        stringreply(msgcode, 94, 1);
        /*lreply(msgcode, "!HFailed to open passwd file.!0"); */
        pw_unlock();
        goto bad;
    }
    if ((p = (struct passwd *) pw_locate(user->name)) == NULL) {
        stringreply(msgcode, 99, 1);
        /*lreply(msgcode, "!HUser Unknown.!0"); */
        pw_close();
        pw_unlock();
        goto bad;
    }
    p->pw_gid = grpid;

    if (!pw_update(p)) {
        pw_close();
        pw_unlock();
        stringreply(msgcode, 96, 1);
        /*lreply(msgcode, "!HFailed to update passwd entry.!0"); */
        goto bad;
    }
    endpwent();
    pw_close();
    pw_unlock();
    seteuid(oldid);
    enable_signaling();
    return 0;
  bad:
    seteuid(oldid);
    enable_signaling();
    return 1;
}

char *secure_pass(char *pass, struct aclmember *entry)
{
    unsigned int i = 0, cap = 0, low = 0, num = 0, other = 0;
    unsigned int cap2 = 0, low2 = 0, num2 = 0, other2 = 0;
    char *spec;

    if (!entry)
        return NULL;
    while (ARG0[i] != '\0') {
        if (ARG0[i] >= 'A' && ARG0[i] <= 'Z')
            cap++;
        else if (ARG0[i] >= 'a' && ARG0[i] <= 'z')
            low++;
        else if (isdigit(ARG0[i]))
            num++;
        else if (ARG0[i] != '.')
            other++;
        i++;
    }
    spec = (char *) malloc(255);
    i = strlen(ARG0);
    snprintf(spec, 255, "%d capital letter%s, %d lowercase letter%s, %d digit%s, %d other%s, %u length.",
             cap, cap == 1 ? "" : "s", low, low == 1 ? "" : "s", num, num == 1 ? "" : "s", other, other == 1 ? "" : "s", i);
    if (strlen(pass) < i)
        return spec;
    i = 0;
    while (pass[i] != '\0') {
        if (pass[i] >= 'A' && pass[i] <= 'Z')
            cap2++;
        else if (pass[i] >= 'a' && pass[i] <= 'z')
            low2++;
        else if (isdigit(pass[i]))
            num2++;
        else
            other2++;
        i++;
    }
    if ((cap2 < cap) || (low2 < low) || (num2 < num) || (other2 < other))
        return spec;
    return NULL;
}
