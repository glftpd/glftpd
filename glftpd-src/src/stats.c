#include <config.h>
#include "headers.h"
#include <stdio.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <ctype.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/param.h>
#include <dirent.h>
#include <errno.h>

#include <userfile.h>
#include <extensions.h>
#include <flagdefs.h>
#include <online.h>
#include <stats.h>

void uf_into_user_nuke(void);

char statsline[255];
int msgcode, section;
int num_groups = 0;
int num_users = 0;

/* total counters */
double total_bytes_up = 0;
double total_bytes_down = 0;

struct unode *uhead;
struct unode *uptr;
struct gnode *ghead;
struct gnode *gptr;

void clear_user(struct unode *usr)
{
    memset(usr->user.username, '\0', 24);
    usr->status = '0';
    usr->user.bytes_up = 0U;
    usr->user.bytes_down = 0U;
    usr->user.transfers = 0;
    usr->user.uploads = 0;
    usr->user.downloads = 0;
    usr->user.total_uptime = (time_t) 0;
    usr->user.total_downtime = (time_t) 0;
    usr->user.total_time = (time_t) 0;
    usr->user.upspeed = 0L;
    usr->user.downspeed = 0L;
    usr->user.times_nuked = 0;
    usr->user.bytes_nuked = 0U;
    memset(usr->user.group_user, '\0', 15);
    usr->next = NULL;
}

void qs_list_up()
{
    struct unode *curr;
    struct unode *prev;
    struct unode *temp;

    if (uhead == NULL || uhead->next == NULL)
        return;
    while (uhead->status == '0') {
        prev = uhead;
        curr = prev;
        while (curr->next != NULL && curr->next->status == '0') {
            if (curr->user.bytes_up < curr->next->user.bytes_up) {
                prev->next = curr->next;
                temp = curr->next->next;
                curr->next->next = curr;
                if (prev == curr)
                    uhead = prev->next;
                prev = prev->next;
                curr->next = temp;
            } else {
                prev = curr;
                curr = curr->next;
            }
        }
        curr->status = '1';
    }
}

void qs_list_down()
{
    struct unode *curr;
    struct unode *prev;
    struct unode *temp;

    if (uhead == NULL || uhead->next == NULL)
        return;
    while (uhead->status == '0') {
        prev = uhead;
        curr = prev;
        while (curr->next != NULL && curr->next->status == '0') {
            if (curr->user.bytes_down < curr->next->user.bytes_down) {
                prev->next = curr->next;
                temp = curr->next->next;
                curr->next->next = curr;
                if (prev == curr)
                    uhead = prev->next;
                prev = prev->next;
                curr->next = temp;
            } else {
                prev = curr;
                curr = curr->next;
            }
        }
        curr->status = '1';
    }
}

int print_nuke(void)
{
    int x = 0;
    char message[BUFSIZ];
    char numbuf[BUFSIZ];
    struct aclcookie *cookie = NULL;

    uptr = uhead;
    cc.cookie_count = 0;
    if (!(getacookie("nuketop.body", &cookie) && COOKIE[0])) {
        readcookies("nuketop.body");
        getacookie("nuketop.body", &cookie);
    }

    while (1) {
        if (uptr == NULL || uptr->user.bytes_up == 0 || x >= display_num)
            return 0;
        cc.cookie_count++;
        strcpy(cc.cookie_temp4, uptr->user.username);
        strcpy(cc.cookie_temp3, uptr->user.tagline);
        strcpy(cc.cookie_temp5, uptr->user.group_user);
        commafmt(numbuf, BUFSIZ, uptr->user.bytes_up);
        strcpy(cc.cookie_temp6, numbuf);
        /* bytes_nuked is in MiB, so multiply with 1024 first */
        commafmt(numbuf, BUFSIZ, calc_display_val(uptr->user.bytes_nuked << 10, sizeindex));
        strcpy(cc.cookie_temp7, numbuf);
        cookiefmt(msgcode, COOKIE, message, sizeof(message), NULL);
        lreply(msgcode, "%s", message);
        uptr = uptr->next;
        x++;
    }
    return 0;
}

int print_up(void)
{
    struct aclmember *entry = NULL;
    char message[BUFSIZ];
    char numbuf[BUFSIZ];
    int x = 0;

    uptr = uhead;
    cc.cookie_count = 0;

    while (getaclentry("max_ustats", &entry) && ARG1) {
        if (has_access("max_ustats", 1, 1, entry)) {
            int y = atoi(ARG0);
            if (y >= 0 && y < display_num)
                display_num = y;
            break;
        }
    }

    while (1) {
        if (uptr == NULL || uptr->user.bytes_up == 0 || x >= display_num)
            return 0;
        cc.cookie_count++;
        commafmt(numbuf, BUFSIZ, uptr->user.uploads);
        strcpy(cc.cookie_temp1, numbuf);
        strcpy(cc.cookie_temp4, uptr->user.username);
        strcpy(cc.cookie_temp3, uptr->user.tagline);
        strcpy(cc.cookie_temp5, uptr->user.group_user);
        commafmt(numbuf, BUFSIZ, calc_display_val(uptr->user.bytes_up, sizeindex));
        strcpy(cc.cookie_temp6, numbuf);
        sprintf(cc.cookie_temp7, "%.0f", calc_display_val((unsigned long long) uptr->user.upspeed, speedindex));
        sprintf(cc.cookie_temp8, "%2.1f%%", ((uptr->user.bytes_up / total_bytes_up) * 100));
        cookiefmt(msgcode, statsline, message, sizeof(message), NULL);
        lreply(msgcode, "%s", message);
        x++;
        uptr = uptr->next;
    }
    return 0;
}

int print_down(void)
{
    struct aclmember *entry = NULL;
    char message[BUFSIZ];
    char numbuf[BUFSIZ];
    int x = 0;

    uptr = uhead;
    cc.cookie_count = 0;

    while (getaclentry("max_ustats", &entry) && ARG1) {
        if (has_access("max_ustats", 1, 1, entry)) {
            int y = atoi(ARG0);
            if (y >= 0 && y < display_num)
                display_num = y;
            break;
        }
    }

    while (1) {
        if (uptr == NULL || uptr->user.bytes_down == 0 || x >= display_num)
            return 0;
        cc.cookie_count++;
        commafmt(numbuf, BUFSIZ, uptr->user.downloads);
        strcpy(cc.cookie_temp1, numbuf);
        strcpy(cc.cookie_temp4, uptr->user.username);
        strcpy(cc.cookie_temp3, uptr->user.tagline);
        strcpy(cc.cookie_temp5, uptr->user.group_user);
        commafmt(numbuf, BUFSIZ, calc_display_val(uptr->user.bytes_down, sizeindex));
        strcpy(cc.cookie_temp6, numbuf);
        sprintf(cc.cookie_temp7, "%.0f", calc_display_val((unsigned long long) uptr->user.downspeed, speedindex));
        sprintf(cc.cookie_temp8, "%2.1f%%", ((uptr->user.bytes_down / total_bytes_down) * 100));
        cookiefmt(msgcode, statsline, message, sizeof(message), NULL);
        lreply(msgcode, "%s", message);
        x++;
        uptr = uptr->next;
    }
    return 0;
}

void uf_into_user(void)
{
    gl_auto_check_strcpy(uptr->user.username, ug.name, sizeof(uptr->user.username));
    gl_auto_check_strcpy(uptr->user.tagline, ug.tagline, sizeof(uptr->user.tagline));
    gl_auto_check_strcpy(uptr->user.group_user, ug.group_user[0], sizeof(uptr->user.group_user));
    uptr->user.bytes_up = ug.statsection[section].bytes_up;
    uptr->user.bytes_down = ug.statsection[section].bytes_down;

    total_bytes_up += ug.statsection[section].bytes_up;
    total_bytes_down += ug.statsection[section].bytes_down;

    uptr->user.transfers = ug.statsection[section].files_up + ug.statsection[section].files_down;
    uptr->user.uploads = ug.statsection[section].files_up;
    uptr->user.downloads = ug.statsection[section].files_down;
    uptr->user.total_time = ug.statsection[section].seconds_up + ug.statsection[section].seconds_down;
    uptr->user.total_uptime = ug.statsection[section].seconds_up;
    uptr->user.total_downtime = ug.statsection[section].seconds_down;

    if (uptr->user.total_uptime != 0L)
        uptr->user.upspeed = (double) ((double) (uptr->user.bytes_up) / (double) (uptr->user.total_uptime));
    if (uptr->user.total_downtime != 0L)
        uptr->user.downspeed = (double) ((double) (uptr->user.bytes_down) / (double) (uptr->user.total_downtime));

    return;
}

void uf_into_user_wk(void)
{
    gl_auto_check_strcpy(uptr->user.username, ug.name, sizeof(uptr->user.username));
    gl_auto_check_strcpy(uptr->user.tagline, ug.tagline, sizeof(uptr->user.tagline));
    gl_auto_check_strcpy(uptr->user.group_user, ug.group_user[0], sizeof(uptr->user.group_user));
    uptr->user.bytes_up = ug.statsection[section].bytes_up_wk;
    uptr->user.bytes_down = ug.statsection[section].bytes_down_wk;

    total_bytes_up += ug.statsection[section].bytes_up_wk;
    total_bytes_down += ug.statsection[section].bytes_down_wk;

    uptr->user.transfers = ug.statsection[section].files_up_wk + ug.statsection[section].files_down_wk;
    uptr->user.uploads = ug.statsection[section].files_up_wk;
    uptr->user.downloads = ug.statsection[section].files_down_wk;
    uptr->user.total_time = ug.statsection[section].seconds_up_wk + ug.statsection[section].seconds_down_wk;
    uptr->user.total_uptime = ug.statsection[section].seconds_up_wk;
    uptr->user.total_downtime = ug.statsection[section].seconds_down_wk;

    if (uptr->user.total_uptime != 0L)
        uptr->user.upspeed = (double) ((double) (uptr->user.bytes_up) / (double) (uptr->user.total_uptime));
    if (uptr->user.total_downtime != 0L)
        uptr->user.downspeed = (double) ((double) (uptr->user.bytes_down) / (double) (uptr->user.total_downtime));

    return;
}

void uf_into_user_month(void)
{
    gl_auto_check_strcpy(uptr->user.username, ug.name, sizeof(uptr->user.username));
    gl_auto_check_strcpy(uptr->user.tagline, ug.tagline, sizeof(uptr->user.tagline));
    gl_auto_check_strcpy(uptr->user.group_user, ug.group_user[0], sizeof(uptr->user.group_user));
    uptr->user.bytes_up = ug.statsection[section].bytes_up_month;
    uptr->user.bytes_down = ug.statsection[section].bytes_down_month;

    total_bytes_up += ug.statsection[section].bytes_up_month;
    total_bytes_down += ug.statsection[section].bytes_down_month;

    uptr->user.transfers = ug.statsection[section].files_up_month + ug.statsection[section].files_down_month;
    uptr->user.uploads = ug.statsection[section].files_up_month;
    uptr->user.downloads = ug.statsection[section].files_down_month;
    uptr->user.total_time = ug.statsection[section].seconds_up_month + ug.statsection[section].seconds_down_month;
    uptr->user.total_uptime = ug.statsection[section].seconds_up_month;
    uptr->user.total_downtime = ug.statsection[section].seconds_down_month;

    if (uptr->user.total_uptime != 0L)
        uptr->user.upspeed = (double) ((double) (uptr->user.bytes_up) / (double) (uptr->user.total_uptime));
    if (uptr->user.total_downtime != 0L)
        uptr->user.downspeed = (double) ((double) (uptr->user.bytes_down) / (double) (uptr->user.total_downtime));

    return;
}

void uf_into_user_day(void)
{
    gl_auto_check_strcpy(uptr->user.username, ug.name, sizeof(uptr->user.username));
    gl_auto_check_strcpy(uptr->user.tagline, ug.tagline, sizeof(uptr->user.tagline));
    gl_auto_check_strcpy(uptr->user.group_user, ug.group_user[0], sizeof(uptr->user.group_user));
    uptr->user.bytes_up = ug.statsection[section].bytes_up_day;
    uptr->user.bytes_down = ug.statsection[section].bytes_down_day;

    total_bytes_up += ug.statsection[section].bytes_up_day;
    total_bytes_down += ug.statsection[section].bytes_down_day;

    uptr->user.transfers = ug.statsection[section].files_up_day + ug.statsection[section].files_down_day;
    uptr->user.uploads = ug.statsection[section].files_up_day;
    uptr->user.downloads = ug.statsection[section].files_down_day;
    uptr->user.total_time = ug.statsection[section].seconds_up_day + ug.statsection[section].seconds_down_day;
    uptr->user.total_uptime = ug.statsection[section].seconds_up_day;
    uptr->user.total_downtime = ug.statsection[section].seconds_down_day;

    if (uptr->user.total_uptime != 0L)
        uptr->user.upspeed = (double) ((double) (uptr->user.bytes_up) / (double) (uptr->user.total_uptime));
    if (uptr->user.total_downtime != 0L)
        uptr->user.downspeed = (double) ((double) (uptr->user.bytes_down) / (double) (uptr->user.total_downtime));

    return;
}

int build_info(int build, char *group)
{
    DIR *dirf;
    struct dirent *dn;
    char userpath[MAXPATHLEN];

    gl_auto_check_sprintf(userpath, MAXPATHLEN, "%s/users", datapath);
    uhead = NULL;
    uptr = NULL;
    dirf = opendir(userpath);
    if (dirf == NULL)
        return 0;
    while ((dn = readdir(dirf))) {
        gl_auto_check_sprintf(userpath, MAXPATHLEN, "%s/users/%s", datapath, dn->d_name);
        if (invaliduser(dn->d_name, 1))
            continue;
        if (load_userfile(dn->d_name))
            continue;
        if (group != NULL && !isingroup(group))
            continue;
        if (uptr == NULL) {
            uptr = (struct unode *) malloc(sizeof(struct unode));
        } else {
            uptr->next = (struct unode *) malloc(sizeof(struct unode));
            uptr = uptr->next;
        }
        if (!uhead)
            uhead = uptr;
        clear_user(uptr);
        switch (build) {
        case 1:
            uf_into_user();
            break;
        case 2:
            uf_into_user_wk();
            break;
        case 3:
            uf_into_user_day();
            break;
        case 4:
            uf_into_user_month();
            break;
        case 5:
            uf_into_user_nuke();
            break;
        }
    }
    closedir(dirf);
    uptr = uhead;
    return 0;
}

void uf_into_user_nuke(void)
{
    gl_auto_check_strcpy(uptr->user.username, ug.name, sizeof(uptr->user.username));
    gl_auto_check_strcpy(uptr->user.tagline, ug.tagline, sizeof(uptr->user.tagline));
    gl_auto_check_strcpy(uptr->user.group_user, ug.group_user[0], sizeof(uptr->user.group_user));
    uptr->user.bytes_up = ug.statsection[section].times_nuked;
    uptr->user.bytes_nuked = (double) ug.statsection[section].bytes_nuked;
}

void clear_group(struct gnode *grp)
{
    memset(grp->group.name, '\0', 24);
    memset(grp->group.passwd, '\0', 30);
    grp->status = '0';
    grp->group.members = 0;
    grp->group.files_up = 0;
    grp->group.bytes_up = 0UL;
    grp->group.files_up_wk = 0;
    grp->group.bytes_up_wk = 0UL;

    grp->group.files_down = 0;
    grp->group.bytes_down = 0UL;
    grp->group.files_down_wk = 0;
    grp->group.bytes_down_wk = 0UL;
    grp->next = NULL;
}

void update_group(int method)
{
    gptr = ghead;
    while (gptr) {
        if (!strcmp(gptr->group.name, ug.group_user[0]) || (ug.group_user[0][0] == '\0' && !strcmp(gptr->group.name, "NoGroup"))) {
            gptr->group.members++;
            switch (method) {
            case 1:
                gptr->group.files_up += ug.statsection[section].files_up;
                gptr->group.bytes_up += ug.statsection[section].bytes_up;
                gptr->group.files_down += ug.statsection[section].files_down;
                gptr->group.bytes_down += ug.statsection[section].bytes_down;
                break;
            case 2:
                gptr->group.files_up += ug.statsection[section].files_up_wk;
                gptr->group.bytes_up += ug.statsection[section].bytes_up_wk;
                gptr->group.files_down += ug.statsection[section].files_down_wk;
                gptr->group.bytes_down += ug.statsection[section].bytes_down_wk;
                break;
            case 3:
                gptr->group.files_up += ug.statsection[section].files_up_month;
                gptr->group.bytes_up += ug.statsection[section].bytes_up_month;
                gptr->group.files_down += ug.statsection[section].files_down_month;
                gptr->group.bytes_down += ug.statsection[section].bytes_down_month;
                break;
            case 4:
                gptr->group.files_up += ug.statsection[section].files_up_day;
                gptr->group.bytes_up += ug.statsection[section].bytes_up_day;
                gptr->group.files_down += ug.statsection[section].files_down_day;
                gptr->group.bytes_down += ug.statsection[section].bytes_down_day;
                break;
            }
            return;
        }                       /* if */
        gptr = gptr->next;
    }                           /* while */
}

void qs_list_gdn()
{
    struct gnode *curr;
    struct gnode *prev;
    struct gnode *temp;

    if (ghead == NULL || ghead->next == NULL)
        return;
    while (ghead->status == '0') {
        prev = ghead;
        curr = prev;
        while (curr->next != NULL && curr->next->status == '0') {
            if (curr->group.bytes_down < curr->next->group.bytes_down) {
                prev->next = curr->next;
                temp = curr->next->next;
                curr->next->next = curr;
                if (prev == curr)
                    ghead = prev->next;
                prev = prev->next;
                curr->next = temp;
            } else {
                prev = curr;
                curr = curr->next;
            }
        }
        curr->status = '1';
    }
}

void qs_list_gup()
{
    struct gnode *curr;
    struct gnode *prev;
    struct gnode *temp;

    if (ghead == NULL || ghead->next == NULL)
        return;
    while (ghead->status == '0') {
        prev = ghead;
        curr = prev;
        while (curr->next != NULL && curr->next->status == '0') {
            if (curr->group.bytes_up < curr->next->group.bytes_up) {
                temp = curr->next->next;
                prev->next = curr->next;
                curr->next->next = curr;
                if (prev == curr)
                    ghead = prev->next;
                prev = prev->next;
                curr->next = temp;
            } else {
                prev = curr;
                curr = curr->next;
            }
        }
        curr->status = '1';
    }
    curr = ghead;
}

void output_groupdown(void)
{
    struct aclmember *entry = NULL;
    char fp[MAXPATHLEN];
    int ct = 0;
    char numbuff[BUFSIZ];

    cc.cookie_count = 0;
    gptr = ghead;

    while (getaclentry("max_gstats", &entry) && ARG1) {
        if (has_access("max_gstats", 1, 1, entry)) {
            int y = atoi(ARG0);
            if (y >= 0 && y < display_num)
                display_num = y;
            break;
        }
    }

    while (1) {
        if (gptr == NULL || gptr->group.bytes_down == 0 || ct >= display_num)
            return;
        gl_auto_check_strcpy(cc.cookie_temp3, gptr->group.passwd, sizeof(cc.cookie_temp3));
        strcpy(cc.cookie_temp5, gptr->group.name);
        cc.cookie_count++;
        commafmt(numbuff, BUFSIZ, gptr->group.files_down);
        strcpy(cc.cookie_temp1, numbuff);
        commafmt(numbuff, BUFSIZ, (gptr->group.bytes_down / 1024));
        strcpy(cc.cookie_temp6, numbuff);
        sprintf(cc.cookie_temp4, "%d", gptr->group.members);
        cookiefmt(msgcode, statsline, fp, sizeof(fp), NULL);
        lreply(msgcode, "%s", fp);
        ct++;
        gptr = gptr->next;
    }
}


void output_grouptops(void)
{
    struct aclmember *entry = NULL;
    char fp[MAXPATHLEN];
    int ct = 0;
    char numbuff[BUFSIZ];

    cc.cookie_count = 0;
    gptr = ghead;

    while (getaclentry("max_gstats", &entry) && ARG1) {
        if (has_access("max_gstats", 1, 1, entry)) {
            int y = atoi(ARG0);
            if (y >= 0 && y < display_num)
                display_num = y;
            break;
        }
    }

    while (1) {
        if (gptr == NULL || gptr->group.bytes_up == 0 || ct >= display_num)
            return;
        gl_auto_check_strcpy(cc.cookie_temp3, gptr->group.passwd, sizeof(cc.cookie_temp3));
        strcpy(cc.cookie_temp5, gptr->group.name);
        cc.cookie_count++;
        commafmt(numbuff, BUFSIZ, gptr->group.files_up);
        strcpy(cc.cookie_temp1, numbuff);
        commafmt(numbuff, BUFSIZ, (gptr->group.bytes_up / 1024));
        strcpy(cc.cookie_temp6, numbuff);
        sprintf(cc.cookie_temp4, "%d", gptr->group.members);
        cookiefmt(msgcode, statsline, fp, sizeof(fp), NULL);
        lreply(msgcode, "%s", fp);
        ct++;
        gptr = gptr->next;
    }
}

void accum_stats(int method)
{
    struct dirent *dn;
    char userpath[MAXPATHLEN];
    DIR *dirf;
    struct gr_file_entry *grf;

    /* construct a linked list of struct gnode */
    grf = __grf_head;
    ghead = NULL;
    gptr = NULL;
    while (grf) {
        if (gptr) {
            gptr->next = (struct gnode *) malloc(sizeof(struct gnode));
            gptr = gptr->next;
        } else
            gptr = (struct gnode *) malloc(sizeof(struct gnode));
        clear_group(gptr);
        if (ghead == NULL)
            ghead = gptr;
        gl_auto_check_strcpy(gptr->group.name, grf->grf_entry->gr_name, sizeof(gptr->group.name));
        gl_auto_check_strcpy(gptr->group.passwd, grf->grf_entry->gr_passwd, sizeof(gptr->group.passwd));
        grf = grf->grf_next;
    }

    gl_auto_check_sprintf(userpath, MAXPATHLEN, "%s/users", datapath);
    dirf = opendir(userpath);
    if (dirf == NULL)
        return;
    while ((dn = readdir(dirf))) {
        gl_auto_check_sprintf(userpath, MAXPATHLEN, "%s/users/%s", datapath, dn->d_name);
        if (invaliduser(dn->d_name, 1))
            continue;
        if (load_userfile(dn->d_name))
            continue;
        update_group(method);
    }
    closedir(dirf);
}

void site_stats(int code, int stat, char *args)
{
    struct aclmember *entry = NULL;
    char keyword[50], *num, *sect = NULL;
    char tmpargs[MAXPATHLEN], *grpname = NULL;
    int cnt = 0;
    struct unode *utmp;
    struct gnode *gtmp;
    struct aclcookie *cookie = NULL;

    msgcode = code;
    num_users = 0;

    keyword[0] = '\0';
    gl_auto_check_strcpy(tmpargs, args, sizeof(tmpargs));

    display_num = 0;
    num = strtok(tmpargs, " ");
    while (num != NULL) {
        if (*num == '=')
            grpname = num + 1;
        else if (!display_num && is_numeric(num))
            display_num = atoi(num);
        else if (!sect)
            sect = num;
        num = strtok(NULL, " ");
    }

    if (display_num < 1)
        display_num = 10;

    if (grpname) {
        if (!has_access("-grpstats", 1, 0, NULL) &&     /* no access to grpstats and */
            (!has_type(uf.flags, _GADMIN_) ||   /* not a gadmin or */
             !isgadmin(&uf, grpname)))  /* gadmin but of another group */
            grpname = NULL;     /* don't show */
    }

    section = 0;
    if (sect == NULL) {         /* get section from current dir */
        section = get_sect_name(online[PID].currentdir, keyword);
        if (strcmp(keyword, "DEFAULT") == 0)
            keyword[0] = '\0';
    } else if (sect[0] && sect[1]) {    /* get section from "sect" */
        while (getaclentry("stat_section", &entry) && ARG1) {
            if (strcasecmp(ARG0, sect) == 0) {
                section = cnt;
                snprintf(keyword, sizeof(keyword), "%s", (strcmp(ARG0, "DEFAULT")) ? ARG0 : "");
                break;          /* break here because we assume each section's name is different */
            }
            cnt++;
        }
    } else {                    /* try using 'sect' as a number */
        section = atoi(sect);
        entry = NULL;
        cnt = 0;

        while (getaclentry("stat_section", &entry) && ARG1) {
            if (cnt == section) {
                snprintf(keyword, sizeof(keyword), "%s", (strcmp(ARG0, "DEFAULT")) ? ARG0 : "");
                break;
            }
            cnt++;
        }
    }

    if (section < 0 || section > 9)
        section = 0;


    switch (stat) {
        /* week up user */
    case 1:
        build_info(2, grpname);
        if (uhead != NULL)
            qs_list_up();
        if (!(getacookie("wkup.body", &cookie) && COOKIE[0])) {
            readcookies("wkup.body");
            getacookie("wkup.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%swkup.head", keyword);
        print_up();
        show_text(msgcode, "%swkup.foot", keyword);
        break;

        /* week down user */
    case 2:
        build_info(2, grpname);
        if (uhead != NULL)
            qs_list_down();
        if (!(getacookie("wkdn.body", &cookie) && COOKIE[0])) {
            readcookies("wkdn.body");
            getacookie("wkdn.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%swkdn.head", keyword);
        print_down();
        show_text(msgcode, "%swkdn.foot", keyword);
        break;

        /* day up user */
    case 5:
        build_info(3, grpname);
        if (uhead != NULL)
            qs_list_up();
        if (!(getacookie("dayup.body", &cookie) && COOKIE[0])) {
            readcookies("dayup.body");
            getacookie("dayup.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%sdayup.head", keyword);
        print_up();
        show_text(msgcode, "%sdayup.foot", keyword);
        break;

        /* day down user */
    case 6:
        build_info(3, grpname);
        if (uhead != NULL)
            qs_list_down();
        if (!(getacookie("daydn.body", &cookie) && COOKIE[0])) {
            readcookies("daydn.body");
            getacookie("daydn.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%sdaydn.head", keyword);
        print_down();
        show_text(msgcode, "%sdaydn.foot", keyword);
        break;

        /* month up user */
    case 7:
        build_info(4, grpname);
        if (uhead != NULL)
            qs_list_up();
        if (!(getacookie("monthup.body", &cookie) && COOKIE[0])) {
            readcookies("monthup.body");
            getacookie("monthup.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%smonthup.head", keyword);
        print_up();
        show_text(msgcode, "%smonthup.foot", keyword);
        break;

        /* month down user */
    case 8:
        build_info(4, grpname);
        if (uhead != NULL)
            qs_list_down();
        if (!(getacookie("monthdn.body", &cookie) && COOKIE[0])) {
            readcookies("monthdn.body");
            getacookie("monthdn.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%smonthdn.head", keyword);
        print_down();
        show_text(msgcode, "%smonthdn.foot", keyword);
        break;

        /* alltime up user */
    case 3:
        build_info(1, grpname);
        if (uhead != NULL)
            qs_list_up();
        if (!(getacookie("alup.body", &cookie) && COOKIE[0])) {
            readcookies("alup.body");
            getacookie("alup.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%salup.head", keyword);
        print_up();
        show_text(msgcode, "%salup.foot", keyword);
        break;

        /* alltime down user */
    case 4:
        build_info(1, grpname);
        if (uhead != NULL)
            qs_list_down();
        if (!(getacookie("aldn.body", &cookie) && COOKIE[0])) {
            readcookies("aldn.body");
            getacookie("aldn.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%saldn.head", keyword);
        print_down();
        show_text(msgcode, "%saldn.foot", keyword);
        break;

        /* NUKE top */
    case 11:
        build_info(5, grpname);
        if (uhead != NULL)
            qs_list_up();
        show_text(msgcode, "%snuketop.head", keyword);
        print_nuke();
        show_text(msgcode, "%snuketop.foot", keyword);
        break;

        /* alltime up group */
    case 9:
        accum_stats(1);
        if (ghead != NULL)
            qs_list_gup();
        if (!(getacookie("gpal.body", &cookie) && COOKIE[0])) {
            readcookies("gpal.body");
            getacookie("gpal.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%sgpal.head", keyword);
        output_grouptops();
        show_text(msgcode, "%sgpal.foot", keyword);
        break;

        /* week up group */
    case 10:
        accum_stats(2);
        if (ghead != NULL)
            qs_list_gup();
        if (!(getacookie("gpwk.body", &cookie) && COOKIE[0])) {
            readcookies("gpwk.body");
            getacookie("gpwk.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%sgpwk.head", keyword);
        output_grouptops();
        show_text(msgcode, "%sgpwk.foot", keyword);
        break;

        /* week down group */
    case 12:
        accum_stats(2);
        if (ghead != NULL)
            qs_list_gdn();
        if (!(getacookie("gpwd.body", &cookie) && COOKIE[0])) {
            readcookies("gpwd.body");
            getacookie("gpwd.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%sgpwd.head", keyword);
        output_groupdown();
        show_text(msgcode, "%sgpwd.foot", keyword);
        break;

        /* all down group */
    case 13:
        accum_stats(1);
        if (ghead != NULL)
            qs_list_gdn();
        if (!(getacookie("gpad.body", &cookie) && COOKIE[0])) {
            readcookies("gpad.body");
            getacookie("gpad.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%sgpad.head", keyword);
        output_groupdown();
        show_text(msgcode, "%sgpad.foot", keyword);
        break;

        /* month up group */
    case 14:
        accum_stats(3);
        if (ghead != NULL)
            qs_list_gup();
        if (!(getacookie("gpmu.body", &cookie) && COOKIE[0])) {
            readcookies("gpmu.body");
            getacookie("gpmu.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%sgpmu.head", keyword);
        output_grouptops();
        show_text(msgcode, "%sgpmu.foot", keyword);
        break;

        /* month down group */
    case 15:
        accum_stats(3);
        if (ghead != NULL)
            qs_list_gdn();
        if (!(getacookie("gpmd.body", &cookie) && COOKIE[0])) {
            readcookies("gpmd.body");
            getacookie("gpmd.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%sgpmd.head", keyword);
        output_groupdown();
        show_text(msgcode, "%sgpmd.foot", keyword);
        break;

        /* day up group */
    case 16:
        accum_stats(4);
        if (ghead != NULL)
            qs_list_gup();
        if (!(getacookie("gpdu.body", &cookie) && COOKIE[0])) {
            readcookies("gpdu.body");
            getacookie("gpdu.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%sgpdu.head", keyword);
        output_grouptops();
        show_text(msgcode, "%sgpdu.foot", keyword);
        break;

        /* day down group */
    case 17:
        accum_stats(4);
        if (ghead != NULL)
            qs_list_gdn();
        if (!(getacookie("gpdd.body", &cookie) && COOKIE[0])) {
            readcookies("gpdd.body");
            getacookie("gpdd.body", &cookie);
        }
        gl_auto_check_strcpy(statsline, COOKIE, sizeof(statsline));
        show_text(msgcode, "%sgpdd.head", keyword);
        output_groupdown();
        show_text(msgcode, "%sgpdd.foot", keyword);
        break;

    }
    /* destroy the linked lists */
    uptr = uhead;
    while (uptr) {
        utmp = uptr->next;
        free(uptr);
        uptr = utmp;
    }
    gptr = ghead;
    while (gptr) {
        gtmp = gptr->next;
        free(gptr);
        gptr = gtmp;
    }
    ghead = NULL;
    uhead = NULL;
}

void site_traffic(int msgcode)
{
    struct dirent *dn;
    DIR *dirg;
    double total_kbytes_up = 1, total_kbytes_dn = 1;
    time_t total_seconds_up = 1L, total_seconds_dn = 1L;
    double week_kbytes_up = 1, week_kbytes_dn = 1;
    time_t week_seconds_up = 1L, week_seconds_dn = 1L;
    double day_kbytes_up = 1, day_kbytes_dn = 1;
    time_t day_seconds_up = 1L, day_seconds_dn = 1L;
    double month_kbytes_up = 1, month_kbytes_dn = 1;
    time_t month_seconds_up = 1L, month_seconds_dn = 1L;
    unsigned int total_files_up = 0, total_files_dn = 0;
    unsigned int week_files_up = 0, week_files_dn = 0;
    unsigned int day_files_up = 0, day_files_dn = 0;
    unsigned int month_files_up = 0, month_files_dn = 0;
    char userpath[MAXPATHLEN];
    int i;

    gl_auto_check_sprintf(userpath, sizeof(userpath), "%s/users", datapath);
    dirg = opendir(userpath);
    if (!dirg) {
        stringreply(msgcode, 299, 0, userpath);
        /*reply(msgcode, "!HCan't read user directory %s.!0", userpath); */
        return;
    }
    while ((dn = readdir(dirg))) {
        gl_auto_check_sprintf(userpath, sizeof(userpath), "%s/users/%s", datapath, dn->d_name);
        if (invaliduser(dn->d_name, 0))
            continue;
        if (load_userfile(dn->d_name))
            continue;
        for (i = 0; i < 10; i++) {
            total_kbytes_up += ug.statsection[i].bytes_up;
            total_seconds_up += ug.statsection[i].seconds_up;
            total_kbytes_dn += ug.statsection[i].bytes_down;
            total_seconds_dn += ug.statsection[i].seconds_down;
            week_kbytes_dn += ug.statsection[i].bytes_down_wk;
            week_seconds_up += ug.statsection[i].seconds_up_wk;
            week_kbytes_up += ug.statsection[i].bytes_up_wk;
            week_seconds_dn += ug.statsection[i].seconds_down_wk;
            day_kbytes_up += ug.statsection[i].bytes_up_day;
            day_seconds_up += ug.statsection[i].seconds_up_day;
            day_kbytes_dn += ug.statsection[i].bytes_down_day;
            day_seconds_dn += ug.statsection[i].seconds_down_day;
            month_kbytes_up += ug.statsection[i].bytes_up_month;
            month_seconds_up += ug.statsection[i].seconds_up_month;
            month_kbytes_dn += ug.statsection[i].bytes_down_month;
            month_seconds_dn += ug.statsection[i].seconds_down_month;
            total_files_up += ug.statsection[i].files_up;
            total_files_dn += ug.statsection[i].files_down;
            week_files_up += ug.statsection[i].files_up_wk;
            week_files_dn += ug.statsection[i].files_down_wk;
            day_files_up += ug.statsection[i].files_up_day;
            day_files_dn += ug.statsection[i].files_down_day;
            month_files_up += ug.statsection[i].files_up_month;
            month_files_dn += ug.statsection[i].files_down_month;
        }
    }
    if (total_kbytes_up < 0)
        total_kbytes_up = 0;
    if (total_kbytes_dn < 0)
        total_kbytes_dn = 0;
/*  if (total_files_up < 0) total_files_up = 0;
  if (total_files_dn < 0) total_files_dn = 0; */
    if (total_seconds_up < 0)
        total_seconds_up = 1L;
    if (total_seconds_dn < 0)
        total_seconds_dn = 1L;
    show_text(msgcode, "traffic.head");
    lreply(msgcode, "!E| !DTotal Uploads   !F| !H%6d !F|!H%8.f !F|!H%10.1f !E|", total_files_up, calc_display_val(total_kbytes_up, sizeindex),
           calc_display_val(total_kbytes_up, speedindex) / total_seconds_up);
    lreply(msgcode, "!E| !DTotal Downloads !F| !H%6d !F|!H%8.f !F|!H%10.1f !E|", total_files_dn, calc_display_val(total_kbytes_dn, sizeindex),
           calc_display_val(total_kbytes_dn, speedindex) / total_seconds_dn);
    lreply(msgcode, "!E| !DMonth Uploads   !F| !H%6d !F|!H%8.f !F|!H%10.1f !E|", month_files_up, calc_display_val(month_kbytes_up, sizeindex),
           calc_display_val(month_kbytes_up, speedindex) / month_seconds_up);
    lreply(msgcode, "!E| !DMonth Downloads !F| !H%6d !F|!H%8.f !F|!H%10.1f !E|", month_files_dn, calc_display_val(month_kbytes_dn, sizeindex),
           calc_display_val(month_kbytes_dn, speedindex) / month_seconds_dn);
    lreply(msgcode, "!E| !DWeek Uploads    !F| !H%6d !F|!H%8.f !F|!H%10.1f !E|", week_files_up, calc_display_val(week_kbytes_up, sizeindex),
           calc_display_val(week_kbytes_up, speedindex) / week_seconds_up);
    lreply(msgcode, "!E| !DWeek Downloads  !F| !H%6d !F|!H%8.f !F|!H%10.1f !E|", week_files_dn, calc_display_val(week_kbytes_dn, sizeindex),
           calc_display_val(week_kbytes_dn, speedindex) / week_seconds_dn);
    lreply(msgcode, "!E| !DDay Uploads     !F| !H%6d !F|!H%8.f !F|!H%10.1f !E|", day_files_up, calc_display_val(day_kbytes_up, sizeindex),
           calc_display_val(day_kbytes_up, speedindex) / day_seconds_up);
    lreply(msgcode, "!E| !DDay Downloads   !F| !H%6d !F|!H%8.f !F|!H%10.1f !E|", day_files_dn, calc_display_val(day_kbytes_dn, sizeindex),
           calc_display_val(day_kbytes_dn, speedindex) / day_seconds_dn);
    show_text(msgcode, "traffic.foot");
    if (dirg)
        closedir(dirg);
}
