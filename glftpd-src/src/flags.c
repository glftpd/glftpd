#include <config.h>
#include "headers.h"
#include <userfile.h>
#include <extensions.h>

#include <stdio.h>
#include <string.h>
#include <flagdefs.h>
#include <ctype.h>


static struct levels_struct levels[TOTAL_FLAGS] = {
    { _SITEOP_, '1' },
    { _GADMIN_, '2' },
    { _GLOCK_, '3' },
    { _EXEMPT_, '4' },
    { _COLOR_, '5' },
    { _DELETED_, '6' },
    { _USEREDIT_, '7' },
    { _ANONYMOUS_, '8' },
    { _NUKE_, 'A' },
    { _UNNUKE_, 'B' },
    { _UNDUPE_, 'C' },
    { _KICK_, 'D' },
    { _KILL_, 'E' },
    { _TAKE_, 'F' },
    { _GIVE_, 'G' },
    { _USERS_, 'H' },
    { _IDLER_, 'I' },
    { _CUST1_, 'J' },
    { _CUST2_, 'K' },
    { _CUST3_, 'L' },
    { _CUST4_, 'M' },
    { _CUST5_, 'N' },
};

int flag_type(char flag)
{
    register int i = 0, result = -1;

    while ((i < TOTAL_FLAGS) && (result < 0)) {
        if (levels[i].flag == flag)
            result = levels[i].type;
        i++;
    }
    return result;
}

/*
char *accesscommand(char *realcommand) {

  if (*realcommand == '-')
    realcommand++;

  if (strcasecmp(realcommand, "cdpath") == 0 ||
      strcasecmp(realcommand, "alias") == 0 ||
      strcasecmp(realcommand, "unnukes") == 0 ||
      strcasecmp(realcommand, "nukes") == 0)
    return "-dirs";
  if (strcasecmp(realcommand, "nfo") == 0 ||
      strcasecmp(realcommand, "zipchck") == 0 ||
      strcasecmp(realcommand, "ziplist") == 0)
    return "-ziputils";
  if (strcasecmp(realcommand, "laston") == 0)
    return "-info";
  if (strcasecmp(realcommand, "vers") == 0)
    return "-misc";
  if (strcasecmp(realcommand, "nuketop") == 0 ||
      strcasecmp(realcommand, "wkup") == 0 ||
      strcasecmp(realcommand, "wkdn") == 0 ||
      strcasecmp(realcommand, "alup") == 0 ||
      strcasecmp(realcommand, "aldn") == 0 ||
      strcasecmp(realcommand, "gpal") == 0 ||
      strcasecmp(realcommand, "gpwk") == 0 ||
      strcasecmp(realcommand, "gpwd") == 0 ||
      strcasecmp(realcommand, "gpad") == 0 ||
      strcasecmp(realcommand, "monthup") == 0 ||
      strcasecmp(realcommand, "monthdn") == 0 ||
      strcasecmp(realcommand, "dayup") == 0 ||
      strcasecmp(realcommand, "daydn") == 0 ||
      strcasecmp(realcommand, "traffic") == 0)
    return "-stats";
  if (strcasecmp(realcommand, "tagline") == 0)
    return "-user";

  return (char *)NULL;
}
*/

void nareply(char *command)
{                               /* no access reply */
    char comfile[MAXPATHLEN];

    if (command[0] == '-')
        command++;              /* skip the - in stuff like -who, -change, etc. */
    snprintf(comfile, sizeof(comfile), "%s/misc/ad/%s", datapath, command);
    if (show_message(200, comfile) != 0)
        reply(200, " ");
    else
        stringreply(200, 22, 0);
    /*reply(200, "You do not have access to this command."); */
}

/* returns 1 if user loaded as ug has access, 0 if not */
int has_access_ug(char *command, int quiet, int argstart, struct aclmember *altentry)
{
    struct UF uftemp;
    int result;

    init_user(&uftemp);
    copy_user(&uftemp, &uf);    /* has_access only works on yourself */
    copy_user(&uf, &ug);        /* so we become that user for a second */
    result = has_access(command, quiet, argstart, altentry);
    copy_user(&uf, &uftemp);    /* now we become ourself again */
    clear_user_struct(&uftemp);

    return result;
}

/* returns 1 if user has access, 0 if not */
int has_access(char *command, int quiet, int argstart, struct aclmember *altentry)
{
    struct aclmember *entry;
    char argname[25], thisarg[30], *thisargptr;
    int argct, i, access = 1;

    entry = altentry;
    if (entry == NULL && (getaclentry(command, &entry) == NULL || entry->arg[argstart] == NULL)) {
        if (!quiet)
            nareply(command);
        return 0;
    }
    for (argct = argstart; entry->arg[argct] != NULL; argct++) {
        thisargptr = thisarg;
        gl_strncpy(thisarg, entry->arg[argct], sizeof(thisarg));
        access = 1;
        if (thisargptr[0] == '!') {     /* negate the result */
            access = 0;
            thisargptr++;       /* skip the '!' */
        }

        if (thisargptr[0] == '=') {     /* if it's a group name */
            memset(argname, '\0', sizeof(argname));
            gl_strncpy(argname, thisargptr + 1, sizeof(argname));
            for (i = 0; i < 10; i++) {
                if (!strcmp(uf.group_user[i], argname) || !strcmp(uf.group_priv[i], argname)) {
                    if (!access && !quiet)      /* if this arg was negated */
                        nareply(command);       /* give the no-access message */
                    return access;
                }
            }
        } else if (thisargptr[0] == '-') {      /* if it's a user name */
            memset(argname, '\0', sizeof(argname));
            gl_strncpy(argname, thisargptr + 1, sizeof(argname));
            if (!strcmp(uf.name, argname)) {
                if (!access && !quiet)  /* if this arg was negated */
                    nareply(command);
                return access;
            }
        } else {
            if (thisargptr[0] == '*' || has_type(uf.flags, flag_type(thisargptr[0]))) {
                if (!access && !quiet)
                    nareply(command);
                return access;
            }
        }                       /* else */
    }                           /* for */
    if (!quiet)
        nareply(command);
    return 0;
}

int has_type(char *flags, int type)
{
    register int i = 0, flag_result = 0;

    while ((flags[i]) && !(flag_result)) {
        if (flag_type(flags[i]) == type)
            ++flag_result;
        ++i;
    }

    return (flag_result);
}

static void sort_flags(char *flags)
{
    register int i, j;
    char tmp;

    for (i = 0; flags[i]; ++i)
        for (j = i + 1; flags[j]; ++j)
            if (flags[j] < flags[i]) {
                tmp = flags[i];
                flags[i] = flags[j];
                flags[j] = tmp;
            }
}

static int flag_exists(char *flags, char flag)
{
    register int result = 0, i = 0;

    while (flags[i] && (!result)) {
        if (flags[i] == flag)
            ++result;
        ++i;
    }
    return result;
}

static int valid_flag(char flag)
{
    if ((flag >= 'A' && flag <= 'Z') || (flag >= 'a' && flag <= 'z') || (flag >= '1' && flag <= '9')) {
        return 1;
    }
    return 0;
}


int add_flag(char *flags, char flag)
{
    if (!flag_exists(flags, flag)) {
        size_t newpos = strlen(flags);
        flags[newpos] = flag;
        flags[newpos + 1] = 0;
        return 1;
    }
    return 0;
}

int remove_flag(char *flags, char flag)
{
    char *tmpflags = alloca(strlen(flags) + 1);
    register int i;

    strcpy(tmpflags, "");

    if (flag_exists(flags, flag)) {
        int newpos = 0;
        for (i = 0; flags[i]; ++i) {
            if (flags[i] != flag) {
                tmpflags[newpos] = flags[i];
                newpos++;
            }
        }
        tmpflags[newpos] = 0;
        strcpy(flags, tmpflags);
        return 1;
    }
    return 0;
}

int change_flags(char *flags, char *new_flags)
{
    register int i = 0, adding = -1, status = 0;

    for (i = 0; new_flags[i]; ++i) {
        switch (toupper(new_flags[i])) {
        case '+':
            adding = 1;
            break;
        case '-':
            adding = 0;
            break;
        default:
            if (valid_flag(toupper(new_flags[i]))) {
                if (adding == 1)
                    status += add_flag(flags, toupper(new_flags[i]));
                else if (adding == 0)
                    status += remove_flag(flags, toupper(new_flags[i]));
            }
        }
    }

    sort_flags(flags);
    return status;
}
