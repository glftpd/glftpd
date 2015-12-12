#include "extensions.h"
#include "userfile.h"
#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include <flagdefs.h>
#include <acl.h>

#define TOTAL_FLAGS 17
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
};

int flag_type(char flag) {
  register int i = 0, result = -1;

  while ( (i < TOTAL_FLAGS) && (result < 0) ) {
      if ( levels[i].flag == flag )
	result = levels[i].type;
      i ++;
  }
  return result;
}

int has_access(char *command, int quiet, int argstart, struct aclmember *altentry) {
  struct aclmember *entry;
  char argname[25], noaccess[MAXPATHLEN], thisarg[30], *thisargptr;
  int argct, i, access=1;

  entry = NULL; noaccess[0] = '\0';
  if (getaclentry("-noaccess", &entry) && ARG0 != NULL) {
    strncpy(noaccess, ARG0, sizeof(noaccess));
  }
  entry = altentry;
  if (entry == NULL && (!getaclentry(command, &entry) || entry->arg[argstart] == NULL)) {
    return 0;
  }
  for(argct=argstart; entry->arg[argct] != NULL; argct++) {
    thisargptr = thisarg;
    strncpy(thisarg, entry->arg[argct], sizeof(thisarg));
    access = 1;
    if (thisargptr[0] == '!') { /* negate the result */
      access = 0;
      thisargptr++;  /* skip the '!' */
    }

    if (thisargptr[0] == '=') {  /* if it's a group name */
      memset(argname, '\0', sizeof(argname));
      strncpy(argname, thisargptr+1, sizeof(argname));
      for(i=0; i<10; i++) {
        if (!strcmp(uf.group_user[i], argname) || !strcmp(uf.group_priv[i], argname)) {
          return access;
        }
      }
    } else if (thisargptr[0] == '-') {  /* if it's a user name */
      memset(argname, '\0', sizeof(argname));
      strncpy(argname, thisargptr+1, sizeof(argname));
      if (!strcmp(uf.name, argname)) { 
          return access;
      }
    } else {
      if (thisargptr[0] == '*' || has_type(uf.flags, flag_type(thisargptr[0]))) {
        return access;
      }
    } /* else */
  } /* for */
  return 0;
}
    
int has_type(char *flags, int type) {
  register int i = 0, flag_result = 0;

  while ((flags[i]) && !(flag_result)) {
    if (flag_type(flags[i]) == type)
      ++flag_result;
    ++i;
  }

  return (flag_result);
}

static void sort_flags(char *flags) {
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

static int flag_exists(char *flags, char flag) {
  register int result = 0, i = 0;

  while (flags[i] && (!result)) {
    if (flags[i] == flag)
      ++result;
    ++i;
  }
  return result;
}

static int valid_flag(char flag) {
  if ( (flag>='A' && flag<='Z') ||
       (flag>='a' && flag<='z') ||
       (flag>='1' && flag<='9') )
     {
      return 1;
     }
  return 0;
}


int add_flag(char *flags, char flag) {
  if ( !flag_exists(flags,flag) ) {
    sprintf(flags,"%s%c",flags,flag);
    return 1;
  }
  return 0;
}

int remove_flag(char *flags, char flag) {
  char *tmpflags = alloca(strlen(flags)+1);
  register int i;

  strcpy(tmpflags,"");

  if (flag_exists(flags,flag)) {
    int newpos = 0;
    for (i = 0; flags[i]; ++i) {
      if (flags[i] != flag) {
        tmpflags[newpos] = flags[i];
        ++newpos;
      }
    }
    tmpflags[newpos] = 0;
    strcpy(flags,tmpflags);
    return 1;
  }
  return 0;
}

int change_flags(char *flags, char *new_flags) {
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
	  if ( valid_flag(toupper(new_flags[i])) ) {
	      if ( adding == 1 )
		status += add_flag(flags,toupper(new_flags[i]));
	      else if ( adding == 0 )
		status += remove_flag(flags,toupper(new_flags[i]));
	  }
      }
  }

  sort_flags(flags);
  return status;
}
