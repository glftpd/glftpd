#include "extensions.h"
#include "userfile.h"
#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "flagdefs.h"

extern void reply (int n, char *fmt,...);
extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern int has_type(char *flags, int type);

int flag_type(char flag) {
  register int i = 0, result = -1;

  while ( (i < TOTAL_FLAGS) && (result < 0) ) {
      if ( levels[i].flag == flag )
	result = levels[i].type;
      i ++;
  }
  return result;
}

void nareply(char *thefile) {
/*  if (*thefile) {
    show_message(200, thefile);
    reply(200, " ");
  } else */
    reply(200, "You do not have access to this command.");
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
    if (!quiet)
      nareply(noaccess);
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
          if (!access && !quiet)  /* if this arg was negated */
            nareply(noaccess);	  /* give the no-access message */
          return access;
        }
      }
    } else if (thisargptr[0] == '-') {  /* if it's a user name */
      memset(argname, '\0', sizeof(argname));
      strncpy(argname, thisargptr+1, sizeof(argname));
      if (!strcmp(uf.name, argname)) { 
          if (!access && !quiet)  /* if this arg was negated */
            nareply(noaccess);
          return access;
      }
    } else {
      if (thisargptr[0] == '*' || has_type(uf.flags, flag_type(thisargptr[0]))) {
        if (!access && !quiet)
          nareply(noaccess);
        return access;
      }
    } /* else */
  } /* for */
  if (!quiet)
    nareply(noaccess);
  return 0;
}
    
int has_type(char *flags, int type) {
  register int i = 0, flag_result = 0;

  while ( (i < strlen(flags)) && (flag_result == 0) ) {
      if ( flag_type(flags[i]) == type)
	flag_result++;
      i++;
    }

  return (flag_result);
}

static void sort_flags(char *flags) {
  register int i, j;
  char tmp;

  for ( i = 0; i < strlen(flags); i++ )
    for ( j = i+1; j < strlen(flags); j++ )
      if ( flags[j] < flags[i] ) {
	  tmp = flags[i];
	  flags[i] = flags[j];
	  flags[j] = tmp;
      }
}

static int flag_exists(char *flags, char flag) {
  register int result = 0, i = 0;

  while ( i < strlen(flags) && (!result) ) {
      result = (flags[i] == flag);
      i++;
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

  if ( flag_exists(flags,flag) ) {
      for (i = 0; i < strlen(flags); i++)
	if ( flags[i] != flag )
	  sprintf(tmpflags,"%s%c",tmpflags,flags[i]);
      strcpy(flags,tmpflags);
      return 1;
  } 
  return 0;
}

int change_flags(char *flags, char *new_flags) {
  register int i = 0, adding = -1, status = 0;

  for ( i = 0; i < strlen(new_flags); i++ ) {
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
