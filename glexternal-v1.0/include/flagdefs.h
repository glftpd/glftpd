#ifndef FLAGDEFS_H_INCLUDED
#define FLAGDEFS_H_INCLUDED

#include <string.h>

enum
{ 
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
_ANONYMOUS_};

struct levels_struct 
{
  int type;
  char flag;
};

/*int has_type(char *flags,int flag)
{
	return (strchr(flags,levels[flag].flag)==NULL) ? 1 : 0;
}*/
int flag_type(char flag);
int has_access(char *command, int quiet, int argstart, struct aclmember *altentry);
int has_type(char *flags, int type);

#endif // FLAGDEFS_H_INCLUDED
