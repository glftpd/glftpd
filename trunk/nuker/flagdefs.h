enum { 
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
