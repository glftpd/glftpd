#ifndef GROUPFILE_H_INCLUDED
#define GROUPFILE_H_INCLUDED

#include <sys/param.h>

#define MAX_GARGS        6
#define MAX_GKYLEN       20

/**
 *	expects: extern struct GF gf; 
 *		 extern char *datapath,*rootpath;
 *		 extern report_error(char *fmt,...);
 */

struct GF {
  char name[24];		/* group name */
  char custom[64];		/* group comments */
  short int slots;		/* available slots */
  short int leech_slots;	/* available leech slots */
  short int allot_slots;	/* available allot slots */
  unsigned long allot_amount;	/* max allot amount */
  char groupinfo[64];		/* group info */
  short int max_login;		/* max simul. logins */
};

struct GROUPRECORD {
  char keyword[MAX_GKYLEN];
  char *arg[MAX_GARGS];
};

int load_groupfile(char *groupname);
int update_groupfile(struct GF group);
void wait_for_gunlock(char *groupname);
void unlock_groupfile(char *groupname);
int lock_groupfile(char *groupname);
int lockload_groupfile(char *groupname);

extern struct GF gf;

#endif // GROUPFILE_H_INCLUDED
