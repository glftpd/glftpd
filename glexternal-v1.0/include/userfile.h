#ifndef USERFILE_H_INCLUDED
#define USERFILE_H_INCLUDED

#include <sys/param.h> 
#include <time.h>

#define MAX_CUSTOM	50
#define MAX_FLAGS	50
#define MAX_ARGS	30
#define MAX_KYLEN	20

struct USERSTATS {
  long long  credits;		/* User credits */
  short int ratio;
  unsigned int files_up;           	/* Total # files upped */
  unsigned long long  bytes_up;      /* Total # bytes upped */
  time_t seconds_up;         	/* Total # seconds spent uploading */
  unsigned int files_down;         	/* Total # files downed */
  unsigned long long  bytes_down;    /* Total # bytes downed */
  time_t seconds_down;       	/* Total # seconds spent downloading */
  unsigned int files_up_wk;        	/* Total # files upped (week) */
  unsigned long long  bytes_up_wk;   /* Total # bytes upped (week) */
  time_t seconds_up_wk;      	/* Total # seconds spent uploading */
  unsigned int files_down_wk;      	/* Total # files downed (week) */
  unsigned long long  bytes_down_wk; /* Total # bytes downed (week) */
  time_t seconds_down_wk;    	/* Total # seconds spent downloading (week) */
  unsigned int files_up_day;
  unsigned long long  bytes_up_day;
  time_t seconds_up_day;
  unsigned int files_down_day;
  unsigned long long  bytes_down_day;
  time_t seconds_down_day;
  unsigned int files_up_month;
  unsigned long long  bytes_up_month;
  time_t seconds_up_month;
  unsigned int files_down_month;
  unsigned long long  bytes_down_month;
  time_t seconds_down_month;
  time_t last_nuked;
  unsigned int times_nuked;
  unsigned long long bytes_nuked;
};

struct IPS {
    char host[100];		/* Hostname / IP */
    int is_dns;
    struct IPS *next;
};

struct UF {
  char   name[24];		/* Username */
  short int wkly_sec;
  unsigned long weekly_allotment;
  signed int idle_time;
  unsigned long traffic_down;	/* Throughput on downloads allowed */
  unsigned long traffic_up;	/* Throughput on uploads allowed */
  short int inhour;	      
  short int outhour;		/* time when the user can log in */
  char   flags[MAX_FLAGS];
  char   tagline[64];		/* The user's tagline */
  char   startup_dir[65];	/* Start-up directory */
  time_t added_on;		/* Timestamp when the user was added */
  time_t expires_on;		/* Timestamp when the user will expire */
  char	 added_by[24];		/* The user that added this user */
  int	 num_logins;		/* Number of simultaneous logins allowed */
  int	 num_logins_ip;		/* Number of simultaneous logins allowed from the same IP */
  struct USERSTATS statsection[10];
  int    login_times;		/* # times logged on */  
  time_t last_on;		/* Last date online */
  int    time_limit;		/* Time limit (in minutes) */
  long   time_on_today;		/* Number of minutes spent online today */
  char   group_user[ 10 ][ 15 ];  /* Groups this user belongs to */
  short int group_admin[ 10 ];	/* Admin of the group ? */ 
  char   group_priv[ 10 ][ 15 ];  /* Groups this user belongs to */
  struct IPS *ip;		/* IPs allowed for this login */
  char   custom[MAX_CUSTOM];
  int max_downloads;		/* maximum simultaneous downloads allowed */
  int max_uploads;		/* maximum simultaneous uploads allowed */
};	       

struct USERRECORD {
	char keyword[MAX_KYLEN];
	char *arg[MAX_ARGS];
};

int copy_user(struct UF *dst, struct UF *src);
void clear_user_struct(struct UF *user);

int load_userfile( char *username );
int update_user( struct UF user );
char *trim( char *str );
time_t daystart( void );
time_t weekstart( void );
time_t monthstart( void );
int invaliduser( char *checkname, int hideuser );
int get_ratio(struct UF user, char *path, int section);
size_t commafmt( char *buf, int	bufsize, unsigned long N );
void wait_for_unlock ( char *username );
void unlock_userfile ( char *username );
int lock_userfile   ( char *username );
int lockload_userfile ( char *username );
void init_user(struct UF *user);

extern struct UF uf;
extern struct UF ug;


#endif // USERFILE_H_INCLUDED
