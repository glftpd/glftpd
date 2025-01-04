#include <sys/param.h>
#include <time.h>
#define MAX_CUSTOM	50
#define MAX_FLAGS	50
#define MAX_ARGS	30
#define MAX_KYLEN	20


struct USERSTATS {
    long long credits;          /* User credits */
    short int ratio;
    unsigned int files_up;      /* Total # files upped */
    unsigned long long bytes_up;        /* Total # bytes upped */
    time_t seconds_up;          /* Total # seconds spent uploading */
    unsigned int files_down;    /* Total # files downed */
    unsigned long long bytes_down;      /* Total # bytes downed */
    time_t seconds_down;        /* Total # seconds spent downloading */
    unsigned int files_up_wk;   /* Total # files upped (week) */
    unsigned long long bytes_up_wk;     /* Total # bytes upped (week) */
    time_t seconds_up_wk;       /* Total # seconds spent uploading */
    unsigned int files_down_wk; /* Total # files downed (week) */
    unsigned long long bytes_down_wk;   /* Total # bytes downed (week) */
    time_t seconds_down_wk;     /* Total # seconds spent downloading (week) */
    unsigned int files_up_day;
    unsigned long long bytes_up_day;
    time_t seconds_up_day;
    unsigned int files_down_day;
    unsigned long long bytes_down_day;
    time_t seconds_down_day;
    unsigned int files_up_month;
    unsigned long long bytes_up_month;
    time_t seconds_up_month;
    unsigned int files_down_month;
    unsigned long long bytes_down_month;
    time_t seconds_down_month;
    time_t last_nuked;
    unsigned int times_nuked;
    unsigned long long bytes_nuked;
};

struct IPS {
    char host[256];             /* Hostname / IP */
    int is_dns;
    struct IPS *next;
};

struct UF {
//make sure we cannot copy this struct
#ifdef DEBUG_SPECIAL
    const int _mark_read_only;
#endif
    char name[24];              /* Username */
    short int wkly_sec;
    unsigned long weekly_allotment;
    signed int idle_time;
    unsigned long traffic_down; /* Throughput on downloads allowed */
    unsigned long traffic_up;   /* Throughput on uploads allowed */
    short int inhour;
    short int outhour;          /* time when the user can log in */
    char flags[MAX_FLAGS];
    char tagline[64];           /* The user's tagline */
    char startup_dir[65];       /* Start-up directory */
    time_t added_on;            /* Timestamp when the user was added */
    time_t expires_on;          /* Timestamp when the user will expire */
    char added_by[24];          /* The user that added this user */
    int num_logins;             /* Number of simultaneous logins allowed */
    int num_logins_ip;          /* Number of simultaneous logins allowed from the same IP */
    struct USERSTATS statsection[10];
    int login_times;            /* # times logged on */
    time_t last_on;             /* Last date online */
    int time_limit;             /* Time limit (in minutes) */
    long time_on_today;         /* Number of minutes spent online today */
    char group_user[10][15];    /* Groups this user belongs to */
    short int group_admin[10];  /* Admin of the group ? */
    char group_priv[10][15];    /* Groups this user belongs to */
    struct IPS *ip;             /* IPs allowed for this login */
    char custom[MAX_CUSTOM];
    int max_downloads;          /* maximum simultaneous downloads allowed */
    int max_uploads;            /* maximum simultaneous uploads allowed */
};

struct USERRECORD {
    char keyword[MAX_KYLEN];
    char *arg[MAX_ARGS];
};

extern struct UF uf;
extern struct UF ug;

int copy_user(struct UF *dst, struct UF *src);
void clear_user_struct(struct UF *user);

int load_userfile(char *username);
int update_user(struct UF *user);
char *trim(char *str);
time_t daystart(void);
time_t weekstart(void);
time_t monthstart(void);
int invaliduser(char *checkname, int hideuser);
int get_dlratio(struct UF *user, char *path, int section);
int get_ulratio(struct UF *user, char *path, int section);
size_t commafmt(char *buf, int bufsize, unsigned long n);
void wait_for_unlock(char *username);
void unlock_userfile(char *username);
int lock_userfile(char *username);
int lockload_userfile(char *username);
void init_user(struct UF *user);

#define ENVIRONMENT_T_USER_LEN_C 60
#define ENVIRONMENT_T_FLAGS_LEN_C 60
#define ENVIRONMENT_T_TAGLINE_LEN_C 80
#define ENVIRONMENT_T_GROUP_LEN_C 60
#define ENVIRONMENT_T_PGROUP_LEN_C 60
#define ENVIRONMENT_T_RATIO_LEN_C 60
#define ENVIRONMENT_T_HOST_LEN_C 60
#define ENVIRONMENT_T_HOME_LEN_C 60
#define ENVIRONMENT_T_SECTION_LEN_C 60
#define ENVIRONMENT_T_SPEED_LEN_C 20
#define ENVIRONMENT_T_PID_LEN_C 20

typedef struct {
    char user[ENVIRONMENT_T_USER_LEN_C];
    char flags[ENVIRONMENT_T_FLAGS_LEN_C];
    char tagline[ENVIRONMENT_T_TAGLINE_LEN_C];
    char group[ENVIRONMENT_T_GROUP_LEN_C];
    char pgroup[ENVIRONMENT_T_PGROUP_LEN_C];
    char ratio[ENVIRONMENT_T_RATIO_LEN_C];
    char host[ENVIRONMENT_T_HOST_LEN_C];
    char home[ENVIRONMENT_T_HOME_LEN_C];
    char section[ENVIRONMENT_T_SECTION_LEN_C];
    char speed[ENVIRONMENT_T_SPEED_LEN_C];
    char glpid[ENVIRONMENT_T_PID_LEN_C];
} environment_t;

extern environment_t g_environment;

#define UID_T_UNKNOWN_C 0xFFFFFFFF
#define GID_T_UNKNOWN_C 0xFFFFFFFF
