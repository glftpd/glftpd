#ifndef HEADERS_H
#define HEADERS_H

#include <dirent.h>

#include "extensions.h"

#include "gl_globals.h"

#include "gl_grp.h"
#include "gl_pwd.h"
#include "groupfile.h"
#include <setjmp.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <signal.h>
#include <netinet/in.h>

#include "tlsutil.h"

//#include "gl_globals.h"
extern char *errmsgs[20];
extern char *home;              //from glob.c
extern char *optarg;            //getopt thingie
extern const char *sizeunits[];
extern const char *speedunits[];
extern char ascii_sendbuffer[ASCII_TRANSFER_BUFSIZE];
extern char authuser[255];
extern char botscript_path[MAXPATHLEN];
extern char currentdir[MAXPATHLEN];
extern char datapath[MAXPATHLEN];
extern char defhomedir[255];
extern char dhmbuf[20];
extern char envsection[60];
extern char file_dl_count;
extern char grp_path[MAXPATHLEN];
extern char hmsbuf[32];
extern char hostname[FQDN_LEN + 1];
extern char icandositestat;
extern char lldhmbuf[64];
extern char maxstars;
extern char newusername[24];
extern char pwd_path[MAXPATHLEN];
extern char remotehost[FQDN_LEN + 1];   /* Remote hostname */
extern char remoteip[INET6_ADDRSTRLEN];
extern char switches[30];
extern int ignore_recursive_dirlist;
extern char use_dir_size;
extern int botscript_all_characters;
extern float free_space;
extern float free_space_gib;
extern gid_t groupid;
extern int CSECTION;
extern int PID;
extern int SECTION, CSECTION;
extern int cepr_on;
extern int color_mode;
extern int connection_adduser;
extern int connection_lost;     /* Lastonline identifier */
extern int connection_nuked;
extern int connection_timeout;  /* Lastonline identifier */
extern int datacmdmode;
extern int hide_incomplete_file_size;
extern int dl_incomplete;
extern int debug;
extern int delaying;
extern int dl_this_call;
extern int euro;
extern int h_errno;
extern int logged_in;
extern int logging;
extern int loglogins;
extern int max_users;           /* Max number of users allowed on + exempt */
extern int maxtimeout;
extern int nocolorformat;
extern int non_exempt;
extern int optopt;
extern int send_xdupe;
extern int xdupe_file_check;
extern int sscn_on;
extern int timeout;
extern int total_sim_downloads;
extern int total_sim_uploads;

extern const struct addrinfo hints;
extern int resolve_dns;

enum TRANSFLAG {
    TRANSFLAG_EMPTY = 0,
    TRANSFLAG_DOWNLOAD = 1,
    TRANSFLAG_UPLOAD = 2,
    TRANSFLAG_DIRLIST = 3
};

enum ZIPCHECK_STATUS {
    ZIPCHECK_STATUS_OK = 0,
    ZIPCHECK_STATUS_ABORT = 1,
    ZIPCHECK_STATUS_ERROR = 2,
    ZIPCHECK_STATUS_KILLED = 3
};

extern int transflag;

extern int type;
extern int ul_this_call;
extern int usecolor;
extern int usedefault;
extern int yyerrorcalled;
extern int zonecorr;
extern long dlbytes_this_call;
extern long ulbytes_this_call;
extern off_t byte_count;
#define URGCATCH_NONE 0
#define URGCATCH_XFER 1
#define URGCATCH_LIST 2

extern volatile sig_atomic_t urgcatch_active;
extern sigjmp_buf urgcatch_list;
extern sigjmp_buf urgcatch;
extern sigset_t block_sigmask;  /* defined in sigfix.c */
extern struct GF gf;
extern struct ONLINE *online;
extern struct ONLINE_EXT *online_ext;
extern struct cookie_struct cc;
extern struct custscript *cscript_head;
extern struct gr_file_entry *__grf_head;
extern struct passwd *pw;
extern struct sockaddr_storage data_dest;
extern const struct addrinfo hints_num;
extern time_t logintime;
extern time_t online_idle;
extern time_t online_login;
extern time_t online_xfer;
extern uid_t userid;
extern unsigned int sizeindex;
extern unsigned int speedindex;
extern unsigned long long restart_point;
extern int logging_initialized;
extern char *globerr;
extern struct stringnode *strings_head;

int dataconn(char *name, off_t size, enum DATA_CONN_DIRECTION direction, int *xfer_type, char *xfer_addr);
FILE *glftpd_popen(const char *command, int count, ...);
FILE *glftpd_tokenize_popen(char *command, int count, ...);
char **ftpglob(register char *v);
char *fgetsx(char *buf, int cnt, FILE * f);
char *getgroup(gid_t gid);
char *getuser(uid_t uid);
int gl_getline(char *s, int n);
char *gl_real_path(const char *pathname, char *result, int sresolv);
char *normalize_addr(char *addr, char *result, unsigned int ressize);
char *renamefrom(char *name);
char *restrict_home(char *file, char *dest);
char *rfc931(struct sockaddr *rmt_sin, socklen_t rmt_len, struct sockaddr *our_sin, socklen_t our_len, int itimeout);
char *secure_pass(char *, struct aclmember *);
char *strip_homedir(char *);
char *trim(char *str);
double calc_time(int pid);
float calc_display_val(unsigned long long kbytes, unsigned int index);
float calc_display_val_signed(signed long long kbytes, unsigned int index);
void check_for_cmd(void);
int add_dupe(char *addfilename);
int add_oneliner(char *oneliner);
int add_request(char *request);
int adduser(int msgcode, char *groupname, char *args);
int blkfree(char **av0);
int change_flags(char *flags, char *new_flags);
int check_dupe(char *file_to_check);
int check_file(char *name, uint32_t filecrc, int interactive, enum ZIPCHECK_STATUS status);
const char *expand_privpath_rule(const char *raw, char *buf, size_t bufsize);
struct dir_priv_child {
    char *name;
    int allowed;
};
struct dir_hidden_rule {
    struct aclmember *entry;
    const char *sub_prefix;
    size_t sub_len;
};
struct dir_acl_filter {
    int fallback;
    int priv_default;
    struct dir_priv_child *priv_children;
    size_t priv_count;
    size_t priv_cap;
    struct dir_hidden_rule *hidden_rules;
    size_t hidden_count;
    size_t hidden_cap;
};
void dir_acl_filter_init(struct dir_acl_filter *f, const char *dirname);
void dir_acl_filter_free(struct dir_acl_filter *f);
int dir_acl_filter_allow(const struct dir_acl_filter *f, const char *name);
int check_gpath(const char *checkpath);
int check_home(const char *dirpath);
int check_ip(char *testip, int *dns_ip, long *maxcidrbits);
int check_lfile(const char *checkfile, const char *dirname);
int check_noretrieve(char *name);
int check_simul(char *name, int num);
int check_tagline(void);
int check_user_ip_list(char *host_name, char *host_ip, char *auth_user);
int chpass(int msgcode, char *args);
int close_files(void);
int compare(const char *wildcard, const char *filename, int csens);
int comparedir(char *wildcard, char *filename, int csens);
int custom_cmd(int msgcode, char *cbuf, struct aclmember *entry);
int cwd(char *path);
int cwdx(char *reqdir, char *numtimes);
int delay_signaling(void);
int delcmd(char *name);
void del_confine_path(const char *name, int islnk, char *result);
int deluser(int msgcode, char *args);
int display_file(int msgcode, char *showname);
int enable_signaling(void);
int endpwent(void);
int first_gadmin_group(char *groupname);
int flag_type(char x);
int fn_check(char *name);
int fputsx(char *s, FILE * stream);
int ftpd_pclose(FILE * iop);
int get_credit_section(char *cwd);
int get_sect_name(char *cwd, char *name);
int get_section(char *cwd);
int get_user_ip(char *num, char *result);
int getnormalizednameinfo(const struct sockaddr *sa, socklen_t salen, char *host, size_t hostlen, char *serv, size_t servlen, int flags);
int gfchange(int msgcode, char *args, int quiet);
int gfchange_all(char *incoming);
int gfchange_mult(char *incoming);
int gl_set_proto_options(int sock, int lowdelay, int throughput, unsigned int fam, int nopush);
int glrename(char *source, char *dest);
int gr_close(void);
int gr_lock(void);
int gr_open(int mode);
int gr_remove(char *name);
int gr_rewind(void);
int gr_unlock(void);
int gr_update(struct gl_group *grent);
int group_rename(int msgcode, char *args);
int groupadd(int msgcode, char *args);
int groupdel(int msgcode, char *args);
int has_access(char *command, int quiet, int argstart, struct aclmember *altentry);
int has_access_ug(char *command, int quiet, int argstart, struct aclmember *altentry);
int has_access_user(char *command, char *name);
int has_type(char *flags, int type);
int homedir(int msgcode, int quiet, char *user, char *value);
int howmanygrp(gid_t which);
int howmanytimes(char *which);
int in_timeframe(short int, short int);
int is_numeric(char *str);
int isgroup(char *whichgrp, char check_private, char check_priv_restrict, int check_case);
int isingroup(char *whichgrp);
int invaliduser(char *checkname, int hideuser);
int killuser(int msgcode, char *user);
int load_groupfile(char *groupname);
int load_userfile(char *username);
int lock_userfile(char *username);
int gl_lock_file(const char *path);
void gl_unlock_file(const char *path);
int lockload_groupfile(char *groupname);
int lockload_userfile(char *username);
int ls(CONN * ls_conn, char *cmd, int nls);
int makedir(char *name);
int match(char *s, char *p);
int matchidentcidr(char *check, char *base, long maxcidrbits);
int maxingroup(int grpid, char *whichgroup);
int mfmtcmd(char *arg);
int msg_waiting(int inbox);
int nuke(int msg, char *args);
int open_files(void);
int passive(int pasv_mode, unsigned int af);
int putgrent(struct gl_group *g, FILE * f);
int putpwent(struct passwd *p, FILE * f);
int pw_adduser(int msgcode, char *username, char *pass);
int pw_close(void);
int pw_lock(void);
int pw_open(int mode);
int pw_remove(char *name);
int pw_rewind(void);
int pw_unlock(void);
int pw_update(struct passwd *pwent);
int read_stringfile(char *filename);
int readacl(char *aclpath);
int readcookies(char *aclpath);
int readd(int msgcode, char *args);
int removedir(char *name);
int renamecmd(char *from, char *to);
int renuser(int msgcode, char *args);
int request_filled(char *arg);
int retrieve(char *name);
int rights_check(char *right, char *name, int strip);
int rights_check_ug(char *right, char *name, int strip);
int run_pre_check(char *file_to_check);
int send_msg(int msgcode, char *msgstr, int send_reply);
int setpwent(void);
int show_file(int msgcode, char *showname);
int show_lastonline(int msgcode, char *args);
int show_log(int msgcode, char *args, char *logname);
int show_message(int msgcode, char *msgname);
int show_oneliners(int msgcode);
int show_requests(int msgcode);
int show_text(int msgcode, char *fmt, ...) __attribute__((format(printf, 2, 3)));
int sitewipe(int msgcode, char *name);
int statsection_match(char *wildcard, char *path);
int store(char *name, char *mode, int unique);
int string_has_no_null(char *str, int len);
int strncasecmp(const char *s1, const char *s2, size_t n);
int total_users(void);
int ufchange(int msgcode, char *args, int quiet);
int update_groupfile(struct GF group);
int upper(register char *s);
int userlist(int msgcode);
int userpass(int msgcode, int chpass, char *args);
int users_online(int hide);
int validip(char *host_name, char *host_ip, char *auth_user);
int yyparse(void);
size_t commafmt(char *buf, int bufsize, unsigned long n);
ssize_t glsendfile(int out_fd, int in_fd, off_t * offset, size_t count);
struct aclcookie *getacookie(char *keyword, struct aclcookie **next);
struct aclmember *getaclentry(const char *keyword, struct aclmember **next);
struct gl_group *getgroupid(int gid);
struct gl_group *gr_locate(char *name);
struct gl_group *gr_next(void);
struct gl_group *sgetgrent(char *buf);
struct passwd *get_pw_uid(uid_t uid);
struct passwd *getpwent(void);
struct passwd *getpwnam(const char *name);
struct passwd *pw_locate(char *name);
struct passwd *pw_next(void);
struct passwd *sgetpwent(char *buf);
time_t daystart(void);
time_t monthstart(void);
time_t weekstart(void);
unsigned long get_global_rate(char *path, int direction);
void add_lastonline(void);
void addip(int msgcode, char *args);
void attach(char *dest, const char *dirname, const char *name);
void botscript_exec(const char *type, const char *arg);
void botscript_exec2(const char *type, const char *arg, const char *arg2);
void changegroupadmin(int msgcode, char *argus);
void check_rate(char *path, unsigned long user_rate, int direction);
void chpgroup(int msgcode, char *argus);
void cleanup_acl(void);
void process_pending_reload(void);
void clear_pid(void);
void colorformat(CONN * conn, const char *outbuf);
void cookiefmt(int msgcode, char *inbuf, char *outbuf, size_t outsize, struct stat *st);
void del_msgs();
void delete_dupe(char *file_to_delete, int report);
void delip(int msgcode, char *args);
void display_flags(char *username);
void dologout(int status);
void dupelog(char *name);
void errorlog(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void fatal(char *s);
void fill_data_dest(char *host, char *port);
int validate_and_fill_data_dest(const char *cmd_name, char *host, char *port);
int is_loopback_sockaddr(const struct sockaddr *sa);
int is_private_sockaddr(const struct sockaddr *sa);
int get_sockaddr_port(const struct sockaddr *sa);
int is_local_server_sockaddr(const struct sockaddr *sa);
int get_deny_fxp_loopback(void);
int get_deny_fxp_private(void);
int get_fxp_min_port(void);
void get_sect_name_from_num(int section, char *name);
void give_credits(int msgcode, char *args);
void groupinfo(int msgcode, char *args);
void hms_format(time_t dirtime);
void init_cookie(void);
void list(char *path, int nls);
void list_available_groups(int msgcode);
void list_groups(int msgcode);
void list_nukes(int msgcode, char *numtimes);
void list_unnukes(int msgcode, char *numtimes);
void ll_hms_format(time_t dirtime);
void load_environ(int complete);
void load_groups(void);
void load_sysconfig(void);
void load_users(void);
void log_wtmp(char *fmt, ...) __attribute__((format(printf, 1, 2)));

enum DEBUGLEVEL {
    DEBUGLEVEL_BASIC,           // 0
    DEBUGLEVEL_DIRLOG,
    DEBUGLEVEL_ALARM,
    DEBUGLEVEL_ALLINPUT,
    DEBUGLEVEL_SSL,
    DEBUGLEVEL_IP,
    DEBUGLEVEL_USERFILE,
    DEBUGLEVEL_TRANSFER,
    DEBUGLEVEL_CRASH,
    DEBUGLEVEL_TRANSFER_DETAILS,
    DEBUGLEVEL_SPEED,
    DEBUGLEVEL_SIGNAL,
    DEBUGLEVEL_ERROR,           // 12
    DEBUGLEVEL_MAX              // must be last
};

#ifdef DEFINE_GLOBAL_OBJECTS
int debug_levels[DEBUGLEVEL_MAX] = { };

const char *debug_level_names[DEBUGLEVEL_MAX] = {
    "basic",
    "dirlog",
    "alarm",
    "allinput",
    "ssl",
    "ip",
    "userfile",
    "transfer",
    "crash",
    "transfer_details",
    "speed",
    "signal",
    "error",
};
#else
extern const char *debug_level_names[DEBUGLEVEL_MAX];
extern int debug_levels[DEBUGLEVEL_MAX];
#endif

void log_debug_msg(enum DEBUGLEVEL debuglevel, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
#define log_debug(lvl, ...) \
    do { \
        enum DEBUGLEVEL _gl_dl = (lvl); \
        if (__builtin_expect(logging_initialized && debug_levels[_gl_dl] > 0, 0)) \
            log_debug_msg(_gl_dl, __VA_ARGS__); \
    } while (0)
void log_debug_va(enum DEBUGLEVEL debuglevel, const char *fmt, va_list argp);
void loginlog(char *fmt, ...) __attribute__((format(printf, 1, 2)));
void lreply(int n, char *fmt, ...) __attribute__((format(printf, 2, 3)));
void lreply_always(int n, char *fmt, ...) __attribute__((format(printf, 2, 3)));
void lreply_noflush(int n, char *fmt, ...) __attribute__((format(printf, 2, 3)));
void mode_string(unsigned short mode, char *str);
void nack(char *s);
void nareply(char *command);
void nukelog_edit(char *dirpath, char *unnuker, char *reason);
void nukelog_update(char *nuker, char *nukee, int mult, float bytes, char *nukedir, char *reason);
void pass(char *passwd);
void perror_reply(int code, char *string);
void print_trace(void);
void purge_users(int msgcode, char *username);
void pwd(void);
void read_msgs(int msgcode, int inbox);
void reply(int n, char *fmt, ...) __attribute__((format(printf, 2, 3)));
void reply_flush(void);
void reply_noflush(int n, char *fmt, ...) __attribute__((format(printf, 2, 3)));
void requestlog(char *fmt, ...) __attribute__((format(printf, 1, 2)));
void save_msgs(int);
void seen_user(int msgcode, char *user);
void send_mult_msg(char *incoming);
void setgroup(int msgcode, char *args);
void sgroup(int msgcode, char *argus);
void show_bytes(int msgcode, int maxlines);
void show_help(int msgcode, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void show_newx(int msgcode, char *reqdir, char *numtimes);
void show_stats(int use_lreply);
void show_userfile(int msgcode, char *user);
void show_xdupe(char *fullname, int replymode);
void show_xferstats(int msgcode, char *args);
void showgroup(int msgcode, char *args);
void showuser(int msgcode, char *username);
void site_stats(int code, int stat, char *args);
void sitedupe(int msgcode, char *search_str);
void sitefdupe(int msgcode, char *dupename);
void slocate(int msgcode, char *string);
void statcmd(void);
void statfilecmd(char *filename);
void stringreply(int msgcode, int stringnum, char lreply_only, ...);
void strrep(char *str, char c_old, char c_new);
void sysoplog(char *fmt, ...) __attribute__((format(printf, 1, 2)));
void transferlog(char *fmt, ...) __attribute__((format(printf, 1, 2)));
void take_credits(int msgcode, char *args);
void unlock_groupfile(char *groupname);
void unlock_userfile(char *username);
void update(char *dir, char silent);
void user(char *name);
void who(int msgcode, int mode);
void xferlog(char *fmt, ...) __attribute__((format(printf, 1, 2)));
void yyerror(char *s);
int groupdesc(int msgcode, char *args);
int list_deleted_users(int msgcode);
void site_traffic(int msgcode);
void send_glob_msg(char *incoming);
void send_grp_msg(char *incoming);
int unnuke(int msgcode, char *args);
int ufchange_mult(char *incoming);
int ufchange_all(char *incoming);
int ufchange_grp(char *incoming);
void list_detail(int msgcode, char *args);
void get_xdupemode(void);
void set_xdupemode(char *mode);
char *GetGlVersion(void);
void free_dnlist(struct dirent **dn_list, int count);

#endif
