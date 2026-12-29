#define DEFINE_GLOBAL_OBJECTS
#define _GNU_SOURCE             /*vasprintf */
#include "config.h"
#include "userfile.h"
#include "gl_pwd.h"
#include "gl_grp.h"
#include "groupfile.h"
#include "online.h"
#include "flagdefs.h"
#include "dirlog.h"
#include "alarm.h"

#include <stdarg.h>
#include <sys/param.h>
#include <syslog.h>
#include <netinet/in.h>
#include <netinet/in_systm.h>
#include <netinet/ip.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/file.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <utime.h>
#include <extensions.h>


#include "zlib-ng.h"
#ifndef AIX
#include <sys/mount.h>
#endif

#ifdef HAVE_VFS
#ifdef OSX
#include <vfs/vfs_support.h>
#else
#include <sys/vfs.h>
#endif
#endif

#define	FTP_NAMES
#include <ftp.h>
#include <arpa/inet.h>
#include <arpa/telnet.h>
#include <stdio.h>
#include <signal.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/time.h>
#include <time.h>
#include <dirent.h>
#include <setjmp.h>
#include <netdb.h>
#include <errno.h>
#include <ctype.h>
#include <string.h>
#include <strings.h>
#include <limits.h>

#include "tlsutil.h"

//for loading ssl lib
//#include <openssl/ssl.h>
//#include <openssl/x509v3.h>
//#include <openssl/err.h>
//#include <openssl/rand.h>
//#include <openssl/engine.h>

#include "headers.h"

/* internal */
struct custscript *cscript_head;

#define INET6_LOCALHOST_NORMALIZED "0000:0000:0000:0000:0000:0000:0000:0001"
struct sockaddr_storage ctrl_addr, data_source, data_dest;
struct sockaddr_storage his_addr, sock_addr;
socklen_t ctrl_addrlen, his_addrlen, dd_addrlen;

struct data_addr_pasv {
    char name[INET6_ADDRSTRLEN];
    unsigned int allow_non_local;
    unsigned int requires_non_local;
    unsigned int af;            /* address family, AF_INET or AF_INET6 */
    struct data_addr_pasv *next;
};

struct data_addr_actv {
    char name[INET6_ADDRSTRLEN];
    char **passive_name;
    unsigned int passive_name_cnt;
    unsigned int max_download_speed_kbs;
    unsigned int max_upload_speed_kbs;
    unsigned int af;            /* address family, AF_INET or AF_INET6 */
    struct data_addr_actv *next;
};

struct host_ip_dict {
    char name[FQDN_LEN + 1];
    unsigned char used;
    unsigned int ipcount;
    char **ips;
};

struct data_addr_pasv *pasv_addr = NULL;
struct data_addr_actv *active_addr = NULL;

const struct addrinfo hints_num = {
    .ai_flags = AI_NUMERICHOST,
    .ai_family = AF_UNSPEC,
    .ai_socktype = SOCK_STREAM,
    .ai_addrlen = 0,
    .ai_protocol = 0,
    .ai_addr = NULL,
    .ai_canonname = NULL,
    .ai_next = NULL
};

const struct addrinfo hints = {
    .ai_flags = 0,
    .ai_family = AF_UNSPEC,
    .ai_socktype = SOCK_STREAM,
    .ai_addrlen = 0,
    .ai_protocol = 0,
    .ai_addr = NULL,
    .ai_canonname = NULL,
    .ai_next = NULL
};

//struct aclmember *entry = NULL;

/* default paths */
char datapath[MAXPATHLEN] = "/ftp-data";
char pwd_path[MAXPATHLEN] = "/etc/passwd";
char grp_path[MAXPATHLEN] = "/etc/group";
char botscript_path[MAXPATHLEN] = "/bin/botscript";

char storepath[MAXPATHLEN], dirpath[MAXPATHLEN], receivepath[MAXPATHLEN];
char remoteip[INET6_ADDRSTRLEN] = "", ctrlip[INET6_ADDRSTRLEN] = "";
char bnchost[FQDN_LEN + 1] = "";
int bncused = 0;
char hostname[FQDN_LEN + 1] = "", remotehost[FQDN_LEN + 1] = "";
char matchdir[MAXPATHLEN], currentdir[MAXPATHLEN], pwddir[MAXPATHLEN];
char authuser[255];
char **Argv = NULL;             /* pointer to argument vector */
char *LastArgv = NULL;          /* end of argv */
char proctitle[BUFSIZ];         /* initial part of title */
int added_dupe = 0;
int ignore_recursive_dirlist = 0;       /* ignore recursive -R dirlist */
char switches[30];              /* switches for lslong */
char maxstars = 2;              /* maximum asterisks in ls arguments */
char file_dl_count = 1;         /* by default, change files' GID by +1 each time
                                   a file is downloaded */
char *temporary_user_name = NULL;

environment_t g_environment;
int logging_initialized = 0;    /* until we read glftpd.conf log to syslog */

/* static char ttyline[ 20 ]; */
/* For displaying purposes */
const char *speedunits[] = {
    "KiB/s",
    "MiB/s",
    "GiB/s",
    "TiB/s",
    "PiB/s",
    "EiB/s",
    "ZiB/s",
    "YiB/s",
    NULL
};

const char *sizeunits[] = {
    "KiB",
    "MiB",
    "GiB",
    "TiB",
    "PiB",
    "EiB",
    "ZiB",
    "YiB",
    NULL
};

unsigned int speedindex = 0;
unsigned int sizeindex = 1;

char use_dir_size = 0;
int sscn_on = 0;
int cepr_on = 0;

long dlbytes_this_call = 0L, ulbytes_this_call = 0L;
uint32_t filecrc = 0l;          /* for on-the-fly-sfv stuff */
FILE *g_uploaded_file = NULL;

int botscript_all_characters = 0;
int zonecorr = 0, max_users = 1, mmap_amount = 100, ul_buffered_write_size = 0, sendfile_size = 512;
int dolreplies = 1, resolve_dns = 1;
int seen_welcome = 0, numchk = 0, euro = 0;
int logging_out = 0;            //set to 1 during logout, for signals etc
int port_bouncer = 0, logged_in = 0, debug = 0, color_mode = 0;
int log_incoming_xfers = 0, log_outbound_xfers = 0;
int logging = 0, type, mode, transflag = TRANSFLAG_EMPTY;
int loglogins = 0;              /* 0 log all,1 log errors,2 log nothing */
int min_freespace = 10, calc_crc = 0, authenticated = 0;
int dl_this_call = 0, ul_this_call = 0, deltay = 0;
int usecolor = 0, ghostuser = 0, nocolorformat = 0;
int pasv_port_index = -1;
int active_port_index = -1;
int total_sim_downloads = -1, total_sim_uploads = -1;
int send_xdupe = 0;             /* Send extended dupe information? */
int xdupe_file_check = 0;       /* X-DUPE file check mode: 0=all, 1=skip 0-byte, 2=skip 0-byte & incomplete */
static int dlratio;
char testing_file = 0;          /* to make sure we don't run zipscript twice */
int xferlog_msec = 0;           /* xferlog in milisecs */
uint64_t diffsecs = 0, diffmsecs = 0;

#define pasv_array_size 50
#define max_pasv_binds 300
unsigned int pasv_ports[pasv_array_size][2];
unsigned int active_ports[pasv_array_size][2];

struct UF uf;
struct UF ug;
struct GF gf;
struct ONLINE *online = NULL;
struct ONLINE_EXT *online_ext = NULL;

int SECTION, CSECTION;

int logintimeout = 60;          //timeout before user logs in
int data_conn_timeout = 15;     //timeout for connect/accept and ssl_connect/ssl_accept
int data_timeout = 60;
int timeout = 900;              /* timeout after 15 minutes of inactivity */
int defaulttimeout = 900;
int maxtimeout = 7200;          /* 2 hours max */

//int data_timeout = 11;
//int timeout = 12;               /* timeout after 15 minutes of inactivity */
//int defaulttimeout = 12;

int login_attempts = 0;         /* number of failed login attempts */
int askpasswd;                  /* had user command, ask for passwd */

int stru;                       /* avoid C keyword */
int usemmap = 1;                /* memory transfers 1=on, 2=in progress */
int usedefault = MODE_PASSIVE;  /* for data transfers */
int datacmdmode = CMD_MODE_PASV;        /* for statcmd, which cmd issued passive or active */
int pdata_tls = 0;
int PID = -1;                   /* Unique process id */

int hide_incomplete_file_size = 0;
int dl_incomplete = 1;

time_t logintime;
jmp_buf errcatch;
sigjmp_buf urgcatch, urgcatch_list;
volatile sig_atomic_t urgcatch_active = 0;
struct passwd *pw;
off_t file_size, byte_count;
float free_space, free_space_gib;
double deltax;

//dont leave uninitialized !!!!
uid_t userid = 0;
gid_t groupid = 0;

static off_t dl_buffer_size = 256 * 1024;
static char *dl_buffer = NULL;
static uint8_t *ul_buffer = NULL;
static off_t ul_buffer_size = 256 * 1024;
static char *ul_buffered_write_buf = NULL;
static size_t ul_buffered_write_buf_size = 0;

/*
 * Timeout intervals for retrying connections
 * to hosts that don't accept PORT cmds.  This
 * is a kludge, but given the problems with TCP...
 */
#define	SWAITMAX	10      /* wait for connection at most this many seconds */
#define	SWAITINT	1       /* interval between retries */
int swaitint = SWAITINT;

/* Function declarations: */
//void lostconn(int sig);
int is_ip(const char *text);
void myoob(int sig);
void randomsig(int sig);
char *sgetsave(char *s);
struct passwd *sgetpwnam(char *name);
void user(char *name);
void get_free_space(char *dirname);
void pass(char *passwd);
int retrieve(char *name);
int store(char *par_name, char *mode_ptr, int unique);
int check_fxp(const char *name, int msgcode, struct sockaddr *remote, socklen_t remlen, enum DATA_CONN_DIRECTION direction);
int send_data(FILE * instr, off_t blksize, off_t filesize, int isreg);
int receive_data(FILE * outstr, int buffered);
void statcmd(void);
void fatal(char *s);
void reply(int n, char *fmt, ...);
void lreply(int n, char *fmt, ...);
void ack(char *s), nack(char *s);
int cwd(char *path);
int makedir(char *name);
int removedir(char *name);
void change_file_name(char *filetype, char *name);
void pwd(void);
void extract_ident(char *ident);
int renamecmd(char *from, char *to);
void dolog(struct sockaddr *sin, socklen_t salen);
void dologout(int status);
//char *gunique(char *local);
void perror_reply(int code, char *string);
void glsetproctitle(char *fmt, ...);
void show_stats(int use_lreply);
void xferlog_write(uint64_t xfertime, unsigned long long byte_count, char namebuf[], char direction);
void testfile(FILE * uploadedFile, int interactive, enum ZIPCHECK_STATUS status);
void substract_creds(void);
int dl_mmap(char *mmap_buf, off_t blksize, off_t filesize, const struct xfer_rate_limit *rl);
int dl_oldway(int filefd, char *buf, off_t blksize, const struct xfer_rate_limit *rl);
int ul_unified(FILE * f, size_t bufsize, char *errorBufer, size_t errorBufferSize, const struct xfer_rate_limit *rl);
#ifdef HAVE_SENDFILE
int dl_sendfile(int infd);
#endif
void read_config_cache(void);

/* end of declarations */

double calc_time(int pid)
{
    struct timeval tstop;
    double delta, rate;

    if (online[pid].bytes_xfer < 500)
        return 0;
    if (deltay)
        delta = deltax;
    else {
        gettimeofday(&tstop, (struct timezone *) 0);
        delta = ((tstop.tv_sec * 10.) + (tstop.tv_usec / 100000.)) - ((online[pid].tstart.tv_sec * 10.) + (online[pid].tstart.tv_usec / 100000.));
        delta = delta / 10.;
    }
    rate = ((online[pid].bytes_xfer / 1024.0) / (delta));
    if (!rate)
        rate++;
    return (double) (rate);
}

static void calc_speed_kbs(unsigned int *upload, unsigned int *download, struct data_addr_actv *active_addr)
{
    int i;
    unsigned int speed;

    *upload = *download = 0;

    log_debug(DEBUGLEVEL_SPEED, "LB: #### calc_speed_kbs asking for %s speed", active_addr ? active_addr->name : "total");

    for (i = 0; i < max_users; i++) {

        /* Skip LIST */
        if (!online_ext[i].xfer_type)
            continue;

        log_debug(DEBUGLEVEL_SPEED, "LB:  pid #%d (xfer_type=%d, xfer_addr=%s)", i, online_ext[i].xfer_type, online_ext[i].xfer_addr);

        /* Specific active address ? */
        if (active_addr && online_ext[i].xfer_addr[0]) {
            /* Active transfer */
            if ((online_ext[i].xfer_type == 2) && strcmp(active_addr->name, online_ext[i].xfer_addr)) {
                log_debug(DEBUGLEVEL_SPEED, "LB:    skipped active address %s (we want %s)", online_ext[i].xfer_addr, active_addr->name);
                continue;
            }
            /* Passive transfer */
            if (online_ext[i].xfer_type == 1) {
                /* Active addr is not related to any passive -> don't count it */
                if (!active_addr->passive_name_cnt) {
                    log_debug(DEBUGLEVEL_SPEED, "LB:    skipped passive address %s (not linked with any pasv addr)", online_ext[i].xfer_addr);
                    continue;
                }

                /* Find related passive address if any */
                int notfound = 1;
                for (unsigned int j = 0; j < active_addr->passive_name_cnt; j++) {
                    if (!strcmp(active_addr->passive_name[j], online_ext[i].xfer_addr)) {
                        //found match
                        notfound = 0;
                        log_debug(DEBUGLEVEL_SPEED, "LB:    found passive address %s (we want %s)", online_ext[i].xfer_addr, active_addr->passive_name[j]);
                        break;
                    }
                }

                if (notfound) {
                    log_debug(DEBUGLEVEL_SPEED, "LB:    no matching passive address at all");
                    continue;
                }
            }
        }

        if ((!strncasecmp(online[i].status, "STOR", 4) || !strncasecmp(online[i].status, "APPE", 4)) && online[i].bytes_xfer != 0) {
            *upload += (speed = (unsigned int) calc_time(i));
            log_debug(DEBUGLEVEL_SPEED, "LB:    adding UPLOADER (speed=%dkBs, xfer_type=%d, xfer_add=%s)",
                      speed, online_ext[i].xfer_type, (online_ext[i].xfer_type) ? online_ext[i].xfer_addr : "N/A");
            continue;
        }
        if (!strncasecmp(online[i].status, "RETR", 4) && online[i].bytes_xfer != 0) {
            *download += (speed = (unsigned int) calc_time(i));
            log_debug(DEBUGLEVEL_SPEED, "LB:    adding DOWNLOADER (speed=%dkBs, xfer_type=%d, xfer_add=%s)",
                      speed, online_ext[i].xfer_type, (online_ext[i].xfer_type) ? online_ext[i].xfer_addr : "N/A");
            continue;
        }
        log_debug(DEBUGLEVEL_SPEED, "LB:    doing nothing (status=%s, bytes_xfer=%ld)", online[i].status, online[i].bytes_xfer);

    }
}


void xferlog_write(uint64_t xfertime, unsigned long long byte_count, char namebuf[], char direction)
{
    xferlog("%" PRIu64 " %s %llu %s %c _ %c r %s %s %d %s", xfertime, loglogins ? "disabled" : remotehost,
            byte_count, namebuf, (type == TYPE_A) ? 'a' : 'b', direction, pw->pw_name,
            (uf.group_user[0][0] != '\0') ? uf.group_user[0] : "ftp", authenticated, loglogins ? "disabled" : (authenticated ? authuser : "*"));
}


void extract_ident(char *ident)
{
    char *ipstart, *hoststart;
    int hostok = 0;
    char tempbuf[255];

    if (bncused) {
        errorlog("SECURITY : attempt to reissue IDNT command : %s", ident);
        dologout(0);
    }

    if (strlen(ident) > sizeof(tempbuf)) {
        errorlog("SECURITY : IDNT command too long");
        dologout(0);
    }

    gl_auto_check_strcpy(tempbuf, ident, sizeof(tempbuf));
    ipstart = strrchr(tempbuf, '@');
    if (ipstart == NULL) {
        errorlog("SECURITY : IDNT didnt contain @ : %s", ident);
        //we shouldnt return from here without filling remotehost and bnchost
        dologout(0);
    }
    *ipstart = '\0';
    gl_auto_check_strcpy(authuser, tempbuf, sizeof(authuser));
    ipstart++;

    //backup what bnc was used
    bncused = 1;
    gl_auto_check_strcpy(bnchost, remoteip, sizeof(bnchost));

    hoststart = strrchr(ipstart, ':');
    if (hoststart)
        *(hoststart) = '\0';
    normalize_addr(ipstart, remoteip, sizeof(remoteip));

    if (hoststart && strlen(hoststart + 1) > 0) {
        gl_auto_check_strcpy(remotehost, hoststart + 1, sizeof(remotehost));
        if (!is_ip(remotehost)) /* dike support */
            hostok = 1;
    } else if (!resolve_dns) {
        /* for bnc that do not provide revdns part (like cbbncd <= 0.11) */
        gl_auto_check_strcpy(remotehost, remoteip, sizeof(remotehost));
    }

    if (!hostok && resolve_dns) {
        struct addrinfo *result = NULL, *rp;
        int tries = 0;
        char temphbuf[sizeof(remotehost)] = "";

        while ((getaddrinfo(remoteip, NULL, &hints, &result) == EAI_AGAIN) && ++tries <= resolve_dns) {
            sleep(3);
        }
        for (rp = result; rp; rp = rp->ai_next) {
            while ((getnameinfo(rp->ai_addr, rp->ai_addrlen, temphbuf, sizeof(temphbuf), NULL, 0, 0) == EAI_AGAIN)
                   && ++tries <= resolve_dns) {
                sleep(3);
            }
        }
        if (result)
            freeaddrinfo(result);
        if (temphbuf[0]) {
            /* in case it's not resolvable, we get an ip again, which needs normalizing */
            normalize_addr(temphbuf, remotehost, sizeof(remotehost));
        } else {
            gl_auto_check_strcpy(remotehost, remoteip, sizeof(remotehost));
        }
    }

    authenticated = 1;
    port_bouncer = 0;           /* Ignore further IDNT commands. */
}

int match_dir(char *path, int sres)
{
    DIR *dp;
    struct dirent *dir;
    struct stat st;
    char *dirptr;
    char dirname[MAXPATHLEN] = "";
    char dirmatch[MAXPATHLEN] = "";
    char matchstr[MAXPATHLEN] = "";

    gl_auto_check_strcpy(dirmatch, path, sizeof(dirmatch));
  restart:
    if ((dirptr = strrchr(dirmatch, '/')) == NULL) {    /* if there are no slashes */
        gl_auto_check_strcpy(matchstr, dirmatch, sizeof(matchstr));
        gl_auto_check_strcpy(dirname, pwddir, sizeof(dirname));
    } else {
        if (dirptr == dirmatch) {       /* directory is absolute path */
            gl_auto_check_strcpy(matchstr, dirptr + 1, sizeof(matchstr));
            gl_real_path("/", dirname, 1);
/*          wu_real_path("/", dirname); */
            if (chdir(dirname) < 0)
                return 0;
            goto skipme;
        }
        if (*++dirptr == '\0') {
            *--dirptr = '\0';   /* Strip out any trailing '/' in path  */
            goto restart;
        }
        if ((dirptr = strrchr(dirmatch, '/')) == NULL) {        /* if no more slashes */
            gl_auto_check_strcpy(matchstr, dirmatch, sizeof(matchstr));
            gl_auto_check_strcpy(dirname, pwddir, sizeof(dirname));
        } else {                /* separate into path and destination directory */
            int hlen = strlen(home);
            *dirptr = '\0';     /* splits dirmatch, needs to be done first! */
            /*wu_real_path(dirmatch, dirname); */
            /* quick reuse of matchstr, copy wanted contents later */
            gl_auto_check_sprintf(matchstr, sizeof(matchstr), "/%s/%s/", (pwddir + hlen) ? (pwddir + hlen) : "", dirmatch);
            gl_real_path(matchstr, dirname, sres);
            if (chdir(dirname) < 0) {
                change_file_name("dir_names", dirname);
                if (chdir(dirname) < 0)
                    return 0;
            }
            gl_auto_check_strcpy(matchstr, dirptr + 1, sizeof(matchstr));
        }
    }
  skipme:
    /* dirname = path before final directory */
    /* matchstr = final dir */

    if ((dp = opendir(dirname)) == NULL)
        return 0;

    if ((dirptr = strchr(matchstr, '*')) != NULL)
        *dirptr = '\0';
    change_file_name("dir_names", matchstr);

    dirptr = dirname;
    if (dirptr[0] == '/')       /* dirname includes homedir, and we don't want it */
        dirptr = dirptr + strlen(home);

    /* try to find a dir with same name, different case */
    while ((dir = readdir(dp))) {

        if (stat(dir->d_name, &st) != 0)        /* skip if can't stat this file */
            continue;
        if (!S_ISDIR(st.st_mode))       /* skip if it's not a dir */
            continue;
        if (strcasecmp(dir->d_name, matchstr) == 0) {
            /*wu_real_path(dir->d_name, matchdir); */
            gl_auto_check_sprintf(matchstr, sizeof(matchstr), "%s/%s", dirptr, dir->d_name);
            gl_real_path(matchstr, matchdir, 0);
            closedir(dp);
            return 1;
        }
    }

    rewinddir(dp);

    /* try to find a dir that starts with the same name */
    while ((dir = readdir(dp))) {

        if (stat(dir->d_name, &st) != 0)        /* skip if can't stat this file */
            continue;
        if (!S_ISDIR(st.st_mode))       /* skip if it's not a dir */
            continue;
        unsigned int len = strlen(matchstr);
        if (len > strlen(dir->d_name))
            continue;
        if (strncasecmp(dir->d_name, matchstr, len) == 0) {
            gl_auto_check_sprintf(matchstr, sizeof(matchstr), "%s/%s", dirptr, dir->d_name);
            /*wu_real_path(dir->d_name, matchdir); */
            gl_real_path(matchstr, matchdir, 0);
            closedir(dp);
            return 1;
        }
    }                           /* while */

    closedir(dp);
    return 0;
}

#if defined __GLIBC__ && !defined __UCLIBC__
#include <execinfo.h>
#endif

/* Obtain a backtrace and print it to stdout. */
void print_trace(void)
{
    if (online) {
        log_debug(DEBUGLEVEL_CRASH, "Last command was %s", online[PID].status);
    }
#if defined __GLIBC__ && !defined __UCLIBC__

#define STACK_SIZE 64
    void *array[STACK_SIZE];
    size_t size;
    char **strings;
    size_t i;

    size = backtrace(array, STACK_SIZE);
    strings = backtrace_symbols(array, size);


    log_debug(DEBUGLEVEL_CRASH, "Obtained %zd stack frames.", size);

    for (i = 0; i < size; i++)
        log_debug(DEBUGLEVEL_CRASH, "%s", strings[i]);

    free(strings);
    log_debug(DEBUGLEVEL_CRASH, "end of trace");
#else                           //LINUX
    log_debug(DEBUGLEVEL_CRASH, "stack trace not supported on this system");
#endif                          //LINUX
}

void randomsig(int sig)
{
    sigset_t mask_set;          /* used to set a signal masking set. */
    sigset_t old_set;           /* used to store the old mask set.   */
    uid_t oldid = geteuid();

    /* mask any further signals while we're inside the handler. */
    sigfillset(&mask_set);
    sigprocmask(SIG_SETMASK, &mask_set, &old_set);

    log_debug(DEBUGLEVEL_SIGNAL, "randomsig(%d)", sig);

    // custom signal to abort users transfer from outside
    if (sig == SIGUSR1) {
        if (urgcatch_active) {
            sig_atomic_t target = urgcatch_active;
            log_debug(DEBUGLEVEL_SIGNAL, "sigusr1 handler with urgcatch active (%d)", (int) target);
            urgcatch_active = URGCATCH_NONE;
            ASSERT(transflag != TRANSFLAG_EMPTY);
            stringreply(452, 639, 0);
            /*reply(452, "Transfer terminated by external program."); */
            errorlog("WARNING : received signal SIGUSR1. Aborting transfer for user '%s'!", (pw ? pw->pw_name : "unknown"));

            if (target == URGCATCH_LIST) {
                siglongjmp(urgcatch_list, 1);
            } else {
                siglongjmp(urgcatch, 1);
            }
        }
        log_debug(DEBUGLEVEL_SIGNAL, "peacefully returning from randomsig(%d)", sig);
        return;
    }

    if (sig == SIGABRT) {
        print_trace();

        //just exit on assert, we logged it already
        _exit(SIGABRT);
    }

    if (sig == SIGSEGV) {
        if (online) {
            errorlog("ERROR : glftpd crashed while processing %s !!! please report this to the developers ASAP", online[PID].status);
        } else {
            errorlog("ERROR : glftpd crashed while initializing");
        }
    } else if (sig == SIGTERM) {
        errorlog("WARNING : glftpd was terminated from outside by other process");
    } else {
        errorlog("WARNING : glftpd received signal %d", sig);
    }

    //print stacktrace to errlog
    print_trace();

    if (delaying || oldid == 0) {
        //we crashed while we were blocking signals (segv is not blocked but we shouldnt do anything with segv while
        //we are uid 0, which is when we are delaying
        errorlog("ERROR : signal %d was received while we were blocking signals or while we were uid 0 -> skipping logout procedures and stopping glftpd", sig);
        _exit(33);
    }

    chdir("/");
#ifdef SIGIOT
    signal(SIGIOT, SIG_DFL);
#endif
    signal(SIGILL, SIG_DFL);
    connection_lost = 1;
    dologout(-1);
}

static volatile sig_atomic_t reload_pending = 0;

void loadconfig(char *config_file)
{
    char path_copy[MAXPATHLEN];
    const char *target = config_file ? config_file : "/etc/glftpd.conf";

    /* Copy config_file before cleanup_acl() frees ACL backing buffers (config_file
     * may point into an existing ACL entry such as reload_config ARG0). */
    gl_auto_check_strcpy(path_copy, target, sizeof(path_copy));
    cleanup_acl();

    if (!readacl(path_copy)) {
        if (strings_head != NULL) {
            stringreply(530, 612, 0, path_copy);
        } else {
            reply(530, "Error reading config file %s", path_copy);
        }
        errorlog("Error reading config file");
        dologout(0);
    }
}

void sigreloadconfig(int UNUSED(sig))
{
    /* Only set an async-signal-safe flag here; actual reload runs cleanly at
     * command boundaries in process_pending_reload() so active ACL traversals
     * and non-async-signal-safe library calls are never interrupted. */
    reload_pending = 1;
}

void process_pending_reload(void)
{
    struct aclmember *entry = NULL;

    if (!reload_pending)
        return;
    reload_pending = 0;

    log_debug(DEBUGLEVEL_SIGNAL, "processing deferred SIGHUP config reload");

    entry = NULL;
    if (!getaclentry("reload_config", &entry) || ARG0 == NULL)
        return;

    loadconfig(ARG0);
    read_config_cache();
}

static inline uint64_t gl_monotonic_ms(void)
{
    struct timespec ts;
#if defined(CLOCK_MONOTONIC_COARSE)
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
#elif defined(CLOCK_MONOTONIC_FAST)
    clock_gettime(CLOCK_MONOTONIC_FAST, &ts);
#else
    clock_gettime(CLOCK_MONOTONIC, &ts);
#endif
    return (uint64_t) ts.tv_sec * 1000ULL + (uint64_t) (ts.tv_nsec / 1000000L);
}

/* this adds support to ABOR and STAT command during transfer
   for more lame clients that dont use OOB (check signal SIGURG)*/
void check_for_cmd(void)
{
    /* some clients don't use OOB data, and certanly not when TLS is active,
     * so we must check for any ABOR or STAT command 'manually'. */
    // this is NOT correct for SSL, ssl sometimes sends data outside normal times, but seems to work
    struct pollfd pfd;
    pfd.fd = STDIN_FILENO;
    pfd.events = POLLIN;
    pfd.revents = 0;
    if (poll(&pfd, 1, 0) > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR))) {
        myoob(0);
    }
}

void lostconn(int UNUSED(sig))
{
    int old_errno = errno;
    sigset_t mask_set;          /* used to set a signal masking set. */
    sigset_t old_set;           /* used to store the old mask set.   */

    /* mask any further signals while we're inside the handler. */
    sigfillset(&mask_set);
    sigprocmask(SIG_SETMASK, &mask_set, &old_set);

    //ignore the signal if we are inside
    if (testing_file) {
        errno = old_errno;
        return;
    }

    if (logging_out) {
        //sigpipe during logout, we dont give a fuck
        errno = old_errno;
        return;
    }
    log_debug(DEBUGLEVEL_SIGNAL, "received SIGPIPE");

    //print stacktrace to errlog
    //print_trace();

    /* This is not 100% safe but should do most of it
     * and what is not catched here will be catched
     * in the read loop
     */
    if (transflag != TRANSFLAG_EMPTY) {
        errno = old_errno;
        return;
    }


    connection_lost = 1;
    dologout(-1);
}

char *sgetsave(char *s)
{
    char *news;

    size_t slen = strlen(s) + 1;
    news = (char *) malloc(slen);

    if (news == NULL) {
        perror_reply(421, "Local resource failure: malloc");
        dologout(1);
        /* NOTREACHED */
    }
    memcpy(news, s, slen);
    return (news);
}

struct passwd *sgetpwnam(char *name)
{
    static struct passwd save;
    register struct passwd *p;
/*	char *sgetsave(); */

    if ((p = (struct passwd *) pw_locate(name)) == NULL) {
        return (p);
    }

    if (save.pw_name) {
        free(save.pw_name);
        free(save.pw_passwd);
        free(save.pw_gecos);
        free(save.pw_dir);
        free(save.pw_shell);
    }

    save = *p;
    save.pw_name = sgetsave(p->pw_name);
    save.pw_passwd = sgetsave(p->pw_passwd);
    save.pw_gecos = sgetsave(p->pw_gecos);
    save.pw_dir = sgetsave(p->pw_dir);
    save.pw_shell = sgetsave(p->pw_shell);
    return (&save);
}

void user(char *name)
{
    if (logged_in) {
        stringreply(530, 1, 0);
        /*reply(530, "Already logged in."); */
        return;
    }
    // reinit everything in case its not the first USER command
    askpasswd = 0;
    ghostuser = 0;
    if (temporary_user_name)
        free(temporary_user_name);
    temporary_user_name = NULL;

    if (*name == '!') {
        name++;
        ghostuser = 1;
    }
    if (*name == '/') {
        name++;
        use_dir_size = 0;
    }
    /* If in "/!username" order */
    if (!ghostuser && *name == '!') {
        name++;
        ghostuser = 1;
    }

/* we check the rejectsecure and rejectinsecure settings in .conf file */
/* if the user issued AUTH command before (tls_on_ctrl=1) then we check
   if this user is allowed to log-in in secure mode (rejectsecure) and if
   tls_on_ctrl=0 then we check the rejectinsecure setting ... this should
   give as enuf policy to about control channel settings */
    if (tls_on_ctrl == 1) {
/* example : "userrejectsecure lamer !*"  will let everyone except "lamer" to log in */
        if (has_access_user("userrejectsecure", name)) {
            stringreply(530, 500, 0, name);
            /*reply(530, "User %.23s access denied. Use insecure access", name); */
            dologout(0);
        }
    } else {
/* example : "userrejectinsecure !hoe *"  will let only hoe to log in */
        if (has_access_user("userrejectinsecure", name)) {
            stringreply(530, 501, 0, name);
            /*reply(530, "User %.23s access denied. Use secure access", name); */
            dologout(0);
        }
    }

    temporary_user_name = strdup(name);
    askpasswd = 1;

    stringreply(331, 3, 0, name);
    /*reply(331, "Password required for %.23s.", name); */
}

int check_email(char *pass)
{
    int at = 0, i;

    if (pass == NULL || pass[0] == '\0' || pass[1] == '\0') {
        stringreply(530, 502, 0);
        /*reply(530, "That is not a valid email address."); */
        return 1;
    }

    for (i = 0; pass[i + 1]; ++i)
        if (pass[i] == '@')
            ++at;
    /* i = strlen(pass) - 1 */
    if (pass[0] != '@' && pass[i] != '@' && at == 1)
        return 0;
    stringreply(530, 502, 0);
    /*reply(530, "That is not a valid email address."); */
    return 1;
}

void report_failed_login(const char *name, const char *reason)
{
    if (loglogins != 2) {
        loginlog("%.23s: %s@%s (%s): Login failure. (%s)", name, authuser, remotehost, remoteip, reason);
    } else {
        loginlog("%.23s: disabled@disabled (disabled): Login failure. (%s)", name, reason);
    }
    stringreply(530, 6, 0);
    /*reply(530, "Login incorrect."); */

    if (login_attempts++ >= 3) {
        if (loglogins != 2) {
            loginlog("%.23s: %s@%s (%s): Repeated login failures.", name, authuser, remotehost, remoteip);
        } else {
            loginlog("%.23s: disabled@disabled  (disabled): Repeated login failures.", name);
        }
        dologout(0);
    }
}

void pass(char *passwd)
{
    struct aclmember *entry = NULL;
    int nu;
    short int emailpassok = 0;
    char tempname[MAXPATHLEN];


    if (logged_in || askpasswd == 0) {
        stringreply(503, 4, 0);
        /*reply(503, "Log in with USER first."); */
        return;
    }

    /*
     * Delay before reading passwd after first failed
     * attempt to slow down passwd-guessing programs.
     */
    if (login_attempts)
        sleep((unsigned) login_attempts);

    askpasswd = 0;

    ASSERT(pw == NULL);
    ASSERT(temporary_user_name != NULL);

    pw = sgetpwnam(temporary_user_name);
    if (!pw) {
        report_failed_login(temporary_user_name, "user does not exist");
        free(temporary_user_name);
        temporary_user_name = NULL;
        return;
    }

    free(temporary_user_name);
    temporary_user_name = NULL;

    if (tls_pass_passthrough) {
        tls_pass_passthrough = 0;
        goto skip;
    }

    if (*passwd == '-') {       /* Added for lreply disabling. */
        dolreplies = 0;
        passwd++;
    }

    if ((pw->pw_passwd[0] == '@' || pw->pw_passwd[0] == '*')
        && pw->pw_passwd[1] == '\0') {  /* email or any password */
        if (pw->pw_passwd[0] == '*' || check_email(passwd) == 0) {
            emailpassok++;
            goto skip;
        } else {
            /* password doesn't look like an email address */
            report_failed_login(pw->pw_name, "incorrect email address");
            pw = NULL;
            return;
        }
    }

    /* The strcmp does not catch null passwords! */
    if (pw == NULL || pw->pw_passwd[0] == '\0' || pw_check(pw->pw_name, passwd, pw->pw_passwd)) {
        // bad password
        report_failed_login(pw->pw_name, "wrong password");
        pw = NULL;
        return;
    }

  skip:

    snprintf(g_environment.user, sizeof(g_environment.user), "USER=%s", pw->pw_name);
    putenv(g_environment.user);

    login_attempts = 0;         /* this time successful */

    load_groups();
    init_cookie();

    if (setegid((gid_t) pw->pw_gid) < 0) {
        stringreply(550, 503, 0);
        /*reply(550, "Can't set gid."); */
        goto bad;
    }

    groupid = online[PID].groupid = (gid_t) pw->pw_gid;
    initgroups(pw->pw_name, groupid);

    userid = (uid_t) pw->pw_uid;

    if (seteuid(userid) < 0) {
        stringreply(550, 507, 0);
        /*reply(550, "Can't set uid."); */
        goto bad;
    }

    if (lockload_userfile(pw->pw_name)) {
        unlock_userfile(pw->pw_name);
        stringreply(550, 370, 0, pw->pw_name);
        /*reply(550, "!HError loading userfile for %s!0", pw->pw_name); */
        goto bad;
    }

    copy_user(&uf, &ug);        /* Initial UF struct */

#ifdef TLS_AND_USE_THIS
/* this .conf parameter can be enabled, but i believe its unusable
   the one at user() should be enuf... it just doesnt support groups&flags

   we check the rejectsecure and rejectinsecure settings in .conf file   
   if the user issued AUTH command before (tls_on_ctrl=1) then we check
   if this user is allowed to log-in in secure mode (rejectsecure) and if
   tls_on_ctrl=0 then we check the rejectinsecure setting ... this should
   give as enuf policy to about control channel settings   
   note that user already passed the check on USER command (userrejectsecure...) */

    if (tls_on_ctrl == 1) {
/* example : "loginrejectsecure lamer !*"  will let everyone except "lamer" to log in */
        if (has_access("loginrejectsecure", 1, 0, NULL)) {
            stringreply(530, 504, 0);
            /*reply(530, "Login incorrect. Use insecure access"); */
            goto bad;
        }
    } else {
/* example : "loginrejectinsecure !hoe *"  will let only hoe to log in */
        if (has_access("loginrejectinsecure", 1, 0, NULL)) {
            stringreply(530, 505, 0);
            /*reply(530, "Login incorrect. Use secure access"); */
            goto bad;
        }
    }

#endif                          /* TLS_AND_USE_THIS */

    /* Check if the user hasn't expired */
    if (uf.expires_on != 0 && time(NULL) > uf.expires_on) {
        stringreply(550, 588, 0);
        /*reply(550, "Your account expired."); */
        loginlog("%.23s: user expired.", uf.name);
        goto bad;
    }

    /* Check to make sure user's IP is in the list of valid IP's */
    if ((nu = check_user_ip_list(remotehost, remoteip, authuser)) < 1) {
        stringreply(530, 506, 0, authuser, remoteip);
        /*reply(530, "\"%s@%s\" is not valid for the account specified.", authuser, remoteip); */
        if (loglogins != 2) {
            if (nu < 0)
                loginlog("%.23s: %s@%s (%s): Banned user@host.", uf.name, authuser, remotehost, remoteip);
            else
                loginlog("%.23s: %s@%s (%s): Bad user@host.", uf.name, authuser, remotehost, remoteip);
        } else {
            if (nu < 0)
                loginlog("%.23s: disabled@disabled (disabled): Banned user@host.", uf.name);
            else
                loginlog("%.23s: disabled@disabled (disabled): Bad user@host.", uf.name);
        }
        goto bad;
    }

    if (has_type(uf.flags, _COLOR_))
        usecolor = 1;

    /* !user - Will kill other connections and continue.  */
    if (ghostuser && !has_type(uf.flags, _ANONYMOUS_)) {
        killghost(230, pw->pw_name);
        nu = 230;
    } else
        nu = 530;

    /* Check for max number of allowed users online  */
    if (!has_type(uf.flags, _EXEMPT_)) {
        if (users_online(0) > non_exempt) {
            show_text(nu, "sitefull");
            reply(nu, "%s", "");
            goto bad;
        }
    }

    entry = NULL;
    if (getaclentry("reload_user_config", &entry) && ARG0 != NULL) {
        loadconfig(ARG0);
        read_config_cache();
    }


    color_mode = 1;
    entry = NULL;
    if (getaclentry("color_mode", &entry) && ARG0 && atoi(ARG0) == 0)
        color_mode = 0;

    /* Serialize the simultaneous-login checks with this session's who-table
     * slot claim: otherwise concurrent logins of one account each see a stale
     * below-limit count and all get in. The semaphore is root-owned and we
     * already run as the user here, so elevate for the locked section only;
     * it covers the two online[] scans and the username claim, no disk I/O. */
    delay_signaling();
    seteuid(0);
    glftpd_lock();
    /* check for max number of allowed logins from this IP for this user */
    if (uf.num_logins_ip > 0 && check_simul(uf.name, uf.num_logins_ip)) {
        glftpd_unlock();
        seteuid(userid);
        enable_signaling();
        stringreply(530, 508, 0, uf.num_logins_ip);
        /*reply(530, "Sorry, your maximum number of connections from this IP (%d) has been reached.", uf.num_logins_ip); */
        goto bad;
    }

    /* Check simultaneous logins for this user */
    nu = howmanytimes(pw->pw_name);
    if ((uf.num_logins) && (nu >= uf.num_logins)) {
        glftpd_unlock();
        seteuid(userid);
        enable_signaling();
        stringreply(530, 509, 0, uf.num_logins);
        /*reply(530, "!GSorry, your account is restricted to %d simultaneous logins.!0", uf.num_logins); */
        goto bad;
    }
    /* claim the slot before unlocking; on a later goto bad, dologout() clears it */
    gl_auto_check_strcpy(online[PID].username, uf.name, sizeof(online[PID].username));
    glftpd_unlock();
    seteuid(userid);
    enable_signaling();

    /* Check group restrictions for this user */
    nu = 0;
    if (!has_type(uf.flags, _EXEMPT_)) {
        nu = maxingroup(pw->pw_gid, uf.group_user[0]);
        if (nu) {
            stringreply(530, 510, 0, nu);
            /*reply(530, "!GSorry, your group is restricted to %d simultaneous logins.!0", nu); */
            goto bad;
        }
    }
    entry = NULL;
    if (getaclentry("shutdown", &entry) && ARG0 && *ARG0 != '0') {
        if (!has_access("shutdown", 1, 0, entry)) {
            show_text(530, "shutdown");
            reply(530, "%s", "");
            goto bad;
        }
    }

    if (!in_timeframe(uf.inhour, uf.outhour)) {
        stringreply(530, 511, 0, uf.inhour, uf.outhour);
        /*reply(530, "You can only log in between %02d:00 and %02d:00", uf.inhour, uf.outhour); */
        goto bad;
    }

    if (has_type(uf.flags, _DELETED_)) {
        gl_auto_check_sprintf(tempname, sizeof(tempname), "%s/byefiles/%s.bye", datapath, uf.name);
        show_message(530, tempname);
        stringreply(530, 160, 0);
        /*reply(530, "!BGoodbye.!0"); */
        errorlog("'%.23s' tried to login but has been deleted.", uf.name);
        if (loglogins != 2) {
            loginlog("%.23s: %s@%s (%s): Deleted.", uf.name, authuser, remotehost, remoteip);
        } else {
            loginlog("%.23s: disabled@disabled (disabled): Deleted.", uf.name);
        }
        goto bad;
    }

    if (chdir(pw->pw_dir) < 0) {
        stringreply(530, 161, 0, pw->pw_name, pw->pw_dir);
        /*reply(530, "User %.23s: can't change directory to %s.", pw->pw_name, pw->pw_dir); */
        goto bad;
    }

    /* Fill missing ONLINE struct */
    gl_auto_check_strcpy(online[PID].username, uf.name, sizeof(online[PID].username));
    gl_auto_check_strcpy(online[PID].tagline, uf.tagline, sizeof(online[PID].tagline));
    home = pw->pw_dir;

    if (uf.startup_dir[0]) {
        /*wu_real_path(uf.startup_dir, tempname); */
        gl_real_path(uf.startup_dir, tempname, 1);
        if (chdir(tempname) != 0) {
            errorlog("Error: can't start user %s in directory %s: %s", uf.name, uf.startup_dir, strerror(errno));
            goto bad;
        }
    } else {
        // do we support this ?
        ASSERT(0);
    }

    if (getcwd(currentdir, MAXPATHLEN) == NULL)
        gl_auto_check_strcpy(currentdir, home, sizeof(currentdir));
    gl_auto_check_strcpy(pwddir, currentdir, sizeof(pwddir));
    gl_trunc_strcpy(online[PID].currentdir, currentdir, sizeof(online[PID].currentdir));
    SECTION = get_sect_name(currentdir, tempname);
    CSECTION = get_credit_section(currentdir);

    gl_auto_sprintf(g_environment.section, "SECTION=%s", tempname);
    load_environ(1);

    get_free_space(NULL);
    entry = NULL;
    while (getaclentry("welcome_msg", &entry) && ARG1) {
        if (has_access("welcome_msg", 1, 1, entry)) {   /* if this welcome rule is for this user */
            show_message(230, ARG0);
            break;
        }
    }                           /* while */

    snprintf(proctitle, sizeof(proctitle), "%s", pw->pw_name);
    glsetproctitle("%s", proctitle);

    if (logging) {
        if (bncused == 1) {
            if (loglogins == 0) {
                loginlog("LOGIN: %s@%s (%s) %s \"%.23s\" \"%.15s\" \"%.64s\"",
                         (authenticated) ? authuser : "<UNKNOWN>", remotehost, remoteip, bnchost, pw->pw_name, uf.group_user[0], uf.tagline);
            } else {
                loginlog("LOGIN: disabled@disabled (disabled) disabled \"%.23s\" \"%.15s\" \"%.64s\"", pw->pw_name, uf.group_user[0], uf.tagline);
            }
        } else {
            if (loglogins == 0) {
                loginlog("LOGIN: %s@%s (%s) NONE \"%.23s\" \"%.15s\" \"%.64s\"",
                         (authenticated) ? authuser : "<UNKNOWN>", remotehost, remoteip, pw->pw_name, uf.group_user[0], uf.tagline);
            } else {
                loginlog("LOGIN: disabled@disabled (disabled) NONE \"%.23s\" \"%.15s\" \"%.64s\"", pw->pw_name, uf.group_user[0], uf.tagline);
            }
        }
    }
    logged_in++;
    if (emailpassok)
        loginlog("User '%s' logged in with password '%s'", pw->pw_name, passwd);

    umask(0000);
    uf.last_on = logintime;
    uf.login_times++;
    if (update_user(&uf) != 0) {
        stringreply(550, 59, 0, uf.name);
        /*reply(550, "Error updating userfile for %s.", uf.name); */
        goto bad;
    }
    stringreply(230, 11, 0, pw->pw_name);
    /*reply(230, "User %.23s logged in.", pw->pw_name); */
    if (uf.idle_time > -1) {
        timeout = uf.idle_time;
        if (timeout > 0)
            maxtimeout = timeout;       /* lock these users, except idlers */
    } else
        timeout = defaulttimeout;
    if (has_type(uf.flags, _IDLER_))
        timeout = 0;
    alarm(timeout);
    return;

  bad:
    /* Forget all about it... */
    unlock_userfile(uf.name);
    dologout(0);
}

int retrieve(char *name)
{
    FILE *fin;
    int csection = 0, exitcode = 0;
    struct stat st;
    struct timeval tstop;
    char xferbuf[MAXPATHLEN], *fname;
    gid_t grpowner;
    uid_t oldid = geteuid();
    struct aclmember *entry = NULL;

    /* reset xfer status to 0 */
    online[PID].bytes_xfer = (unsigned long long) 0;
    online[PID].bytes_txfer = (unsigned long long) 0;

    /*wu_real_path(name, receivepath); */
    gl_real_path(name, receivepath, 1);
    if (check_tagline()) {
        stringreply(550, 162, 0);
        /*reply(550, "!BTaglines Enforced!  Use !CSITE TAGLINE !Bto change your tagline! !0"); */
        return 1;
    }
    if (!check_gpath(receivepath) || !check_home(receivepath)) {
        stringreply(553, 512, 0, name);
        /*reply(553, "%s: Private Path - Permission Denied.", name); */
        return 1;
    }
    if (!rights_check("download", receivepath, 1)) {
        stringreply(553, 163, 0);
        /*reply(553, "Permission Denied: not allowed to download from this directory!"); */
        return 1;
    }

    if (restart_point && type == TYPE_A) {
        reply(553, "Error: its not allowed to resume an ASCII transfer !");
        return 1;
    }

    fname = strrchr(receivepath, '/') + 1;
    if (fname == NULL)
        fname = receivepath;
    if (check_noretrieve(fname) == 0) {
        stringreply(553, 164, 0, name);
        /*reply(553, "%s is marked unretrievable", name); */
        errorlog("WARNING: %.23s tried to retrieve (%s)", uf.name, name);
        return 1;
    }
    fin = fopen(receivepath, "r");
    if (fin == NULL) {
        perror_reply(550, name);
        return 1;
    }
    if (fstat(fileno(fin), &st) < 0 || (st.st_mode & S_IFMT) != S_IFREG) {
        stringreply(550, 165, 0, name);
        /*reply(550, "%s: not a plain file.", name ); */
        exitcode = 1;
        goto done;
    }
    entry = NULL;
    if ((type == TYPE_A) && getaclentry("ascii_downloads", &entry) && ARG0) {
        exitcode = 1;
        if (is_numeric(ARG0) && (st.st_size <= atoi(ARG0) || atoi(ARG0) == 0)) {
            for (int loop = 1; entry->arg[loop]; loop++) {
                if (match(fname, entry->arg[loop])) {
                    exitcode = 0;
                }
            }
        }
        if (exitcode == 1) {
            stringreply(550, 104, 0);
            /*reply(550, "This file can't be downloaded in ASCII mode, please use BINARY"); */
            goto done;
        }
    }

    if (load_userfile(uf.name) != 0)    /* so we get newest amount of credits info */
        stringreply(550, 373, 0);
    /*reply(550, "!HUnable to load your own user file!.!0"); */

    /* Check ratio and if allowed to download (creditloss) */
    if ((dlratio = get_dlratio(&uf, receivepath, get_section(receivepath))) == -1) {
        stringreply(553, 163, 0);
        /*reply(553, "Permission Denied: not allowed to download from this directory!"); */
        exitcode = 1;
        goto done;
    } else if (dlratio) {
        /* check if file matches a free file mask */
        entry = NULL;
        while (getaclentry("freefile", &entry) && ARG1) {
            if (match(fname, ARG0)) {
                if (has_access("freefile", 1, 1, entry))
                    dlratio = 0;
                break;
            }
        }
    }

    if (dlratio && (st.st_size > 1023)) {
        csection = get_credit_section(receivepath);
        if ((unsigned long long) st.st_size > restart_point &&
            (long long) (((unsigned long long) st.st_size - restart_point) / 1024) > uf.statsection[csection].credits) {
            stringreply(550, 166, 0);
            /*reply(550, "!GInsufficient credits.!0"); */
            exitcode = 1;
            goto done;
        }
    }

    if (restart_point) {
        if (type == TYPE_A) {
            ASSERT(0);
            /*register int i, n, c;

               n = restart_point;
               i = 0;
               while (i++ < n) {
               if ((c = getc(fin)) == EOF) {
               perror_reply(550, name);
               exitcode = 1;
               goto done;
               }

               if (c == '\n')
               i++;
               } */
        } else if (lseek(fileno(fin), restart_point, SEEK_SET) < 0) {
            perror_reply(550, name);
            exitcode = 1;
            goto done;
        }
    }

    ASSERT(transflag == TRANSFLAG_EMPTY);
    transflag = TRANSFLAG_DOWNLOAD;

    int res = dataconn(name, st.st_size, DATA_CONN_DIRECTION_DOWNLOAD, &online_ext[PID].xfer_type, online_ext[PID].xfer_addr);
    if (res == -1) {
        exitcode = 1;
        goto done;
    }

    size_t blksize = (dl_buffer_size > 0) ? (size_t) dl_buffer_size : (size_t) (st.st_blksize * 2);
    log_debug(DEBUGLEVEL_TRANSFER, "using blksize %zu", blksize);

    int send_status = send_data(fin, blksize, st.st_size, (!restart_point && S_ISREG(st.st_mode) && (st.st_mode & 0777) == 0644));

    if (res != -1) {
        gl_close_data();
        res = -1;
    }

    gettimeofday(&tstop, (struct timezone *) 0);
    if (PID >= 0 && online[PID].tstart.tv_sec > 0 && tstop.tv_sec >= online[PID].tstart.tv_sec) {
        diffmsecs =
            (tstop.tv_sec * (uint64_t) 1000) + (tstop.tv_usec / 1000) - ((online[PID].tstart.tv_sec * (uint64_t) 1000) + (online[PID].tstart.tv_usec / 1000));
        diffsecs = tstop.tv_sec - online[PID].tstart.tv_sec;
        deltax = ((tstop.tv_sec * 10.0) + (tstop.tv_usec / 100000.0)) - ((online[PID].tstart.tv_sec * 10.0) + (online[PID].tstart.tv_usec / 100000.0));
        deltax = deltax / 10.0;
    } else {
        diffmsecs = 0;
        diffsecs = 0;
        deltax = 0.;
    }
    deltay++;
    snprintf(g_environment.speed, sizeof(g_environment.speed), "SPEED=%.0f", calc_time(PID));
    putenv(g_environment.speed);

    /* Add to the download count of the file. */
/*	if (send_status != -1) { */
    if (!restart_point && file_dl_count) {      /* counting how many times a file has been */
        grpowner = st.st_gid;   /* downloaded using it's GID number */
        if (((grpowner + 1) % 100) != 0) {
            grpowner++;
            seteuid(0);
            fchown(fileno(fin), st.st_uid, grpowner);   /* GL-35: chown the open fd,
                                                           not the path, so a symlink at
                                                           receivepath cannot redirect the
                                                           root chown. */
            seteuid(oldid);
        }
    }
    if (byte_count > 0) {       /* byte_count == 0 on send error */
        if (log_outbound_xfers) {
            gl_auto_check_strcpy(xferbuf, receivepath, sizeof(xferbuf));
            for (int loop = 0; xferbuf[loop]; loop++)
                if (isspace(xferbuf[loop]) || iscntrl(xferbuf[loop]))
                    xferbuf[loop] = '?';
            xferlog_write(xferlog_msec ? diffmsecs : diffsecs, byte_count, xferbuf, 'o');
        }
        if (byte_count > 1023)
            substract_creds();
    }

    if (send_status != -1) {    /* no stat_line if the transfer failed */
        show_stats(0);
    }

    online[PID].bytes_txfer = online[PID].bytes_xfer = byte_count = 0;

    {
        deltay = 0;
        tmTO32(&online[PID].tstart, &tstop);    /* Reset update counter */

        struct timeval tmp;
        gettimeofday(&tmp, (struct timezone *) 0);
        tmTO32(&online[PID].txfer, &tmp);
    }
  done:
    if (exitcode == 0) {
        ASSERT(data_conn_status == DATA_CONN_STATUS_EMPTY);
    } else {
        ASSERT(data_conn_status == DATA_CONN_STATUS_EMPTY || data_conn_status == DATA_CONN_STATUS_PASV_LISTENING);
    }
    fclose(fin);
    transflag = TRANSFLAG_EMPTY;
    return exitcode;
}

void substract_creds()
{
    unsigned long long substr_creds;
    int cnt;

    if (diffsecs < 1)
        diffsecs = 1;
    else if (diffsecs > 100000) /* more than 27 hours of download? */
        diffsecs = 100000;

    /*only count downloads in non dirlog paths */
    if (rights_check("dirlog", receivepath, 2)) {
        if (!restart_point)
            dl_this_call++;
    }

    dlbytes_this_call += (long) byte_count;

    substr_creds = (unsigned long long) (byte_count / 1024U);
    if (lockload_userfile(uf.name)) {
        unlock_userfile(uf.name);
        stringreply(550, 370, 0, uf.name);
        /*reply(550, "!HError loading userfile for %s!0", uf.name); */
        return;
    }
    if (!rights_check("nostats", receivepath, 1)) {
/*			if (restart_point) {
			  diffsecs = diffsecs * (st.st_size/byte_count);
			  byte_count = st.st_size;
			}
*/
        cnt = get_section(receivepath);
        if (!restart_point)
            uf.statsection[cnt].files_down++;
        uf.statsection[cnt].bytes_down += substr_creds;
        uf.statsection[cnt].seconds_down += diffsecs;
        if (!restart_point)
            uf.statsection[cnt].files_down_wk++;
        uf.statsection[cnt].bytes_down_wk += substr_creds;
        uf.statsection[cnt].seconds_down_wk += diffsecs;
        if (!restart_point)
            uf.statsection[cnt].files_down_month++;
        uf.statsection[cnt].bytes_down_month += substr_creds;
        uf.statsection[cnt].seconds_down_month += diffsecs;
        if (!restart_point)
            uf.statsection[cnt].files_down_day++;
        uf.statsection[cnt].bytes_down_day += substr_creds;
        uf.statsection[cnt].seconds_down_day += diffsecs;
    }

    if (dlratio) {
        cnt = get_credit_section(receivepath);
        uf.statsection[cnt].credits -= substr_creds * (unsigned long long) dlratio;
    }
    update_user(&uf);
}

int check_crc(char *storepath)
{
    char path[MAXPATHLEN], *filename;
    struct aclmember *entry = NULL;
    int i;

    //when appending dont bother with this, we would compute bad crc anyway
    if (restart_point)
        return 0;

    entry = NULL;
    if (!getaclentry("calc_crc", &entry) || ARG0 == NULL)
        return 0;

    gl_auto_check_strcpy(path, storepath, sizeof(path));
    filename = strrchr(path, '/');
    if (filename)
        filename++;
    else
        filename = path;
    for (i = 0; entry->arg[i]; i++)
        if ((entry->arg[i][0] == '/' && compare(entry->arg[i], path, 1))
            || (entry->arg[i][0] != '/' && match(filename, entry->arg[i])))
            return 1;
    return 0;
}

int store(char *par_name, char *mode_ptr, int unique)
{
//    char *gunique(char *local);
    char xferbuf[MAXPATHLEN] = "";
    FILE *fout;
    struct stat st;
    struct timeval tstop;
    char *filename, reject = 0;
    char nodupechk = 0, overwrite = 0;
    signed char receiveres = -1;
    int open_flags, resume = 0, fdout;
    struct aclmember *entry = NULL;
    char *mode = "w";
#ifndef LINUX
    uid_t oldid;
#endif
    time_t now, dupetime;       /* for fast dupe-info on file overwrite attempt */
    struct stat dupestats;
    enum ZIPCHECK_STATUS zipstatus = ZIPCHECK_STATUS_OK;

    if (mode_ptr != NULL) {
        mode = mode_ptr;
    }

    /* reset xfer status to 0 */
    online[PID].bytes_xfer = (unsigned long long) 0;
    online[PID].bytes_txfer = (unsigned long long) 0;

    /* wu_real_path(name, storepath); */
    gl_real_path(par_name, storepath, 1);

    change_file_name("file_names", storepath);

    if (unique) {
        errorlog("STOU not supported");
        return 1;
    }
    //if (unique && stat(name, &st) == 0 && (name = gunique(name)) == NULL)
    //return 1;

    gl_auto_check_strcpy(dirpath, storepath, sizeof(dirpath));
    filename = strrchr(dirpath, '/');
    if (filename) {
        filename[0] = '\0';
        filename++;
    } else {
        //if there was no /
        stringreply(550, 613, 0);
        /*reply(550, "Invalid filename"); */
        return 1;
    }

    //user specified for example "///"
    if (filename[0] == '\0') {
        stringreply(550, 613, 0);
        /*reply(550, "Invalid filename"); */
        return 1;
    }

    if (stat(dirpath, &st) < 0) {
        change_file_name("dir_names", dirpath);
        if (stat(dirpath, &st) < 0) {
            stringreply(550, 167, 0);
            /*reply(550, "No such directory."); */
            return 1;
        }
        gl_sprintf(storepath, sizeof(storepath), "%s/%s", dirpath, filename);
    }

    if (!check_gpath(dirpath) || !check_home(dirpath) || !S_ISDIR(st.st_mode)) {
        stringreply(550, 167, 0);
        /*reply(550, "No such directory."); */
        return 1;
    }
    for (const char *p = filename; *p; p++) {
        if (iscntrl((unsigned char)*p)) {
            reply(553, "Filename contains invalid control characters.");
            return 1;
        }
    }
    if ((fn_check(filename)) == 0)
        return 1;

    if (!rights_check("upload", storepath, 1)) {
        stringreply(553, 168, 0);
        /*reply(553, "Error: you have no upload rights for this directory!"); */
        return 1;
    }

    if (restart_point && type == TYPE_A) {
        reply(553, "Error: its not allowed to resume an ASCII transfer !");
        return 1;
    }

    if (type == TYPE_A) {
        entry = NULL;

        if (getaclentry("allow_ascii_uploads", &entry) && ARG0) {
            int allow_upload = 1;
            for (int loop = 0; entry->arg[loop]; loop++) {
                if (match(filename, entry->arg[loop])) {
                    allow_upload = 0;
                }
            }
            if (allow_upload == 1) {
                reply(553, "Error: upload in ASCII mode is not allowed for this file type!");
                return 1;
            }
        } else {
            reply(553, "Error: upload in ASCII mode is not allowed!");
            return 1;
        }
    }

    if (stat(storepath, &st) < 0) {     /* file does not exist */
        if (restart_point > 0) {
            reply(553, "Error: cannot resume non-existent file.");
            return 1;
        }
        open_flags = O_RDWR | O_CREAT | O_EXCL;
    } else {                    /* file exists */
        open_flags = O_RDWR;
        if (restart_point || (*mode == 'a')) {  /* if we're resuming/appending */
            if (!rights_check("resume", storepath, 1)) {
                stringreply(553, 513, 0);
                /*reply(553, "Error: not allowed to resume/append in this directory."); */
                return 1;
            }
            if ((st.st_mode & 0777) != 0644) {
                stringreply(553, 514, 0);
                /*reply(553, "Error: file permissions incorrect for resuming/appending (not 644)."); */
                return 1;
            }
            if (restart_point > (unsigned long long) st.st_size) {
                reply(553, "Error: restart point exceeds file size.");
                return 1;
            }
            resume = 1;
            if (*mode == 'a')   /* APPE */
                open_flags |= O_APPEND; /* appending file */
        } else {                /* we're overwriting the file */
            open_flags |= O_TRUNC;      /* overwriting file */
            if (!rights_check("overwrite", storepath, 1))
                reject = 1;     /* we will return later, after dupecheck */
            else
                overwrite = 1;
        }
    }

    entry = NULL;
    while (getaclentry("nodupecheck", &entry) && ARG0)
        if (compare(ARG0, storepath, 1)) {
            nodupechk++;
            break;
        }

    if (reject) {               /* file exists */
        show_xdupe(storepath, 553);     /* show xdupe info in any case */
        /* file is already present, so we can try a faster way to dupecheck
         * by simply checking its change time. if the ctime == 0, it means
         * the file is still being uploaded (written to, which changes ctime)
         * and we try the old way of dupechecking then.*/
        time(&now);
        if (stat(storepath, &dupestats) == 0) { /*file exists, stats fetched */
            /* how long ago was the file uploaded? */
            dupetime = dupestats.st_ctime - now;

            if (dupetime != 0) {        /* it's already finished */
                /* we can send the usual dupe info the user expects */
                hms_format(dupestats.st_ctime);
                stringreply(553, 20, 1, filename);      /* "looks like a dupe" */
                /*lreply(553, "!H%s!h: !BThis file looks like a dupe!!!0", filename); */
                stringreply(553, 21, 0, getuser(dupestats.st_uid), dhmbuf);
                /*reply(553, "!hIt was uploaded by %.23s !h(!E%s!h ago).!0", getuser(dupestats.st_uid), dhmbuf); */
                return 1;
            } else {            /* file is still being uploaded! */
                stringreply(553, 614, 0, getuser(dupestats.st_uid));
                /*reply(553, "File is being uploaded by %s", getuser(dupestats.st_uid)); */
                return 1;
            }
        } else {                /* file doesn't exist anymore since we checked last time, so
                                 * just send old reply. that's actually a harmless race
                                 * condition in the old code. */
            stringreply(553, 515, 0);
            /*reply(553, "Error: You have no rights to overwrite in this directory."); */
            return 1;
        }
        //unreached
        return 1;
    }
    //now we are sure file doesnt exist here, dupecheck if it wasnt uploaded before
    if (!overwrite && !resume) {
        if (run_pre_check(storepath) != 0) {
            return 1;
        }
        if (!nodupechk) {
            if (check_dupe(storepath) != 0)
                return 1;
        }
    }

    get_free_space(dirpath);
    if (free_space < (float) min_freespace) {
        stringreply(553, 516, 0);
        /*reply(553, "Error: out of disk space, contact the siteop!"); */
        return 1;
    }

    //create or open the file
    entry = NULL;
    {
        mode_t fdchmod;
        if (dl_incomplete < 1) {
            fdchmod = 0600;
        } else {
            fdchmod = 0755;
        }

        log_debug(DEBUGLEVEL_TRANSFER, "opening file %s with flags %d and mode %o", storepath, open_flags, (int) fdchmod);
        fdout = open(storepath, open_flags, fdchmod);
    }

    if (fdout < 0) {
        char errr[80] = "System Error- ";
        gl_trunc_strcat(errr, filename, sizeof(errr));
        perror_reply(550, errr);
        return 1;
    }
#ifndef LINUX
    oldid = geteuid();
    delay_signaling();
    seteuid(0);
    if ((fchown(fdout, userid, groupid)) < 0) {
        seteuid(oldid);
        enable_signaling();
        close(fdout);
        if (!resume)
            gl_safe_unlink(storepath, fdout);

        perror_reply(550, "fchown");
        return 1;
    }
    seteuid(oldid);
    enable_signaling();
#endif

    if (restart_point && (open_flags & O_APPEND) == 0)
        mode = "r+";

    fout = fdopen(fdout, mode);
    if (fout == NULL) {
        char errr[50] = "System Error- ";
        gl_trunc_strcat(errr, filename, sizeof(errr));
        if (!resume)
            gl_safe_unlink(storepath, fdout);

        perror_reply(550, errr);
        return 1;
    }

    added_dupe = 0;
    if (!nodupechk && !overwrite && !resume) {
        add_dupe(storepath);
        added_dupe++;           /* for dologout() */
    }
    //seek to right point
    if (restart_point) {
        if (type == TYPE_A) {
            ASSERT(0);
            /*register int i, n, c;

               n = restart_point;
               i = 0;
               while (i++ < n) {
               if ((c = getc(fout)) == EOF) {
               perror_reply(550, filename);
               goto done;
               }
               if (c == '\n')
               i++;
               }
               if (fseek(fout, 0L, L_INCR) < 0) {
               perror_reply(550, filename);
               goto done;
               } */
        } else if (lseek(fileno(fout), restart_point, L_SET) < 0) {
            perror_reply(550, filename);
            if (added_dupe)
                delete_dupe(storepath, 0);
            added_dupe = 0;
            if (!resume)
                gl_safe_unlink(storepath, fileno(fout));
            fclose(fout);
            return 1;
        }
    }

    ASSERT(g_uploaded_file == NULL);
    g_uploaded_file = fout;
    ASSERT(transflag == TRANSFLAG_EMPTY);
    transflag = TRANSFLAG_UPLOAD;

    log_debug(DEBUGLEVEL_TRANSFER, "store() before dataconn %s", storepath);
    //connect to the uploader
    int res = dataconn(filename, (off_t) - 1, DATA_CONN_DIRECTION_UPLOAD, &online_ext[PID].xfer_type, online_ext[PID].xfer_addr);
    if (res == -1) {            /* data connection wasn't established... */
        log_debug(DEBUGLEVEL_TRANSFER, "store() on connect failed %s", storepath);
        if (added_dupe)
            delete_dupe(storepath, 0);
        added_dupe = 0;
        if (!resume) {          /* if we're not resuming/appending */
            log_debug(DEBUGLEVEL_TRANSFER, "store() deleting %s", storepath);
            gl_safe_unlink(storepath, fileno(fout));
        }
        g_uploaded_file = NULL;
        transflag = TRANSFLAG_EMPTY;
        fclose(fout);
        /* reply is already issued by dataconn()...
           reply(550, "Connection not established - deleting empty file..."); */
        return 1;
    }

    calc_crc = 0;
    filecrc = 0l;
    calc_crc = check_crc(storepath);

    log_debug(DEBUGLEVEL_TRANSFER, "store() before receive_data %s", storepath);
    receiveres = receive_data(fout, ul_buffered_write_size);
    if (receiveres == -2) {
        zipstatus = ZIPCHECK_STATUS_ABORT;
        receiveres = -1;
    }

    log_debug(DEBUGLEVEL_TRANSFER, "store() after receive_data %s and %d", storepath, receiveres);

    gettimeofday(&tstop, (struct timezone *) 0);

    gl_close_data();

    log_debug(DEBUGLEVEL_TRANSFER, "store() done: %s", storepath);
    {
        int res;

        //make sure we flush the file, if not act as error
        //happens with NFS, returns stale handle error
        res = fflush(fout);
        if (receiveres == 0 && res != 0) {
            receiveres = -1;
            perror_reply(226, "Error flushing the file");
        }

        if (receiveres == 0) {
            //also make sure the filesize is the one we expect, if not reset crc
            int statres;
            statres = fstat(fileno(fout), &st);
            if (statres == 0 && st.st_nlink > 0) {
                off_t expected = restart_point + byte_count;
                if (st.st_size != expected) {
                    log_debug(DEBUGLEVEL_TRANSFER, "store() done: %s, filesize didnt match, expected %ld (restart_point %lld, byte_count %ld), real %ld",
                              storepath, expected, restart_point, byte_count, st.st_size);
                    filecrc = 0;
                }
            } else {
                //doesnt exist ?
                log_debug(DEBUGLEVEL_TRANSFER, "store() done but fstat failed : %s err %d errno %d str %s", storepath, statres, errno, strerror(errno));

                perror_reply(226, "Error stating the file after close");
                receiveres = -1;
            }
        }
    }

    if (PID >= 0 && online[PID].tstart.tv_sec > 0 && tstop.tv_sec >= online[PID].tstart.tv_sec) {
        diffmsecs =
            (tstop.tv_sec * (uint64_t) 1000) + (tstop.tv_usec / 1000) - ((online[PID].tstart.tv_sec * (uint64_t) 1000) + (online[PID].tstart.tv_usec / 1000));
        diffsecs = tstop.tv_sec - online[PID].tstart.tv_sec;
        deltax = ((tstop.tv_sec * 10.) + (tstop.tv_usec / 100000.)) - ((online[PID].tstart.tv_sec * 10.) + (online[PID].tstart.tv_usec / 100000.));
        deltax = deltax / 10.;
    } else {
        diffmsecs = 0;
        diffsecs = 0;
        deltax = 0.;
    }
    deltay++;
    gl_auto_check_sprintf(g_environment.speed, sizeof(g_environment.speed), "SPEED=%.0f", calc_time(PID));
    putenv(g_environment.speed);

    if (log_incoming_xfers) {
        gl_auto_check_strcpy(xferbuf, storepath, sizeof(xferbuf));
        for (int loop = 0; xferbuf[loop]; loop++)
            if (isspace(xferbuf[loop]) || iscntrl(xferbuf[loop]))
                xferbuf[loop] = '?';
        xferlog_write(xferlog_msec ? diffmsecs : diffsecs, byte_count, xferbuf, 'i');
    }
    //only supported values
    //0 all seemed ok
    //-1 some error
    ASSERT((receiveres == 0) || (receiveres == -1));

    log_debug(DEBUGLEVEL_TRANSFER, "store() done will testfile() : %s, receiveres %d, filecrc %x ", storepath, receiveres, filecrc);

    if (receiveres == -1 && zipstatus == ZIPCHECK_STATUS_OK) {
        zipstatus = ZIPCHECK_STATUS_ERROR;
    }

    /* Do file check */
    if (receiveres == 0) {
        ASSERT(zipstatus == ZIPCHECK_STATUS_OK);
        testfile(fout, 1, zipstatus);   /* All was oke, do a normal zipscript run */
    } else {
        filecrc = 0;            /* Some error was found, reset the crc value and run the zipscript silent */
        testfile(fout, 0, zipstatus);
    }

    ASSERT(g_uploaded_file == NULL);
    int closeres = fclose(fout);
    if (closeres != 0) {
        // just log
        errorlog("Error closing file '%s' - %s", storepath, strerror(errno));
    }

    added_dupe = 0;

    // if no error we can show stats (if there was error it already showed reply)
    if (receiveres == 0) {
        show_stats(0);
    }

    online[PID].bytes_txfer = online[PID].bytes_xfer = byte_count = 0;

    {
        deltay = 0;
        tmTO32(&online[PID].tstart, &tstop);    /* Reset last update counter. */

        struct timeval tmp;
        gettimeofday(&tmp, (struct timezone *) 0);
        tmTO32(&online[PID].txfer, &tmp);
    }
    return 0;
}

void testfile(FILE *uploadedFile, int interactive, enum ZIPCHECK_STATUS status)
{
    int succ, cnt = 0, ratio;

    log_debug(DEBUGLEVEL_TRANSFER, "testfile %d %d", interactive, (int) status);

    if (transflag != TRANSFLAG_UPLOAD) {
        log_debug(DEBUGLEVEL_TRANSFER, "testfile() was called but transflag wasnt set to TRANSFLAG_UPLOAD, transflag was %d", transflag);
    }

    ASSERT(transflag == TRANSFLAG_UPLOAD);
    ASSERT(g_uploaded_file == uploadedFile);

    if (testing_file == 1) {
        /* probably got a signal while zipscript was running, so we're here
           again by way of dologout() */
        errorlog("it seems that testfile() was called while we were testing file");

        transflag = TRANSFLAG_EMPTY;
        g_uploaded_file = NULL;

        gl_safe_unlink(storepath, fileno(uploadedFile));

        if (added_dupe)
            delete_dupe(storepath, 0);
        added_dupe = 0;
        return;                 /* is this the best solution? */
    }
    testing_file = 1;
    signal(SIGPIPE, SIG_IGN);   /* we don't want sigpipe (generated when connection is lost)
                                   to take us to dologout() until all this is done. */
    succ = check_file(storepath, filecrc, interactive, status);
    log_debug(DEBUGLEVEL_TRANSFER, "check_file %d", succ);
    if (succ) {                 /* error from zipscript */
        if (succ == 1 || succ == 127) {
            if (interactive) {
                stringreply(226, 517, 1);
                /*lreply(226, "Error: post_check script (zipscript) failed. File not tested."); */
            }
            errorlog("Error: zipscript reported error executing, file %s not tested. Return value %d", storepath, succ);
            if (succ == 127) {
                /* 127 = can't execute? */
                succ = 1;
            }
        }

        log_debug(DEBUGLEVEL_TRANSFER, "deleting %s", storepath);
        gl_safe_unlink(storepath, fileno(uploadedFile));

        if (added_dupe)
            delete_dupe(storepath, 0);
        added_dupe = 0;

        if (interactive && (succ > 9) && (succ < 1011)) {
            stringreply(226, 518, 1, succ - 10);
            /*lreply(226, "Delaying for %d seconds", succ - 10); */
            sleep(succ - 10);
        }
    } else {
        fchmod(fileno(uploadedFile), 0644);

/*		if ((actname = strrchr(storepath, '/')) != NULL) 
			*actname = '\0';
*/

        //always update, the function will update whats needed
        dirlog_update(dirpath, byte_count, 0);

        if (diffsecs < 1)
            diffsecs = 1;
        else if (diffsecs > 100000)     /* more than 27 hours of upload? */
            diffsecs = 100000;

        /* don't load userfile if anonymous */
        if (lockload_userfile(uf.name) || has_type(uf.flags, _ANONYMOUS_)) {    /* failed */
            goto bad;
        }
        cnt = get_section(dirpath);
        if (!rights_check("nostats", storepath, 1)) {
            /* if restart_point, then this is a resume, so we don't increment
               the files-uploaded counters, since it was incremented the first
               time, when file was uploaded incomplete */
            uf.statsection[cnt].seconds_up += diffsecs;
            if (!restart_point)
                uf.statsection[cnt].files_up++;
            uf.statsection[cnt].bytes_up += (unsigned long long) (byte_count / 1024U);
            uf.statsection[cnt].seconds_up_wk += diffsecs;
            if (!restart_point)
                uf.statsection[cnt].files_up_wk++;
            uf.statsection[cnt].bytes_up_wk += (unsigned long long) (byte_count / 1024U);
            if (!restart_point)
                uf.statsection[cnt].files_up_day++;
            uf.statsection[cnt].bytes_up_day += (unsigned long long) (byte_count / 1024U);
            uf.statsection[cnt].seconds_up_day += diffsecs;
            if (!restart_point)
                uf.statsection[cnt].files_up_month++;
            uf.statsection[cnt].bytes_up_month += (unsigned long long) (byte_count / 1024U);
            uf.statsection[cnt].seconds_up_month += diffsecs;
        }

        ratio = get_ulratio(&uf, storepath, cnt);
        if (ratio != 0) {
            cnt = get_credit_section(dirpath);
            uf.statsection[cnt].credits += (((long) byte_count * (long) ratio) / 1024U);
        }

        if (update_user(&uf) != 0) {
            if (interactive) {
                stringreply(226, 59, 1, uf.name);
                /*lreply(226, "Error updating userfile for %s.", uf.name); */
            }
        }

        /*only count uploads in dirlog paths */
        if (rights_check("dirlog", storepath, 2)) {
            if (!restart_point)
                ul_this_call++;
        }

        ulbytes_this_call += (long) (byte_count);
    }
  bad:
    unlock_userfile(uf.name);
    transflag = TRANSFLAG_EMPTY;
    g_uploaded_file = NULL;
    signal(SIGPIPE, lostconn);
    testing_file = 0;
}

int getdatasock(enum DATA_CONN_DIRECTION data_direction, char *name, char *xfer_addr)
{
    int s = -1;
    int on = 1;
    int len = 0;
    int ct = 0, i;
    char tobindip[INET6_ADDRSTRLEN];
    unsigned int af = data_dest.ss_family;

    ASSERT(data_direction != DATA_CONN_DIRECTION_EMPTY);

    /* if we have active_addr entries bind to those */
    if (active_addr->name[0] != '\0' && (data_direction != DATA_CONN_DIRECTION_DIRLIST)) {
        struct data_addr_actv *start_active_addr = active_addr;
        struct data_addr_actv *selected_active_addr = NULL;
        struct data_addr_actv *fallback_active_addr = NULL;
        unsigned int current_upload_speed_kbs = 0;
        unsigned int current_download_speed_kbs = 0;
        unsigned int total_upload_speed_kbs;
        unsigned int total_download_speed_kbs;
        unsigned int selected_active_addr_avail_speed_kbs = 0;
        unsigned int selected_active_addr_current_speed_kbs = 0;
        unsigned int fallback_current_speed_kbs = 0;

        log_debug(DEBUGLEVEL_IP, "detdatasock with active_addr");

        do {
            /* check if it matches af family we want */
            if (af == active_addr->af) {
                /* check load balancer data */
                calc_speed_kbs(&current_upload_speed_kbs, &current_download_speed_kbs, active_addr);

                // download from server
                if (data_direction == DATA_CONN_DIRECTION_DOWNLOAD) {
                    if (!active_addr->max_download_speed_kbs) {
                        if (!fallback_active_addr) {
                            fallback_active_addr = active_addr;
                            fallback_current_speed_kbs = current_download_speed_kbs;
                        }
                    } else {
                        if (current_download_speed_kbs < active_addr->max_download_speed_kbs) {
                            if ((active_addr->max_download_speed_kbs - current_download_speed_kbs) > selected_active_addr_avail_speed_kbs) {
                                selected_active_addr = active_addr;
                                selected_active_addr_avail_speed_kbs = active_addr->max_download_speed_kbs - current_download_speed_kbs;
                                selected_active_addr_current_speed_kbs = current_download_speed_kbs;
                            }
                        }
                    }
                }
                // upload to server
                else {
                    if (!active_addr->max_upload_speed_kbs) {
                        if (!fallback_active_addr) {
                            fallback_active_addr = active_addr;
                            fallback_current_speed_kbs = current_upload_speed_kbs;
                        }
                    } else {
                        if (current_upload_speed_kbs < active_addr->max_upload_speed_kbs) {
                            if ((active_addr->max_upload_speed_kbs - current_upload_speed_kbs) > selected_active_addr_avail_speed_kbs) {
                                selected_active_addr = active_addr;
                                selected_active_addr_avail_speed_kbs = active_addr->max_upload_speed_kbs - current_upload_speed_kbs;
                                selected_active_addr_current_speed_kbs = current_upload_speed_kbs;
                            }
                        }
                    }
                }
            }
            active_addr = active_addr->next;
        } while (active_addr != start_active_addr);

        if (!selected_active_addr) {
            if (fallback_active_addr) {
                log_debug(DEBUGLEVEL_IP, "went thru all active_addr and had to use fallback !");
                active_addr = fallback_active_addr;
            } else {
                log_debug(DEBUGLEVEL_IP, "went thru all active_addr and found thing to use !");
                /* no address with matching network protocol */
                errno = 0;
                goto bad;
            }
        } else {
            log_debug(DEBUGLEVEL_IP, "went thru all active_addr and selected active_addr");
            active_addr = selected_active_addr;
        }

        calc_speed_kbs(&total_upload_speed_kbs, &total_download_speed_kbs, NULL);

        log_debug(DEBUGLEVEL_IP, "[%-8s] LB: [%s] using %s active ip %s (usage %d/%d kBs) total is %d kB/s [%s]", online[PID].username,
                  (data_direction == DATA_CONN_DIRECTION_DOWNLOAD) ? "Download" : "Upload  ", (active_addr == fallback_active_addr) ? "fallback " : "",
                  active_addr->name, (active_addr == fallback_active_addr) ? fallback_current_speed_kbs : selected_active_addr_current_speed_kbs,
                  (data_direction == DATA_CONN_DIRECTION_DOWNLOAD) ? active_addr->max_download_speed_kbs : active_addr->max_upload_speed_kbs,
                  (data_direction == DATA_CONN_DIRECTION_DOWNLOAD) ? total_download_speed_kbs : total_upload_speed_kbs, name);

        gl_auto_check_strcpy(tobindip, active_addr->name, sizeof(tobindip));
    } else
        strcpy(tobindip, ctrlip);

    if (xfer_addr)
        strcpy(xfer_addr, tobindip);

    delay_signaling();
    (void) seteuid((uid_t) 0);

    do {
        unsigned int portnum;
        char portn[6];          /*in numerical form, max 65535 */
        struct addrinfo *result = NULL, *rp;
        int thisrange = 0;
        if (active_port_index >= 0) {   /* if active_ports enabled, pick ports from a range */
            if (active_ports[active_port_index][1] == 0)        /* not a range */
                portnum = active_ports[active_port_index][0];
            else {              /* range */
                ct++;
                thisrange = active_ports[active_port_index][1] - active_ports[active_port_index][0] + 1;
                portnum = active_ports[active_port_index][0] + (rand() % thisrange);
            }
        } else
            portnum = 0;        /* let system choose */

        snprintf(portn, sizeof(portn), "%u", portnum);

        log_debug(DEBUGLEVEL_IP, "trying to getaddrinfo");
        if (!(i = getaddrinfo(tobindip, portn, &hints_num, &result))) {
            for (rp = result; rp; rp = rp->ai_next) {
                s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
                if (s < 0)
                    continue;

                if (setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (char *) &on, sizeof(on)) < 0) {
                    log_debug(DEBUGLEVEL_IP, "failed to setsockopt");

                    if (result)
                        freeaddrinfo(result);
                    goto bad;
                }

                errno = 0;
                i = bind(s, rp->ai_addr, rp->ai_addrlen);
                log_debug(DEBUGLEVEL_IP, "trying to bind %d", i);
                if (i < 0 && errno != EADDRINUSE) {
                    close(s);
                    s = -1;
                    continue;
                } else if (!i) {
                    ASSERT(sizeof(data_source) >= rp->ai_addrlen);

                    memcpy(&data_source, rp->ai_addr, rp->ai_addrlen);
                    break;
                } else if (errno == EADDRINUSE) {
                    close(s);
                    s = -1;
                    break;
                }
            }
        }
        if (result)
            freeaddrinfo(result);
        ++len;                  /* loop counter */
        if (active_port_index >= 0) {   /* pick a new port range for next time */
            if (!thisrange || (ct > max_pasv_binds / 4) || (ct > thisrange / 4)) {
                /* this wasn't a range or we already failed on more than a quarter
                 * of (total retries using this range or ports in this range) */
                ++active_port_index;
                if (active_port_index > (pasv_array_size - 1) || active_ports[active_port_index][0] == 0)
                    /* end of array, restart */
                    active_port_index = 0;
                ct = 0;
            }
        }
    } while (i < 0 && len < max_pasv_binds);
    /* using len to count attempts at binding, if no success after max_pasv_binds attempts,
     * we're giving up so that we don't get stuck in an infinite loop */

    if (len >= max_pasv_binds) {
        errorlog("%s: aborting after %d unsuccessful active bind retries.%s",
                 uf.name, max_pasv_binds, (active_port_index < 0) ? "" : " You may have too few ports in active_ports.");
    }
    if (i < 0)
        goto bad;

    seteuid(userid);
    enable_signaling();

    gl_set_proto_options(s, 0, 1, af, 0);

    return s;
  bad:
    on = errno;
    seteuid(userid);
    enable_signaling();
    if (s != -1)
        close(s);
    errno = on;
    return -1;
}

int is_local_server_sockaddr(const struct sockaddr *sa)
{
    if (!sa)
        return 0;

    if (ctrl_addr.ss_family == sa->sa_family) {
        if (sa->sa_family == AF_INET) {
            const struct sockaddr_in *sin1 = (const struct sockaddr_in *) sa;
            const struct sockaddr_in *sin2 = (const struct sockaddr_in *) &ctrl_addr;
            if (sin1->sin_addr.s_addr == sin2->sin_addr.s_addr)
                return 1;
        } else if (sa->sa_family == AF_INET6) {
            const struct sockaddr_in6 *sin6_1 = (const struct sockaddr_in6 *) sa;
            const struct sockaddr_in6 *sin6_2 = (const struct sockaddr_in6 *) &ctrl_addr;
            if (!memcmp(&sin6_1->sin6_addr, &sin6_2->sin6_addr, sizeof(struct in6_addr)))
                return 1;
        }
    }
    return 0;
}

int get_deny_fxp_loopback(void)
{
    struct aclmember *entry = NULL;
    while (getaclentry("deny_fxp_loopback", &entry) && ARG0) {
        if (!ARG1 || has_access("deny_fxp_loopback", 1, 1, entry)) {
            if (strcasecmp(ARG0, "no") == 0)
                return 0;
            return 1;
        }
    }
    return 1;   /* default: deny loopback */
}

int get_deny_fxp_private(void)
{
    struct aclmember *entry = NULL;
    while (getaclentry("deny_fxp_private", &entry) && ARG0) {
        if (!ARG1 || has_access("deny_fxp_private", 1, 1, entry)) {
            if (strcasecmp(ARG0, "no") == 0)
                return 0;
            return 1;
        }
    }
    return 1;   /* default: deny private networks */
}

int get_fxp_min_port(void)
{
    struct aclmember *entry = NULL;
    while (getaclentry("fxp_min_port", &entry) && ARG0) {
        if (!ARG1 || has_access("fxp_min_port", 1, 1, entry)) {
            int port = atoi(ARG0);
            if (port < 0)
                port = 0;
            if (port > 65535)
                port = 65535;
            return port;
        }
    }
    return 1024;   /* default: ports < 1024 disallowed */
}

int validate_and_fill_data_dest(const char *cmd_name, char *host, char *port)
{
    if (!logged_in)
        return 0;

    struct addrinfo *result = NULL;
    if (getaddrinfo(host, port, &hints_num, &result) != 0 || !result) {
        reply(501, "The provided network address or port is not valid.");
        if (result)
            freeaddrinfo(result);
        return 0;
    }

    int port_num = get_sockaddr_port(result->ai_addr);
    int min_port = get_fxp_min_port();
    if (port_num < min_port) {
        errorlog("SECURITY : User '%s' attempted %s to low port %s:%d (< %d disallowed)",
                 uf.name, cmd_name, host, port_num, min_port);
        reply(500, "Illegal %s command: port number < %d disallowed.", cmd_name, min_port);
        freeaddrinfo(result);
        return 0;
    }

    if (is_loopback_sockaddr(result->ai_addr) || is_local_server_sockaddr(result->ai_addr)) {
        if (get_deny_fxp_loopback()) {
            errorlog("SECURITY : User '%s' attempted %s to loopback address %s:%d (disallowed)",
                     uf.name, cmd_name, host, port_num);
            reply(500, "Illegal %s command: loopback address disallowed.", cmd_name);
            freeaddrinfo(result);
            return 0;
        }
    }

    if (is_private_sockaddr(result->ai_addr)) {
        char hip[INET6_ADDRSTRLEN] = "", rip[INET6_ADDRSTRLEN] = "";
        getnormalizednameinfo((struct sockaddr *) &his_addr, his_addrlen, hip, sizeof(hip), NULL, 0, NI_NUMERICHOST);
        getnormalizednameinfo(result->ai_addr, result->ai_addrlen, rip, sizeof(rip), NULL, 0, NI_NUMERICHOST);

        if (strcmp(hip, rip) != 0) {
            if (get_deny_fxp_private()) {
                errorlog("SECURITY : User '%s' attempted %s to private network address %s:%d (disallowed)",
                         uf.name, cmd_name, host, port_num);
                reply(500, "Illegal %s command: private network address disallowed.", cmd_name);
                freeaddrinfo(result);
                return 0;
            }
        }
    }

    ASSERT(sizeof(data_dest) >= result->ai_addrlen);
    memcpy(&data_dest, result->ai_addr, result->ai_addrlen);
    dd_addrlen = result->ai_addrlen;
    freeaddrinfo(result);
    return 1;
}

int check_fxp(const char *name, int msgcode, struct sockaddr *remote, socklen_t remlen, enum DATA_CONN_DIRECTION data_direction)
{
    int found = 0;
    struct aclmember *entry = NULL;
    char rip[INET6_ADDRSTRLEN] = "", hip[INET6_ADDRSTRLEN] = "";

    ASSERT(data_direction != DATA_CONN_DIRECTION_EMPTY);

    if (getnormalizednameinfo(remote, remlen, rip, sizeof(rip), NULL, 0, NI_NUMERICHOST)) {
        /* something failed getting ip in string format, fail silently */
        return 0;
    }

    if (getnormalizednameinfo((struct sockaddr *) &his_addr, his_addrlen, hip, sizeof(hip), NULL, 0, NI_NUMERICHOST)) {
        hip[0] = '\0';
    }

    int port_num = get_sockaddr_port(remote);
    int min_port = get_fxp_min_port();
    const char *direction_text = (data_direction == DATA_CONN_DIRECTION_DOWNLOAD || data_direction == DATA_CONN_DIRECTION_DIRLIST) ? "to" : "from";

    /* Active connection port check (msgcode 500 = active PORT/EPRT data connection) */
    if (msgcode == 500 && port_num > 0 && port_num < min_port) {
        errorlog("SECURITY : User '%s' attempted transfer %s reserved port %s:%d (< %d disallowed)",
                 uf.name, direction_text, rip, port_num, min_port);
        reply(msgcode, "Transfers to reserved ports (< %d) are disallowed.", min_port);
        return 1;
    }

    /* Loopback check */
    if (is_loopback_sockaddr(remote) || is_local_server_sockaddr(remote)) {
        if (get_deny_fxp_loopback()) {
            errorlog("SECURITY : User '%s' attempted transfer %s loopback address %s:%d (disallowed)",
                     uf.name, direction_text, rip, port_num);
            reply(msgcode, "Transfers %s loopback addresses are disallowed.", direction_text);
            return 1;
        }
    }

    /* Check if target matches client's control connection */
    int is_same_addr = 0;
    if (hip[0] && !strcmp(hip, rip))
        is_same_addr = 1;
    if (bncused && !strcmp(remoteip, rip))
        is_same_addr = 1;

    /* Private network check: disallowed if target is foreign private network */
    if (is_private_sockaddr(remote) && !is_same_addr) {
        if (get_deny_fxp_private()) {
            errorlog("SECURITY : User '%s' attempted transfer %s private network address %s:%d (disallowed)",
                     uf.name, direction_text, rip, port_num);
            reply(msgcode, "Transfers %s private network addresses are disallowed.", direction_text);
            return 1;
        }
    }

    /* If address matches client control connection, allow */
    if (is_same_addr)
        return 0;

    struct stat st;
    FILE *cmdf;
    char *strptr;
    char pathname[MAXPATHLEN];
    char responseline[BUFSIZ];

    char *direction_path = (data_direction == DATA_CONN_DIRECTION_DOWNLOAD || data_direction == DATA_CONN_DIRECTION_DIRLIST) ? receivepath : storepath;
    while (getaclentry("pre_fxp_check", &entry) && ARG0) {
        if (ARG1 != NULL && !compare(ARG1, direction_path, 1))
            continue;
        if (stat(ARG0, &st) != 0)
            break;              /* if script doesn't exist, move on to allow_fxp */
        gl_auto_check_strcpy(pathname, direction_path, sizeof(pathname));
        strptr = strrchr(pathname, '/');
        if (strptr) {
            *strptr = '\0';     /* replace slash with null (for pathname) */
            strptr++;
        } else {                /* i can't imagine why this would happen, but just in case */
            strptr = direction_path;
            pathname[0] = '/';
            pathname[1] = '\0';
        }
        cmdf = glftpd_popen(ARG0, 4, direction_text, rip, strptr, pathname);
        if (!cmdf) {
            errorlog("Unable to execute pre_fxp_check script '%s'", ARG0);
            stringreply(550, 637, 0);
            return 1;
        }
        while (fgets(responseline, sizeof responseline, cmdf)) {
            int len = strlen(responseline);
            if (len > 0 && responseline[len - 1] == '\n')
                responseline[--len] = '\0';
            if (responseline[0] == '#' && responseline[1] == '0')
                lreply(150, "%s", responseline + 2);
            else
                lreply(553, "%s", responseline);
        }
        int cnt = ftpd_pclose(cmdf);
        if (cnt) {
            if (cnt == 1 || cnt == 127)
                stringreply(550, 637, 0);
            /*reply(550, "Check FXP Script could not be executed!"); */
            else
                stringreply(msgcode, 150, 0, direction_text);
            /*reply(msgcode, "Transfers %s 3rd party addresses are not supported.", direction_text); */
            return 1;
        }
        break;
    }

    entry = NULL;
    while (getaclentry("allow_fxp", &entry) && ARG3) {  /* 3 yes/no and 1+ permission args */
        if (has_access("allow_fxp", 1, 3, entry)) {
            found = 1;
            break;
        }
    }                           /* while */
    if (entry == NULL || !found)
        return 0;               /* if no suitable rule was found, allow all */

    if (strcasecmp(ARG2, "yes") == 0)   /* if logging is turned on */
        transferlog("'%s' - '%s' attempting %s a foreign address %s", uf.name, name,
                    (data_direction == DATA_CONN_DIRECTION_DOWNLOAD || data_direction == DATA_CONN_DIRECTION_DIRLIST) ? "download to" : "upload from", rip);

    if (((data_direction == DATA_CONN_DIRECTION_DOWNLOAD || data_direction == DATA_CONN_DIRECTION_DIRLIST) && strcasecmp(ARG0, "no") != 0)
        || (data_direction == DATA_CONN_DIRECTION_UPLOAD && strcasecmp(ARG1, "no") != 0))
        return 0;               /* if setting isn't no (so it's yes), allow */

    stringreply(msgcode, 150, 0, direction_text);
    /*reply(msgcode, "Transfers %s 3rd party addresses are not supported.", direction_text); */
    return 1;
}


int dataconn_passive(char *name, enum DATA_CONN_DIRECTION data_direction, int *xfer_type, char *xfer_addr, char *sizebuf)
{
    struct sockaddr_storage from;
    socklen_t fromlen = sizeof(from);

    debug_alarm("dataconn_passive()");
    if (sigsetjmp(urgcatch, 1)) {
        try_clean_toolong();

        // i guess ABOR already sent a reply
        log_debug(DEBUGLEVEL_TRANSFER, "urgcatch in dataconn_passive()");
        alarm(timeout);
        gl_close_data();
        return -1;
    }

    if (sigsetjmp(toolong_jmp, 1)) {
        clean_toolong();
        log_debug(DEBUGLEVEL_TRANSFER, "toolong_jmp in dataconn_passive()");
        alarm(timeout);
        //stringreply(425, 519, 0);
        reply(425, "Can't open data connection (timeout).");
        gl_close_data();
        return -1;
    }

    ASSERT(data_conn_status == DATA_CONN_STATUS_PASV_LISTENING);
    ASSERT(data_pasv_fd != -1);

    sig_atomic_t prev_urgcatch = urgcatch_active;
    urgcatch_active = URGCATCH_XFER;
    init_toolong(data_conn_timeout);
    int s = accept(data_pasv_fd, (struct sockaddr *) &from, &fromlen);
    urgcatch_active = prev_urgcatch;
    clean_toolong();

    // close pasv listening
    gl_close_data();

    if (s < 0) {
        stringreply(425, 519, 0);
        /*reply(425, "Can't open data connection."); */
        return -1;
    }

    gl_attach_data_conn(s, data_direction);

    if (check_fxp(name, 425, (struct sockaddr *) &from, fromlen, data_direction)) {
        gl_close_data();
        return -1;
    }


    if (tls_on_data) {
        stringreply(150, 615, 0, type == TYPE_A ? "ASCII" : "BINARY", name, sizebuf);
        /*reply(150, "Opening !B%s!0 mode data connection for !H%s!0%s using SSL/TLS.", type == TYPE_A ? "ASCII" : "BINARY", name, sizebuf); */
    } else {
        stringreply(150, 10, 0, type == TYPE_A ? "ASCII" : "BINARY", name, sizebuf);
        /*reply(150, "Opening !B%s!0 mode data connection for !H%s!0%s.", type == TYPE_A ? "ASCII" : "BINARY", name, sizebuf); */
    }

    if (tls_on_data) {

        if (sigsetjmp(toolong_jmp, 1)) {
            clean_toolong();
            log_debug(DEBUGLEVEL_TRANSFER, "toolong_jmp ssl in dataconn_passive()");
            alarm(timeout);
            const char *errorBuffer = "timeout";
            stringreply(435, 616, 0, errorBuffer);
            /*reply(435, "Failed TLS negotiation on data channel (%s), disconnected", errorBuffer); */

            gl_close_data();
            return -1;
        }

        //passive
        if (pdata_tls || (sscn_on && (data_direction != DATA_CONN_DIRECTION_DIRLIST))) {
            // CPSV was issued
            char errorBuffer[MAXPATHLEN] = "";
            init_toolong(data_conn_timeout);
            int res = tls_connect_data(errorBuffer, sizeof(errorBuffer));
            clean_toolong();

            if (res) {
                stringreply(435, 616, 0, errorBuffer);
                /*reply(435, "Failed TLS negotiation on data channel (%s), disconnected", errorBuffer); */
                gl_close_data();
                return -1;
            }
        } else {
            char errorBuffer[MAXPATHLEN] = "";

            init_toolong(data_conn_timeout);
            int res = tls_accept_data(errorBuffer, sizeof(errorBuffer));
            clean_toolong();

            if (res) {
                stringreply(435, 616, 0, errorBuffer);
                /*reply(435, "Failed TLS negotiation on data channel (%s), disconnected", errorBuffer); */
                gl_close_data();
                return -1;
            }
        }
    } else {
        /* now we check if we dont have policy to only accept encrypted data transfers
           if yes we should reply with 522 error according to draft
           example : "denyuseruncrypted !-lamer *"  will reject everyone except "lamer" to accept this
           data connection */
        if (data_direction == DATA_CONN_DIRECTION_DIRLIST) {
            /* dirlist */
            if (has_access("denydiruncrypted", 1, 0, NULL)) {
                stringreply(522, 583, 0);
                /*reply(522, "You have to turn on secure data connection."); */
                gl_close_data();
                return -1;
            }
        } else {
            /* normal data */
            if (has_access("denydatauncrypted", 1, 0, NULL)) {
                stringreply(522, 583, 0);
                /*reply(522, "You have to turn on secure data connection."); */
                gl_close_data();
                return -1;
            }
        }
    }

    if (xfer_addr) {
        if (pasv_addr->allow_non_local && pasv_addr->name[0])
            strcpy(xfer_addr, pasv_addr->name);
        else
            strcpy(xfer_addr, ctrlip);
    }

    if (xfer_type)
        *xfer_type = 1;
#ifdef DEBUG
    {
        char sip[INET6_ADDRSTRLEN] = "";
        if (getnormalizednameinfo((struct sockaddr *) &sock_addr, sizeof(sock_addr), sip, sizeof(sip), NULL, 0, NI_NUMERICHOST)) {
            strcpy(sip, "unknown");
        }
        log_debug(DEBUGLEVEL_TRANSFER, "[%-8s] LB: [%s] PASV transfer, binding to %s (reporting %s) [%s]", online[PID].username,
                  data_direction == DATA_CONN_DIRECTION_DOWNLOAD ? "Download" : "Upload  ", sip, pasv_addr->name[0] ? pasv_addr->name : ctrlip, name);
    }
#endif

    return 1;
    /* end passive mode block */
}

int dataconn_active(char *name, enum DATA_CONN_DIRECTION data_direction, int *xfer_type, char *xfer_addr, char *sizebuf)
{
    int volatile retry = 0;
    char portn[6] = "";

    ASSERT(data_conn_status == DATA_CONN_STATUS_EMPTY);

    /*if (data_fd >= 0) {
       stringreply(125, 520, 0, name, sizebuf);
       //reply(125, "Using existing data connection for %s%s.", name, sizebuf);
       usedefault = MODE_PASSIVE;
       return data_fd;
       } */

    if (usedefault == MODE_PASSIVE) {
        data_dest = his_addr;
        dd_addrlen = his_addrlen;
    }
    if (check_fxp(name, 500, (struct sockaddr *) &data_dest, dd_addrlen, data_direction))
        return -1;
    if (!(getnameinfo((struct sockaddr *) &data_dest, dd_addrlen, NULL, 0, portn, sizeof(portn), NI_NUMERICSERV)) && portn[0] == '0' && !portn[1]) {
        stringreply(500, 521, 0);
        /*reply(500, "Can't build data connection: no PORT specified"); */
        return -1;
    }
    usedefault = MODE_PASSIVE;
    volatile int data_sock = getdatasock(data_direction, name, xfer_addr);
    if (data_sock == -1) {
        if (!errno) {
            stringreply(425, 35, 0);
            /*reply(425, "No addresses found to connect with for the requested network protocol."); */
        } else {
            int err = errno;
            char dip[INET6_ADDRSTRLEN] = "", dport[6] = "";
            if (getnormalizednameinfo
                ((struct sockaddr *) &data_source, sizeof(data_source), dip, sizeof(dip), dport, sizeof(dport), NI_NUMERICHOST | NI_NUMERICSERV)) {
                strcpy(dip, "unknown");
                strcpy(dport, "-1");
            }
            stringreply(425, 522, 0, xfer_addr ? xfer_addr : "unknown", dip, dport, strerror(err));
            /*reply(425, "Can't create data socket (%s->%s,%s): %s.", xfer_addr?xfer_addr:"unknown", dip, dport, strerror(err)); */
        }
        return -1;
    }

    debug_alarm("dataconn_active()");
    if (sigsetjmp(urgcatch, 1)) {
        try_clean_toolong();

        log_debug(DEBUGLEVEL_TRANSFER, "urgcatch in dataconn_active()");
        //catch for port mode
        alarm(timeout);
        if (data_sock != -1) {
            close(data_sock);
            data_sock = -1;
        }
        gl_close_data();
        return -1;
    }


    if (sigsetjmp(toolong_jmp, 1)) {
        clean_toolong();
        log_debug(DEBUGLEVEL_TRANSFER, "toolong_jmp in dataconn_active()");
        alarm(timeout);
        reply(425, "Can't build data connection (timeout).");
        if (data_sock != -1) {
            close(data_sock);
            data_sock = -1;
        }
        gl_close_data();
        return -1;
    }

    sig_atomic_t prev_urgcatch = urgcatch_active;
    urgcatch_active = URGCATCH_XFER;
    init_toolong(data_conn_timeout);
    while (connect(data_sock, (struct sockaddr *) &data_dest, dd_addrlen) < 0) {
        if (errno == EADDRINUSE || (errno == EINTR && retry < SWAITMAX)) {
            log_debug(DEBUGLEVEL_TRANSFER, "dataconn_active connect sleeping %d", swaitint);
            sleep((unsigned) swaitint);
            retry += 1;
            continue;
        }
        perror_reply(425, "Can't build data connection");
        close(data_sock);
        data_sock = -1;
        urgcatch_active = prev_urgcatch;
        clean_toolong();
        return -1;
    }
    urgcatch_active = prev_urgcatch;
    clean_toolong();

    gl_attach_data_conn(data_sock, data_direction);
    data_sock = -1;             // attached to conn

    if (tls_on_data) {
        stringreply(150, 615, 0, type == TYPE_A ? "ASCII" : "BINARY", name, sizebuf);
        /*reply(150, "Opening !B%s!0 mode data connection for !H%s!0%s using SSL/TLS.", type == TYPE_A ? "ASCII" : "BINARY", name, sizebuf); */
    } else
        stringreply(150, 10, 0, type == TYPE_A ? "ASCII" : "BINARY", name, sizebuf);
    /*reply(150, "Opening !B%s!0 mode data connection for !H%s!0%s.", type == TYPE_A ? "ASCII" : "BINARY", name, sizebuf); */
    if (tls_on_data) {
        if (sigsetjmp(toolong_jmp, 1)) {
            clean_toolong();
            log_debug(DEBUGLEVEL_TRANSFER, "toolong_jmp ssl in dataconn_active()");
            alarm(timeout);
            const char *errorBuffer = "timeout";
            stringreply(435, 616, 0, errorBuffer);
            /*reply(435, "Failed TLS negotiation on data channel (%s), disconnected", errorBuffer); */

            gl_close_data();
            return -1;
        }

        if ((sscn_on) && (data_direction != DATA_CONN_DIRECTION_DIRLIST)) {
            char errorBuffer[MAXPATHLEN] = "";
            init_toolong(data_conn_timeout);
            int res = tls_connect_data(errorBuffer, sizeof(errorBuffer));
            clean_toolong();
            if (res) {
                stringreply(435, 616, 0, errorBuffer);
                /*reply(435, "Failed TLS negotiation on data channel (%s), disconnected", errorBuffer); */
                gl_close_data();
                return -1;
            }
        } else {
            char errorBuffer[MAXPATHLEN] = "";
            init_toolong(data_conn_timeout);
            int res = tls_accept_data(errorBuffer, sizeof(errorBuffer));
            clean_toolong();
            if (res) {
                stringreply(435, 616, 0, errorBuffer);
                /*reply(435, "Failed TLS negotiation on data channel (%s), disconnected", errorBuffer); */
                gl_close_data();
                return -1;
            }
        }
    } else {
        /* now we check if we dont have policy to only accept encrypted data transfers
         * if yes we should reply with 522 error according to draft
         * example : "denyuseruncrypted !-lamer *"  will reject everyone except "lamer" to accept this
         * data connection */
        if (data_direction == DATA_CONN_DIRECTION_DIRLIST) {
            /* dirlist */
            if (has_access("denydiruncrypted", 1, 0, NULL)) {
                stringreply(522, 583, 0);
                /*reply(522, "You have to turn on secure data connection."); */
                gl_close_data();
                return -1;
            }
        } else {
            /* normal data */
            if (has_access("denydatauncrypted", 1, 0, NULL)) {
                stringreply(522, 583, 0);
                /*reply(522, "You have to turn on secure data connection."); */
                gl_close_data();
                return -1;
            }
        }
    }

    /* We move to the next active_addr entry (round robbing) */
    if (active_addr != active_addr->next)
        active_addr = active_addr->next;
    if (xfer_type)
        *xfer_type = 2;
    return 1;
}

int dataconn(char *name, off_t size, enum DATA_CONN_DIRECTION direction, int *xfer_type, char *xfer_addr)
{
    char sizebuf[64];
    file_size = size;
    byte_count = 0;
    if (size != (off_t) - 1) {
        gl_trunc_sprintf(sizebuf, sizeof(sizebuf), " (%llu bytes)", (unsigned long long) size);
    } else {
        strcpy(sizebuf, "");
    }

    ASSERT(data_conn_status == DATA_CONN_STATUS_EMPTY || data_conn_status == DATA_CONN_STATUS_PASV_LISTENING);
    ASSERT(transflag != TRANSFLAG_EMPTY);

    int res;
    if (data_conn_status == DATA_CONN_STATUS_PASV_LISTENING) {  /* if we're in passive mode */
        res = dataconn_passive(name, direction, xfer_type, xfer_addr, sizebuf);
    } else {
        res = dataconn_active(name, direction, xfer_type, xfer_addr, sizebuf);
    }
    if (res == -1) {
        ASSERT(data_conn_status == DATA_CONN_STATUS_EMPTY);
    } else {
        ASSERT(data_conn_status == DATA_CONN_STATUS_CONNECTED);
    }
    return res;
}

static int send_data_internal(FILE *instr, off_t blksize, off_t filesize, int isreg)
{
    char *volatile dlbuf = NULL;
    char *volatile mmapbuf = NULL;

    ASSERT(data_conn_status == DATA_CONN_STATUS_CONNECTED);
    ASSERT(transflag == TRANSFLAG_DOWNLOAD);

    if (sigsetjmp(urgcatch, 1)) {
        try_clean_toolong();

        log_debug(DEBUGLEVEL_TRANSFER, "urgcatch in send_data()");

        alarm(timeout);
        if (dlbuf)
            free(dlbuf);

        if (mmapbuf != NULL) {
            munmap(mmapbuf, (size_t) filesize);
            mmapbuf = NULL;
        }
        return (-1);
    }

    // is reset to 0 by the caller
    urgcatch_active = 1;
    gl_trunc_strcpy(online[PID].currentdir, receivepath, sizeof(online[PID].currentdir));

    struct xfer_rate_limit rl;
    resolve_global_rate(receivepath, 1, &rl);

    /*     gettimeofday(&online[PID].tstart, (struct timezone *)0); */
    switch (type) {
    case TYPE_A:
        alarm(data_timeout);
        gl_activate_buffer(&data_conn, 1);
        log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "ascii download");
        int out_ok = 1;
        int tchar, pchar = 0;
        while (out_ok && (tchar = getc(instr)) != EOF) {
            if (++byte_count % 4096 == 0) {
                //log_debug("ascii download speedcheck");
                alarm(data_timeout);
                online[PID].bytes_txfer += (byte_count - online[PID].bytes_xfer);
                online[PID].bytes_xfer = (unsigned long long) byte_count;
                check_for_cmd();
                if (rl.global_rate || uf.traffic_down)
                    check_rate_resolved(&rl, uf.traffic_down, 1);
            }

            if (((unsigned char) tchar == '\n') && ((unsigned char) pchar != '\r')) {
                int written = gl_putc(&data_conn, '\r');
                if (written == EOF) {
                    out_ok = 0;
                    log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "ascii download EOF during rchar write");
                    break;
                }
            }
            pchar = tchar;

            int written = gl_putc(&data_conn, tchar);
            if (written == EOF) {
                log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "ascii download EOF during %u write", (unsigned char) tchar);
                out_ok = 0;
                break;
            }
        }
        log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "ascii download finished, byte_count %ld", byte_count);
        alarm(timeout);
        gl_flush(&data_conn);
        gl_activate_buffer(&data_conn, 0);
        if (ferror(instr)) {
            perror_reply(551, "Error on input file");
            return (-1);
        }
        if (out_ok == 0) {
            reply(426, "Data connection: EOF occured.");
            return (-1);
        }
        {
            struct stat st;
            if (fstat(fileno(instr), &st) >= 0 && st.st_nlink == 0 && (st.st_mode & 0777) == 0755) {
                reply(426, "Transfer aborted: incomplete file removed.");
                return (-1);
            }
        }
        return 0;
    case TYPE_I:
    case TYPE_L:
        {
            int filefd = fileno(instr);
#ifdef POSIX_FADV_SEQUENTIAL
            (void) posix_fadvise(filefd, restart_point, 0, POSIX_FADV_SEQUENTIAL);
#endif
            alarm(data_timeout);
#ifdef HAVE_SENDFILE
            if ((rl.global_rate == 0) && (uf.traffic_down == 0)) {
                int cansendfile = 1;
                if (tls_on_data != 0) {
                    ASSERT(data_conn.ssl != NULL);
                    cansendfile = BIO_get_ktls_send(SSL_get_wbio(data_conn.ssl));
                }
                if (sendfile_size > 0 && cansendfile != 0) {
                    return dl_sendfile(filefd);
                }
            }
#endif
            // use mmap if the file fits into the mmap limit and is a fully finished file
            if (usemmap && isreg && filesize < (off_t) mmap_amount * 1024 * 1024) {
                assert(mmapbuf == NULL);
                mmapbuf = mmap(0, filesize, PROT_READ, MAP_SHARED, filefd, (off_t) 0);
                // use mmap if it went ok, else go to old ways
                if (mmapbuf != MAP_FAILED) {
#ifdef MADV_SEQUENTIAL
                    (void) madvise(mmapbuf, (size_t) filesize, MADV_SEQUENTIAL);
#endif
                    int res = dl_mmap(mmapbuf, blksize, filesize, &rl);
                    munmap(mmapbuf, (size_t) filesize);
                    mmapbuf = NULL;
                    return res;
                } else {
                    log_debug(DEBUGLEVEL_TRANSFER, "mmap(%lu): %m", (unsigned long) filesize);
                }
            }

            // check if we have a buffer large enough preallocated
            if (dl_buffer != NULL && dl_buffer_size >= (off_t) blksize) {
                log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "using preallocated buffer");
                ASSERT(dl_buffer != NULL);
                return dl_oldway(filefd, dl_buffer, blksize, &rl);
            } else {
                log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "allocating buffer");
                if ((dlbuf = (char *) malloc((size_t) blksize)) == NULL) {
                    perror_reply(451, "Local resource failure: malloc");
                    return (-1);
                }
                int res = dl_oldway(filefd, dlbuf, blksize, &rl);
                free(dlbuf);
                return res;
            }
        }

    default:
        stringreply(550, 523, 0, type, "send_data");
        /*reply(550, "Unimplemented TYPE %d in %s", type, "send_data"); */
        return (-1);
    }
}

int send_data(FILE *instr, off_t blksize, off_t filesize, int isreg)
{
    {
        deltay = 0;
        struct timeval tmp;
        gettimeofday(&tmp, (struct timezone *) 0);
        tmTO32(&online[PID].tstart, &tmp);
        tmTO32(&online[PID].txfer, &tmp);
    }

    char oldSHMcurrentdir[256];
    memset(oldSHMcurrentdir, '\0', sizeof(oldSHMcurrentdir));
    gl_auto_check_strcpy(oldSHMcurrentdir, online[PID].currentdir, sizeof(oldSHMcurrentdir));

    //make it look like user is doing something during the first chunk
    online[PID].bytes_xfer = (unsigned long long) 1;

    int res = send_data_internal(instr, blksize, filesize, isreg);
    urgcatch_active = 0;
    gl_auto_check_strcpy(online[PID].currentdir, oldSHMcurrentdir, sizeof(online[PID].currentdir));
    return res;
}

int dl_oldway(int filefd, char *buf, off_t blksize, const struct xfer_rate_limit *rl)
{
    int cnt;
    ssize_t write_cnt;
    struct stat st;
    off_t old_filesize = -1;
    int last_try = 0;
    unsigned int race_sleep_us = 1000;
    char errorBuffer[MAXPATHLEN] = "";
    uint64_t last_cmd_ms = gl_monotonic_ms();
    uint64_t last_alarm_ms = last_cmd_ms;

    log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "dl_oldway %s %ld", online[PID].status, blksize);

    alarm(data_timeout);
    while (1) {
        write_cnt = 0;
        for (;;) {
            do {
                cnt = read(filefd, buf, blksize);
            } while (cnt < 0 && errno == EINTR);
            if (cnt <= 0)
                break;
            write_cnt = gl_write(&data_conn, buf, cnt, errorBuffer, sizeof(errorBuffer));
            if (write_cnt != cnt)
                break;
            race_sleep_us = 1000;
            uint64_t now_ms = gl_monotonic_ms();
            if (now_ms - last_alarm_ms >= 1000) {
                last_alarm_ms = now_ms;
                alarm(data_timeout);
            }
            byte_count += cnt;
            if (now_ms - last_cmd_ms >= 50) {
                last_cmd_ms = now_ms;
                check_for_cmd();
            }
            online[PID].bytes_txfer += cnt;
            online[PID].bytes_xfer = (unsigned long long) byte_count;
            if (rl->global_rate || uf.traffic_down)
                check_rate_resolved(rl, uf.traffic_down, 1);
        }

        if ((cnt < 0) || (cnt > 0 && write_cnt != cnt)) {
            break;
        }

        if (fstat(filefd, &st) >= 0) {
            if (st.st_nlink == 0) {
                if ((st.st_mode & 0777) == 0755) {
                    alarm(timeout);
                    reply(426, "Transfer aborted: incomplete file removed.");
                    return -1;
                }
                break;
            }
            //file still exists
            //see if it is still being uploaded
            if ((st.st_mode & 0777) == 0755 && (st.st_mtime > (time(NULL) - 30))) {
                //only sleep if file size didnt change
                if (old_filesize == st.st_size) {
                    usleep(race_sleep_us); /* if file is still being uploaded, keep downloading */
                    if (race_sleep_us < 10000) {
                        race_sleep_us *= 2;
                        if (race_sleep_us > 10000)
                            race_sleep_us = 10000;
                    }
                    uint64_t now_ms = gl_monotonic_ms();
                    if (now_ms - last_cmd_ms >= 50) {
                        last_cmd_ms = now_ms;
                        check_for_cmd();
                    }
                } else {
                    old_filesize = st.st_size;
                    race_sleep_us = 1000;
                }
            } else {
                //or it was finished in the meantime, give it one last go
                if (last_try == 0) {
                    last_try = 1;
                } else {
                    break;
                }
            }
        } else {
            break;
        }
    }

    if (write_cnt < 0) {
        alarm(timeout);
        reply(426, "Data Connection: %s", errorBuffer);
        return -1;
    }

    if (cnt != 0) {
        if (cnt < 0) {
            alarm(timeout);
            perror_reply(551, "Error on input file");
            return -1;
        }
        alarm(timeout);
        perror_reply(426, "Data connection");
        return -1;
    }
    alarm(timeout);
    return 0;                   /* Transfer Completed Successfully */
}

int dl_mmap(char *mmap_buf, off_t blksize, off_t filesize, const struct xfer_rate_limit *rl)
{
    ssize_t cnt;
/*	struct stat st; */
    off_t len;
    char errorBuffer[MAXPATHLEN] = "";
    uint64_t last_cmd_ms = gl_monotonic_ms();
    uint64_t last_alarm_ms = last_cmd_ms;

    log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "dl_mmap %s %ld %ld", online[PID].status, blksize, filesize);
    len = (filesize < blksize) ? filesize : blksize;
    do {
        cnt = gl_write(&data_conn, mmap_buf, len, errorBuffer, sizeof(errorBuffer));
        if (cnt > 0) {
            uint64_t now_ms = gl_monotonic_ms();
            mmap_buf += cnt;
            if (now_ms - last_alarm_ms >= 1000) {
                last_alarm_ms = now_ms;
                alarm(data_timeout);
            }
            byte_count += cnt;
            if (now_ms - last_cmd_ms >= 50) {
                last_cmd_ms = now_ms;
                check_for_cmd();
            }
            online[PID].bytes_txfer += cnt;
            online[PID].bytes_xfer = (uint64_t) byte_count;
            if (rl->global_rate || uf.traffic_down)
                check_rate_resolved(rl, uf.traffic_down, 1);
            if ((byte_count + len) > filesize) {
                len = filesize - byte_count;
            }
        }
    } while (cnt > 0 && len > 0);
    alarm(timeout);
    if (cnt < 0) {
        reply(426, "Data Connection: %s", errorBuffer);
        return -1;
    }
    if (byte_count < filesize) {
        reply(426, "Data connection closed prematurely.");
        return -1;
    }
    return 0;                   /* Transfer Completed */
}

#ifdef HAVE_SENDFILE
int dl_sendfile(int infd)
{
    register ssize_t cnt = 0;
    off_t offset = lseek(infd, 0, SEEK_CUR);
    struct stat st;
    ssize_t real_size;
    struct timeval tv;
    int error;
    int last_try = 0;
    off_t old_filesize = -1;
    unsigned int race_sleep_us = 1000;

    log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "dl_sendfile %s %d", online[PID].status, sendfile_size);

    /* in kbbytes -> bytes */
    real_size = sendfile_size * 1024;

    ASSERT(data_conn_status == DATA_CONN_STATUS_CONNECTED);

    /* set alarm to 0 but use TIMEO */
    tv.tv_sec = data_timeout;
    tv.tv_usec = 0;
    error = setsockopt(data_conn.wsock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (error == -1) {
        perror_reply(426, "Cannot set timeout with setsockopt()");
        return (-1);
    }

    alarm(0);
    uint64_t last_cmd_ms = gl_monotonic_ms();
    while (1) {
        do {
            if (data_conn.ssl != NULL) {
                cnt = SSL_sendfile(data_conn.ssl, infd, offset, real_size, 0);
                log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "SSL_sendfile got last_try=%d cnt=%zd offset=%lld real_size=%zd", last_try, cnt,
                          (long long) offset, real_size);
                if (cnt < 0) {
                    char errorBuffer[MAXPATHLEN] = "";
                    handle_ssl_error(SSL_get_error(data_conn.ssl, cnt), "SSL_sendfile()", 0, errno, errorBuffer, sizeof(errorBuffer));
                    break;
                }
                offset += cnt;
            } else {
                cnt = glsendfile(data_conn.wsock, infd, &offset, real_size);
                log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "glsendfile got last_try=%d cnt=%zd offset=%lld real_size=%zd", last_try, cnt,
                          (long long) offset, real_size);
            }
            if (cnt <= 0) {
                //dont update anything in this case
                break;
            }
            //only do necessery stuff here, we need this fast
            race_sleep_us = 1000;
            byte_count += cnt;
            {
                uint64_t now_ms = gl_monotonic_ms();
                if (now_ms - last_cmd_ms >= 50) {
                    last_cmd_ms = now_ms;
                    check_for_cmd();
                }
            }
            online[PID].bytes_txfer += cnt;
            online[PID].bytes_xfer = (unsigned long long) byte_count;
            //dont test speed in here, we dont allow sendfile with speed limit
            //check_rate(receivepath, uf.traffic_down, 1); 
        } while (cnt > 0);
        if (cnt < 0) {
            break;
        }
        if (fstat(infd, &st) >= 0) {
            if (st.st_nlink == 0) {
                if ((st.st_mode & 0777) == 0755) {
                    alarm(timeout);
                    reply(426, "Transfer aborted: incomplete file removed.");
                    return -1;
                }
                break;
            }
            //file still exists
            //see if it is still being uploaded
            if ((st.st_mode & 0777) == 0755 && (st.st_mtime > (time(NULL) - 30))) {
                //only sleep if file size didnt change
                if (old_filesize == st.st_size) {
                    usleep(race_sleep_us); /* if file is still being uploaded, keep downloading */
                    if (race_sleep_us < 10000) {
                        race_sleep_us *= 2;
                        if (race_sleep_us > 10000)
                            race_sleep_us = 10000;
                    }
                    uint64_t now_ms = gl_monotonic_ms();
                    if (now_ms - last_cmd_ms >= 50) {
                        last_cmd_ms = now_ms;
                        check_for_cmd();
                    }
                } else {
                    old_filesize = st.st_size;
                    race_sleep_us = 1000;
                }
            } else {
                //or it was finished in the meantime, give it one last go
                if (last_try == 0) {
                    last_try = 1;
                } else {
                    break;
                }
            }
        } else {
            break;
        }
    }
    alarm(timeout);
    if (cnt < 0) {              /* An error occured */
        perror_reply(426, "Sendfile error");
        return (-1);
    }

    if (fstat(infd, &st) >= 0) {
        if (offset < st.st_size) {
            //we didnt send the whole file, timeout occured and stuff
            reply(426, "Timeout while sending data");
            return -1;
        }
    }

    return 0;                   /* Transfer Completed Successfully */
}
#endif

static int receive_data_internal(FILE *outstr, int ul_buffered_write_size)
{
    register int c;
    int volatile bare_lfs = 0;

    ASSERT(data_conn_status == DATA_CONN_STATUS_CONNECTED);
    ASSERT(transflag == TRANSFLAG_UPLOAD);

    if (sigsetjmp(urgcatch, 1)) {
        try_clean_toolong();

        log_debug(DEBUGLEVEL_TRANSFER, "urgcatch in receive_data()");

        // jump here from ABOR catcher
        alarm(timeout);
        return -2;
    }

    // reset back to 0 by the caller
    urgcatch_active = 1;
    gl_trunc_strcpy(online[PID].currentdir, storepath, sizeof(online[PID].currentdir));

    struct xfer_rate_limit rl;
    resolve_global_rate(storepath, 0, &rl);

    switch (type) {
    case TYPE_I:
    case TYPE_L:
        alarm(data_timeout);

        char errorBuffer[MAXPATHLEN] = "";
        int cnt = ul_unified(outstr, ul_buffered_write_size * 1024 * 1024, errorBuffer, sizeof(errorBuffer), &rl);

        alarm(timeout);
        if (cnt != 0) {
            if (cnt < 0) {
                reply(426, "Data Connection: %s", errorBuffer);
                return (-1);
            }
            alarm(timeout);
            perror_reply(452, "Error writing file");
            return (-1);
        }
        return (0);

    case TYPE_E:
        stringreply(553, 175, 0);
        /*reply(553, "Type E not implemented."); */
        return (-1);
    case TYPE_A:
        alarm(data_timeout);
        gl_activate_buffer(&data_conn, 1);
        int in_ok = 1;

        while (in_ok == 1) {
            c = gl_getc(&data_conn);
            if (c == EOF) {
                in_ok = 0;
                goto contin2;
            }
            if (++byte_count % 4096 == 0) {
                online[PID].bytes_txfer += (byte_count - online[PID].bytes_xfer);
                online[PID].bytes_xfer = (unsigned long long) byte_count;
                alarm(data_timeout);
                check_for_cmd();
                if (rl.global_rate || uf.traffic_up)
                    check_rate_resolved(&rl, uf.traffic_up, 0);
            }
            if (c == '\n')
                bare_lfs++;
            while (c == '\r') {
                //log_debug("found rchar");
                if (ferror(outstr))
                    goto file_err;
                if ((c = gl_getc(&data_conn)) != '\n') {
                    //log_debug("next char was not nchar but %d so writing this rchar", c);
                    (void) putc('\r', outstr);
                    if (c == EOF) {
                        in_ok = 0;
                        goto contin2;
                    }
                    if (++byte_count % 4096 == 0) {
                        check_for_cmd();
                        alarm(data_timeout);
                    }
                }
            }
            (void) putc(c, outstr);
          contin2:;
/*			check_rate(storepath, uf.traffic_up, 0); */
        }
        gl_activate_buffer(&data_conn, 0);
        alarm(timeout);
        fflush(outstr);
        /*if (in_ok == 0)
           goto data_err; */
        if (ferror(outstr))
            goto file_err;
        if (bare_lfs) {
            stringreply(226, 524, 1, bare_lfs);
            /*lreply(226, "WARNING! %d bare linefeeds received in ASCII mode", bare_lfs); */
            stringreply(226, 525, 1);
            /*lreply(226, "   File may not have transferred correctly."); */
        }
        return (0);
    default:
        stringreply(550, 523, 0, type, "receive_data");
        /*reply(550, "Unimplemented TYPE %d in %s", type, "receive_data"); */
        return -1;
    }

    /* data_err:
       reply(426, "Data Connection: EOF occured.");
       return (-1); */
  file_err:
    alarm(timeout);
    perror_reply(452, "Error writing file");
    return (-1);
}

int receive_data(FILE *outstr, int ul_buffered_write_size)
{
    {
        deltay = 0;
        struct timeval tmp;
        gettimeofday(&tmp, (struct timezone *) 0);
        tmTO32(&online[PID].tstart, &tmp);
        tmTO32(&online[PID].txfer, &tmp);
    }

    char oldSHMcurrentdir[256]; /* Temp buf to store CWD */
    memset(oldSHMcurrentdir, '\0', sizeof(oldSHMcurrentdir));
    gl_auto_check_strcpy(oldSHMcurrentdir, online[PID].currentdir, sizeof(oldSHMcurrentdir));

    //make it look like user is doing something during the first chunk
    online[PID].bytes_xfer = (unsigned long long) 1;

    int res = receive_data_internal(outstr, ul_buffered_write_size);
    urgcatch_active = 0;
    gl_auto_check_strcpy(online[PID].currentdir, oldSHMcurrentdir, sizeof(online[PID].currentdir));

    return res;
}

static int gl_write_all_fd(int fd, const void *buf, size_t count)
{
    const uint8_t *p = (const uint8_t *) buf;
    size_t remaining = count;

    while (remaining > 0) {
        ssize_t written = write(fd, p, remaining);
        if (written < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (written == 0)
            return -1;
        p += (size_t) written;
        remaining -= (size_t) written;
    }
    return 0;
}

int ul_unified(FILE *f, size_t bufsize, char *errorBuffer, size_t errorBufferSize, const struct xfer_rate_limit *rl)
{
    ssize_t cnt;
    int outfd = fileno(f);
    int write_err = 0;
    char *volatile temp_buf = NULL;

    log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "ul buffered with %zu", bufsize);

    if (bufsize > 0) {
        char *active_buf = NULL;
        if (ul_buffered_write_buf != NULL && ul_buffered_write_buf_size >= bufsize) {
            active_buf = ul_buffered_write_buf;
        } else {
            if ((temp_buf = (char *) malloc(bufsize)) == NULL) {
                perror_reply(451, "Local resource failure: malloc");
                return (-1);
            }
            active_buf = temp_buf;
        }
        setvbuf(f, active_buf, _IOFBF, bufsize);
    }

    if (sigsetjmp(toolong_jmp, 1)) {
        log_debug(DEBUGLEVEL_TRANSFER, "toolong_jmp in ul_unified()");
        if (temp_buf != NULL) {
            setvbuf(f, NULL, _IONBF, 0);
            free(temp_buf);
            temp_buf = NULL;
        }
        clean_toolong();
        toolong(0);
        //wont get here
        assert(0);
        return 0;
    }

    init_toolong(data_timeout);
    uint64_t last_cmd_ms = gl_monotonic_ms();
    uint64_t last_alarm_ms = last_cmd_ms;
    uint64_t last_mtime_ms = last_cmd_ms;

    log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "gl read size=%lld byte_count=%lld", (long long) ul_buffer_size, (long long) byte_count);
    while ((cnt = gl_read(&data_conn, ul_buffer, ul_buffer_size, errorBuffer, errorBufferSize)) > 0) {
        uint64_t now_ms = gl_monotonic_ms();

        log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "gl read cnt=%zd size=%lld byte_count=%lld", cnt, (long long) ul_buffer_size,
                  (long long) byte_count);

        /* Compute CRC32 before writing while ul_buffer is still warm in CPU cache from TLS decryption. */
        if (calc_crc)
            filecrc = zng_crc32(filecrc, ul_buffer, (uint32_t) cnt);

        if (bufsize == 0) {
            if (gl_write_all_fd(outfd, ul_buffer, (size_t) cnt) < 0) {
                write_err = 1;
                break;
            }
        } else {
            if (fwrite(ul_buffer, 1, (size_t) cnt, f) != (size_t) cnt) {
                write_err = 1;
                break;
            }
            //because we dont write to file that much we need to update its mtime for reader which checks it
            //so it doesnt think the file is timeouted
            if (now_ms - last_mtime_ms >= 3000) {
                (void) futimens(outfd, NULL);
                last_mtime_ms = now_ms;
            }
        }

        byte_count += cnt;
        if (now_ms - last_cmd_ms >= 50) {
            last_cmd_ms = now_ms;
            check_for_cmd();
        }
        online[PID].bytes_txfer += cnt;
        online[PID].bytes_xfer = (unsigned long long) byte_count;
        if (rl->global_rate || uf.traffic_up)
            check_rate_resolved(rl, uf.traffic_up, 0);
        if (now_ms - last_alarm_ms >= 500) {
            last_alarm_ms = now_ms;
            reset_toolong_timer();
        }
    }
    log_debug(DEBUGLEVEL_TRANSFER_DETAILS, "gl read cnt=%zd byte_count=%lld", cnt, (long long) byte_count);
    if (bufsize > 0) {
        if (fflush(f) != 0)
            write_err = 1;
        setvbuf(f, NULL, _IONBF, 0);
        free(temp_buf);
        temp_buf = NULL;
    }

    clean_toolong();
    return cnt < 0 ? -1 : write_err ? 1 : 0;
}

void statcmd(void)
{
    struct sockaddr_storage sin;
    struct aclmember *entry = NULL;
    char a[INET6_ADDRSTRLEN] = "", p[6] = "";
    char *ptr, *ptr2, actionstr[50], portnum[55];
    unsigned int port = 0, af = 1;
    memset(portnum, '\0', sizeof(portnum));
    if (getaclentry("sitename_long", &entry) && ARG0 != NULL) {
        ptr = ARG0;
    } else {
        ptr = "FTP";
    }

    if (logged_in) {
        snprintf(actionstr, sizeof(actionstr), "Logged in as %.23s", pw->pw_name);
    } else if (askpasswd) {
        strcpy(actionstr, "Waiting for password");
    } else {
        strcpy(actionstr, "Waiting for user name");
    }

    if (data_conn_status == DATA_CONN_STATUS_CONNECTED) {
        ptr2 = "Data connection open";
        if (datacmdmode == CMD_MODE_PASV || datacmdmode == CMD_MODE_CPSV) {
            ptr2 = "in Passive mode";
            sin = sock_addr;
            goto printaddr;
        }
        if (datacmdmode == CMD_MODE_EPSV) {
            ptr2 = "in Passive mode";
            sin = sock_addr;
            goto printeaddr;
        }
    } else if (datacmdmode == CMD_MODE_PORT) {
        ptr2 = "PORT";
        sin = data_dest;
      printaddr:
        if (getnormalizednameinfo((struct sockaddr *) &sin, sizeof(sin), a, sizeof(a), p, sizeof(p), NI_NUMERICHOST | NI_NUMERICSERV) || strchr(a, ':')) {
            strcpy(a, "255.255.255.255");
            strcpy(p, "0");
        }
        strrep(a, '.', ',');
        port = (unsigned) atoi(p);
        gl_sprintf(portnum, sizeof(portnum), " (%s,%u,%u)", a, (port >> 8) & 0xff, port & 0xff);
    } else if (datacmdmode == CMD_MODE_EPRT) {
        ptr2 = "EPRT";
        sin = data_dest;
      printeaddr:
        if (getnormalizednameinfo((struct sockaddr *) &sin, sizeof(sin), a, sizeof(a), p, sizeof(p), NI_NUMERICHOST | NI_NUMERICSERV)) {
            strcpy(a, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");
            strcpy(p, "0");
        }
        if (strchr(a, ':'))
            af = 2;
        gl_sprintf(portnum, sizeof(portnum), " |%d|%s|%s|", af, a, p);
    } else {
        ptr2 = "No data connection";
    }

    stringreply(211, 550, 1, ptr, GetGlVersion(), remotehost, remoteip, actionstr, typenames[type], strunames[stru], modenames[mode], ptr2, portnum);
    /*lreply(211, "%s server status:\n     %s\n     Connected to %s (%s)\n     %s
       TYPE: %s; STRUcture: %s; transfer MODE: %s\n     %s%s", ptr, GetGlVersion(), remotehost, remoteip, actionstr, typenames[type], strunames[stru], modenames[mode], ptr2, portnum); */
    stringreply(211, 551, 0);
    /*reply(211, "End of status"); */
}

void fill_data_dest(char *host, char *port)
{
    struct addrinfo *result = NULL;
    if (!getaddrinfo(host, port, &hints_num, &result)) {
        ASSERT(sizeof(data_dest) >= result->ai_addrlen);

        memcpy(&data_dest, result->ai_addr, result->ai_addrlen);
        dd_addrlen = result->ai_addrlen;
    } else {
        ASSERT(result == NULL);
    }

    if (result)
        freeaddrinfo(result);
}

void fatal(char *s)
{
    stringreply(451, 552, 0, s);
    /*reply(451, "Error in server: %s", s); */
    stringreply(221, 553, 0);
    /*reply( 221, "Closing connection due to server error."); */
    errorlog("called fatal() with %s", s);
    dologout(0);
    /* NOTREACHED */
}

void vreply_noflush(int n, char *fmt, va_list valist)
{
    char outbuf[BUFSIZ];

    gl_printf(&ctrl_conn, "%d ", n);
    vsnprintf(outbuf, BUFSIZ - 1, fmt, valist);
    for (int i = 0; outbuf[i]; i++) {
        if (outbuf[i] == '\r' || outbuf[i] == '\n')
            outbuf[i] = '?';
    }
    colorformat(&ctrl_conn, outbuf);
    gl_puts(&ctrl_conn, "\r\n");
}

void vlreply_noflush(int n, char *fmt, va_list valist, int dolrep)
{
    char outbuf[BUFSIZ];
    if (dolrep) {
        if (n > 0) {
            if (usecolor)
                gl_printf(&ctrl_conn, "%d- %c[1;37m", n, 27);
            else
                gl_printf(&ctrl_conn, "%d- ", n);
        } else if (usecolor) {
            gl_printf(&ctrl_conn, "%c[1;37m", 27);
        }
        vsnprintf(outbuf, BUFSIZ - 1, fmt, valist);
        for (int i = 0; outbuf[i]; i++) {
            if (outbuf[i] == '\r' || outbuf[i] == '\n')
                outbuf[i] = '?';
        }
        colorformat(&ctrl_conn, outbuf);
        if (usecolor)
            gl_printf(&ctrl_conn, "%c[0m%c[0;37m\r\n", 27, 27);
        else
            gl_puts(&ctrl_conn, "\r\n");
    }
}

void reply(int n, char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    vreply_noflush(n, fmt, argp);
    va_end(argp);
    reply_flush();
}

void reply_flush(void)
{
    gl_flush(&ctrl_conn);
}

void lreply(int n, char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    vlreply_noflush(n, fmt, argp, dolreplies);
    va_end(argp);
    reply_flush();
}

void reply_noflush(int n, char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    vreply_noflush(n, fmt, argp);
    va_end(argp);
}

void lreply_noflush(int n, char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    vlreply_noflush(n, fmt, argp, dolreplies);
    va_end(argp);
}

void lreply_always(int n, char *fmt, ...)
{
    va_list argp;
    va_start(argp, fmt);
    vlreply_noflush(n, fmt, argp, 1);
    va_end(argp);
    reply_flush();
}

void get_free_space(char *dirname)
{
    char *dir;
    unsigned long long tempspace;
#ifdef HAVE_STATVFS
    struct statvfs fspace;
    dir = dirname ? dirname : ".";
    statvfs(dir, &fspace);
    tempspace = (fspace.f_bavail * fspace.f_frsize) / 1000;
#else
    struct statfs fspace;
    dir = dirname ? dirname : ".";
    statfs(dir, &fspace);
    tempspace = (fspace.f_bavail * fspace.f_bsize) / 1000;
#endif
    free_space = (float) (tempspace) / 1024.0;
    free_space_gib = calc_display_val(tempspace, sizeindex);
    return;
}

void ack(char *s)
{
    char sectname[50];
    char path[MAXPATHLEN];
    struct aclmember *entry;
    char *ptr;
    char done = 0;
    if (!strcmp("CWD", s)) {
        if (getcwd(path, MAXPATHLEN)) {
            if (path[0] == '/') {
                int i;
                SECTION = get_sect_name(path, sectname);
                CSECTION = get_credit_section(path);
                gl_trunc_strcpy(online[PID].currentdir, path, sizeof(online[PID].currentdir));
                gl_auto_check_strcpy(currentdir, path, sizeof(currentdir));
                entry = NULL;
                snprintf(g_environment.section, sizeof(g_environment.section), "SECTION=%s", sectname);
                while (!seen_welcome && getaclentry("newsfile", &entry) && ARG1) {
                    if (has_access("newsfile", 1, 1, entry)) {
                        show_message(250, ARG0);
                        done = 1;
                    }
                }
                if (!seen_welcome && done)
                    seen_welcome = 1;
/*			if (getaclentry("newsfile", &entry) && ARG0 && !seen_welcome)
                	{
	                        show_message( 250, ARG0 );
	                        seen_welcome = 1;
                	}
*/
/*			snprintf(path2, sizeof(path2), "%s/", path); */
                entry = NULL;
                while (getaclentry("msgpath", &entry) && ARG2) {
                    if (comparedir(ARG0, path, 1) && has_access("msgpath", 1, 2, entry))
                        show_message(250, ARG1);
                }
/*                	while (getaclentry("msgpath", &entry) && ARG0 && ARG1 != NULL) {
				if (compare(ARG0, path, 0)) 
	        	                show_message(250, ARG1);
                	} */
                entry = NULL;
                while (getaclentry("show_diz", &entry) && ARG0)
                    if (!ARG1 || has_access("show_diz", 1, 1, entry))
                        display_file(250, ARG0);
                entry = NULL;
                while (getaclentry("show_totals", &entry) && ARG0 != NULL) {
                    for (i = 1; entry->arg[i] != NULL; i++)
                        if (comparedir(entry->arg[i], path, 1)) {
                            show_bytes(250, atoi(entry->arg[0]));
                            break;
                        }
                }
                if (numchk == -1) {
                    if ((ptr = strrchr(path, '/')) == NULL)
                        ptr = path;
                    else
                        ++ptr;
                    stringreply(250, 23, 1, ptr);
                    /*lreply(250, "!0Matched %s", ptr); */
                } else if (numchk)
                    stringreply(250, 24, 1, strip_homedir(path));
                /*lreply(250, "!0Jumped To %s", strip_homedir(path)); */
            } else {
                ASSERT(0);      //not sure what to do
            }
        } else {
            ASSERT(0);          //not sure what to do
        }
        numchk = 0;
    }
    if (!in_timeframe(uf.inhour, uf.outhour)) {
        stringreply(550, 554, 0, uf.inhour, uf.outhour);
        /*reply(550, "You are only allowed to be online between %02d:00 and %02d:00.", uf.inhour, uf.outhour); */
        dologout(0);
    }
    if (msg_waiting(1))
        stringreply(250, 17, 1);
    /*lreply(250, "!GYou have messages in INBOX. Type !ESITE MSG READ!G to read them.!0"); */
    stringreply(250, 9, 0, s);
    /*reply(250, "%s command successful.", s); */
}

void nack(char *s)
{
    stringreply(502, 555, 0, s);
    /*reply(502, "%s command not implemented.", s); */
}

/* Path to confinement-check for DELE/RMD/RNFR/RNTO/SITE WIPE. A symlink is
 * acted on itself, so check its location (fully resolved parent directory
 * plus its own name) rather than its target; anything else is checked fully
 * resolved, as RETR does. An over-long name yields "", which fails
 * check_home(). */
void del_confine_path(const char *name, int islnk, char *result)
{
    char parent[MAXPATHLEN];
    const char *base;

    if (!islnk) {
        gl_real_path(name, result, 1);
        return;
    }
    base = strrchr(name, '/');
    base = base ? base + 1 : name;
    if ((size_t) (base - name) >= sizeof(parent)) {
        result[0] = '\0';
        return;
    }
    snprintf(parent, sizeof(parent), "%.*s", (int) (base - name), name);      /* keeps the trailing '/' */
    gl_real_path(*parent ? parent : "./", result, 1);
    if (!*result || result[strlen(result) - 1] != '/')
        gl_trunc_strcat(result, "/", MAXPATHLEN);
    gl_trunc_strcat(result, base, MAXPATHLEN);
}

int delcmd(char *name)
{
    struct stat st;
    struct aclmember *entry = NULL;
    long avg_sec;
    char namebuff[MAXPATHLEN], tempbuff[MAXPATHLEN + 1];
    char *actname, numbuff[65], rightsnum = 1;
    uid_t myuid = geteuid();
    int cnt, ratio, reply_sent = 0, deleteown = 0;
    char responseline[BUFSIZ];
    FILE *cmdf;
    char dirpath[MAXPATHLEN], *scriptname, *dirname;
    /* wu_real_path(name, namebuff); */
    gl_real_path(name, namebuff, 0);
    if (lstat(namebuff, &st) < 0) {
        perror_reply(550, name);
        return 1;
    }

    if (!S_ISLNK(st.st_mode))   /* if the destination is not a symlink, resolve symlinks */
        gl_real_path(name, namebuff, 1);

    {
        char confpath[MAXPATHLEN];
        del_confine_path(name, S_ISLNK(st.st_mode), confpath);
        if (!check_gpath(confpath) || !check_home(confpath)) {
            stringreply(553, 512, 0, name);
            /*reply(553, "%s: Private Path - Permission Denied.", name); */
            return 1;
        }
    }

    if ((st.st_mode & S_IFMT) == S_IFDIR)
        rightsnum = 2;
    if (st.st_uid == myuid) {
        if (!rights_check("deleteown", namebuff, rightsnum))
            deleteown = 0;      /* owner but doesn't have deleteown rights */
        else
            deleteown = 1;      /* owner and has deleteown rights */
    }

    /* if deleteown = 1 (so user is file's owner and has deleteown rights),
       we skip this check and allow the delete */

    if (!deleteown && !rights_check("delete", namebuff, rightsnum)) {
        stringreply(550, 57, 0);
        /*reply(550, "Not allowed to delete here."); */
        return 1;
    }

    gl_auto_check_strcpy(dirpath, namebuff, sizeof(dirpath));
    dirname = strrchr(dirpath, '/');
    if (dirname++)
        *(dirname - 1) = '\0';
    else
        dirname = dirpath + 1;
    entry = NULL;
    while (getaclentry("pre_del_check", &entry) && ARG0) {
        if (ARG1 != NULL && !compare(ARG1, namebuff, 1))        /* match current dir */
            continue;
        struct stat st2;
        if (stat(ARG0, &st2) != 0)
            break;              /* no script = we skip it */
        scriptname = strrchr(ARG0, '/') + 1;
        cmdf = glftpd_popen(ARG0, 2, dirname, dirpath);
        if (!cmdf) {
            stringreply(550, 480, 0, scriptname);
            /*reply(550, "Unable to execute script '%s'", scriptname); */
            errorlog("Unable to execute pre_del_check script '%s'", ARG0);
            return 1;
        }

        while (fgets(responseline, sizeof(responseline), cmdf)) {
            int len = strlen(responseline);
            if (len > 0 && responseline[len - 1] == '\n')
                responseline[len - 1] = '\0';
            if (responseline[0] == '#' && responseline[1] == '0')
                lreply_noflush(257, "%s", responseline + 2);
            else
                lreply_noflush(550, "%s", responseline);
        }
        reply_flush();
        if ((cnt = ftpd_pclose(cmdf))) {
            if (cnt == 1 || cnt == 127)
                stringreply(550, 618, 0);
            /*reply(550, "Delscript could not be executed!"); */
            else
                stringreply(550, 617, 0);
            /*reply(550, "Denied by delscript."); */
            return 1;
        }
        break;
    }

    if ((st.st_mode & S_IFMT) == S_IFDIR) {
        int dirright;
        if (rmdir(namebuff) < 0) {
            perror_reply(550, name);
            return 1;
        }
        if ((dirright = rights_check("dirlog", namebuff, 2))) {
            dirlog_edit(namebuff, NULL, 3);
        }

        botscript_exec("DELDIR", namebuff);

        if ((logging == 2) || (logging && dirright))
            log_wtmp("DELDIR: \"%s\" \"%.23s\" \"%s\" \"%s\"", namebuff, uf.name, uf.group_user[0], uf.tagline);
        stringreply(250, 9, 0, "DELE");
        /*reply(250, "%s command successful.", "DELE"); */
        return 0;
    }

    if (unlink(namebuff) < 0) {
        perror_reply(550, name);
        return 1;
    }

    gl_auto_check_strcpy(tempbuff, namebuff, sizeof(tempbuff));
    actname = strrchr(tempbuff, '/');
    *actname = '\0';
    dirlog_update(tempbuff, st.st_size, 1);
    char tempname[24];
    gl_auto_check_strcpy(tempname, (char *) getuser(st.st_uid), sizeof(tempname));
    if (lockload_userfile(tempname) || has_type(ug.flags, _ANONYMOUS_)) {
        unlock_userfile(tempname);
        goto contin;
    }

    cnt = get_section(namebuff);
    /* Bypass stats for nostats */
    if (rights_check_ug("nostats", namebuff, 1))
        goto credits;
    if (ug.statsection[cnt].files_up > 0) {
        avg_sec = (long) (ug.statsection[cnt].seconds_up / ug.statsection[cnt].files_up);
        ug.statsection[cnt].files_up--;
        if (ug.statsection[cnt].bytes_up > (unsigned long long) (st.st_size / 1024U))
            ug.statsection[cnt].bytes_up -= (unsigned long long) (st.st_size / 1024U);
        else
            ug.statsection[cnt].bytes_up = 0U;
        if (ug.statsection[cnt].seconds_up > avg_sec)
            ug.statsection[cnt].seconds_up -= avg_sec;
        else
            ug.statsection[cnt].seconds_up = 0U;
    }

    /*  Remove weekly credits if it was this week   */
    if (st.st_mtime >= weekstart() && ug.statsection[cnt].files_up_wk > 0) {
        avg_sec = (long) (ug.statsection[cnt].seconds_up_wk / ug.statsection[cnt].files_up_wk);
        ug.statsection[cnt].files_up_wk--;
        if (ug.statsection[cnt].bytes_up_wk > (unsigned long long) (st.st_size / 1024U))
            ug.statsection[cnt].bytes_up_wk -= (unsigned long long) (st.st_size / 1024U);
        else
            ug.statsection[cnt].bytes_up_wk = 0U;
        if (ug.statsection[cnt].seconds_up_wk > avg_sec)
            ug.statsection[cnt].seconds_up_wk -= avg_sec;
        else
            ug.statsection[cnt].seconds_up_wk = 0U;
    }
    /*  Remove monthly credits if it was this month  */
    if (st.st_mtime >= monthstart() && ug.statsection[cnt].files_up_month > 0) {
        avg_sec = (long) (ug.statsection[cnt].seconds_up_month / ug.statsection[cnt].files_up_month);
        ug.statsection[cnt].files_up_month--;
        if (ug.statsection[cnt].bytes_up_month > (unsigned long long) (st.st_size / 1024U))
            ug.statsection[cnt].bytes_up_month -= (unsigned long long) (st.st_size / 1024U);
        else
            ug.statsection[cnt].bytes_up_month = 0U;
        if (ug.statsection[cnt].seconds_up_month > avg_sec)
            ug.statsection[cnt].seconds_up_month -= avg_sec;
        else
            ug.statsection[cnt].seconds_up_month = 0L;
    }

    /*  Remove days credits if it was today */
    if (st.st_mtime >= daystart() && ug.statsection[cnt].files_up_day > 0) {
        avg_sec = (long) (ug.statsection[cnt].seconds_up_day / ug.statsection[cnt].files_up_day);
        ug.statsection[cnt].files_up_day--;
        if (ug.statsection[cnt].bytes_up_day > (unsigned long long) (st.st_size / 1024U))
            ug.statsection[cnt].bytes_up_day -= (unsigned long long) (st.st_size / 1024U);
        else
            ug.statsection[cnt].bytes_up_day = 0U;
        if (ug.statsection[cnt].seconds_up_day > avg_sec)
            ug.statsection[cnt].seconds_up_day -= avg_sec;
        else
            ug.statsection[cnt].seconds_up_day = 0L;
    }
  credits:
    ratio = get_ulratio(&ug, namebuff, cnt);
    if (ratio != 0) {
        cnt = get_credit_section(namebuff);
        ug.statsection[cnt].credits -= ((long) st.st_size * (long) ratio) / 1024U;
        commafmt(numbuff, 64, (long) st.st_size * (long) ratio);
        stringreply(250, 58, 0, numbuff, ug.name);
        /*reply(250, "DELE command successful. (!H%s!0 credits removed from !H%.23s!0)", numbuff, ug.name); */
        reply_sent++;
    }
    if (update_user(&ug) != 0) {
        stringreply(550, 59, 0, ug.name);
        /*reply(550, "Error updating userfile for %s.", ug.name); */
        reply_sent++;
    }
  contin:
    if (!reply_sent)
        stringreply(250, 9, 0, "DELE");
    /*reply(250, "%s command successful.", "DELE"); */
    delete_dupe(namebuff, 0);
    return 0;
}

int cwd(char *dir)
{
    struct aclmember *entry = NULL;
    int nosymmatch = 1;
    char wannabe_path[MAXPATHLEN];
    char path[MAXPATHLEN];
    if (dir[0] == '/') {
        snprintf(wannabe_path, sizeof(wannabe_path), "%s", dir);
    } else {
        int hlen = strlen(home);
        /* use / at start in case home ends with /, use / in middle in case pwddir doesn't end with /
         * and use / at end in case dir is . or .. so gl_real_path resolves it */
        /* also if pwddir == home then pwddir + hlen will point to \0 and wannabe_path will be "/" then,
         * thus we need to check for that */
        snprintf(wannabe_path, sizeof(wannabe_path), "/%s/%s/", *(pwddir + hlen) ? (pwddir + hlen) : "", dir);
    }
    gl_real_path(wannabe_path, path, 0);
    while (getaclentry("nosymderef", &entry) && ARG0 && nosymmatch) {
        if (comparedir(ARG0, path, 1)) {
            nosymmatch = 0;
        }
    }

    if (nosymmatch)
        gl_real_path(dir, path, 1);
    if (chdir(path) < 0) {      /* chdir unsuccessful */
        if (errno != ENOENT) {
            perror_reply(550, dir);
            chdir(pwddir);
            return 1;
        }
        entry = NULL;
        while (getaclentry("alias", &entry) && ARG0 && ARG1 != NULL) {
            if (strcasecmp(dir, ARG0) == 0) {
                snprintf(wannabe_path, sizeof(wannabe_path), "%s/%s", home, ARG1);
                if (chdir(wannabe_path) >= 0) {
                    /*if (!check_gpath(wannabe_path) || !check_home(wannabe_path)) { */
                    if (!check_gpath(wannabe_path)) {
                        chdir(pwddir);
                        break;
                    }
                    gl_auto_check_strcpy(pwddir, wannabe_path, sizeof(pwddir));
                    ack("CWD");
                    return 0;
                }
            }
        }
        entry = NULL;
        while (getaclentry("cdpath", &entry) && ARG0 != NULL) {
            snprintf(wannabe_path, sizeof wannabe_path, "%s/%s/%s", home, ARG0, dir);
            if (chdir(wannabe_path) >= 0) {
                /*if (!check_gpath(wannabe_path) || !check_home(wannabe_path)) { */
                if (!check_gpath(wannabe_path)) {
                    chdir(pwddir);
                    break;
                }
                gl_auto_check_strcpy(pwddir, wannabe_path, sizeof(pwddir));
                ack("CWD");
                return 0;
            }
        }

        int nonumdir = 0;
        entry = NULL;
        while (getaclentry("nonumdir", &entry) && ARG0 && !nonumdir) {
            if (comparedir(ARG0, path, 1)) {
                nonumdir = 1;
            }
        }

        if (!nonumdir && isdigit(dir[0]) && (!dir[1] || (isdigit(dir[1]) && !dir[2]))) {
            /* cd to one of the newest dirs */
            numchk = atoi(dir);
            if ((numchk > 0) && (numchk < 100)) {
                int ret;
                ret = cwdx(".", dir);
                numchk = 0;
                return ret;
            }
        }

        /* start of pathmatch code */
        entry = NULL;
        while (getaclentry("nopathmatch", &entry) && ARG0) {
            if (compare(ARG0, path, 1)) {
                stringreply(550, 556, 0, dir);
                /*reply(550, "%s: No such file or directory.", dir); */
                chdir(pwddir);
                return 1;
            }
        }
        if (!match_dir(dir, nosymmatch)) {
            stringreply(550, 556, 0, dir);
            /*reply(550, "%s: No such file or directory.", dir); */
            chdir(pwddir);
            return 1;
        }
        if (chdir(matchdir) < 0) {      /* matched a dir */
            perror_reply(550, dir);
            chdir(pwddir);
            return 1;
        }
        /* was able to go into that dir */
        if (getcwd(wannabe_path, MAXPATHLEN) == NULL) { /* resolve symlinks */
            perror_reply(550, dir);
            chdir(pwddir);
            return 1;
        }
        if (wannabe_path[0] != '/') {
            reply(550, "%s: Failed to change directory.", dir);
            chdir(pwddir);
            return 1;
        }
        if (!check_gpath(wannabe_path) || !check_home(wannabe_path)) {
            stringreply(550, 556, 0, dir);
            /*reply(550, "%s: No such file or directory.", dir); */
            chdir(pwddir);
            return 1;
        }
        numchk = -1;
        gl_auto_check_strcpy(pwddir, matchdir, sizeof(pwddir));
        ack("CWD");
        return 0;
        /* end of pathmatch code */
    }
    /* end of the chdir-was-unsuccessful block */
    if (getcwd(wannabe_path, MAXPATHLEN) == NULL) {     /* resolve symlinks */
        perror_reply(550, dir);
        chdir(pwddir);
        return 1;
    }
    if (wannabe_path[0] != '/') {
        reply(550, "%s: Failed to change directory.", dir);
        chdir(pwddir);
        return 1;
    }
    if (!check_gpath(wannabe_path) || !check_home(wannabe_path)) {
        stringreply(550, 556, 0, dir);
        /*reply(550, "%s: No such file or directory.", dir); */
        chdir(pwddir);
        return 1;
    }
    /*  Fake a true root eg.  cd .. returns home */
    if (strlen(wannabe_path) < strlen(home)) {
        chdir(home);
        gl_auto_check_strcpy(pwddir, home, sizeof(pwddir));
        ack("CWD");
        return 1;
    }
    gl_auto_check_strcpy(pwddir, path, sizeof(pwddir));
    ack("CWD");
    return 0;
}

void change_file_name(char *filetype, char *name)
{
    struct aclmember *entry = NULL;
    int cnt, pos = 0;
    char *ptr, *ptr2, work[MAXPATHLEN];
    int found = 0;

    while (getaclentry(filetype, &entry) && ARG0 && ARG1) {
        int dashidx = 0;
        for (cnt = 2; cnt < MAXARGS && entry->arg[cnt]; cnt++) {
            if (strcmp(entry->arg[cnt], "-") == 0) {
                dashidx = cnt;
                break;
            }
        }

        if (dashidx == 0) {
            // no matching
            found = 1;
            break;
        } else {
            // must contain at least dir and one right
            if (entry->arg[dashidx + 1] && entry->arg[dashidx + 2]) {
                // directory
                if (compare(entry->arg[dashidx + 1], name, 0)) {
                    // permissions
                    if (has_access(filetype, 1, dashidx + 2, entry)) {
                        found = 1;
                        break;
                    }
                }
            }
        }
    }

    if (found == 0) {
        return;
    }

    if ((ptr = strrchr(name, '/')) == NULL)
        ptr = name;
    else
        ptr++;
    ptr2 = ptr;

    for (ptr = ptr2; *ptr != '\0'; ptr++) {     /* char conversions */
        char chng = 0;
        for (cnt = 2; cnt < MAXARGS && !chng && entry->arg[cnt]; cnt++) {
            if (strcmp(entry->arg[cnt], "-") == 0) {
                break;
            }
            if (*ptr == entry->arg[cnt][0]) {
                if (strcasecmp((entry->arg[cnt]) + 1, "NULL") != 0) {
                    work[pos++] = entry->arg[cnt][1];
                }
                chng++;
            }
        }
        if (!chng)              /* nothing was converted */
            work[pos++] = *ptr;
    }

    //makes no sense to enlage the buffer, noone expects this and causes crash
    //plus it should be handled other ways
    //if (pos == 0)
    //strcpy(work, "invalid_filename\0");
    //else
    work[pos] = '\0';
    cnt = 0;
    if (ARG1) {                 /* convert to upper/lower case */
        if (!strcasecmp(ARG1, "upper"))
            cnt = 1;
        else if (!strcasecmp(ARG1, "lower"))
            cnt = 2;
        if (cnt)
            for (ptr = work; *ptr != '\0'; ptr++) {
                switch (cnt) {
                case 1:
                    *ptr = toupper(*ptr);
                    break;
                case 2:
                    *ptr = tolower(*ptr);
                    break;
                }
            }
    }

    if (atoi(ARG0))             /* capitalize first letter */
        work[0] = toupper(work[0]);
    {
        size_t wlen = strlen(work);
        size_t plen = strlen(ptr2);
        if (wlen > plen)
            wlen = plen;
        memcpy(ptr2, work, wlen);
        ptr2[wlen] = '\0';
    }
}

int makedir(char *name)
{
    char tempbuf[MAXPATHLEN], workbuf[MAXPATHLEN];
    char dirpath[MAXPATHLEN], *scriptname, *dirname;
    char responseline[BUFSIZ];
    int cnt = 0, dirright;
    struct stat st;
    struct aclmember *entry;
    FILE *cmdf;
#ifndef LINUX
    uid_t oldid = geteuid();
#endif
    gl_trunc_strcpy(workbuf, name, sizeof(workbuf));
/* realpath does this
        if (workbuf[strlen(workbuf)-1] == '/')
		workbuf[strlen(workbuf)-1] = '\0';
*/
    /* wu_real_path(workbuf, tempbuf); */
    gl_real_path(workbuf, tempbuf, 1);
    change_file_name("dir_names", tempbuf);
    /* from now on, tempbuf is the real path, workbuf is what the user gave */
    if (!rights_check("makedir", tempbuf, 2)) {
        stringreply(550, 557, 0);
        /*reply(550, "Error: Not allowed to make directories here."); */
        return 1;
    }
    gl_auto_check_strcpy(dirpath, tempbuf, sizeof(dirpath));
    dirname = strrchr(dirpath, '/');
    if (dirname++)
        *(dirname - 1) = '\0';
    else
        dirname = dirpath + 1;
    if (stat(dirpath, &st) != 0 || !S_ISDIR(st.st_mode)) {
        change_file_name("dir_names", dirpath); /* convert parent */
        if (stat(dirpath, &st) != 0 || !S_ISDIR(st.st_mode)) {
            stringreply(550, 558, 0);
            /*reply(550, "Error: the parent of that directory does not exist."); */
            return 1;
        } else
            memcpy(tempbuf, dirpath, strlen(dirpath));  /* replace original parent */
    }
    for (const char *p = dirname; *p; p++) {
        if (iscntrl((unsigned char)*p)) {
            reply(553, "Directory name contains invalid control characters.");
            return 1;
        }
    }
    if ((fn_check(dirname)) == 0)
        return 1;
    if (!check_gpath(dirpath) || !check_home(dirpath)) {
        stringreply(550, 559, 0);
        /*reply(550, "No such file or directory."); */
        return 1;
    }

    get_free_space(dirpath);
    if (free_space < (float) min_freespace) {
        stringreply(553, 516, 0);
        /*reply(553, "Error: out of disk space, contact the siteop!"); */
        return 1;
    }

    entry = NULL;
    while (getaclentry("pre_dir_check", &entry) && ARG0) {
        if (ARG1 != NULL && !compare(ARG1, tempbuf, 1)) /* match current dir */
            continue;
        if (stat(ARG0, &st) != 0)
            break;              /* no script = we skip it */
        scriptname = strrchr(ARG0, '/') + 1;
        cmdf = glftpd_popen(ARG0, 2, dirname, dirpath);
        if (!cmdf) {
            stringreply(550, 480, 0, scriptname);
            /*reply(550, "Unable to execute script '%s'", scriptname); */
            errorlog("Unable to execute pre_dir_check script '%s'", ARG0);
            return 1;
        }
        while (fgets(responseline, sizeof(responseline), cmdf)) {
            int len = strlen(responseline);
            if (len > 0 && responseline[len - 1] == '\n')
                responseline[len - 1] = '\0';
            if (responseline[0] == '#' && responseline[1] == '0')
                lreply_noflush(257, "%s", responseline + 2);
            else
                lreply_noflush(550, "%s", responseline);
        }
        reply_flush();
        if ((cnt = ftpd_pclose(cmdf))) {
            if (cnt == 1 || cnt == 127)
                stringreply(550, 561, 0);
            /*reply(550, "Dirscript could not be executed!"); */
            else
                stringreply(550, 560, 0);
            /*reply(550, "MKD Denied by dirscript."); */
            return 1;
        }
        break;
    }

    if (mkdir(tempbuf, 0777) < 0) {
        char errr[50] = "System Error- ";
        gl_trunc_strcat(errr, (char *) strip_homedir(tempbuf), sizeof(errr));
        perror_reply(550, errr);
        return 1;
    }
    if ((dirright = rights_check("dirlog", tempbuf, 2))) {
        logdir(tempbuf);
        dupelog(tempbuf);
    }

    botscript_exec("NEWDIR", tempbuf);

    if ((logging == 2) || (logging && dirright))
        log_wtmp("NEWDIR: \"%s\" \"%.23s\" \"%.15s\" \"%.64s\"", tempbuf, uf.name, uf.group_user[0], uf.tagline);
    stringreply(257, 13, 0, strip_homedir(tempbuf));
    /*reply(257, "\"%s\" created.", strip_homedir(tempbuf)); */
#ifndef LINUX
    oldid = geteuid();
    delay_signaling();
    seteuid(0);
    if ((chown(tempbuf, userid, groupid)) < 0) {
        seteuid(oldid);
        enable_signaling();
        perror_reply(550, "chown");
        return 1;
    }
    seteuid(oldid);
    enable_signaling();
#endif
    return 0;
}

int removedir(char *name)
{
    struct stat st;
    /*char *actname;
       int cnt; */
    char namebuff[MAXPATHLEN];
/*	char workbuff[MAXPATHLEN+1]; */
    uid_t myuid = geteuid();
    int deleteown = 0;
    FILE *cmdf;
    char dirpath[MAXPATHLEN], *scriptname, *dirname;
    char responseline[BUFSIZ];
    int cnt = 0, dirright;
    struct aclmember *entry = NULL;
    /*wu_real_path(name, namebuff); */
    gl_real_path(name, namebuff, 0);
    if (lstat(namebuff, &st) < 0) {
        perror_reply(550, name);
        return 1;
    }

    if (!S_ISLNK(st.st_mode))   /* if the destination is not a symlink, resolve symlinks */
        gl_real_path(name, namebuff, 1);

    {
        char confpath[MAXPATHLEN];
        del_confine_path(name, S_ISLNK(st.st_mode), confpath);
        if (!check_gpath(confpath) || !check_home(confpath)) {
            stringreply(553, 512, 0, name);
            /*reply(553, "%s: Private Path - Permission Denied.", name); */
            return 1;
        }
    }

    if (st.st_uid == myuid) {
        if (!rights_check("deleteown", namebuff, 2))
            deleteown = 0;      /* owner but doesn't have deleteown rights */
        else
            deleteown = 1;      /* owner but has deleteown rights */
    }

    /* if deleteown = 1 (so user is file's owner and has deleteown rights),
       we skip this check and allow the delete */

    if (!deleteown && !rights_check("delete", namebuff, 2)) {
        stringreply(550, 57, 0);
        /*reply(550, "Not allowed to delete here."); */
        return 1;
    }
    /* owner check */
    gl_auto_check_strcpy(dirpath, namebuff, sizeof(dirpath));
    dirname = strrchr(dirpath, '/');
    if (dirname++)
        *(dirname - 1) = '\0';
    else
        dirname = dirpath + 1;
    entry = NULL;
    while (getaclentry("pre_del_check", &entry) && ARG0) {
        if (ARG1 != NULL && !compare(ARG1, namebuff, 1))        /* match current dir */
            continue;
        if (stat(ARG0, &st) != 0)
            break;              /* no script = we skip it */
        scriptname = strrchr(ARG0, '/') + 1;
        cmdf = glftpd_popen(ARG0, 2, dirname, dirpath);
        if (!cmdf) {
            stringreply(550, 480, 0, scriptname);
            /*reply(550, "Unable to execute script '%s'", scriptname); */
            errorlog("Unable to execute pre_del_check script '%s'", ARG0);
            return 1;
        }
        while (fgets(responseline, sizeof(responseline), cmdf)) {
            int len = strlen(responseline);
            if (len > 0 && responseline[len - 1] == '\n')
                responseline[len - 1] = '\0';
            if (responseline[0] == '#' && responseline[1] == '0')
                lreply_noflush(257, "%s", responseline + 2);
            else
                lreply_noflush(550, "%s", responseline);
        }
        reply_flush();
        if ((cnt = ftpd_pclose(cmdf))) {
            if (cnt == 1 || cnt == 127)
                stringreply(550, 618, 0);
            /*reply(550, "Delscript could not be executed!"); */
            else
                stringreply(550, 617, 0);
            /*reply(550, "Denied by delscript."); */
            return 1;
        }
        break;
    }

    if (rmdir(namebuff) < 0) {
        if (errno == EBUSY)
            perror_reply(450, name);
        else
            perror_reply(550, name);
        return 1;
    }
    if ((dirright = rights_check("dirlog", namebuff, 2))) {
        dirlog_edit(namebuff, NULL, 3);
    }

    botscript_exec("DELDIR", namebuff);

    if ((logging == 2) || (logging && dirright))
        log_wtmp("DELDIR: \"%s\" \"%.23s\" \"%s\" \"%s\"", namebuff, uf.name, uf.group_user[0], uf.tagline);
    ack("RMD");
    return 0;
}

void pwd(void)
{                               /* Resolving fake pwd without call to realpath() */
    register int i;
    i = strlen(home);
    nocolorformat = 1;          /* don't format directory names */

    int start_index;
    if (home[i - 1] == '/') {
        start_index = i;
    } else {
        if (pwddir[i] == '\0') {
            start_index = i;
        } else {
            start_index = i + 1;
        }
    }

    stringreply(257, 14, 0, &pwddir[start_index]);
    /*reply(257, "\"/%s\" is current directory.", &pwddir[start_index]); */

    nocolorformat = 0;
}

char *renamefrom(char *name)
{
    struct stat st;
    char namebuff[MAXPATHLEN], renameown = 0;
/*	uid_t myuid = geteuid(); */
    /*wu_real_path(name, namebuff); */
    gl_real_path(name, namebuff, 0);
    if (lstat(namebuff, &st) < 0) {
        perror_reply(550, name);
        return (char *) 0;
    }
    {
        char confpath[MAXPATHLEN];
        /* check the fully resolved location of what gets renamed; a symlink
         * is renamed itself, so check the link rather than its target */
        del_confine_path(name, S_ISLNK(st.st_mode), confpath);
        if (!check_gpath(confpath) || !check_home(confpath)) {
            stringreply(550, 512, 0, name);
            /*reply(550, "%s: Private Path - Permission Denied.", name); */
            return (char *) 0;
        }
    }
    {
        char *base = strrchr(namebuff, '/');
        base = base ? base + 1 : namebuff;
        if (!S_ISDIR(st.st_mode) && check_noretrieve(base) == 0) {
            stringreply(550, 164, 0, name); /* noretrieve-protected: refuse to rename it out of its mask */
            errorlog("WARNING: %.23s tried to rename noretrieve file (%s)", uf.name, name);
            return (char *) 0;
        }
    }
    if (st.st_uid == geteuid()) {
        if (!rights_check("renameown", namebuff, 1))
            renameown = 0;      /* owner but doesn't have renameown rights */
        else
            renameown = 1;      /* owner and has renameown rights */
    }
    if (!renameown && !rights_check("rename", namebuff, 1)) {
        stringreply(550, 562, 0, name);
        /*reply(550, "%s: Not allowed to rename here.", name); */
        return (char *) 0;
    }
    stringreply(350, 563, 0);
    /*reply(350, "File exists, ready for destination name"); */
    return name;
}

int renamecmd(char *from, char *to)
{
    struct stat st;
    char file1[MAXPATHLEN];
    char file2[MAXPATHLEN];
    char *ptr1, *ptr2;
    int num = 0, retval;
    ASSERT(from);
    ASSERT(to);
    /* wu_real_path(from, file1); */
    gl_real_path(from, file1, 0);
    /* wu_real_path(to, file2); */
    gl_real_path(to, file2, 0);
    if (stat(file1, &st) == 0 && S_ISDIR(st.st_mode))   /* it's a dir */
        change_file_name("dir_names", file2);
    else                        /* it's a file */
        change_file_name("file_names", file2);
    for (const char *p = to; *p; p++) {
        if (iscntrl((unsigned char)*p)) {
            reply(553, "Filename contains invalid control characters.");
            return 1;
        }
    }
    if ((fn_check(file2)) == 0)
        return 1;
    ptr1 = strrchr(file1, '/');
    ptr2 = strrchr(file2, '/');
    if (ptr1 && ptr2) {
        num = ptr1 - file1;
        if (ptr2 - file2 > num)
            num = ptr2 - file2;
    }
    if ((!ptr1 && ptr2) || (!ptr2 && ptr1) || strncmp(file1, file2, num) != 0) {
        if (!rights_check("filemove", file1, 1)) {
            stringreply(550, 619, 0, from, to);
            /*reply(550, "Not allowed to move from %s to %s", from, to); */
            return 1;
        }
    }

    if (lstat(file2, &st) == 0) {
        stringreply(550, 564, 0, to);
        /*reply(550, "%s: Permission Denied (file exists).", to); */
        return 1;
    }
    {
        char confpath[MAXPATHLEN];
        struct stat lst;
        /* check both ends fully resolved: the source as it gets renamed (a
         * symlink itself, not its target), and the destination's resolved
         * parent directory plus its new name */
        del_confine_path(from, lstat(file1, &lst) == 0 && S_ISLNK(lst.st_mode), confpath);
        if (!check_gpath(confpath) || !check_home(confpath)) {
            stringreply(550, 512, 0, from);
            /*reply(550, "%s: Private Path - Permission Denied.", from); */
            return 1;
        }
        del_confine_path(to, 1, confpath);
        if (!check_gpath(confpath) || !check_home(confpath)) {
            stringreply(550, 512, 0, to);
            /*reply(550, "%s: Private Path - Permission Denied.", to); */
            return 1;
        }
    }

    retval = rename(file1, file2);
    if (retval < 0 && errno != EXDEV) {
        perror_reply(550, "rename");
        return 1;
    }
    if (retval < 0 && errno == EXDEV) {
        /* We go across disks */
        /* Maybe we should make an config option if this is allowed ? */
        if (glrename(file1, file2) == 0)
            return 1;
    }

    dirlog_edit(file1, file2, 0);
    botscript_exec2("RENAME", file1, file2);
    ack("RNTO");
    return 0;
}

/* Parse an RFC 3659 / draft-somers-ftp-mfxx time-val:
 *   YYYYMMDDHHMMSS [ "." 1*DIGIT ]
 * into a UTC struct timespec without relying on TZ or /etc/localtime.
 * Returns 0 on success, -1 on syntax/calendar/range error. */
static int parse_mfmt_time(const char *s, size_t len, struct timespec *out_ts)
{
    static const int mdays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    int year, month, day, hour, minute, second, max_day;
    int is_leap;
    long nsec = 0;
    int64_t y, era, yoe, doy, doe, days, secs;
    size_t i;

    if (len < 14)
        return -1;
    for (i = 0; i < 14; i++) {
        if (s[i] < '0' || s[i] > '9')
            return -1;
    }

    if (len > 14) {
        long scale = 100000000L;
        if (s[14] != '.' || len < 16)
            return -1;
        for (i = 15; i < len; i++) {
            if (s[i] < '0' || s[i] > '9')
                return -1;
            if (scale > 0) {
                nsec += (long) (s[i] - '0') * scale;
                scale /= 10;
            }
        }
    }

    year = (s[0] - '0') * 1000 + (s[1] - '0') * 100 + (s[2] - '0') * 10 + (s[3] - '0');
    month = (s[4] - '0') * 10 + (s[5] - '0');
    day = (s[6] - '0') * 10 + (s[7] - '0');
    hour = (s[8] - '0') * 10 + (s[9] - '0');
    minute = (s[10] - '0') * 10 + (s[11] - '0');
    second = (s[12] - '0') * 10 + (s[13] - '0');

    if (year < 1970 || year > 9999 || month < 1 || month > 12)
        return -1;
    is_leap = (year % 4 == 0 && (year % 100 != 0 || year % 400 == 0));
    max_day = mdays[month - 1] + (month == 2 && is_leap ? 1 : 0);
    if (day < 1 || day > max_day || hour > 23 || minute > 59 || second > 59)
        return -1;

    /* Civil date (UTC) to days since 1970-01-01 (Howard Hinnant's algorithm). */
    y = year - (month <= 2 ? 1 : 0);
    era = (y >= 0 ? y : y - 399) / 400;
    yoe = y - era * 400;
    doy = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1;
    doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    days = era * 146097 + doe - 719468;
    secs = days * 86400LL + (int64_t) hour * 3600LL + (int64_t) minute * 60LL + (int64_t) second;

    if (secs < 0 || (int64_t) (time_t) secs != secs)
        return -1;

    out_ts->tv_sec = (time_t) secs;
    out_ts->tv_nsec = nsec;
    return 0;
}

int mfmtcmd(char *arg)
{
    char *sp, *pathname, *base;
    char fulldir[MAXPATHLEN], linkconf[MAXPATHLEN];
    struct timespec mtime_ts, ts[2];
    struct stat lst, st;
    struct tm tm_out;
    uid_t myuid = geteuid();
    int can_any, can_own, is_owner;
    int fd, rc, saved_errno = 0;

    if (!arg) {
        reply(501, "MFMT: Syntax error, expected MFMT YYYYMMDDHHMMSS <pathname>.");
        return 1;
    }

    sp = strchr(arg, ' ');
    if (!sp || sp == arg || sp[1] == '\0') {
        reply(501, "MFMT: Syntax error, expected MFMT YYYYMMDDHHMMSS <pathname>.");
        return 1;
    }

    pathname = sp + 1;
    if (parse_mfmt_time(arg, (size_t) (sp - arg), &mtime_ts) < 0) {
        reply(501, "MFMT: Invalid timestamp, expected UTC YYYYMMDDHHMMSS[.sss].");
        return 1;
    }

    if (strlen(pathname) >= MAXPATHLEN) {
        reply(501, "MFMT: Pathname too long.");
        return 1;
    }

    gl_real_path(pathname, fulldir, 1);
    del_confine_path(pathname, 1, linkconf);
    if (!check_gpath(fulldir) || !check_home(fulldir) || !check_gpath(linkconf) || !check_home(linkconf)) {
        stringreply(553, 512, 0, pathname);
        /*reply(553, "%s: Private Path - Permission Denied.", pathname); */
        return 1;
    }

    base = strrchr(fulldir, '/');
    base = base ? base + 1 : fulldir;
    if (check_noretrieve(base) == 0) {
        stringreply(550, 164, 0, pathname);
        return 1;
    }
    base = strrchr(linkconf, '/');
    base = base ? base + 1 : linkconf;
    if (check_noretrieve(base) == 0) {
        stringreply(550, 164, 0, pathname);
        return 1;
    }

    if (lstat(linkconf, &lst) == 0 && S_ISLNK(lst.st_mode)) {
        stringreply(550, 165, 0, pathname);
        /*reply(550, "%s: not a plain file.", pathname); */
        return 1;
    }

    can_any = rights_check("filetime", fulldir, 1);
    can_own = rights_check("filetimeown", fulldir, 1);
    if (!can_any && !can_own) {
        reply(550, "%s: Not allowed to change file time here.", pathname);
        return 1;
    }

    /* Pin the target via O_NOFOLLOW to prevent symlink-swap TOCTOU races. */
    fd = open(fulldir, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    saved_errno = errno;
    if (fd < 0 && saved_errno == EACCES && can_any) {
        delay_signaling();
        seteuid(0);
        fd = open(fulldir, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
        saved_errno = errno;
        seteuid(myuid);
        enable_signaling();
    }
    if (fd < 0) {
        if (saved_errno == ELOOP)
            stringreply(550, 165, 0, pathname);
        else {
            errno = saved_errno;
            perror_reply(550, pathname);
        }
        return 1;
    }

    if (fstat(fd, &st) < 0) {
        saved_errno = errno;
        close(fd);
        errno = saved_errno;
        perror_reply(550, pathname);
        return 1;
    }

    if (!S_ISREG(st.st_mode)) {
        close(fd);
        stringreply(550, 165, 0, pathname);
        /*reply(550, "%s: not a plain file.", pathname); */
        return 1;
    }

    /* Protect active uploads whose liveness is tracked via mode + recent mtime. */
    if (((st.st_mode & 0777) == 0755 || (st.st_mode & 0777) == 0600) && st.st_mtime > (time(NULL) - 30)) {
        close(fd);
        reply(550, "%s: Cannot change modification time while upload is in progress.", pathname);
        return 1;
    }

    is_owner = (st.st_uid == myuid);
    if (!(is_owner && can_own) && !can_any) {
        close(fd);
        reply(550, "%s: Not allowed to change file time here.", pathname);
        return 1;
    }

    ts[0].tv_sec = 0;
    ts[0].tv_nsec = UTIME_OMIT;
    ts[1] = mtime_ts;

    if (is_owner) {
        rc = futimens(fd, ts);
        saved_errno = errno;
    } else {
        delay_signaling();
        seteuid(0);
        rc = futimens(fd, ts);
        saved_errno = errno;
        seteuid(myuid);
        enable_signaling();
    }

    if (rc < 0) {
        close(fd);
        errno = saved_errno;
        perror_reply(550, pathname);
        return 1;
    }

    if (fstat(fd, &st) < 0)
        st.st_mtime = ts[1].tv_sec;
    close(fd);

    if (gmtime_r(&st.st_mtime, &tm_out) == NULL) {
        perror_reply(550, pathname);
        return 1;
    }

    reply(213, "Modify=%04d%02d%02d%02d%02d%02d; %s",
          tm_out.tm_year + 1900, tm_out.tm_mon + 1, tm_out.tm_mday,
          tm_out.tm_hour, tm_out.tm_min, tm_out.tm_sec, pathname);
    return 0;
}

void dolog(struct sockaddr *sin, socklen_t salen)
{
    char tempbuf[sizeof(remotehost)] = "";
    int tries = 0;

    if (resolve_dns) {
        while ((getnameinfo(sin, salen, tempbuf, sizeof(tempbuf), NULL, 0, 0) == EAI_AGAIN) && ++tries <= resolve_dns) {
            sleep(3);
        }
    }
    if (tempbuf[0])
        normalize_addr(tempbuf, remotehost, sizeof(remotehost));
    else
        gl_auto_check_strcpy(remotehost, remoteip, sizeof(remotehost));

    snprintf(proctitle, sizeof(proctitle), "%s: connected", remotehost);
    glsetproctitle("%s", proctitle);
    if (debug) {
        time_t t = time(NULL) + zonecorr;
        char cbuf[32];
        syslog(LOG_INFO, "connection from %s at %s", remotehost, ctime_r(&t, cbuf) ? cbuf : "unknown");
    }
}

void dologout(int status)
{
    char fname[MAXPATHLEN];
    char datenow[30];
    struct tm *timebuf;         /* "struct tm" time buffer */
    time_t midnight, timenow = time(NULL);

    log_debug(DEBUGLEVEL_BASIC, "dologout status %d logging_out %d transflag %d", status, logging_out, transflag);

    //unlock if needed
    if (is_glftpd_locked()) {
        glftpd_unlock();
        //and report the problem
        //we should never logout when we are locked

        //print stacktrace to errlog
        log_debug(DEBUGLEVEL_BASIC, "got dologout(%d) logged_in %d logging_out %d", status, logged_in, logging_out);
        print_trace();

        errorlog("we were locked in logout... please report this if you can replicate");
    }

    if (logging_out) {
        //print stacktrace to errlog
        log_debug(DEBUGLEVEL_BASIC, "got dologout(%d) logged_in %d logging_out %d", status, logged_in, logging_out);
        print_trace();

        errorlog("we crashed during logout, avoiding loop... please report this if you can replicate");
        _exit(status);
    }

    logging_out = 1;

    reply_flush();
    timenow += zonecorr;
    if (transflag == TRANSFLAG_UPLOAD) {        /* was uploading when some signal brought us here */
        filecrc = 0l;
        testfile(g_uploaded_file, 0, ZIPCHECK_STATUS_KILLED);
    } else if (transflag == TRANSFLAG_DOWNLOAD) /* user was downloading */
        substract_creds();
    transflag = TRANSFLAG_EMPTY;
    delay_signaling();
    seteuid(0);
    if (logged_in) {
        if (logging && status != 10) {
            if (loglogins == 0) {
                loginlog("LOGOUT: %s@%s (%s) \"%.23s\" \"%.15s\" \"%.64s\"", authuser, remotehost, remoteip, pw->pw_name, uf.group_user[0], uf.tagline);
            } else {
                loginlog("LOGOUT: disabled@disabled (disabled) \"%.23s\" \"%.15s\" \"%.64s\"", pw->pw_name, uf.group_user[0], uf.tagline);
            }
        }

        if (lockload_userfile(uf.name)) {
            unlock_userfile(uf.name);
        } else {
            char cbuf1[32], cbuf2[32];
            struct tm tm_buf;
            gl_auto_sprintf(fname, "%-24.24s", ctime_r(&logintime, cbuf1) ? cbuf1 : "");
            gl_auto_sprintf(datenow, "%-24.24s", ctime_r(&timenow, cbuf2) ? cbuf2 : "");

            if (!memcmp(fname, datenow, 10))
                uf.time_on_today += (timenow - logintime);
            /*else
               uf.time_on_today = (timenow - logintime); */
            else {
                timebuf = localtime_r(&timenow, &tm_buf);       /* Fill tm struct */
                if (timebuf) {
                    timebuf->tm_hour = 0;       /*set tm struct to midnight */
                    timebuf->tm_min = 0;
                    timebuf->tm_sec = 0;
                    midnight = mktime(timebuf); /* Get time_t from tm struct */
                    uf.time_on_today = (timenow - midnight);
                }
            }

            update_user(&uf);
            if (!has_access("hideuser", 1, 0, NULL))    /* if we're not a hidden user */
                add_lastonline();
        }
    }

    cleanup_acl();
    clear_pid();
    gl_close_data();

    /* unlock possible locked userfiles as we dologout when getting a SIGNAL
       from outside, meaning we could have locked our own or another userfile
     */
    unlock_userfile(uf.name);
    unlock_userfile(ug.name);
    clear_user_struct(&ug);
    clear_user_struct(&uf);

    gl_detatch_ctrl();
    tls_cleanup();

    if (status == 10)
        status = 1;             /* exception for toolong() */
    _exit(status);
}

// sig is 0 if we call this with intent of looking for ABOR or STAT
void myoob(int sig)
{
    int old_errno = errno;

    char tmpline[512] = "\0";
    sigset_t mask_set;          /* used to set a signal masking set. */
    sigset_t old_set;           /* used to store the old mask set.   */
    unsigned int oldalarm;

    log_debug(DEBUGLEVEL_SIGNAL, "myoob %d", sig);

    /* was this real signal ? */
    if (sig > 0) {
        /* mask any further signals while we're inside the handler. */
        sigfillset(&mask_set);
        sigprocmask(SIG_SETMASK, &mask_set, &old_set);
    }

    if (sig > 0) {
        // real signal! lets verify we have some urg catcher set
        // if we are not actually transfering we ignore it, when normal abor check will come we get here with sig == 0
        if (transflag == TRANSFLAG_EMPTY) {
            log_debug(DEBUGLEVEL_SIGNAL, "myoob with signal but no transflag");
            errno = old_errno;
            return;
        }
    } else {
        //called from code directly, we have urgcatcher set (no way to verify right now)
    }

    //if we got here we are set up with urgcatcher and either something appeared in control channel or SIGURG happened (not supported in ssl)

    //set timeout for reading this command
    oldalarm = alarm(timeout);
    int getline_res = gl_getline(tmpline, sizeof(tmpline) - 1);
    if (getline_res == -1) {
        log_debug(DEBUGLEVEL_SIGNAL, "something triggered myoob ABOR check but nothing was found in control conn (or control conn was closed)");
        dologout(0);
    }
    if (getline_res == 0) {
        log_debug(DEBUGLEVEL_SIGNAL, "too long line in control conn while handling myoob");
        dologout(0);
    }
    log_debug(DEBUGLEVEL_SIGNAL, "myoob %d %s", sig, tmpline);

    upper(tmpline);
    if (strcmp(tmpline, "ABOR\r\n") == 0) {
        log_debug(DEBUGLEVEL_SIGNAL, "myoob ABOR");
        if (transflag == TRANSFLAG_EMPTY || !urgcatch_active) {
            stringreply(225, 9, 0, "ABOR");
            /*reply(225, "%s command successful.", "ABOR"); */
            errno = old_errno;
            log_debug(DEBUGLEVEL_SIGNAL, "myoob peacefully returning");
            return;
        }
        sig_atomic_t target = urgcatch_active;
        urgcatch_active = URGCATCH_NONE;
        log_debug(DEBUGLEVEL_SIGNAL, "myoob processing ABOR (target=%d)", (int) target);

        stringreply(426, 565, 0);
        /*reply(426, "Transfer aborted. Data connection closed."); */
        stringreply(226, 566, 0);
        /*reply(226, "Abort successful"); */

        // call corresponding ABOR code
        errno = old_errno;
        if (target == URGCATCH_LIST) {
            siglongjmp(urgcatch_list, 1);
        } else {
            siglongjmp(urgcatch, 1);
        }

        // will not get here
        ASSERT(0);
        return;
    }
    //set it back if it wasnt ABOR
    alarm(oldalarm);
    if (strcmp(tmpline, "STAT\r\n") == 0) {
        ASSERT(transflag != TRANSFLAG_EMPTY);

        if (file_size != (off_t) - 1) {
            stringreply(213, 567, 0, byte_count, file_size);
            /*reply(213, "Status: %lu of %lu bytes transferred", byte_count, file_size); */
        } else {
            stringreply(213, 568, 0, byte_count);
            /*reply(213, "Status: %lu bytes transferred", byte_count); */
        }

        errno = old_errno;
        return;
    }
    if (strcmp(tmpline, "NOOP\r\n") == 0) {
        stringreply(200, 9, 0, "NOOP");
        /*reply(200, "%s command successful.", "NOOP"); */

        errno = old_errno;
        return;
    }
    //else unknown command
    stringreply(500, 620, 0);
    /*reply(500, "Unsupported command during transfer."); */
    errno = old_errno;
}

int is_ip(const char *text)
{
    struct addrinfo *result = NULL;
    int found = !(getaddrinfo(text, NULL, &hints_num, &result));
    if (result)
        freeaddrinfo(result);

    return found;
}

void add_pasv_to_active_addr(char *pasv, struct data_addr_actv *active_addr, struct host_ip_dict **pasv_names, int pasv_hostname_cnt)
{
    int cnt = 0, notfound = 1;
    while (notfound && cnt < pasv_hostname_cnt) {
        if (!strcasecmp(pasv, pasv_names[cnt]->name)) {
            log_debug(DEBUGLEVEL_IP, "adding pasv to active_addr and found match for '%s' so adding %d ips", pasv, pasv_names[cnt]->ipcount);
            notfound = 0;
            active_addr->passive_name = pasv_names[cnt]->ips;
            active_addr->passive_name_cnt = pasv_names[cnt]->ipcount;
            pasv_names[cnt]->used = 1;
        }
        ++cnt;
    }
    if (notfound) {
        ASSERT(active_addr->passive_name == NULL);

        if (!is_ip(pasv)) {
            struct addrinfo *result = NULL, *rp;
            int tries = 0, ret_ai = 0;
            char tempbuf[INET6_ADDRSTRLEN] = "";

            while (((ret_ai = getaddrinfo(pasv, NULL, &hints, &result)) == EAI_AGAIN) && ++tries <= 1) {
                sleep(3);
            }

            if (ret_ai) {
                ASSERT(result == NULL);
                errorlog("Couldn't canonicalize pasv hostname %s (%d: %s) in active_addr", pasv, ret_ai, gai_strerror(ret_ai));
                dologout(-1);
            }
            ASSERT(result != NULL);

            for (rp = result; rp; rp = rp->ai_next) {
                int ret_ni = 0;
                tries = 0;
                while (((ret_ni = getnameinfo(rp->ai_addr, rp->ai_addrlen, tempbuf, sizeof(tempbuf), NULL, 0, NI_NUMERICHOST)) == EAI_AGAIN) && ++tries <= 1) {
                    sleep(3);
                }
                if (!ret_ni) {
                    log_debug(DEBUGLEVEL_IP, "adding pasv_name for active_addr without match as host '%s' with ip '%s' to create %d ips", pasv, tempbuf,
                              active_addr->passive_name_cnt + 1);
                    active_addr->passive_name = realloc(active_addr->passive_name, (active_addr->passive_name_cnt + 1) * sizeof(active_addr->passive_name));
                    active_addr->passive_name[active_addr->passive_name_cnt] = malloc(sizeof(tempbuf));
                    if (tempbuf[0])
                        normalize_addr(tempbuf, active_addr->passive_name[active_addr->passive_name_cnt], sizeof(tempbuf));
                    else
                        normalize_addr(pasv, active_addr->passive_name[active_addr->passive_name_cnt], sizeof(tempbuf));
                    ++active_addr->passive_name_cnt;
                }
            }
            freeaddrinfo(result);
        } else {
            size_t arglen = strlen(pasv) + 1;
            log_debug(DEBUGLEVEL_IP, "adding pasv_name for active_addr without match as ip '%s' to create %d ips", pasv, active_addr->passive_name_cnt + 1);
            active_addr->passive_name = realloc(active_addr->passive_name, (active_addr->passive_name_cnt + 1) * sizeof(active_addr->passive_name));
            active_addr->passive_name[active_addr->passive_name_cnt] = malloc(arglen);
            normalize_addr(pasv, active_addr->passive_name[active_addr->passive_name_cnt], arglen);
            ++active_addr->passive_name_cnt;
        }
    }
}

void add_active_addr(char *name, struct aclmember *entry, struct host_ip_dict **pasv_names, int pasv_hostname_cnt)
{
    if (active_addr->name[0] != '\0') {
        active_addr->next = malloc(sizeof(*active_addr));
        active_addr = active_addr->next;
        memset(active_addr->name, '\0', sizeof(active_addr->name));
    }
    active_addr->passive_name = NULL;
    active_addr->passive_name_cnt = 0;
    active_addr->max_download_speed_kbs = 0;
    active_addr->max_upload_speed_kbs = 0;
    active_addr->af = AF_INET;

    normalize_addr(name, active_addr->name, sizeof(active_addr->name));

    if (strchr(active_addr->name, ':'))
        active_addr->af = AF_INET6;
    if (ARG1)
        active_addr->max_download_speed_kbs = atoi(ARG1);
    if (ARG2)
        active_addr->max_upload_speed_kbs = atoi(ARG2);
    if (ARG3) {
        add_pasv_to_active_addr(ARG3, active_addr, pasv_names, pasv_hostname_cnt);
    }
}

void getpasvname(void)
{
    struct aclmember *entry = NULL;
    struct data_addr_pasv *addr_head_p;
    struct data_addr_actv *addr_head_a;
    /* to be reused by active_addr, should save us from having to lookup the same hostname again */
    struct host_ip_dict *pasv_names;
    int pasv_count = 0, active_count = 0, rnd_count, pasv_hostname_cnt = 0;

    /* pasv_addr part */
    addr_head_p = (struct data_addr_pasv *) malloc(sizeof(struct data_addr_pasv));
    pasv_addr = addr_head_p;
    memset(pasv_addr->name, '\0', sizeof(pasv_addr->name));
    pasv_addr->allow_non_local = 0;
    pasv_addr->requires_non_local = 0;
    pasv_addr->af = AF_UNSPEC;
    pasv_names = NULL;

    while (getaclentry("pasv_addr", &entry) && ARG0) {
        if (!is_ip(ARG0)) {
            struct addrinfo *result = NULL, *rp;
            int tries = 0, ret_ai = 0, fresh = 1;
            char tempbuf[INET6_ADDRSTRLEN] = "";

            while (((ret_ai = getaddrinfo(ARG0, NULL, &hints, &result)) == EAI_AGAIN) && ++tries <= 1) {
                sleep(3);
            }

            // seems we sometimes get success but result as NULL ? why ?
            if (ret_ai != 0 || result == NULL) {
                ASSERT(result == NULL);
                errorlog("Couldn't canonicalize hostname %s (%d: %s)", ARG0, ret_ai, gai_strerror(ret_ai));
                dologout(-1);
            }
            ASSERT(result != NULL);

            for (rp = result; rp; rp = rp->ai_next) {
                int ret_ni = 0;
                tries = 0;
                while ((ret_ni = getnameinfo(rp->ai_addr, rp->ai_addrlen, tempbuf, sizeof(tempbuf), NULL, 0, NI_NUMERICHOST)) == EAI_AGAIN && ++tries <= 1) {
                    sleep(3);
                }
                if (!ret_ni) {
                    if (fresh) {
                        log_debug(DEBUGLEVEL_IP, "adding pasv_addr %s to pasv_names", ARG0);
                        pasv_names = realloc(pasv_names, (pasv_hostname_cnt + 1) * sizeof(*pasv_names));
                        gl_auto_check_strcpy(pasv_names[pasv_hostname_cnt].name, ARG0, sizeof(pasv_names[pasv_hostname_cnt].name));
                        pasv_names[pasv_hostname_cnt].ipcount = 0;
                        pasv_names[pasv_hostname_cnt].used = 0;
                        pasv_names[pasv_hostname_cnt].ips = NULL;
                        fresh = 0;
                    }

                    if (pasv_addr->name[0] != '\0') {
                        pasv_addr->next = (struct data_addr_pasv *) malloc(sizeof(struct data_addr_pasv));
                        pasv_addr = pasv_addr->next;
                    }

                    memset(pasv_addr->name, '\0', sizeof(pasv_addr->name));
                    pasv_addr->allow_non_local = 0;
                    pasv_addr->requires_non_local = 0;
                    pasv_addr->af = AF_INET;

                    if (tempbuf[0])
                        normalize_addr(tempbuf, pasv_addr->name, sizeof(pasv_addr->name));
                    else
                        normalize_addr(ARG0, pasv_addr->name, sizeof(pasv_addr->name));

                    /* enlarge and add one more array element */
                    pasv_names[pasv_hostname_cnt].ips =
                        realloc(pasv_names[pasv_hostname_cnt].ips, (pasv_names[pasv_hostname_cnt].ipcount + 1) * sizeof(pasv_names[pasv_hostname_cnt].ips));
                    pasv_names[pasv_hostname_cnt].ips[pasv_names[pasv_hostname_cnt].ipcount] = malloc(sizeof(pasv_addr->name));
                    gl_strcpy(pasv_names[pasv_hostname_cnt].ips[pasv_names[pasv_hostname_cnt].ipcount], pasv_addr->name, sizeof(pasv_addr->name));
                    ++(pasv_names[pasv_hostname_cnt].ipcount);

                    if (strchr(pasv_addr->name, ':'))
                        pasv_addr->af = AF_INET6;
                    if (ARG1 && atoi(ARG1) == 1)
                        pasv_addr->allow_non_local = 1;
                    if (ARG1 && atoi(ARG1) == 2)
                        pasv_addr->requires_non_local = 1;

                    ++pasv_count;
                }
            }

            if (fresh == 0)
                ++pasv_hostname_cnt;
            if (result) {
                freeaddrinfo(result);
            }

        } else {
            if (pasv_addr->name[0] != '\0') {
                pasv_addr->next = (struct data_addr_pasv *) malloc(sizeof(struct data_addr_pasv));
                pasv_addr = pasv_addr->next;
            }
            memset(pasv_addr->name, '\0', sizeof(pasv_addr->name));
            pasv_addr->allow_non_local = 0;
            pasv_addr->requires_non_local = 0;
            pasv_addr->af = AF_INET;
            normalize_addr(ARG0, pasv_addr->name, sizeof(pasv_addr->name));
            if (strchr(pasv_addr->name, ':'))
                pasv_addr->af = AF_INET6;
            if (ARG1 && atoi(ARG1) == 1)
                pasv_addr->allow_non_local = 1;
            if (ARG1 && atoi(ARG1) == 2)
                pasv_addr->requires_non_local = 1;
            pasv_count++;
        }
    }
    pasv_addr->next = addr_head_p;

    /* we shouldnt always start at the first one, lets jump to random one */
    rnd_count = (int) (((float) pasv_count) * rand() / (RAND_MAX + 1.0));
    while (pasv_addr->next) {
        if (rnd_count == 0)
            break;
        pasv_addr = pasv_addr->next;
        rnd_count--;
    }

    /* active_addr part */
    addr_head_a = (struct data_addr_actv *) malloc(sizeof(struct data_addr_actv));
    active_addr = addr_head_a;
    memset(active_addr->name, '\0', sizeof(active_addr->name));
    active_addr->af = AF_UNSPEC;

    entry = NULL;
    while (getaclentry("active_addr", &entry) && ARG0) {
        if (!is_ip(ARG0)) {
            struct addrinfo *result = NULL, *rp;
            int tries = 0, ret_ai = 0;
            char tempbuf[INET6_ADDRSTRLEN] = "";

            while (((ret_ai = getaddrinfo(ARG0, NULL, &hints, &result)) == EAI_AGAIN) && ++tries <= 1) {
                sleep(3);
            }
            if (ret_ai) {
                ASSERT(result == NULL);
                errorlog("Couldn't canonicalize local hostname (%d)", ret_ai);
                dologout(-1);
            }
            ASSERT(result != NULL);

            for (rp = result; rp; rp = rp->ai_next) {
                int ret_ni = 0;
                tries = 0;
                while (((ret_ni = getnameinfo(rp->ai_addr, rp->ai_addrlen, tempbuf, sizeof(tempbuf), NULL, 0, NI_NUMERICHOST)) == EAI_AGAIN)
                       && ++tries <= 1) {
                    sleep(3);
                }
                if (!ret_ni) {
                    add_active_addr(tempbuf, entry, &pasv_names, pasv_hostname_cnt);
                    ++active_count;
                }
            }
            if (result)
                freeaddrinfo(result);
        } else {
            add_active_addr(ARG0, entry, &pasv_names, pasv_hostname_cnt);
            ++active_count;
        }
    }
    active_addr->next = addr_head_a;

    /* cleanup dict and unused ips entries */
    for (rnd_count = 0; rnd_count < pasv_hostname_cnt; ++rnd_count) {
        if (!pasv_names[rnd_count].used) {
            unsigned int i;
            for (i = 0; i < pasv_names[rnd_count].ipcount; ++i) {
                if (free(pasv_names[rnd_count].ips[i]))
                    pasv_names[rnd_count].ips[i] = NULL;
            }
            if (free(pasv_names[rnd_count].ips))
                pasv_names[rnd_count].ips = NULL;
        }
    }
    if (pasv_hostname_cnt && free(pasv_names))
        pasv_names = NULL;

    /* we shouldnt always start at the first one, lets jump to random one */
    rnd_count = (int) (((float) active_count) * rand() / (RAND_MAX + 1.0));
    while (active_addr->next) {
        if (rnd_count == 0)
            break;
        active_addr = active_addr->next;
        rnd_count--;
    }
}

int passive(int pasv_mode, unsigned int af)
{
    socklen_t len = 0;
    int ct = 0, i = 1, j = 1;
    const char *error = NULL;
    char tobindip[INET6_ADDRSTRLEN] = "", toreportip[INET6_ADDRSTRLEN] = "";
    char portn[6] = "";
    unsigned int portnum;
    struct data_addr_pasv *start;
    struct data_addr_pasv *report = pasv_addr;
    unsigned int chosen_af = af;

    uid_t oldid = geteuid();
    int pasv_fd = -1;

    gl_close_data();
    usedefault = MODE_PASSIVE;

    if (!logged_in) {
        stringreply(530, 4, 0);
        /*reply(530, "Log in with USER first."); */
        return 1;
    }

    if (pasv_mode == CMD_MODE_EPSV && af == AF_UNSPEC &&
        (ctrl_addr.ss_family == AF_INET || ctrl_addr.ss_family == AF_INET6)) {
        af = ctrl_addr.ss_family;
        chosen_af = af;
    }

    /* We move to the next pasv_addr entry (round robbing) */
    start = pasv_addr;
    do {
        pasv_addr = pasv_addr->next;

        // if line is marked with 2 and we didnt read local yet, skip
        if (j != 0 && pasv_addr->requires_non_local) {
            continue;
        }

        if (!pasv_addr->allow_non_local && pasv_addr->name[0]) {
            /* if using pasv_addr, use that ip */
            /* for round-robin, take first hit */
            /* use as report only if none yet found with allow_non_local */
            if (j && (chosen_af == AF_UNSPEC || pasv_addr->af == chosen_af)) {
                chosen_af = pasv_addr->af;
                strcpy(toreportip, pasv_addr->name);
                j = -1;
            }
            /* compare with chosen_af to get a bindip in same AF as reportip */
            if (chosen_af == AF_UNSPEC || pasv_addr->af == chosen_af) {
                strcpy(tobindip, pasv_addr->name);
                i = 0;
            }
        }
        /* for round-robin, take first hit */
        if (j == 1 && pasv_addr->allow_non_local && pasv_addr->name[0] && (af == AF_UNSPEC || pasv_addr->af == af)) {
            chosen_af = pasv_addr->af;
            strcpy(toreportip, pasv_addr->name);
            report = pasv_addr;
            j = 0;
        }
        log_debug(DEBUGLEVEL_IP, "%s %s %d %d", toreportip, tobindip, i, j);
    } while (start != pasv_addr && (i || j == 1));

    if (i) {
        /* no matching pasv_addr to bind found */
        if (chosen_af != AF_UNSPEC && ctrl_addr.ss_family != chosen_af) {
            stringreply(425, 31, 0);
            /*reply(425, "No addresses found to listen on for the requested network protocol."); */
            goto pasv_error;
        }
        i = 0;
        strcpy(tobindip, ctrlip);
    }

    /* for round-robin, bindip and reportip differ and thus bindip will be passed over w/o this */
    if (!i && !j) {
        pasv_addr = report;
    }

    if (j == 1) {
        /* no matching pasv_addr to report found */
        if (af != AF_UNSPEC && ctrl_addr.ss_family != af) {
            stringreply(425, 31, 0);
            /*reply(425, "No addresses found to listen on for the requested network protocol."); */
            goto pasv_error;
        }
        strcpy(toreportip, ctrlip);
    }

    if (pasv_mode != CMD_MODE_EPSV && strchr(toreportip, ':')) {
        stringreply(425, 18, 0);
        /*reply(425, "You cannot use PASV on IPv6 connections. Use EPSV instead."); */
        goto pasv_error;
    }

    delay_signaling();
    (void) seteuid((uid_t) 0);
    do {
        struct addrinfo *result = NULL, *rp;
        int thisrange = 0;
        if (pasv_port_index >= 0) {     /* if pasv_ports enabled, pick ports from a range */
            if (pasv_ports[pasv_port_index][1] == 0)    /* not a range */
                portnum = pasv_ports[pasv_port_index][0];
            else {              /* range */
                ct++;
                thisrange = pasv_ports[pasv_port_index][1] - pasv_ports[pasv_port_index][0] + 1;
                portnum = pasv_ports[pasv_port_index][0] + (rand() % thisrange);
            }
        } else
            portnum = 0;        /* let system choose */
        snprintf(portn, sizeof(portn), "%u", portnum);

        if (!(i = getaddrinfo(tobindip, portn, &hints_num, &result))) {
            for (rp = result; rp; rp = rp->ai_next) {
                pasv_fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
                if (pasv_fd < 0) {
                    error = strerror(errno);
                    continue;
                }

                errno = 0;
                i = bind(pasv_fd, rp->ai_addr, rp->ai_addrlen);
                error = strerror(errno);
                if (i < 0 && errno != EADDRINUSE) {
                    close(pasv_fd);
                    pasv_fd = -1;
                    continue;
                } else if (!i) {
                    ASSERT(sizeof(sock_addr) >= rp->ai_addrlen);

                    memcpy(&sock_addr, rp->ai_addr, rp->ai_addrlen);
                    break;
                } else if (errno == EADDRINUSE) {
                    close(pasv_fd);
                    pasv_fd = -1;
                    break;
                }
            }
        } else {
            if (i == EAI_SYSTEM)
                error = strerror(errno);
            else
                error = gai_strerror(i);
        }
        if (result)
            freeaddrinfo(result);
        ++len;                  /* loop counter */
        if (pasv_port_index >= 0) {     /* pick a new passive port range for next time */
            if (!thisrange || (ct > max_pasv_binds / 4) || (ct > thisrange / 4)) {
                /* this wasn't a range or we already failed on more than a quarter
                   of (total retries using this range or ports in this range) */
                ++pasv_port_index;
                if (pasv_port_index > (pasv_array_size - 1) || pasv_ports[pasv_port_index][0] == 0)
                    /* end of array, restart */
                    pasv_port_index = 0;
                ct = 0;
            }
        }
    } while (i < 0 && len < max_pasv_binds);
    /* using len to count attempts at binding, if no success after max_pasv_binds attempts,
       we're giving up so that we don't get stuck in an infinite loop */

    seteuid(oldid);
    enable_signaling();
    if (pasv_fd < 0) {
        goto pasv_error;
    }

    if (len >= max_pasv_binds) {
        errorlog("%s: aborting after %d unsuccessful passive bind retries.%s",
                 uf.name, max_pasv_binds, (pasv_port_index < 0) ? "" : " You may have too few ports in pasv_ports.");
    }

    if (i < 0) {
        goto pasv_error;
    }

    len = sizeof(sock_addr);
    if ((i = getsockname(pasv_fd, (struct sockaddr *) &sock_addr, &len)) < 0) {
        error = strerror(errno);
        goto pasv_error;
    }
    gl_set_proto_options(pasv_fd, 0, 1, sock_addr.ss_family, 0);
    if ((i = listen(pasv_fd, 1)) < 0) {
        error = strerror(errno);
        goto pasv_error;
    }

    if ((i =
         getnormalizednameinfo((struct sockaddr *) &sock_addr, sizeof(sock_addr), tobindip, sizeof(tobindip), portn, sizeof(portn),
                               NI_NUMERICHOST | NI_NUMERICSERV))) {
        if (i == EAI_SYSTEM)
            error = strerror(errno);
        else
            error = gai_strerror(i);
        /* set i to <0 to trigger errorreply */
        i = -1;
        goto pasv_error;
    }

    if (pasv_mode == CMD_MODE_EPSV) {
        char *netprot = "";
        if (cepr_on) {
            netprot = "1";
            if (strchr(toreportip, ':'))
                netprot = "2";
        } else
            toreportip[0] = '\0';
        stringreply(229, 19, 0, netprot, toreportip, portn);
        /*reply(229, "Entering Extended Passive Mode (|%s|%s|%s|)", netprot, toreportip, portn); */
    } else {
        if (strchr(toreportip, ':')) {
            stringreply(425, 18, 0);
            /*reply(425, "You cannot use PASV on IPv6 connections. Use EPSV instead."); */
            goto pasv_error;
        }
        strrep(toreportip, '.', ',');
        portnum = (unsigned) atoi(portn);
        stringreply(227, 15, 0, toreportip, (portnum >> 8) & 0xff, portnum & 0xff);
        /*reply(227, "Entering Passive Mode (%s,%u,%u)", toreportip, (portnum >> 8) & 0xff, portnum & 0xff); */
    }

    pdata_tls = (pasv_mode == CMD_MODE_CPSV);
    datacmdmode = pasv_mode;

    gl_attach_data_listening(pasv_fd);
    return 0;
  pasv_error:
    if (pasv_fd != -1) {
        close(pasv_fd);
        pasv_fd = -1;
    }
    if (i < 0) {
        stringreply(425, 32, 0, error);
        /*reply(425, "Can't open passive connection: %s", error); */
    }
    return 1;
}

void perror_reply(int code, char *string)
{
    reply(code, "%s: %s.", string, strerror(errno));
}

void stringperror_reply(int code, int stringnum)
{
    stringreply(code, stringnum, 0, strerror(errno));
}

void glsetproctitle(char *fmt, ...)
{
    char buf[BUFSIZ];
    va_list argp;
    /*
     * Build "buf" out of variable args
     */
    va_start(argp, fmt);
    vsnprintf(buf, sizeof(buf), fmt, argp);
    va_end(argp);
#ifdef HAVE_SETPROCTITLE
    setproctitle("%s", buf);
#else                           /* this works on linux but not fbsd */
    register char *p;
    register char *bp;
    register char ch;
    register int i;
    /*
     * Make "ps" print our process name
     */
    p = Argv[0];
    /* 1st pass, spaces in the cmdline are converted to NULL,
       2nd and later passes we should check for our own set : */
    while (*p != '\0' && *p != ':') {
        /* replace nonprintable chars, prevents glftpd from crashing */
        if (!isprint(*p))
            *p = '?';
        ++p;
    }
    *p++ = ':';
    *p++ = ' ';
    i = strlen(buf);
    if (i > LastArgv - p - 2) {
        i = LastArgv - p - 2;
        buf[i] = '\0';
    }

    bp = buf;
    while ((ch = *bp++))
        if (ch != '\n' && ch != '\r')
            *p++ = ch;
    *p++ = '\0';
    while (p < LastArgv)
        *p++ = ' ';
/*    *(p-1) = '\0'; */
#endif
}

void show_stats(int use_lreply)
{
    char work_buff[BUFSIZ];
    struct aclcookie *cookie = NULL;
    int ratio, cnt;
    if (msg_waiting(1))
        stringreply(226, 12, 1);
    /*lreply(226, "!EYou have messages to read.!0"); */
    if (icandositestat == 0) {
        if (has_access("-stat", 1, 0, NULL))
            icandositestat = 1;
        else {
            stringreply(226, 526, 0);
            /*reply(226, "Transfer complete."); */
            return;
        }
    }

    get_free_space(NULL);
    if (getacookie("statline.txt", &cookie) && COOKIE[0])
        cookiefmt(226, COOKIE, work_buff, sizeof(work_buff), NULL);
    else {
        cnt = get_section(online[PID].currentdir);
        if (uf.statsection[cnt].ratio == -1)
            cnt = 0;
        ratio = uf.statsection[cnt].ratio;
        if (ratio == 0)
            cookiefmt(226, "!e[!G>>!g%[%.1f]IGMB!e][!G<<!g%[%.1f]IJMB!e][!GU!gnlimited!e][!GSpeed:!g%[%.2f]AK/s!e][!GFree:!g%[%.0f]FMB!e]!0", work_buff, sizeof(work_buff), NULL);
        else
            cookiefmt(226, "!e[!G>>!g%[%.1f]IGMB!e][!G<<!g%[%.1f]IJMB!e][!GCredits:!g%[%.1f]IcMB!e][!GSpeed:!g%[%.2f]AK/s!e][!GFree:!g%[%.0f]FMB!e]!0",
                      work_buff, sizeof(work_buff), NULL);
    }

    while (getacookie("statline.txt", &cookie) && COOKIE[0]) {
        lreply(226, "%s!0", work_buff);
        cookiefmt(226, COOKIE, work_buff, sizeof(work_buff), NULL);
    }
    if (use_lreply)
        lreply(226, "%s!0", work_buff);
    else
        reply(226, "%s!0", work_buff);
/*  	gettimeofday(&online[PID].tstart, (struct timezone *)0);  */
    /* Turned off to signify transfer is complete. */
}

//returns 0 if not success, 1 if idnt was ok
int get_idnt_from_bnc()
{
    char *tmptr;
    char cbuf[512];

    //get one line
    int getline_res = gl_getline(cbuf, sizeof(cbuf) - 1);
    if (getline_res == -1) {
        log_debug(DEBUGLEVEL_BASIC, "no line could be read while reading IDNT");
        return 0;
    }
    if (getline_res == 0) {
        log_debug(DEBUGLEVEL_BASIC, "too long line detected while reading IDNT");
        return 0;
    }

    {
        //make sure there is something useful
        int len = strlen(cbuf);
        if (len <= 5) {
            return 0;
        }
        //check for "IDNT "
        if (strncmp(cbuf, "IDNT ", 5) != 0) {
            return 0;
        }

        if (cbuf[len - 2] == '\r')
            cbuf[len - 2] = '\0';
        else
            cbuf[len - 1] = '\0';
    }

    tmptr = strchr(cbuf + 5, '@');
    if (tmptr == NULL) {
        errorlog("IDNT contains no @ (%s)", cbuf + 5);
        dologout(0);
    }

    if (tmptr && strchr(tmptr + 1, '@')) {      /* hack? */
        errorlog("IDNT contains more than one @ (%s)", cbuf + 5);
        dologout(0);
    }

    /* perfectly valid for ipv6 now
       tmptr = strchr(cbuf + 5, ':');
       if (tmptr && strchr(tmptr + 1, ':')) {   / hack? /
       errorlog("IDNT contains more than one : (%s)", cbuf + 5);
       dologout(0);
       } */

    extract_ident(cbuf + 5);
    return 1;
}

#ifdef DEBUG
#define TESTCRC
#endif

#ifdef TESTCRC
void test_crc32(void)
{
    uint8_t buff[2560000];
    uint32_t crc = 0;
    int i;
    for (i = 0; i < 2560000; i++) {
        buff[i] = (uint8_t) i;
    }
    for (i = 0; i < 10; i++) {
        //crc = crc32_16bytes_prefetch(buff, 2560000, crc, 256);
        crc = zng_crc32(crc, buff, 2560000);
    }
    //printf("%0x\n", crc);
    ASSERT(crc == 0xf80f060d);
}
#endif

/*
 * Parse "free_space <value> [unit]".
 * Without a unit the value is taken as before. With KB/MB/GB/TB (binary units) it is
 * converted to the scale used by get_free_space(): bytes / (1000 * 1024).
 * Returns 1 on success, 0 if the value is invalid.
 */
static int parse_freespace_setting(const char *value, const char *unit, int *out)
{
    char *end = NULL;
    double val, to_mib, threshold;

    if (!value || !*value)
        return 0;

    errno = 0;
    val = strtod(value, &end);
    /* the range check also rejects nan and inf */
    if (errno != 0 || end == value || !(val >= 0.0 && val <= 1e15))
        return 0;

    /* "100 GB": the unit is the second argument. It must not follow "100GB". */
    if (unit && *unit) {
        if (*end != '\0')
            return 0;
        end = (char *) unit;
    }

    if (*end == '\0') {
        to_mib = 0.0;           /* no unit: value is already in internal scale */
    } else if (!strcasecmp(end, "K") || !strcasecmp(end, "KB") || !strcasecmp(end, "KIB")) {
        to_mib = 1.0 / 1024.0;
    } else if (!strcasecmp(end, "M") || !strcasecmp(end, "MB") || !strcasecmp(end, "MIB")) {
        to_mib = 1.0;
    } else if (!strcasecmp(end, "G") || !strcasecmp(end, "GB") || !strcasecmp(end, "GIB")) {
        to_mib = 1024.0;
    } else if (!strcasecmp(end, "T") || !strcasecmp(end, "TB") || !strcasecmp(end, "TIB")) {
        to_mib = 1024.0 * 1024.0;
    } else {
        return 0;
    }

    threshold = to_mib > 0.0 ? val * to_mib * (1024.0 / 1000.0) : val;
    if (threshold >= (double) INT_MAX) {
        *out = INT_MAX;
    } else {
        *out = (int) threshold;
        if ((double) *out < threshold)
            (*out)++;           /* round up, so small values do not become 0 */
    }
    return 1;
}

void read_config_cache(void)
{
    struct aclmember *entry = NULL;
    int ct;
    char *ptr;

    entry = NULL;
    if (getaclentry("botscript_path", &entry) && ARG0)
        gl_auto_check_strcpy(botscript_path, ARG0, sizeof(botscript_path));

    entry = NULL;
    if (getaclentry("botscript_all_characters", &entry) && ARG0) {
        botscript_all_characters = atoi(ARG0);
    }
    if (botscript_all_characters != 0 && botscript_all_characters != 1) {
        errorlog("botscript_all_characters must be 0 or 1");
        dologout(0);
    }

    entry = NULL;
    if (getaclentry("mmap_amount", &entry) && ARG0) {
        mmap_amount = atoi(ARG0);
        if (mmap_amount < 0) {
            errorlog("mmap_amount lower then 0");
            dologout(0);
        } else if (mmap_amount > MAX_MMAP_AMOUNT) {
            errorlog("mmap_amount higher then %d", MAX_MMAP_AMOUNT);
            dologout(0);
        }
    }

    entry = NULL;
    if (getaclentry("dl_sendfile", &entry) && ARG0) {
        sendfile_size = atoi(ARG0);
        if (sendfile_size == 1) {
            // old config compatibility
            sendfile_size = 512;
        }
    }

    entry = NULL;
    if (getaclentry("ul_buffered_force", &entry) && ARG0 != NULL) {
        ul_buffered_write_size = atoi(ARG0);
        if (ul_buffered_write_size < 0) {
            errorlog("ul_buffered_force lower then 0");
            dologout(0);
        } else if (ul_buffered_write_size > MAX_UL_BUFFERED_SIZE) {
            errorlog("ul_buffered_force higher then %d", MAX_UL_BUFFERED_SIZE);
            dologout(0);
        }
    }
    if (transflag == TRANSFLAG_EMPTY) {
        size_t want_size = (size_t) ul_buffered_write_size * 1024 * 1024;
        if (want_size != ul_buffered_write_buf_size) {
            free(ul_buffered_write_buf);
            ul_buffered_write_buf = NULL;
            ul_buffered_write_buf_size = 0;
            if (want_size > 0) {
                ul_buffered_write_buf = (char *) malloc(want_size);
                if (ul_buffered_write_buf != NULL)
                    ul_buffered_write_buf_size = want_size;
                else
                    errorlog("Failed to preallocate ul_buffered_force buffer of %zu bytes.", want_size);
            }
        }
    }

    entry = NULL;
    if (getaclentry("dl_incomplete", &entry) && ARG0) {
        dl_incomplete = atoi(ARG0);
    }

    entry = NULL;
    if (getaclentry("hide_incomplete_file_size", &entry) && ARG0) {
        hide_incomplete_file_size = atoi(ARG0);
    }

    entry = NULL;
    xdupe_file_check = 0;
    if (getaclentry("xdupe_file_check", &entry) && ARG0) {
        xdupe_file_check = atoi(ARG0);
        if (xdupe_file_check < 0 || xdupe_file_check > 2) {
            errorlog("xdupe_file_check must be 0, 1 or 2");
            dologout(0);
        }
    }

    entry = NULL;
    if (getaclentry("free_space", &entry) && ARG0 != NULL) {
        /* at most two arguments: value and unit */
        if ((ARG1 != NULL && ARG2 != NULL) || !parse_freespace_setting(ARG0, ARG1, &min_freespace))
            errorlog("Invalid free_space value '%s%s%s%s', keeping %d", ARG0,
                     ARG1 ? " " : "", ARG1 ? ARG1 : "",
                     ARG1 && ARG2 ? " ..." : "", min_freespace);
    }

    entry = NULL;
    if (getaclentry("use_dir_size", &entry) && ARG0 != NULL) {
        if (toupper(ARG0[0]) == 'K')
            use_dir_size = 2;
        else if (toupper(ARG0[0]) == 'B')
            use_dir_size = 1;
        else if (toupper(ARG0[0]) == 'M')
            use_dir_size = 3;
        else if (toupper(ARG0[0]) == 'G')
            use_dir_size = 4;
        else
            use_dir_size = 0;
    }

    entry = NULL;
    if (getaclentry("display_speed_unit", &entry) && ARG0) {
        int i = 0;
        while (speedunits[i] && toupper(ARG0[0]) != speedunits[i][0])
            ++i;
        /* No hit, use default K */
        if (!speedunits[i])
            i = 0;
        speedindex = i;
    }
    entry = NULL;
    if (getaclentry("display_size_unit", &entry) && ARG0) {
        int i = 0;
        while (sizeunits[i] && toupper(ARG0[0]) != sizeunits[i][0])
            ++i;
        /* No hit, use default M */
        if (!sizeunits[i])
            i = 1;
        sizeindex = i;
    }

    if (transflag == TRANSFLAG_EMPTY || ul_buffer == NULL) {
        entry = NULL;
        if (getaclentry("upload_buffer", &entry) && ARG0) {
            int kb = atoi(ARG0);
            if (kb > 0)
                ul_buffer_size = (off_t) kb * 1024;
        }
        ASSERT(ul_buffer_size > 0);
        tls_set_data_read_buf_size((size_t) ul_buffer_size);
        free(ul_buffer);
        ul_buffer = (uint8_t *) malloc((size_t) ul_buffer_size);
        if (ul_buffer == NULL) {
            errorlog("Failed to allocate upload buffer.");
            dologout(-1);
        }
        log_debug(DEBUGLEVEL_BASIC, "using ul_buffer with size %lld", (long long) ul_buffer_size);
    }

    if (transflag == TRANSFLAG_EMPTY || dl_buffer == NULL) {
        entry = NULL;
        if (getaclentry("download_buffer", &entry) && ARG0) {
            int kb = atoi(ARG0);
            if (kb > 0)
                dl_buffer_size = (off_t) kb * 1024;
        }
        ASSERT(dl_buffer_size > 0);
        free(dl_buffer);
        dl_buffer = (char *) malloc((size_t) dl_buffer_size);
        if (dl_buffer == NULL) {
            errorlog("Failed to allocate download buffer.");
            dologout(-1);
        }
        log_debug(DEBUGLEVEL_BASIC, "using dl_buffer with size %lld", (long long) dl_buffer_size);
    }

    entry = NULL;
    if (getaclentry("ignore_recursive_dirlist", &entry) && ARG0) {
        ignore_recursive_dirlist = atoi(ARG0);
    }

    entry = NULL;
    if (getaclentry("lslong", &entry) && ARG0) {
        gl_auto_check_strcpy(switches, ARG0, sizeof(switches));
        if (ARG1)
            maxstars = atoi(ARG1);
    }

    entry = NULL;
    if (getaclentry("file_dl_count", &entry) && ARG0) {
        file_dl_count = atoi(ARG0);
    }

    entry = NULL;
    cscript_head = NULL;
    if (getaclentry("cscript", &entry) && ARG2) {
        struct custscript *cscript = NULL;
        do {
            if (cscript_head == NULL) { /* first element */
                cscript_head = (struct custscript *) malloc(sizeof(struct custscript));
                cscript = cscript_head;
            } else {
                cscript->next = (struct custscript *) malloc(sizeof(struct custscript));
                cscript = cscript->next;
            }
            cscript->next = NULL;
            memset(cscript->name, '\0', sizeof(cscript->name));
            memset(cscript->path, '\0', sizeof(cscript->path));
            gl_auto_check_strcpy(cscript->name, ARG0, sizeof(cscript->name));
            if (strcasecmp(ARG1, "pre") == 0)
                cscript->when = 1;
            else if (strcasecmp(ARG1, "post") == 0)
                cscript->when = 2;
            else
                cscript->when = 0;
            gl_auto_check_strcpy(cscript->path, ARG2, sizeof(cscript->path));
        } while (getaclentry("cscript", &entry)
                 && ARG2);
    }

    entry = NULL;
    if (getaclentry("pasv_ports", &entry) && ARG0 != NULL) {
        for (ct = 0; ct < pasv_array_size; ct++) {
            if (!(entry->arg[ct])) {
                pasv_ports[ct][0] = pasv_ports[ct][1] = 0;
                continue;
            }
            ptr = strchr(entry->arg[ct], '-');
            if (!ptr) {         /* not a range */
                pasv_ports[ct][0] = atol(entry->arg[ct]);
                pasv_ports[ct][1] = 0;
                continue;
            }
            *ptr++ = '\0';
            pasv_ports[ct][0] = atol(entry->arg[ct]);
            if ((unsigned int) atol(ptr) < pasv_ports[ct][0]) {
                errorlog("Incorrect pasv_ports range %s-%s: reversing", entry->arg[ct], ptr);
                pasv_ports[ct][1] = pasv_ports[ct][0];
                pasv_ports[ct][0] = atol(ptr);
            } else if ((unsigned int) atol(ptr) == pasv_ports[ct][0])
                pasv_ports[ct][1] = 0;  /* not a range */
            else
                pasv_ports[ct][1] = atol(ptr);
        }
        pasv_port_index = 0;
    }

    entry = NULL;
    if (getaclentry("active_ports", &entry) && ARG0 != NULL) {
        for (ct = 0; ct < pasv_array_size; ct++) {
            if (!(entry->arg[ct])) {
                active_ports[ct][0] = active_ports[ct][1] = 0;
                continue;
            }
            ptr = strchr(entry->arg[ct], '-');
            if (!ptr) {         /* not a range */
                active_ports[ct][0] = atol(entry->arg[ct]);
                active_ports[ct][1] = 0;
                continue;
            }
            *ptr++ = '\0';
            active_ports[ct][0] = atol(entry->arg[ct]);
            if ((unsigned int) atol(ptr) < active_ports[ct][0]) {
                errorlog("Incorrect active_ports range %s-%s: reversing", entry->arg[ct], ptr);
                active_ports[ct][1] = active_ports[ct][0];
                active_ports[ct][0] = atol(ptr);
            } else if ((unsigned int) atol(ptr) == active_ports[ct][0])
                active_ports[ct][1] = 0;        /* not a range */
            else
                active_ports[ct][1] = atol(ptr);
        }
        active_port_index = 0;
    }


    entry = NULL;
    if (getaclentry("sim_xfers", &entry) && ARG0 != NULL) {
        total_sim_downloads = atoi(ARG0);
        if (ARG1)
            total_sim_uploads = atoi(ARG1);
    }
}

int main(int argc, char **argv, char **envp)
{
    int on = 1;                 /* Only used for SO_OOBINLINE */
    int c, argct, bfound;
    int cnt = 0;
    int i;
    int get_ident = 5;          /* Timeout in secs. to wait for response from server */
    char *ident;
    char *config_file = NULL;
    char *strings_file = NULL;
    char *rootpath = NULL;
    char numport[6];
    struct aclmember *entry = NULL;
    sigset_t sigset_get;
    sigset_t sigset_set;
#ifdef TESTCRC
    test_crc32();
#endif

    //sleep(20);

    memset(&g_environment, 0x00, sizeof(g_environment));

    static_assert(STDOUT_FILENO == 1, "stdin not 1");
    static_assert(STDIN_FILENO == 0, "stdout not 0");

    ASSERT(STDOUT_FILENO == fileno(stdout));
    ASSERT(STDIN_FILENO == fileno(stdin));

    tls_preinit();

    his_addrlen = sizeof(his_addr);
    if (getpeername(0, (struct sockaddr *) &his_addr, &his_addrlen) < 0) {
        //errorlog("getpeername (%s): %m", argv[0]);
        printf("%s\n\n", GetGlVersion());
        puts("This application cannot be executed from commandline, you have to use inetd.\n");
        exit(1);
    }

    getnormalizednameinfo((struct sockaddr *) &his_addr, his_addrlen, remoteip, sizeof(remoteip), numport, sizeof(numport), NI_NUMERICHOST | NI_NUMERICSERV);
    /* recheck his_addr with normalized IP to get addrinfo struct with correct AF,
     * as with dual stack, even when connecting to IPv4, the AF will be AF_INET6
     * as we get IPv4-mapped IPv6 addresses. Getting the ident doesn't work well with those
     */
    if (!strchr(remoteip, ':')) {
        struct addrinfo *result = NULL;
        if (!(getaddrinfo(remoteip, numport, &hints_num, &result))) {
            ASSERT(sizeof(his_addr) >= result->ai_addrlen);
            memcpy(&his_addr, result->ai_addr, result->ai_addrlen);
            his_addrlen = result->ai_addrlen;
        }
        if (result)
            freeaddrinfo(result);
    }

    ctrl_addrlen = sizeof(ctrl_addr);
    if (getsockname(0, (struct sockaddr *) &ctrl_addr, &ctrl_addrlen) < 0) {
        errorlog("getsockname (%s): %m", argv[0]);
        exit(1);
    }

    gl_set_proto_options(0, 1, 0, his_addr.ss_family, 0);
    getnormalizednameinfo((struct sockaddr *) &ctrl_addr, ctrl_addrlen, ctrlip, sizeof(ctrlip), numport, sizeof(numport), NI_NUMERICHOST | NI_NUMERICSERV);
    /* recheck ctrl_addr with normalized IP to get addrinfo struct with correct AF,
     * as with dual stack, even when connecting to IPv4, the AF will be AF_INET6
     * as we get IPv4-mapped IPv6 addresses. We rely on this AF for passive binding
     */
    if (!strchr(ctrlip, ':')) {
        struct addrinfo *result = NULL;
        if (!(getaddrinfo(ctrlip, numport, &hints_num, &result))) {
            ASSERT(sizeof(ctrl_addr) >= result->ai_addrlen);
            memcpy(&ctrl_addr, result->ai_addr, result->ai_addrlen);
            ctrl_addrlen = result->ai_addrlen;
        }
        if (result)
            freeaddrinfo(result);
    }

    /*
     *  Save start and extent of argv for glsetproctitle.
     */
    Argv = argv;
/*
 *  Determine how much space we can use for setproctitle.  
 *  Use all contiguous argv and envp pointers starting at argv[0]
 */
    for (i = 0; i < argc; i++) {
        log_debug(DEBUGLEVEL_BASIC, "Argv %i of %i: %s\n", i, argc, argv[i]);
        if (i == 0 || LastArgv + 1 == argv[i])
            LastArgv = argv[i] + strlen(argv[i]);
        else
            continue;
    }
    for (i = 0; envp[i] != NULL; i++) {
        log_debug(DEBUGLEVEL_BASIC, "envp %i: %s\n", i, envp[i]);
        if (LastArgv + 1 == envp[i])
            LastArgv = envp[i] + strlen(envp[i]);
        else
            continue;
    }
    log_debug(DEBUGLEVEL_BASIC, "total size now: %li\n", LastArgv - *Argv);
/*#ifdef DEBUG
    for(int i=0; i < argc;i++){
     log_debug(DEBUGLEVEL_BASIC, "%s",argv[i]);
    }
#endif    
*/
    while ((c = getopt(argc, argv, ":vdebBxXlLmioI:n:t:T:q:Q:u:r:s:")) != -1) {
        switch (c) {
        case 'v':
        case 'd':
            debug = 1;
            break;
        case 'e':
            euro = 1;
            break;
        case 'b':
            port_bouncer = 1;
            break;
        case 'B':
            port_bouncer = 2;
            break;
        case 'i':
            log_incoming_xfers = 1;
            break;
        case 'I':
            if (optarg[0] == '-') {
                /* Mistakes next option as arg for -I */
                get_ident = 0;
                --optind;
            } else {
                get_ident = atoi(optarg);
            }
            break;
        case 'o':
            log_outbound_xfers = 1;
            break;
        case 'x':
            loglogins = 1;
            break;
        case 'X':
            loglogins = 2;
            break;
        case 'l':
            logging = 1;
            break;
        case 'L':
            logging = 2;
            break;
        case 'm':
            xferlog_msec = 1;
            break;
        case 'n':
            resolve_dns = atoi(optarg);
            break;
        case 's':
            strings_file = strdup(optarg);
            break;
        case 'q':
            data_timeout = atoi(optarg);
            break;
        case 'Q':
            data_conn_timeout = atoi(optarg);
            break;
        case 't':
            defaulttimeout = atoi(optarg);
            if (maxtimeout < defaulttimeout)
                maxtimeout = defaulttimeout;
            timeout = defaulttimeout;
            break;
        case 'T':
            maxtimeout = atoi(optarg);
            if (defaulttimeout > maxtimeout)
                defaulttimeout = maxtimeout;
            timeout = defaulttimeout;
            break;
        case 'r':
            config_file = malloc(strlen(optarg) + 1);
            strcpy(config_file, optarg);
            break;
        case ':':
            switch (optopt) {
            case 'I':
                /* In case -I comes at the end */
                get_ident = 0;
                break;
            default:
                errorlog("option -%c requires an argument", optopt);
                exit(1);
            }
            break;
        default:
            errorlog("unknown option -%c ignored", optopt);
            exit(1);
        }
    }                           /* while */

    freopen("/dev/null", "w", stderr);
    //unblock all signals
    sigemptyset(&sigset_set);
    sigprocmask(SIG_SETMASK, &sigset_set, &sigset_get);
    /* Checking for random signals ... */
#ifdef NEED_SIGFIX
    sigemptyset(&block_sigmask);
#endif
#ifdef SIGHUP
    {
        struct sigaction sa_hup;
        memset(&sa_hup, 0, sizeof(sa_hup));
        sa_hup.sa_handler = sigreloadconfig;
        sigemptyset(&sa_hup.sa_mask);
        sa_hup.sa_flags = SA_RESTART;
        (void) sigaction(SIGHUP, &sa_hup, NULL);
    }
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGHUP);
#endif
#endif
#ifdef SIGTERM
    (void) signal(SIGTERM, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGTERM);
#endif
#endif
#ifdef SIGINT
    (void) signal(SIGINT, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGINT);
#endif
#endif
#ifdef SIGQUIT
    (void) signal(SIGQUIT, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGQUIT);
#endif
#endif
#ifdef SIGILL
    (void) signal(SIGILL, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGILL);
#endif
#endif
#ifdef SIGTRAP
    (void) signal(SIGTRAP, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGTRAP);
#endif
#endif
#ifdef SIGABRT
    (void) signal(SIGABRT, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGABRT);
#endif
#endif
#ifdef SIGEMT
    (void) signal(SIGEMT, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGEMT);
#endif
#endif
#ifdef SIGFPE
    (void) signal(SIGFPE, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGFPE);
#endif
#endif
#ifdef SIGKILL
    (void) signal(SIGKILL, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGKILL);
#endif
#endif
#ifdef SIGBUS
    (void) signal(SIGBUS, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGBUS);
#endif
#endif
#ifdef SIGSEGV
    (void) signal(SIGSEGV, randomsig);
//dont block sigsegv, instead handle it correctly
//in our handler
//#ifdef NEED_SIGFIX
//    sigaddset(&block_sigmask, SIGSEGV);
//#endif
#endif
#ifdef SIGSYS
    (void) signal(SIGSYS, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGSYS);
#endif
#endif
#ifdef SIGALRM
    (void) signal(SIGALRM, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGALRM);
#endif
#endif
#ifdef SIGSTOP
    (void) signal(SIGSTOP, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGSTOP);
#endif
#endif
#ifdef SIGTSTP
    (void) signal(SIGTSTP, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGTSTP);
#endif
#endif
#ifdef SIGTTIN
    (void) signal(SIGTTIN, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGTTIN);
#endif
#endif
#ifdef SIGTTOU
    (void) signal(SIGTTOU, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGTTOU);
#endif
#endif
#ifdef SIGIO
    (void) signal(SIGIO, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGIO);
#endif
#endif
#ifdef SIGXCPU
    (void) signal(SIGXCPU, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGXCPU);
#endif
#endif
#ifdef SIGXFSZ
    (void) signal(SIGXFSZ, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGXFSZ);
#endif
#endif
#ifdef SIGWINCH
    (void) signal(SIGWINCH, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGWINCH);
#endif
#endif
#ifdef SIGVTALRM
    (void) signal(SIGVTALRM, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGVTALRM);
#endif
#endif
#ifdef SIGPROF
    (void) signal(SIGPROF, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGPROF);
#endif
#endif
#ifdef SIGUSR1
    (void) signal(SIGUSR1, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGUSR1);
#endif
#endif
#ifdef SIGUSR2
    (void) signal(SIGUSR2, randomsig);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGUSR2);
#endif
#endif
#ifdef SIGPIPE
    (void) signal(SIGPIPE, lostconn);
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGPIPE);
#endif
#endif
//#ifdef SIGCHLD
//    (void) signal(SIGCHLD, SIG_IGN);
//#ifdef NEED_SIGFIX
//    sigaddset(&block_sigmask, SIGCHLD);
//#endif
//#endif
#ifdef SIGURG
    if (signal(SIGURG, myoob) == SIG_ERR)
        errorlog("signal: %m");
#ifdef NEED_SIGFIX
    sigaddset(&block_sigmask, SIGURG);
#endif
#endif
/* This makes SIGURG chars being passed into the 
   control connection which looks bad, but also looks needed  */
#ifdef SO_OOBINLINE
    if (setsockopt(0, SOL_SOCKET, SO_OOBINLINE, (char *) &on, sizeof(int)) < 0)
        errorlog("setsockopt (SO_OOBINLINE): %m");
#endif
#ifdef  F_SETOWN
    if (fcntl(STDIN_FILENO, F_SETOWN, getpid()) == -1)
        errorlog("fcntl F_SETOWN: %m");
#elif defined(SIOCSPGRP)
    {
        int pid = getpid();
        if (ioctl(STDIN_FILENO, SIOCSPGRP, &pid) == -1)
            errorlog("ioctl SIOCSPGRP: %m");
    }
#endif
    dolog((struct sockaddr *) &his_addr, his_addrlen);
    /*
     * Set up default state
     */

    srand((unsigned int) time(NULL));   /* seed at least a bit */

    type = TYPE_I;
    stru = STRU_F;
    mode = MODE_S;
    SECTION = 0;
    CSECTION = 0;
    yyerrorcalled = 0;

    (void) gethostname(hostname, sizeof(hostname));
    hostname[sizeof(hostname) - 1] = '\0';

    gl_attach_ctrl_conn();
    gl_activate_buffer(&ctrl_conn, 1);

    if (debug)
        openlog("[glftpd]", LOG_PID | LOG_NDELAY, LOG_DAEMON);
/* Moved this down a lil so we can use $rootpath/bin/glstrings.bin instead
   this should cause no problems since no stringreply i found is used before
   the place i am putting this.
	if (!strings_file)
		strings_file = "/glftpd/bin/glstrings.bin";
	if (read_stringfile(strings_file)) {
		reply(530, "Couldn't load strings file %s", strings_file);
		errorlog( "Couldn't load strings file %s", strings_file);
		dologout(0);
	}

*/
    init_user(&uf);
    init_user(&ug);

    loadconfig(config_file);

    /* Moved bouncer checking a whole lot more up, reducing usage of resources by rejected connections */

    /* Check if connection is from a bouncer */
    entry = NULL;
    bfound = 0;
    if (port_bouncer) {
        while (!bfound && getaclentry("bouncer_ip", &entry)) {
            if (!ARG0)
                continue;
            for (argct = 0; entry->arg[argct] && !bfound; ++argct) {
                struct addrinfo *result = NULL, *rp;
                if (!(getaddrinfo(entry->arg[argct], NULL, &hints, &result))) {
                    for (rp = result; rp; rp = rp->ai_next) {
                        char bip[INET6_ADDRSTRLEN] = "";
                        if (!(getnormalizednameinfo(rp->ai_addr, rp->ai_addrlen, bip, sizeof(bip), NULL, 0, NI_NUMERICHOST)) && !strcmp(remoteip, bip)) {
                            bfound = 1;
                            break;
                        }
                    }
                } else {
                    errorlog("Can't resolve '%s' from the bouncer_ip line", entry->arg[argct]);
                }
                if (result)
                    freeaddrinfo(result);
            }                       /* for */
        }
    }

    if (!bfound && port_bouncer == 1) { /* If -b and connection not from bouncer */
        port_bouncer = 0;       /* Allow user to login normally */
    }

    if (!port_bouncer || !strcmp(ctrlip, "127.0.0.1") || !strcmp(ctrlip, INET6_LOCALHOST_NORMALIZED)) {
        if (get_ident > 0) {
            ident = (char *) rfc931((struct sockaddr *) &his_addr, his_addrlen, (struct sockaddr *) &ctrl_addr, ctrl_addrlen, get_ident);
            if (strcasecmp("UNKNOWN", ident)) {
                authenticated++;
                gl_auto_check_strcpy(authuser, ident, sizeof(authuser));
                /* The peer's identd controls these bytes and rfc931()'s
                 * sscanf("%255s") stops only at whitespace, so ESC/BEL/CR/LF
                 * survive. Neutralize control/space bytes at this single
                 * adoption point -- before authuser reaches login.log, the
                 * SITE WHO host field (pids.c) and the HOST env -- mirroring
                 * the filename scrub at ftpd.c:1459-1461. */
                {
                    int loop;
                    for (loop = 0; authuser[loop]; loop++)
                        if (isspace((unsigned char) authuser[loop]) ||
                            iscntrl((unsigned char) authuser[loop]))
                            authuser[loop] = '?';
                }
            } else
                strcpy(authuser, "*");
        } else
            strcpy(authuser, "*");
    } else if (port_bouncer) {

        if (!bfound && port_bouncer == 2) {     /* If -B and connection not from bouncer */
            errorlog("Connection from non-bouncer (%s): rejecting.", remoteip);
            if (loglogins != 2) {
                loginlog("Connection attempt from non-bouncer with -B used : %s", remoteip);
            } else {
                loginlog("Connection attempt from non-bouncer: disabled");
            }
            dologout(0);        /* Reject connection */
        }

        if (!get_idnt_from_bnc()) {
            errorlog("Bouncer did not specify IDNT user@host, rejecting.");
            dologout(0);
        }

    }

    entry = NULL;
    if (!getaclentry("rootpath", &entry) || ARG0 == NULL) {
        rootpath = (malloc(8));
        sprintf(rootpath, "/glftpd");
    } else
        rootpath = ARG0;
    if (!strings_file) {
        strings_file = malloc(strlen(rootpath) + 19);
        sprintf(strings_file, "%s/bin/glstrings.bin", rootpath);
    }
    if (read_stringfile(strings_file)) {
        /* can't use stringreply as glstrings.bin failed to load */
        reply(530, "Couldn't load strings file %s", strings_file);
        errorlog("Couldn't load strings file %s", strings_file);
        dologout(0);
    }
    free(strings_file);
    /* from here on we can use stringreply */
    if (tls_set_config()) {
        stringreply(530, 633, 0);
        /*reply(530, "TLS subsystem failed. Check syslog for details..."); */
        dologout(0);
    }
    if (seed_PRNG()) {
        stringreply(530, 634, 0);
        /*reply(530, "Wasn't able to properly seed the PRNG! Please report this problem..."); */
        errorlog("Wasn't able to properly seed the PRNG! Please report this problem...");
        dologout(0);
    }
    if (tls_init()) {
        stringreply(530, 633, 0);
        /*reply(530, "TLS subsystem failed. Check syslog for details..."); */
        dologout(0);
    }

    cnt = 0;
    entry = NULL;
    while (getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
        cnt++;
    }
    if (cnt > 10) {
        errorlog("too many stat_sections in config file!!!");
        stringreply(530, 635, 0);
        /*reply(530, "too many stat_sections in config file!!!"); */
        dologout(0);
    }

    /* Verify IP */
    entry = NULL;
    if (getaclentry("valid_ip", &entry) && ARG0) {
        bfound = 0;
        for (argct = 0; entry->arg[argct] && !bfound; ++argct) {
            struct addrinfo *result = NULL, *rp;
            if (!(getaddrinfo(entry->arg[argct], NULL, &hints_num, &result))) {
                for (rp = result; rp; rp = rp->ai_next) {
                    char bip[INET6_ADDRSTRLEN] = "";
                    if (!(getnormalizednameinfo(rp->ai_addr, rp->ai_addrlen, bip, sizeof(bip), NULL, 0, NI_NUMERICHOST))
                        && !strcmp(ctrlip, bip)) {
                        bfound = 1;
                        break;
                    }
                }
            }
            if (result)
                freeaddrinfo(result);
        }
        if (bfound == 0) {
            errorlog("Invalid site IP (valid_ip set to another interface)");
            stringreply(530, 636, 0);
            /*reply(530, "Invalid site IP (valid_ip set to another interface)"); */
            dologout(0);
        }
    }

    tzset();
    getpasvname();              /* for IP MASQ */
    if (chroot(rootpath) < 0) {
        stringreply(530, 621, 0);
        /*reply(530, "Chroot failed. Bad rootpath in glftpd.conf?"); */
        errorlog("Chroot failed. Bad rootpath in glftpd.conf?");
        dologout(-1);
    }
    if (chdir("/") < 0) {
        errorlog("chdir(\"/\") after chroot failed: %s", strerror(errno));
        dologout(-1);
    }
    if (access("/etc/localtime", R_OK) == 0)
        tzset();

    entry = NULL;
    while (getaclentry("debuglog_enabled", &entry)) {
        int cnt;
        for (cnt = 0; cnt < MAXARGS && entry->arg[cnt]; ++cnt) {
            int found = 0;
            for (int level = 0; level < DEBUGLEVEL_MAX; ++level) {
                if (strcasecmp(debug_level_names[level], entry->arg[cnt]) == 0) {
                    found = 1;
                    debug_levels[level] = 1;
                    break;
                }
            }
            if (found == 0) {
                reply(530, "debuglog_enabled type %s is unknown!", entry->arg[cnt]);
                errorlog("debuglog_enabled type %s is unknown!", entry->arg[cnt]);
                dologout(-1);
            }
        }
    }

    entry = NULL;
    if (getaclentry("datapath", &entry) && ARG0)
        gl_auto_check_strcpy(datapath, ARG0, sizeof(datapath));
    logging_initialized = 1;
    entry = NULL;
    if (getaclentry("pwd_path", &entry) && ARG0)
        gl_auto_check_strcpy(pwd_path, ARG0, sizeof(pwd_path));
    entry = NULL;
    if (getaclentry("timezone", &entry) && ARG0)
        zonecorr = 3600 * atoi(ARG0);
    entry = NULL;
    if (getaclentry("grp_path", &entry) && ARG0)
        gl_auto_check_strcpy(grp_path, ARG0, sizeof(grp_path));
    if (!validip(remotehost, remoteip, authuser)) {
        /* check whether we should write a log entry about someone connecting
         * from a non-bnc when -b is set. */
        if (port_bouncer != 0) {
            if (bncused == 0) {
                if (loglogins != 2) {
                    loginlog("Connection attempt from non-bouncer: %s@%s (%s)", authuser, remotehost, remoteip);
                } else {
                    loginlog("Connection attempt from non-bouncer: disabled");
                }
            }
        }

        if (loglogins != 2) {
            loginlog("%s@%s (%s): connection refused: ident@ip not added to any users.", authuser, remotehost, remoteip);
        } else {
            loginlog("disabled@disabled (disabled): connection refused: ident@ip not added to any users.");
        }
        dologout(0);
    }

    init_shm();                 /* Initialize shared memory area */

    read_config_cache();

    if (ftps) {
        /* bound the handshake the same way the explicit AUTH TLS/AUTH SSL
         * paths already are -- without this, a silent pre-auth peer blocks
         * this worker (and its shared who-table slot) in SSL_accept()
         * forever. logintimeout is the same bound armed below at the
         * login phase; pre-auth (euid 0) a fired SIGALRM exits via
         * randomsig(). */
        alarm(logintimeout);
        char errorBuffer[MAXPATHLEN] = "";
        if (tls_accept_ctrl(errorBuffer, sizeof(errorBuffer))) {
            /* exit if we fail */
            errorlog("Failed TLS negotiation on control channel, disconnected. (%s)", errorBuffer);
            /* TODO: is this _really_ a clean shutdown? */
            dologout(0);
        }
        /* ftps by default wants private mode, that is pretty stupid
           coz then stunnel wrapper doesnt work :( reason is simple
           stunnel doesnt support data channel encryption */
        tls_on_ctrl = 1;
        tls_on_data = 1;
        online[PID].ssl_flag = 2;
    }

    entry = NULL;
    if (getaclentry("banner", &entry) && ARG0 && *ARG0)
        show_message(220, ARG0);

    entry = NULL;
    if (getaclentry("login_prompt", &entry) && ARG0 != NULL)
        reply(220, "%s", ARG0);
    else {
        entry = NULL;
        if (getaclentry("sitename_long", &entry) && ARG0 != NULL)
            reply(220, "%s (%s) ready.", ARG0, GetGlVersion());
        else
            reply(220, "FTP (%s) ready.", GetGlVersion());
    }

    time(&logintime);
    logintime += zonecorr;
    timeout = logintimeout;
    alarm(timeout);
    defhomedir[0] = '\0';
    (void) setjmp(errcatch);
    for (;;)
        yyparse();
 /*NOTREACHED*/}

int is_numeric(char *str)
{
    while (str && *str)
        if (!isdigit(*str++))
            return 0;           /* false */
    return 1;                   /* true, str is numeric */
}

static int in_assert = 0;
void my_assert_fail(const char *__assertion, const char *__file, unsigned int __line, const char *__func)
{
    if (in_assert) {
        //assert in assert
        abort();
    }
    in_assert = 1;
    errorlog("ASSERT: (%s) in file %s line %d inside function %s", __assertion, __file, __line, __func);
    //print stacktrace to errlog
    print_trace();
    reply(550, "ASSERT: (%s) in file %s line %d inside function %s", __assertion, __file, __line, __func);
    if (logging_out) {
        abort();
    }
    dologout(0);
}

int getnormalizednameinfo(const struct sockaddr *sa, socklen_t salen, char *host, size_t hostlen, char *serv, size_t servlen, int flags)
{
    char tempbuf[hostlen];
    int ret = -1;

    if (hostlen) {
        /* Some getnameinfo-implementations (like on *BSD) require salen to
         * equal sizeof(struct sockaddr_in) for PF_INET and
         * sizeof(struct sockaddr_in6) for PF_INET6
         */
        socklen_t exact = salen;
        if (sa->sa_family == PF_INET) {
            exact = (socklen_t) sizeof(struct sockaddr_in);
        } else if (sa->sa_family == PF_INET6) {
            exact = (socklen_t) sizeof(struct sockaddr_in6);
        }
        if (exact > salen)
            exact = salen;
        tempbuf[0] = '\0';
        ret = getnameinfo(sa, exact, tempbuf, hostlen, serv, servlen, flags);
        normalize_addr(tempbuf, host, hostlen);
    }

    return ret;
}
