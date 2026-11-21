#include "extensions.h"
#include "online.h"
#include <dirent.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <errno.h>
#include <time.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/param.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <inttypes.h>
#include <ctype.h>
#include <sys/types.h>

#include <util.h>
#include <acl.h>

char *version = "v2.18";

int max_users = 10;
char dhmbuf[32];
char ssl_status[15];
void quit(int exit_status);
void init_shmem(void);
double calc_time(int pid);
struct ONLINE *online;
extern int delay;
 
extern void init_scr(void);
extern void mainMenu(void);
struct aclmember *getaclentry(char *keyword, struct aclmember **next);

static int shmid;
/**************************************************************************
	MAIN() FUNCTION
***************************************************************************/
int main(int argc, char **argv)
{
    extern char *optarg;
    int c;
    while ((c = getopt(argc, argv, ":r:t:s:ehH?")) != -1) {
        switch (c) {
        case 'r':
            config_file = strdup(optarg);
            break;
        case 't': {
            int del = atoi(optarg);
            if ((del < 1) || (del > 32)) {
                puts("Incorrect refresh rate!");
                exit(1);
            }
            delay = (33 - del)*100000;
            break;
        }
        case 's':
            if (optarg) {
                if (optarg[0] == 'u' || optarg[0] == 'U')
                    sort_mode = SORT_USERNAME;
                else if (optarg[0] == 'g' || optarg[0] == 'G')
                    sort_mode = SORT_GROUP;
                else if (optarg[0] == 'p' || optarg[0] == 'P')
                    sort_mode = SORT_PID;
                else if (optarg[0] == 'a' || optarg[0] == 'A')
                    sort_mode = SORT_ACTIVITY;
                else if (optarg[0] == 'b' || optarg[0] == 'B' || optarg[0] == 's' || optarg[0] == 'S')
                    sort_mode = SORT_SPEED;
                else if (optarg[0] == 'i' || optarg[0] == 'I')
                    sort_mode = SORT_IDLE_TIME;
                else if (optarg[0] == '0' || optarg[0] == 'n' || optarg[0] == 'N')
                    sort_mode = SORT_DEFAULT;
            }
            break;
        case 'e':
            hide_empty = 0;
            break;
        case 'h':
        case 'H':
        case '?':
        default:
            printf("glFtpd Spy Utility %s\n\n", version);
            printf("Command line options:\n");
            printf("        -r /etc/glftpd.conf  {use alternate config file}\n");
            printf("        -t refresh rate 1-32\n");
            printf("        -s <mode>            initial sort (u=user, g=group, p=pid, a=activity, s=speed, i=idle, 0=slot)\n");
            printf("        -e                   show empty slots (default: hide empty slots)\n\n");
            printf("Help:   ESC or 'Q' to quit.\n");
            printf("        ENTER to display detailed information on user.\n");
            printf("        's' / 'S' to cycle sort mode forward / backward.\n");
            printf("        'o' to reverse sort direction.\n");
            printf("        'e' to toggle hiding empty slots.\n");
            printf("        'u', 'g', 'p', 'a', 'b', 'i', '0' for direct sort selection.\n");
            printf("        'k' to Kick User.  For ROOT only.\n");
            printf("        'r' to Refresh Display.\n");
            printf("        '+' & '-' to Alter Refresh Rate.\n");
            printf("        'h' or '?' for a help screen.\n");
            exit(0);
            break;
        }
    }

    sysconfig();
    init_shmem();
    tzset();
    mainMenu();
    quit(0);
    return (0);
}

/*----------------------------------------------------------------------------*/
void init_shmem(void)
{
#define KEY     0x0000DEAD
    struct aclmember *entry;
    key_t key;

    entry = NULL;
    if (getaclentry("ipc_key", &entry) && ARG0)
	key = strtoul(ARG0, (char **) NULL, 16);
    else
	key = KEY;

    entry = NULL;
    if (getaclentry("max_users", &entry) == NULL || ARG0 == NULL || (max_users = atoi(ARG0)) < 1) {
	fprintf(stdout, "Max Users currently disabled!\n");
	exit(1);
    }
    if (ARG1 != NULL)
	max_users += atoi(ARG1);
    /* First try and creat the memory segment if it doesn't exist */
    if ((shmid = shmget((key_t) key, (int) (sizeof(struct ONLINE) * max_users), IPC_CREAT | 0644)) == -1)
	/* Segment exist, use existing */
	/* Needed for non-root users apparently */
	if ((shmid = shmget((key_t) key, (int) (sizeof(struct ONLINE) * max_users), 0)) == -1) {
	    fprintf(stdout, "Error: (SHMGET) Failed!\n");
	    exit(1);
	}
    if ((online = (struct ONLINE *) shmat(shmid, NULL, SHM_RDONLY)) == (struct ONLINE *) -1) {
	fprintf(stdout, "Error: (SHMAT) Failed!\n");
	exit(1);
    }
}

/*-------------------------------------------------------------------------*/
void quit(int exit_status)
{
    struct shmid_ds ipcbuf;

    cleanup_menu();
    shmctl(shmid, IPC_STAT, &ipcbuf);
    if (ipcbuf.shm_nattch <= 1) {
	shmctl(shmid, IPC_RMID, 0);
    }
    shmdt(0);
    exit(exit_status);
}

/*-------------------------------------------------------------------------*/
void hms_format(time_t dirtime)
{
    time_t timenow = time(NULL);
    time_t difftime;
    int days = 0;
    int hours = 0;
    int minutes = 0;
    int seconds = 0;

    difftime = timenow - dirtime;

    while (difftime >= (time_t) 86400) {
	difftime -= (time_t) 86400;
	days++;
    }

    while (difftime >= (time_t) 3600) {
	difftime -= (time_t) 3600;
	hours++;
    }

    while (difftime >= (time_t) 60) {
	difftime -= (time_t) 60;
	minutes++;
    }

    seconds = (int) difftime;

    if (days != 0)
	snprintf(dhmbuf, sizeof(dhmbuf), "%2dd %2dh", days, hours);
    else if (hours != 0)
	snprintf(dhmbuf, sizeof(dhmbuf), "%2dh %2dm", hours, minutes);
    else
	snprintf(dhmbuf, sizeof(dhmbuf), "%2dm %2ds", minutes, seconds);
}

/*-- end of hms_format() -------------------------------------------------*/


double calc_time(int pid)
{
    struct timeval tstop;
    double delta, rate;

    if (pid < 0 || pid >= max_users)
        return 0.0;
    if (online[pid].bytes_xfer < 1 || online[pid].tstart.tv_sec == 0)
	return 0.0;
    gettimeofday(&tstop, (struct timezone *) 0);
    if (tstop.tv_sec < online[pid].tstart.tv_sec)
        return 0.0;
    delta = ((tstop.tv_sec * 10.) + (tstop.tv_usec / 100000.)) - ((online[pid].tstart.tv_sec * 10.) + (online[pid].tstart.tv_usec / 100000.));
    delta = delta / 10.;
    if (delta <= 0.0001)
        delta = 0.0001;
    rate = ((online[pid].bytes_xfer / (1024.0 * 1024.0)) / (delta));
    if (rate < 0.0)
        rate = 0.0;
    return rate;
}

static char cached_grp_path[MAXPATHLEN] = "";
static struct group_cache_entry {
    gid_t gid;
    char name[32];
} grp_cache[256];
static int grp_cache_count = 0;
static time_t grp_cache_time = 0;
static time_t grp_file_mtime = 0;

static void resolve_grp_path(void)
{
    struct aclmember *entry = NULL;

    if (cached_grp_path[0] != '\0')
        return;

    if (getaclentry("grp_path", &entry) && ARG0) {
        snprintf(cached_grp_path, sizeof(cached_grp_path), "%s", ARG0);
        if (access(cached_grp_path, R_OK) == 0)
            return;
    }

    if (rootpath && rootpath[0] != '\0') {
        snprintf(cached_grp_path, sizeof(cached_grp_path), "%s/etc/group", rootpath);
        if (access(cached_grp_path, R_OK) == 0)
            return;
    }

    snprintf(cached_grp_path, sizeof(cached_grp_path), "/etc/group");
}

static void reload_group_cache(void)
{
    FILE *fp;
    char line[512];
    struct stat st;

    resolve_grp_path();

    if (cached_grp_path[0] == '\0')
        return;

    if (stat(cached_grp_path, &st) == 0) {
        if (st.st_mtime == grp_file_mtime && grp_cache_count > 0 && (time(NULL) - grp_cache_time) < 15)
            return;
        grp_file_mtime = st.st_mtime;
    }

    fp = fopen(cached_grp_path, "r");
    if (!fp)
        return;

    grp_cache_count = 0;
    grp_cache_time = time(NULL);

    while (fgets(line, sizeof(line), fp)) {
        char *p, *name, *p1, *pass, *p2, *gid_str, *p3;
        gid_t gid;

        p = strpbrk(line, "#\r\n");
        if (p)
            *p = '\0';

        p = line;
        while (*p && isspace((unsigned char)*p))
            p++;
        if (*p == '\0')
            continue;

        name = p;
        p1 = strchr(name, ':');
        if (!p1)
            continue;
        *p1 = '\0';

        pass = p1 + 1;
        p2 = strchr(pass, ':');
        if (!p2)
            continue;
        *p2 = '\0';

        gid_str = p2 + 1;
        p3 = strchr(gid_str, ':');
        if (p3)
            *p3 = '\0';

        if (*gid_str == '\0')
            continue;

        gid = (gid_t) strtol(gid_str, NULL, 10);

        if (grp_cache_count < 256) {
            grp_cache[grp_cache_count].gid = gid;
            snprintf(grp_cache[grp_cache_count].name, sizeof(grp_cache[grp_cache_count].name), "%.*s",
                     (int)(sizeof(grp_cache[grp_cache_count].name) - 1), name);
            grp_cache_count++;
        }
    }

    fclose(fp);
}

char *get_group_name(gid_t gid, char *buf, size_t buflen)
{
    int i;
    time_t now = time(NULL);

    if (!buf || buflen == 0)
        return buf;

    if ((now - grp_cache_time) > 10 || grp_cache_count == 0) {
        reload_group_cache();
    }

    for (i = 0; i < grp_cache_count; i++) {
        if (grp_cache[i].gid == gid) {
            snprintf(buf, buflen, "%s", grp_cache[i].name);
            return buf;
        }
    }

    snprintf(buf, buflen, "%u", (unsigned int) gid);
    return buf;
}
