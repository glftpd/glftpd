#include "extensions.h"
#include "online.h"
#include <dirent.h>
#include <stdlib.h>
#include <unistd.h>
#include <getopt.h>
#include <string.h>
#include <strings.h>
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
#include <json_out.h>

char *version = "v2.18";

int max_users = 10;
char dhmbuf[32];
char ssl_status[15];
void quit(int exit_status);
void init_shmem(void);
double calc_time(int pid);
struct ONLINE *online = NULL;
extern int delay;
 
extern void init_scr(void);
extern void mainMenu(void);
struct aclmember *getaclentry(char *keyword, struct aclmember **next);

static int shmid = -1;
static int run_json_snapshot(void);
/**************************************************************************
	MAIN() FUNCTION
***************************************************************************/
int main(int argc, char **argv)
{
    extern char *optarg;
    int c;
    int json_mode = 0;
    static const struct option long_opts[] = {
        {"json", no_argument, NULL, 'j'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    while ((c = getopt_long(argc, argv, ":r:t:s:ejhH?", long_opts, NULL)) != -1) {
        switch (c) {
        case 'r':
            config_file = optarg;
            break;
        case 't': {
            int del = atoi(optarg);
            if ((del < 1) || (del > 32)) {
                fprintf(stderr, "Incorrect refresh rate!\n");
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
        case 'j':
            json_mode = 1;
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
            printf("        -e                   show empty slots (default: hide empty slots)\n");
            printf("        -j, --json           output a single non-interactive JSON snapshot and exit\n\n");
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
    if (json_mode) {
        tzset();
        return run_json_snapshot();
    }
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
    if (shmid >= 0) {
	if (shmctl(shmid, IPC_STAT, &ipcbuf) == 0 && ipcbuf.shm_nattch <= 1) {
	    shmctl(shmid, IPC_RMID, 0);
	}
    }
    if (online != NULL && online != (struct ONLINE *) -1) {
	shmdt(online);
	online = NULL;
    }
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

/*-------------------------------------------------------------------------*/
/* Non-interactive JSON snapshot mode (-j / --json)                        */
/*-------------------------------------------------------------------------*/
static const struct ONLINE *json_snap = NULL;
static struct timeval json_tv_now;
static time_t json_now = 0;

static double snap_calc_speed(const struct ONLINE *u)
{
    double delta, rate;

    if (u->bytes_xfer < 1 || u->tstart.tv_sec == 0)
        return 0.0;
    if (json_tv_now.tv_sec < u->tstart.tv_sec)
        return 0.0;
    delta = ((json_tv_now.tv_sec * 10.0) + (json_tv_now.tv_usec / 100000.0)) -
            ((u->tstart.tv_sec * 10.0) + (u->tstart.tv_usec / 100000.0));
    delta = delta / 10.0;
    if (delta <= 0.0001)
        delta = 0.0001;
    rate = (u->bytes_xfer / (1024.0 * 1024.0)) / delta;
    if (rate < 0.0)
        rate = 0.0;
    return rate;
}

static int snap_is_upload(const struct ONLINE *u)
{
    return ((!strncasecmp(u->status, "STOR", 4) || !strncasecmp(u->status, "APPE", 4)) &&
            u->bytes_xfer != 0);
}

static int snap_is_download(const struct ONLINE *u)
{
    return (!strncasecmp(u->status, "RETR", 4) && u->bytes_xfer != 0);
}

static int snap_activity_rank(const struct ONLINE *u)
{
    if (u->procid == 0 || u->username[0] == '\0')
        return 5;
    if (snap_is_upload(u))
        return 1;
    if (snap_is_download(u))
        return 2;
    if ((json_now - (time_t) u->tstart.tv_sec) <= 5)
        return 3;
    return 4;
}

static int json_user_cmp(const void *p1, const void *p2)
{
    int i1 = *(const int *) p1;
    int i2 = *(const int *) p2;
    const struct ONLINE *u1 = &json_snap[i1];
    const struct ONLINE *u2 = &json_snap[i2];
    int cmp = 0;

    switch (sort_mode) {
    case SORT_USERNAME:
        cmp = strcasecmp(u1->username, u2->username);
        break;

    case SORT_GROUP: {
        char g1[32], g2[32];
        if (u1->procid != 0 && u1->username[0] != '\0')
            get_group_name((gid_t) u1->groupid, g1, sizeof(g1));
        else
            g1[0] = '\0';
        if (u2->procid != 0 && u2->username[0] != '\0')
            get_group_name((gid_t) u2->groupid, g2, sizeof(g2));
        else
            g2[0] = '\0';
        cmp = strcasecmp(g1, g2);
        if (cmp == 0)
            cmp = strcasecmp(u1->username, u2->username);
        break;
    }

    case SORT_PID:
        if (u1->procid != u2->procid)
            cmp = (u1->procid < u2->procid) ? -1 : 1;
        break;

    case SORT_ACTIVITY: {
        int r1 = snap_activity_rank(u1);
        int r2 = snap_activity_rank(u2);
        if (r1 != r2) {
            cmp = r1 - r2;
        } else {
            if (r1 == 1 || r1 == 2) {
                double s1 = snap_calc_speed(u1);
                double s2 = snap_calc_speed(u2);
                if (s1 != s2)
                    cmp = (s1 > s2) ? -1 : 1;
            } else if (r1 == 4) {
                if (u1->tstart.tv_sec != u2->tstart.tv_sec)
                    cmp = (u1->tstart.tv_sec > u2->tstart.tv_sec) ? -1 : 1;
            }
            if (cmp == 0)
                cmp = strcasecmp(u1->username, u2->username);
        }
        break;
    }

    case SORT_SPEED: {
        double s1 = snap_calc_speed(u1);
        double s2 = snap_calc_speed(u2);
        if (s1 != s2)
            cmp = (s1 > s2) ? -1 : 1;
        else
            cmp = strcasecmp(u1->username, u2->username);
        break;
    }

    case SORT_IDLE_TIME:
        if (u1->tstart.tv_sec != u2->tstart.tv_sec)
            cmp = (u1->tstart.tv_sec > u2->tstart.tv_sec) ? -1 : 1;
        else
            cmp = strcasecmp(u1->username, u2->username);
        break;

    case SORT_DEFAULT:
    default:
        cmp = i1 - i2;
        break;
    }

    if (cmp == 0)
        cmp = i1 - i2;

    return cmp;
}

static const char *ssl_flag_name(int ssl_flag)
{
    switch (ssl_flag) {
    case 0:
        return "none";
    case 1:
        return "control";
    case 2:
        return "both";
    default:
        return "unknown";
    }
}

static void extract_clean_status(const struct ONLINE *u, char *buf, size_t buflen)
{
    size_t len;

    snprintf(buf, buflen, "%.*s", (int) (sizeof(u->status) - 1), u->status);
    len = strlen(buf);
    while (len > 0 && (buf[len - 1] == '\r' || buf[len - 1] == '\n'))
        buf[--len] = '\0';
}

static const char *extract_xfer_filename(const char *clean_status)
{
    const char *p;
    const char *slash;

    if (strlen(clean_status) <= 4)
        return NULL;
    p = clean_status + 4;
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p == '\0')
        return NULL;
    slash = strrchr(p, '/');
    if (slash != NULL && slash[1] != '\0')
        return slash + 1;
    return p;
}

static int run_json_snapshot(void)
{
    struct aclmember *entry;
    key_t key;
    int sid;
    struct shmid_ds ipcbuf;
    struct ONLINE *shm_ptr = NULL;
    struct ONLINE *snap = NULL;
    int *indices = NULL;
    int effective_slots = 0;
    int num_displayed = 0;
    int num_online = 0;
    unsigned int uploads = 0, downloads = 0;
    double up_speed = 0.0, dn_speed = 0.0, tot_speed = 0.0;
    int i;

    entry = NULL;
    if (getaclentry("ipc_key", &entry) && ARG0)
        key = (key_t) strtoul(ARG0, NULL, 16);
    else
        key = (key_t) 0x0000DEAD;

    entry = NULL;
    if (getaclentry("max_users", &entry) == NULL || ARG0 == NULL || (max_users = atoi(ARG0)) < 1) {
        fprintf(stderr, "Max Users currently disabled!\n");
        return 1;
    }
    if (ARG1 != NULL)
        max_users += atoi(ARG1);

    sid = shmget(key, 0, 0);
    if (sid == -1) {
        if (errno != ENOENT) {
            fprintf(stderr, "Error: (SHMGET) Failed: %s\n", strerror(errno));
            return 1;
        }
    } else {
        size_t shm_slots;
        if (shmctl(sid, IPC_STAT, &ipcbuf) != 0) {
            fprintf(stderr, "Error: (IPC_STAT) Failed: %s\n", strerror(errno));
            return 1;
        }
        shm_slots = ipcbuf.shm_segsz / sizeof(struct ONLINE);
        effective_slots = (shm_slots < (size_t) max_users) ? (int) shm_slots : max_users;

        shm_ptr = (struct ONLINE *) shmat(sid, NULL, SHM_RDONLY);
        if (shm_ptr == (struct ONLINE *) -1) {
            fprintf(stderr, "Error: (SHMAT) Failed: %s\n", strerror(errno));
            return 1;
        }

        if (effective_slots > 0) {
            snap = (struct ONLINE *) calloc((size_t) effective_slots, sizeof(struct ONLINE));
            if (!snap) {
                shmdt(shm_ptr);
                fprintf(stderr, "Out of memory\n");
                return 1;
            }
            memcpy(snap, shm_ptr, (size_t) effective_slots * sizeof(struct ONLINE));
        }
        shmdt(shm_ptr);
    }

    gettimeofday(&json_tv_now, NULL);
    json_now = json_tv_now.tv_sec;

    if (effective_slots > 0) {
        indices = (int *) malloc((size_t) effective_slots * sizeof(int));
        if (!indices) {
            free(snap);
            fprintf(stderr, "Out of memory\n");
            return 1;
        }
    }

    for (i = 0; i < effective_slots; i++) {
        snap[i].tagline[sizeof(snap[i].tagline) - 1] = '\0';
        snap[i].username[sizeof(snap[i].username) - 1] = '\0';
        snap[i].status[sizeof(snap[i].status) - 1] = '\0';
        snap[i].host[sizeof(snap[i].host) - 1] = '\0';
        snap[i].currentdir[sizeof(snap[i].currentdir) - 1] = '\0';

        if (snap[i].procid != 0 && snap[i].username[0] != '\0') {
            num_online++;
            if (snap_is_upload(&snap[i])) {
                double sp = snap_calc_speed(&snap[i]);
                up_speed += sp;
                tot_speed += sp;
                uploads++;
            } else if (snap_is_download(&snap[i])) {
                double sp = snap_calc_speed(&snap[i]);
                dn_speed += sp;
                tot_speed += sp;
                downloads++;
            }
            if (hide_empty)
                indices[num_displayed++] = i;
        }
        if (!hide_empty)
            indices[num_displayed++] = i;
    }

    if (num_displayed > 1 && sort_mode != SORT_DEFAULT) {
        json_snap = snap;
        qsort(indices, (size_t) num_displayed, sizeof(int), json_user_cmp);
        json_snap = NULL;
    }

    printf("{\n");
    printf("  \"timestamp\": %lld,\n", (long long) json_now);
    printf("  \"max_users\": %d,\n", max_users);
    printf("  \"online\": %d,\n", num_online);
    printf("  \"totals\": {\n");
    printf("    \"uploads\": %u,\n", uploads);
    printf("    \"downloads\": %u,\n", downloads);
    printf("    \"active_transfers\": %u,\n", uploads + downloads);
    fputs("    \"upload_speed_mib_s\": ", stdout);
    json_print_double(stdout, up_speed, 2);
    fputs(",\n    \"download_speed_mib_s\": ", stdout);
    json_print_double(stdout, dn_speed, 2);
    fputs(",\n    \"total_speed_mib_s\": ", stdout);
    json_print_double(stdout, tot_speed, 2);
    printf("\n  },\n");
    fputs("  \"users\": [", stdout);

    for (i = 0; i < num_displayed; i++) {
        int slot = indices[i];
        const struct ONLINE *u = &snap[slot];
        int active = (u->procid != 0 && u->username[0] != '\0');
        char grp[32] = "";
        char clean_status[sizeof(u->status)];
        const char *state = "empty";
        const char *filename = NULL;
        long long online_secs = 0;
        long long idle_secs = 0;
        double speed = 0.0;

        extract_clean_status(u, clean_status, sizeof(clean_status));

        if (active) {
            get_group_name((gid_t) u->groupid, grp, sizeof(grp));
            if (u->login_time > 0 && json_now >= (time_t) u->login_time)
                online_secs = (long long) (json_now - (time_t) u->login_time);
            if (u->tstart.tv_sec > 0 && json_now >= (time_t) u->tstart.tv_sec)
                idle_secs = (long long) (json_now - (time_t) u->tstart.tv_sec);

            if (snap_is_upload(u)) {
                state = "upload";
                speed = snap_calc_speed(u);
                filename = extract_xfer_filename(clean_status);
            } else if (snap_is_download(u)) {
                state = "download";
                speed = snap_calc_speed(u);
                filename = extract_xfer_filename(clean_status);
            } else if (idle_secs > 5) {
                state = "idle";
            } else {
                state = "active";
            }
        }

        fputs(i > 0 ? ",\n" : "\n", stdout);
        printf("    {\"slot\": %d, \"pid\": %" PRId32 ", \"username\": ", slot, u->procid);
        json_print_string(stdout, u->username);
        fputs(", \"group\": ", stdout);
        json_print_string(stdout, grp);
        printf(", \"groupid\": %" PRId32 ", \"tagline\": ", u->groupid);
        json_print_string(stdout, u->tagline);
        fputs(", \"host\": ", stdout);
        json_print_string(stdout, u->host);
        fputs(", \"cwd\": ", stdout);
        json_print_string(stdout, u->currentdir);
        printf(", \"login_time\": %" PRId32 ", \"online_seconds\": %lld, \"idle_seconds\": %lld, \"ssl\": \"%s\", \"ssl_flag\": %d, \"state\": \"%s\", \"status\": ",
               u->login_time, online_secs, idle_secs, ssl_flag_name(u->ssl_flag), (int) u->ssl_flag, state);
        json_print_string(stdout, clean_status);
        fputs(", \"filename\": ", stdout);
        json_print_string(stdout, filename);
        printf(", \"bytes_xfer\": %" PRIu64 ", \"speed_mib_s\": ", u->bytes_xfer);
        json_print_double(stdout, speed, 2);
        fputc('}', stdout);
    }

    fputs(num_displayed > 0 ? "\n  ]\n}\n" : "]\n}\n", stdout);

    free(indices);
    free(snap);
    return 0;
}
