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

#include <util.h>
#include <acl.h>

char *version = "v2.17";

int max_users = 10;
char dhmbuf[20];
char ssl_status[15];
void quit(int exit_status);
void init_shmem(void);
double calc_time(int pid);
char *get_grpid();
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
            printf("        -s <mode>            initial sort (u=user, p=pid, a=activity, s=speed, i=idle, 0=slot)\n");
            printf("        -e                   show empty slots (default: hide empty slots)\n\n");
            printf("Help:   ESC or 'Q' to quit.\n");
            printf("        ENTER to display detailed information on user.\n");
            printf("        's' / 'S' to cycle sort mode forward / backward.\n");
            printf("        'o' to reverse sort direction.\n");
            printf("        'e' to toggle hiding empty slots.\n");
            printf("        'u', 'p', 'a', 'b', 'i', '0' for direct sort selection.\n");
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
	sprintf(dhmbuf, "%2dd %2dh", days, hours);
    else if (hours != 0)
	sprintf(dhmbuf, "%2dh %2dm", hours, minutes);
    else
	sprintf(dhmbuf, "%2dm %2ds", minutes, seconds);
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

/*
char *
get_grpid(long grpid, char *grp_name)
{
        FILE *grp_file;
        char grp_path[MAXPATHLEN];
        char filebuff[BUFSIZ];
        char *tokptr;
        gid_t grp_gid;
        char grp_desc[BUFSIZ];
	int x;

        snprintf(grp_path, sizeof(grp_path), "%s/etc/group", rootpath);
        grp_file = fopen(grp_path, "r");
        if (grp_file == NULL) 
                return NULL;
        while (!feof(grp_file))
        {
                if (fgets(filebuff, 127, grp_file) == NULL && !feof(grp_file))                        
                        break;
                if (feof(grp_file))
                        break;
                
		for (x=0; x < strlen(filebuff); x++)
			if (filebuff[x] == '#')
				filebuff[x] = '\0';
	if (strlen(filebuff) < 1)
		continue;
		tokptr = strtok(filebuff, ":");
                if (tokptr)
                        strcpy(grp_name, tokptr);
                if (tokptr[strlen(tokptr)+1] != ':') {
			tokptr = strtok('\0', ":");
       		        if (tokptr)
       		                 strcpy(grp_desc, tokptr);
                }
		tokptr = strtok('\0', ":");
                if (tokptr) {
                        grp_gid = strtol(tokptr, (char **)NULL, 0);
			if (errno == ERANGE)
				continue;
		}
                if (grp_gid == grpid) {
                        fclose(grp_file);
                        return (grp_name);
                }
        }
        fclose(grp_file);
        return NULL;
}
*/
