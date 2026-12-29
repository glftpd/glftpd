#include <errno.h>
#include <dirent.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/param.h>
#include <sys/time.h>
#include <time.h>

#include <util.h>
#include <acl.h>
#include "userfile.h"
#include "extensions.h"
#include "flagdefs.h"

extern char newusername[24];

static int d_reset = 0;
static int w_reset = 0;
static int m_reset = 0;
static int a_reset = 0;
int switches = 0;
void print_help(void);
void reset_stats(void);
/***************************************************************************
	MAIN()   NUKER FUNCTION
***************************************************************************/
int main(int argc, char **argv, char **envp)
{
    DIR *dirf;
    struct dirent *dn;
    char userpath[MAXPATHLEN];
    int c;
    extern int optopt;
    extern char *optarg;

    while ((c = getopt(argc, argv, "r:AaEeDdWwMmHh?")) != -1) {
	switch (c) {
	case 'd':
	case 'D':
	    d_reset = 1;
	    break;
	case 'w':
	case 'W':
	    w_reset = 1;
	    break;
	case 'm':
	case 'M':
	    m_reset = 1;
	    break;
	case 'a':
	case 'A':
	    a_reset = 1;
	    break;
	case 'e':
	case 'E':
	    euro = 1;
	    break;
	case 'r':
	case 'R':
	    config_file = strdup(optarg);
	    break;
	case '?':
	case 'h':
	case 'H':
	default:
	    print_help();

	}
    }
    sysconfig();

    if (a_reset || d_reset || w_reset || m_reset) {
		switches++;
	}

    snprintf(userpath, MAXPATHLEN, "%s%s/users", rootpath, datapath);
    dirf = opendir(userpath);
	if(dirf == NULL) {
   		printf("Failed to open directory for (%s)\n", userpath);
	    exit(1);
	}
	
    while ((dn = readdir(dirf)) != NULL) {
	if (invaliduser(dn->d_name, 0))
	    continue;
	if (lockload_userfile(dn->d_name)) {
	    printf("Failed to load userfile for (%s)\n", dn->d_name);
	    unlock_userfile(dn->d_name);
	    continue;
	}
	if (has_type(ug.flags, _ANONYMOUS_)) {
	    unlock_userfile(dn->d_name);
	    continue;
	}
	reset_stats();
	if (update_user(ug))
	    printf("Failed to update userfile for (%s)\n", ug.name);
    }
    closedir(dirf);
    exit(0);
}

/*-----------------------------------------------------------------------*/
void reset_stats(void)
{
    struct aclmember *entry;
    struct tm tm_buf;
    struct tm *timebuf;
    time_t curtime;
    register int cnt = 0;

    time(&curtime);
    timebuf = localtime_r(&curtime, &tm_buf);
    if (!timebuf)
	return;

    entry = NULL;
    while (cnt < (int) (sizeof(ug.statsection) / sizeof(ug.statsection[0])) &&
           getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
	if (a_reset) {
	    ug.statsection[cnt].files_up = 0;
	    ug.statsection[cnt].files_down = 0;
	    ug.statsection[cnt].seconds_up = (time_t) 0;
	    ug.statsection[cnt].seconds_down = (time_t) 0;
	    ug.statsection[cnt].bytes_up = 0L;
	    ug.statsection[cnt].bytes_down = 0L;
	}
	if (m_reset || (!switches && (timebuf->tm_mday == 1))) {
	    ug.statsection[cnt].files_up_month = 0;
	    ug.statsection[cnt].files_down_month = 0;
	    ug.statsection[cnt].seconds_up_month = (time_t) 0;
	    ug.statsection[cnt].seconds_down_month = (time_t) 0;
	    ug.statsection[cnt].bytes_up_month = 0L;
	    ug.statsection[cnt].bytes_down_month = 0L;
	}
	if (w_reset || (!switches && ((!euro && timebuf->tm_wday == 0) || (euro && timebuf->tm_wday == 1)))) {
	    /* if -w was used or no switches and it's a new week */
	    ug.statsection[cnt].files_up_wk = 0;
	    ug.statsection[cnt].files_down_wk = 0;
	    ug.statsection[cnt].seconds_up_wk = (time_t) 0;
	    ug.statsection[cnt].seconds_down_wk = (time_t) 0;
	    ug.statsection[cnt].bytes_up_wk = 0L;
	    ug.statsection[cnt].bytes_down_wk = 0L;
	    if (ug.weekly_allotment &&
		ug.wkly_sec >= 0 &&
		ug.wkly_sec < (int) (sizeof(ug.statsection) / sizeof(ug.statsection[0])) &&
		ug.statsection[ug.wkly_sec].credits < (long long) ug.weekly_allotment)
		ug.statsection[ug.wkly_sec].credits = (long long) ug.weekly_allotment;
	}

	if (d_reset || !switches) {	/* if no switches were used or -d was */
	    ug.statsection[cnt].files_up_day = 0;
	    ug.statsection[cnt].files_down_day = 0;
	    ug.statsection[cnt].seconds_up_day = (time_t) 0;
	    ug.statsection[cnt].seconds_down_day = (time_t) 0;
	    ug.statsection[cnt].bytes_up_day = 0L;
	    ug.statsection[cnt].bytes_down_day = 0L;
	}
	cnt++;
    }
}

/*-----------------------------------------------------------------------*/
void print_help(void)
{
    printf("glFtpD UserStat Reset v1.9\n\n");
    printf("Options:\n");
    printf("-r {path}    Use Alternate Config file.\n");
    printf("-e           Reset on Monday versus Sunday.\n");
    printf("-d           Reset Today's Stats Only.\n");
    printf("-w           Reset Week Stats Only.\n");
    printf("-m           Reset Month Stats Only.\n");
    printf("-a	     Reset Alltime Stats Only.\n");
    printf("-h/?         This Help Screen\n\n");
    exit(1);
}
