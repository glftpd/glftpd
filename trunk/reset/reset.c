#include "userfile.h"
#include "extensions.h"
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

char config_file[255] = "/etc/glftpd.conf";
char rootpath[MAXPATHLEN];
char datapath[MAXPATHLEN];
static int euro = 0;
static int d_reset = 0;
static int w_reset = 0;
static int m_reset = 0;
static int a_reset = 0;
int switches = 0;
void sysconfig(void);
void print_help(void);
void reset_stats(void);
/***************************************************************************
	MAIN()   NUKER FUNCTION
***************************************************************************/
int main ( int argc, char **argv, char **envp ) {
	DIR *dirf;
	struct dirent *dn;
	struct stat st;
	char userpath[MAXPATHLEN];
	char userfile[MAXPATHLEN];
	int c;
	extern int optopt;
	extern char *optarg;
	
	while ((c = getopt(argc, argv, "r:AaEeDdWwMmHh?")) != -1) {
		switch(c) {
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
				strncpy(config_file, optarg, sizeof(config_file));
				break;		
			case '?':
			case 'h':
			case 'H':
			default:
				print_help();
 
		}		
	}
	sysconfig();
	
	if (a_reset || d_reset || w_reset || m_reset)
	  switches++;
	snprintf(userpath, MAXPATHLEN, "%s%s/users", rootpath, datapath);
	dirf = opendir(userpath);
	while (dn = readdir(dirf)) {
		snprintf(userfile, MAXPATHLEN, "%s/%s", userpath, dn->d_name);
		stat(userfile, &st);
		if (!S_ISREG(st.st_mode))
			continue;
		if (!strncmp(dn->d_name + strlen(dn->d_name) - 5, ".lock", 5)) continue;
		if (!strncmp(dn->d_name, "default.", 8)) continue;
		if (lockload_userfile(dn->d_name)) {
			printf("Failed to load userfile for (%s)\n", dn->d_name);
			unlock_userfile(dn->d_name);
			continue;
		}		
       		if (strchr(ug.flags, '8') != NULL) {
			unlock_userfile(dn->d_name);
			continue;
		}
		reset_stats();
		if (update_user(ug)) 
			printf("Failed to update userfile for (%s)\n", ug.name);
	}
	exit(0);
}
/*-----------------------------------------------------------------------*/
void reset_stats(void) {
	struct aclmember *entry;
        struct tm *timebuf;      
        time_t    curtime;     
	register int cnt = 0;

        time( &curtime );
        timebuf = localtime( &curtime );   

	entry = NULL;
	while (getaclentry("stat_section", &entry) && ARG0 && ARG1 != NULL) {
	  if (a_reset) {
		ug.statsection[cnt].files_up = 0;
		ug.statsection[cnt].files_down = 0;
		ug.statsection[cnt].seconds_up = (time_t)0;
		ug.statsection[cnt].seconds_down = (time_t)0;
		ug.statsection[cnt].bytes_up = 0L;
		ug.statsection[cnt].bytes_down = 0L;
	  }
	  if (m_reset || !switches && (timebuf->tm_mday == 1)) {
		ug.statsection[cnt].files_up_month = 0;
		ug.statsection[cnt].files_down_month = 0;
		ug.statsection[cnt].seconds_up_month = (time_t)0;
		ug.statsection[cnt].seconds_down_month = (time_t)0;
		ug.statsection[cnt].bytes_up_month = 0L;
		ug.statsection[cnt].bytes_down_month = 0L;
	  }
	  if (w_reset || !switches && ((!euro && timebuf->tm_wday == 0) ||
		(euro && timebuf->tm_wday == 1))) {
		/* if -w was used or no switches and it's a new week */
		ug.statsection[cnt].files_up_wk = 0;
		ug.statsection[cnt].files_down_wk = 0;
		ug.statsection[cnt].seconds_up_wk = (time_t)0;
		ug.statsection[cnt].seconds_down_wk = (time_t)0;
		ug.statsection[cnt].bytes_up_wk = 0L;
		ug.statsection[cnt].bytes_down_wk = 0L;
		if (ug.weekly_allotment && ug.statsection[ug.wkly_sec].credits
		  < (long)ug.weekly_allotment)
		  ug.statsection[ug.wkly_sec].credits = ug.weekly_allotment;
	  }

	  if (d_reset || !switches) { /* if no switches were used or -d was */
	  	ug.statsection[cnt].files_up_day = 0;
	  	ug.statsection[cnt].files_down_day = 0;
	  	ug.statsection[cnt].seconds_up_day = (time_t)0;
	  	ug.statsection[cnt].seconds_down_day = (time_t)0;
	  	ug.statsection[cnt].bytes_up_day = 0L;
	  	ug.statsection[cnt].bytes_down_day = 0L;
	  }
	  cnt++;
	}
}		
/*-----------------------------------------------------------------------*/
void sysconfig( void ) {
        struct aclmember *entry = NULL;

        readacl(config_file);
	getaclentry("rootpath", &entry);
        strncpy(rootpath, ARG0, sizeof(rootpath));
        entry = NULL;
        getaclentry("datapath", &entry);
        strncpy(datapath, ARG0, sizeof(datapath));
}
/*-----------------------------------------------------------------------*/
void print_help( void ) {
	printf("glFtpD UserStat Reset v1.9b\n\n");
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
