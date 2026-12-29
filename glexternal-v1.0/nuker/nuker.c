#include <errno.h>
#include <dirent.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/param.h>

#include <util.h>
#include <userfile.h>
#include <extensions.h>
#include <userfile.h>
#include <acl.h>

char version[] = "glFTPd Ext. Nuker (v2.4) for glFTPd 2.0+";

extern int load_userfile(char *username);
extern void nuke(int msg, char *args);
extern void unnuke(int msgcode, char *args);

char botscript[MAXPATHLEN];
char pwdpath[MAXPATHLEN];
void print_help(void);

/***************************************************************************
	MAIN()   NUKER FUNCTION
***************************************************************************/
int main(int argc, char **argv, char **envp)
{
    int c, ct = 0, nuke_option = 0;
    char nuker[24], nuke_msg[MAXPATHLEN + 256];
    struct aclmember *entry;
    extern int optopt;
    extern char *optarg;

    while (*envp) {
	envp++;
	ct++;
    }
    if (ct > sizeof(nuke_msg))	/* Checking for buffer overruns. */
	print_help();

    memset(nuker, '\0', sizeof(nuker));
    memset(nuke_msg, '\0', sizeof(nuke_msg));
    while ((c = getopt(argc, argv, ":r:N:n:u:")) != -1) {
	switch (c) {

	case 'r':
	    config_file = strdup(optarg);
	    break;

	case 'N':
	    strncpy(nuker, optarg, sizeof(nuker));
	    nuker[sizeof(nuker) - 1] = '\0';
	    break;

	case 'n':
	    {
		if (nuke_option == 0) {
		    nuke_option = 1;
		    --optind;
		    while (optind < argc) {
			strncat(nuke_msg, argv[optind++], sizeof(nuke_msg) - strlen(nuke_msg) - 1);
			strncat(nuke_msg, " ", sizeof(nuke_msg) - strlen(nuke_msg) - 1);
		    }
		}
		break;
	    }

	case 'u':
	    {
		if (nuke_option == 0) {
		    nuke_option = 2;
		    --optind;
		    while (optind < argc) {
			strncat(nuke_msg, argv[optind++], sizeof(nuke_msg) - strlen(nuke_msg) - 1);
			strncat(nuke_msg, " ", sizeof(nuke_msg) - strlen(nuke_msg) - 1);
		    }
		}
		break;
	    }

	default:
	    print_help();

	}
    }
    if (nuke_option == 0 || nuker[0] == '\0' || nuke_msg[0] == '\0')
	/* Sanity checks */
	print_help();


    sysconfig();

    entry = NULL;
    if (!getaclentry("pwd_path", &entry) || ARG0 == NULL)
	strcpy(pwdpath, "/etc/passwd");
    else
	strncpy(pwdpath, ARG0, sizeof(pwdpath));
    entry = NULL;
    if (!getaclentry("botscript_path", &entry) || ARG0 == NULL)
	strcpy(botscript, "/bin/botscript");
    else
	strncpy(botscript, ARG0, sizeof(botscript));

    /* printf("rootpath = %s datapath = %s\n",rootpath,datapath); this was debug?? */
    if (chroot(rootpath) < 0) {	/* Perform check for root usage here. */
	printf("Failed to perform chroot()\n");
	exit(1);
    }
    chdir("/");			/* Gets rid of annoying getwd messages in shell. */

    rootpath = "";		// stupid hack to fixup chrooting

    if (load_userfile(nuker) > 0) {
	printf("Failed to load userfile for (%s)\n", nuker);
	exit(1);
    }

    copy_user(&uf, &ug);	/* Assign nuker to UF struct for nukes. */

    if (nuke_option == 1 && strchr(uf.flags, 'A') == NULL) {	/* checking for NUKE flag on Nuker. */
	printf("%s has no access (flag) to perform NUKE.\n", uf.name);
	exit(1);
    }
    if (nuke_option == 2 && strchr(uf.flags, 'B') == NULL) {
	printf("%s has no access (flag) to perform UNNUKE.\n", uf.name);
	exit(1);
    }

    if (nuke_option == 1)
	nuke(0, nuke_msg);
    else if (nuke_option == 2)
	unnuke(0, nuke_msg);
    exit(0);
}

void print_help(void)
{
    printf("%s\n\n", version);
    printf("Options: -r /path/to/glftpd.conf\n\n");
    printf("Syntax:  nuker -N <person nuking>   -n <dir> <multiplier> <nuke message>\n");
    printf("               -N <person unnuking> -u <dir> <unnuke message>\n\n");
    printf("Example: ./nuker -N siteop -n {/site/incoming/Test Dir}/ 5 testing nuker\n");
    printf("Curly braces are only necessary when a dir has a space, [, or ] in it.\n");
    exit(1);
}

void my_assert_fail(const char *__assertion, const char *__file, unsigned int __line, const char *__func)
{
    printf("ASSERT: (%s) in file %s line %d inside function %s", __assertion, __file, __line, __func);
    exit(-1);
}
