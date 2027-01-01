#include <sys/param.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <ctype.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <getopt.h>
#include <errno.h>
#include <dirent.h>

#include <util.h>
#include <units.h>
#include <userfile.h>
#include <groupfile.h>
#include <acl.h>
#include <extensions.h>
#include <json_out.h>

char version[] = "glFTPd Stats (v2.3)";

#define		DAY_STATS	1
#define		WEEK_STATS	2
#define		MONTH_STATS	4
#define		ALL_STATS	8
#define		GRP_DAY_STATS	16
#define		GRP_WEEK_STATS	32
#define		GRP_MONTH_STATS	64
#define		GRP_ALL_STATS	128
#define		NUKE_STATS	256

enum direction_e { UPLOAD, DOWNLOAD, BOTH };

typedef struct xferstat_t {
    time_t seconds;
    unsigned long long bytes;
    unsigned int files;
} xferstat;

typedef struct userstat_t {
    char username[24];
    char tagline[64];
    unsigned int nukes;
    unsigned long long bytes_up;
    unsigned long long bytes_nuked;
    xferstat day, week, month, all;
} userstat;

typedef struct groupstat_t {
    char groupname[15];
    char groupinfo[64];
    unsigned int nukes;
    unsigned int members;
    unsigned long long bytes_up;
    unsigned long long bytes_nuked;
    xferstat day, week, month, all;
} groupstat;

unsigned int alloc_groups = 0, alloc_users = 0, num_groups = 0, num_users = 0;
userstat **users = NULL;
groupstat **groups = NULL;

int section = 0;
enum direction_e direction = BOTH;
int display_num = 10, display_order = 1, print_zero_bytes = 1, onlygroups = 0;
static int json_output = 0;

static int (*grp_compare) (const groupstat *, const groupstat *);
static int (*usr_compare) (const userstat *, const userstat *);

struct stringlist {
    char *string;
    struct stringlist *next;
};

static struct stringlist *exclude_users, *exclude_groups, *only_groups;

static void stringlist_pushfront(struct stringlist **l, const char *s)
{
    struct stringlist *n = malloc(sizeof(struct stringlist));
    if (!n) {
	fprintf(stderr, "Out of memory\n");
	exit(1);
    }
    n->string = strdup(s);
    if (!n->string) {
	free(n);
	fprintf(stderr, "Out of memory\n");
	exit(1);
    }
    n->next = *l;
    *l = n;
}

static int stringlist_find(const struct stringlist *l, const char *s)
{
    const struct stringlist *p;
    int index;
    for (index = 0, p = l; p != NULL; p = p->next, index++) {
	if (strcmp(p->string, s) == 0)
	    return index;
    }
    return -1;
}

static void stringlist_free(struct stringlist **l)
{
    struct stringlist *p;
    for (p = *l; p != NULL;) {
	struct stringlist *t;
	t = p;
	p = p->next;
	free(t->string);
	free(t);
    }
    *l = NULL;
}

static void fatal(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    exit(1);
}

void report_error(const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

static char *direction_name(enum direction_e d)
{
    switch (d) {
    case UPLOAD:
	return "Up";
    case DOWNLOAD:
	return "Down";
    case BOTH:
	return "Both";
    }
    return NULL;
}

static const char *direction_json_name(enum direction_e d)
{
    switch (d) {
    case UPLOAD:
	return "up";
    case DOWNLOAD:
	return "down";
    case BOTH:
	return "both";
    }
    return "both";
}

static void print_groupstat_json(const char *key, int which, int *report_count)
{
    groupstat **p, **last;
    int i, index, printed = 0;

    if ((*report_count)++ > 0)
	fputs(",\n", stdout);
    printf("    \"%s\": [", key);

    index = (display_order == 1) ? 1 : (int) num_groups;
    for (p = groups, last = groups + num_groups, i = 0; p != last && i < display_num; p++) {
	groupstat *g = (*p);
	xferstat *xs = NULL;
	switch (which) {
	case GRP_DAY_STATS:
	    xs = &g->day;
	    break;
	case GRP_WEEK_STATS:
	    xs = &g->week;
	    break;
	case GRP_MONTH_STATS:
	    xs = &g->month;
	    break;
	case GRP_ALL_STATS:
	    xs = &g->all;
	    break;
	default:
	    fatal("get_xferstat(): unknown type\n");
	}
	if (xs->bytes > 0 || print_zero_bytes) {
	    fputs(printed++ > 0 ? ",\n" : "\n", stdout);
	    printf("      {\"rank\": %d, \"group\": ", index);
	    json_print_string(stdout, g->groupname);
	    fputs(", \"description\": ", stdout);
	    json_print_string(stdout, g->groupinfo);
	    printf(", \"members\": %u, \"files\": %u, \"kib\": %llu, \"seconds\": %lld, \"speed_kib_s\": ",
		   g->members, xs->files, xs->bytes, (long long) xs->seconds);
	    if (xs->seconds <= 0)
		fputs("null", stdout);
	    else
		json_print_double(stdout, (xs->bytes > 0) ? ((double) xs->bytes / (double) xs->seconds) : 0.0, 1);
	    fputc('}', stdout);
	    index += display_order;
	    i++;
	}
    }
    fputs(printed > 0 ? "\n    ]" : "]", stdout);
}

static void print_user_nukes_json(int *report_count)
{
    userstat **p, **last;
    int i, printed = 0;

    if ((*report_count)++ > 0)
	fputs(",\n", stdout);
    fputs("    \"nukes\": [", stdout);

    for (p = users, last = users + num_users, i = 0; p != last && i < display_num; p++) {
	userstat *u = (*p);
	i++;
	fputs(printed++ > 0 ? ",\n" : "\n", stdout);
	printf("      {\"rank\": %d, \"username\": ", i);
	json_print_string(stdout, u->username);
	fputs(", \"tagline\": ", stdout);
	json_print_string(stdout, u->tagline);
	printf(", \"nukes\": %u, \"mib_nuked\": %llu, \"kib_nuked\": %llu}",
	       u->nukes, u->bytes_nuked, u->bytes_nuked * 1024ULL);
    }
    fputs(printed > 0 ? "\n    ]" : "]", stdout);
}

static void print_userstat_json(const char *key, int which, int *report_count)
{
    userstat **p, **last;
    int i, index, printed = 0;

    if ((*report_count)++ > 0)
	fputs(",\n", stdout);
    printf("    \"%s\": [", key);

    index = (display_order == 1) ? 1 : (int) num_users;
    for (p = users, last = users + num_users, i = 0; p != last && i < display_num; p++) {
	userstat *u = (*p);
	xferstat *xs = NULL;
	switch (which) {
	case DAY_STATS:
	    xs = &u->day;
	    break;
	case WEEK_STATS:
	    xs = &u->week;
	    break;
	case MONTH_STATS:
	    xs = &u->month;
	    break;
	case ALL_STATS:
	    xs = &u->all;
	    break;
	default:
	    fatal("get_xferstat(): unknown type\n");
	}
	if (xs->bytes > 0 || print_zero_bytes) {
	    fputs(printed++ > 0 ? ",\n" : "\n", stdout);
	    printf("      {\"rank\": %d, \"username\": ", index);
	    json_print_string(stdout, u->username);
	    fputs(", \"tagline\": ", stdout);
	    json_print_string(stdout, u->tagline);
	    printf(", \"files\": %u, \"kib\": %llu, \"seconds\": %lld, \"speed_kib_s\": ",
		   xs->files, xs->bytes, (long long) xs->seconds);
	    if (xs->seconds <= 0)
		fputs("null", stdout);
	    else
		json_print_double(stdout, (xs->bytes > 0) ? ((double) xs->bytes / (double) xs->seconds) : 0.0, 1);
	    fputc('}', stdout);
	    i++;
	    index += display_order;
	}
    }
    fputs(printed > 0 ? "\n    ]" : "]", stdout);
}

static void print_groupstat(char *title, int which)
{
    groupstat **p, **last;
    int i, index;
    printf("                         %-s\n\
--------------------------------------------------------------------------------\n\
 ##  Group          Group Description                  # Files          Size  M#\n\
--------------------------------------------------------------------------------\n", title);
    index = (display_order == 1) ? 1 : num_groups;
    for (p = groups, last = groups + num_groups, i = 0; p != last && i < display_num; p++) {
	groupstat *g = (*p);
	xferstat *xs = NULL;
	switch (which) {
	case GRP_DAY_STATS:
	    xs = &g->day;
	    break;
	case GRP_WEEK_STATS:
	    xs = &g->week;
	    break;
	case GRP_MONTH_STATS:
	    xs = &g->month;
	    break;
	case GRP_ALL_STATS:
	    xs = &g->all;
	    break;
	default:
	    fatal("get_xferstat(): unknown type");
	}
	if (xs->bytes > 0 || print_zero_bytes) {
	    printf("[%02d] %-14.14s %-34.34s %7d %10.0f%s %3d\n", index, g->groupname, g->groupinfo, xs->files,
		   (xs->bytes == 0) ? 0.0f : calc_display_val(xs->bytes, sizeindex), sizeunits[sizeindex], g->members);
	    index += display_order;
	    i++;
	}
    }
}

static void print_user_nukes()
{
    userstat **p, **last;
    int i;
    printf("                                  - Nuke Top -\n\
--------------------------------------------------------------------------------\n\
 ##  Username                 Tagline                        # Nuked  Total Size\n\
--------------------------------------------------------------------------------\n");

    for (p = users, last = users + num_users, i = 0; p != last && i < display_num; p++) {
	userstat *u = (*p);
	i++;
	printf("[%02d] %-24.24s %-30.30s %7d %8.0f%s\n", i, u->username, u->tagline, u->nukes, calc_display_val(u->bytes_nuked << 10, sizeindex), sizeunits[sizeindex]);
    }
}

static void print_userstat(char *title, int which)
{
    userstat **p, **last;
    int i, index;
    printf("                          %-s\n\
--------------------------------------------------------------------------------\n\
 ##  Username                 Tagline               # Files        Size    %s\n\
--------------------------------------------------------------------------------\n", title, speedunits[speedindex]);
    index = (display_order == 1) ? 1 : num_users;
    for (p = users, last = users + num_users, i = 0; p != last && i < display_num; p++) {
	userstat *u = (*p);
	xferstat *xs = NULL;
	switch (which) {
	case DAY_STATS:
	    xs = &u->day;
	    break;
	case WEEK_STATS:
	    xs = &u->week;
	    break;
	case MONTH_STATS:
	    xs = &u->month;
	    break;
	case ALL_STATS:
	    xs = &u->all;
	    break;
	default:
	    fatal("get_xferstat(): unknown type");
	}
	if (xs->bytes > 0 || print_zero_bytes) {
	    if (xs->seconds == 0)
		printf("[%02d] %-24.24s %-21.21s %7d %8.0f%s  Unknown\n", index, u->username, u->tagline, xs->files,
		       (xs->bytes == 0) ? 0.0f : calc_display_val(xs->bytes, sizeindex), sizeunits[sizeindex]);
	    else
		printf("[%02d] %-24.24s %-21.21s %7d %8.0f%s %8.1f\n", index, u->username, u->tagline, xs->files,
		       (xs->bytes == 0) ? 0.0f : calc_display_val(xs->bytes, sizeindex), sizeunits[sizeindex], (xs->bytes > 0) ? (calc_display_val(xs->bytes, speedindex) / xs->seconds) : 0.0);
	    i++;
	    index += display_order;
	}
    }
}

static void usage(void)
{
    printf("\n\
%s \n\
Options:  -u [Uploads only]\n\
	  -d [Downloads only]\n\
	  -t [Today's Tops]\n\
	  -w [Week Tops]\n\
	  -m [Month Tops]\n\
	  -a [AllTime Tops]\n\
	  -T [Today Group Tops]\n\
	  -W [Week Group Tops]\n\
	  -M [Month Group Tops]\n\
	  -A [AllTime Group Tops]\n\
	  -n [Nuke Tops]\n\
	  -x [Increase top lists]\n\
	     DEFAULT is Top 10\n\
	  -r [Use Alternate Config File]\n\
	     DEFAULT: /etc/glftpd.conf\n\
	  -s # [Stat section number]\n\
	     DEFAULT: 0 (the first section)\n\
	  -e <user> [exclude user from stats]\n\
	  -g <group> [exclude group from stats]\n\
	  -o <group> [only show group in stats]\n\
	  -0 [omit users/groups with zero bytes]\n\
	  -j, --json [output results as JSON]\n\
	  -h, --help [shows this help screen]\n\
	Multiple -e, -g, and -o options can be used and mixed\n\
\n\
Sample:  stats -r /etc/glftpd.conf -u -w\n\
	{ Displays Top Uploaders for the Week using /etc/glftpd.conf }\n", version);
}

static int userstat_compare_bytes_day_asc(const userstat * u1, const userstat * u2)
{
    return (u1->day.bytes < u2->day.bytes) ? 1 : (u1->day.bytes == u2->day.bytes) ? 0 : -1;
}

static int userstat_compare_bytes_week_asc(const userstat * u1, const userstat * u2)
{
    return (u1->week.bytes < u2->week.bytes) ? 1 : (u1->week.bytes == u2->week.bytes) ? 0 : -1;
}

static int userstat_compare_bytes_month_asc(const userstat * u1, const userstat * u2)
{
    return (u1->month.bytes < u2->month.bytes) ? 1 : (u1->month.bytes == u2->month.bytes) ? 0 : -1;
}

static int userstat_compare_bytes_all_asc(const userstat * u1, const userstat * u2)
{
    return (u1->all.bytes < u2->all.bytes) ? 1 : (u1->all.bytes == u2->all.bytes) ? 0 : -1;
}

static int userstat_nukes(const userstat * u1, const userstat * u2)
{
    return (u1->nukes < u2->nukes) ? 1 : (u1->nukes == u2->nukes) ? 0 : -1;
}

static int groupstat_compare_bytes_day_asc(const groupstat * g1, const groupstat * g2)
{
    return (g1->day.bytes < g2->day.bytes) ? 1 : (g1->day.bytes == g2->day.bytes) ? 0 : -1;
}

static int groupstat_compare_bytes_week_asc(const groupstat * g1, const groupstat * g2)
{
    return (g1->week.bytes < g2->week.bytes) ? 1 : (g1->week.bytes == g2->week.bytes) ? 0 : -1;
}

static int groupstat_compare_bytes_month_asc(const groupstat * g1, const groupstat * g2)
{
    return (g1->month.bytes < g2->month.bytes) ? 1 : (g1->month.bytes == g2->month.bytes) ? 0 : -1;
}

static int groupstat_compare_bytes_all_asc(const groupstat * g1, const groupstat * g2)
{
    return (g1->all.bytes < g2->all.bytes) ? 1 : (g1->all.bytes == g2->all.bytes) ? 0 : -1;
}

static inline void user_swap(const userstat ** x, const userstat ** y)
{
    const userstat *temp;
    temp = *x;
    *x = *y;
    *y = temp;
}

/* ugly slow insertion sort */
/*
static const userstat **users_shift_vac(const userstat **i,const userstat *cur)
{
	const userstat **vacant,**loc;
	vacant = i;
	loc = NULL;
	while(vacant > users)
	{
		if(usr_compare(*(vacant-1),cur) <= 0)
		{
			loc = vacant;
			break;
		}
		*vacant = *(vacant-1);
		vacant--;
	}
	return loc;
}
static void users_sort_r(const userstat **left,const userstat **right)
{
	const userstat **k;
	for(k=left+1;k<=right;k++)
	{
		const userstat *cur = *k,**loc;
		loc = users_shift_vac(k,cur);
		if(loc==NULL)
			loc = users;
		*loc = cur;
	}
}
*/
/**
 * quicksort with 3-way partitioning
 * URL: http://www.cs.princeton.edu/~rs/talks/QuicksortIsOptimal.pdf
 */
static void users_sort_r(const userstat ** left, const userstat ** right)
{
    const userstat *v, **i, **j, **p, **q, **k;
    if (right <= left)
	return;
    i = left - 1;
    j = right;
    p = left - 1;
    q = right;
    v = *right;
    for (;;) {
	while (usr_compare(*(++i), v) < 0);
	while (usr_compare(v, *(--j)) < 0)
	    if (j == left)
		break;
	if (i >= j)
	    break;

	user_swap(i, j);
	if (usr_compare(*i, v) == 0) {
	    p++;
	    user_swap(p, i);
	}
	if (usr_compare(v, *j) == 0) {
	    q--;
	    user_swap(j, q);
	}
    }
    user_swap(i, right);
    j = i - 1;
    i = i + 1;
    for (k = left; k < p; k++, j--)
	user_swap(k, j);
    for (k = right - 1; k > q; k--, i++)
	user_swap(i, k);
    users_sort_r(left, j);
    users_sort_r(i, right);

}

static inline void users_sort(void)
{
    if (num_users > 1)
	users_sort_r((const userstat **) users, (const userstat **) users + num_users - 1);
}

static inline void group_swap(const groupstat ** x, const groupstat ** y)
{
    const groupstat *temp;
    temp = *x;
    *x = *y;
    *y = temp;
}

static void groups_sort_r(const groupstat ** left, const groupstat ** right)
{
    const groupstat *v, **i, **j, **p, **q, **k;
    if (right <= left)
	return;
    i = left - 1;
    j = right;
    p = left - 1;
    q = right;
    v = *right;
    for (;;) {
	while (grp_compare(*(++i), v) < 0);
	while (grp_compare(v, *(--j)) < 0)
	    if (j == left)
		break;
	if (i >= j)
	    break;

	group_swap(i, j);
	if (grp_compare(*i, v) == 0) {
	    p++;
	    group_swap(p, i);
	}
	if (grp_compare(v, *j) == 0) {
	    q--;
	    group_swap(j, q);
	}
    }
    group_swap(i, right);
    j = i - 1;
    i = i + 1;
    for (k = left; k < p; k++, j--)
	group_swap(k, j);
    for (k = right - 1; k > q; k--, i++)
	group_swap(i, k);
    groups_sort_r(left, j);
    groups_sort_r(i, right);
}

static void groups_sort(void)
{
    if (num_groups > 1)
	groups_sort_r((const groupstat **) groups, (const groupstat **) groups + num_groups - 1);
}

static userstat *user_new(char *name, char *tagline)
{
    userstat *n = (userstat *) calloc(1, sizeof(userstat));
    if (!n)
	fatal("Out of memory\n");
    snprintf(n->username, sizeof(n->username), "%s", name);
    snprintf(n->tagline, sizeof(n->tagline), "%s", tagline);
    if (num_users == alloc_users) {
	unsigned int next_alloc = (alloc_users == 0) ? 16 : (alloc_users * 2);
	userstat **tmp = (userstat **) realloc(users, next_alloc * sizeof(userstat *));
	if (!tmp) {
	    free(n);
	    fatal("Out of memory\n");
	}
	users = tmp;
	alloc_users = next_alloc;
    }
    users[num_users++] = n;
    return n;
}

static groupstat *group_get(char *name)
{
    unsigned int i;
    for (i = 0; i < num_groups; i++)
	if (strcmp(groups[i]->groupname, name) == 0)
	    return groups[i];
    return NULL;
}

static groupstat *group_new(const char *name)
{
    groupstat *n;
    if (num_groups == alloc_groups) {
	unsigned int next_alloc = (alloc_groups == 0) ? 16 : (alloc_groups * 2);
	groupstat **tmp = (groupstat **) realloc(groups, next_alloc * sizeof(groupstat *));
	if (!tmp)
	    fatal("Out of memory\n");
	groups = tmp;
	alloc_groups = next_alloc;
    }
    load_groupfile((char *) name);
    n = (groupstat *) calloc(1, sizeof(groupstat));
    if (!n)
	fatal("Out of memory\n");
    snprintf(n->groupname, sizeof(n->groupname), "%s", name);
    snprintf(n->groupinfo, sizeof(n->groupinfo), "%s", gf.groupinfo);
    groups[num_groups++] = n;
    return n;
}

static void cleanup_stats(void)
{
    unsigned int i;
    for (i = 0; i < num_users; i++)
	free(users[i]);
    free(users);
    users = NULL;
    num_users = 0;
    alloc_users = 0;

    for (i = 0; i < num_groups; i++)
	free(groups[i]);
    free(groups);
    groups = NULL;
    num_groups = 0;
    alloc_groups = 0;

    stringlist_free(&exclude_users);
    stringlist_free(&exclude_groups);
    stringlist_free(&only_groups);
}

static inline void xferstat_set(xferstat * xs, unsigned long long bytes_up, unsigned long long bytes_down, time_t seconds_up,
				time_t seconds_down, unsigned int files_up, unsigned int files_down)
{
    switch (direction) {
    case UPLOAD:
	xs->bytes = bytes_up;
	xs->seconds = seconds_up;
	xs->files = files_up;
	break;
    case DOWNLOAD:
	xs->bytes = bytes_down;
	xs->seconds = seconds_down;
	xs->files = files_down;
	break;
    case BOTH:
	xs->bytes = bytes_up + bytes_down;
	xs->seconds = seconds_up + seconds_down;
	xs->files = files_up + files_down;
	break;
    }
}

static inline void xferstat_add(xferstat * xs, unsigned long long bytes_up, unsigned long long bytes_down, time_t seconds_up,
				time_t seconds_down, unsigned int files_up, unsigned int files_down)
{
    switch (direction) {
    case UPLOAD:
	xs->bytes += bytes_up;
	xs->seconds += seconds_up;
	xs->files += files_up;
	break;
    case DOWNLOAD:
	xs->bytes += bytes_down;
	xs->seconds += seconds_down;
	xs->files += files_down;
	break;
    case BOTH:
	xs->bytes += (bytes_up + bytes_down);
	xs->seconds += (seconds_up + seconds_down);
	xs->files += (files_up + files_down);
	break;
    }
}

static int build_info(int which)
{
    DIR *dirf;
    struct dirent *dn;
    char temppath[MAXPATHLEN + 1];

    snprintf(temppath, sizeof(temppath), "%s%s/users", rootpath, datapath);
    dirf = opendir(temppath);
    if (dirf == NULL) {
	fprintf(stderr, "error reading dir \"%s\": %s\n", temppath, strerror(errno));
	return 1;
    }

    while ((dn = readdir(dirf))) {
	struct USERSTATS *ustat;
	userstat *usr;
	groupstat *grp;
	char *groupname;
	int i = 0, gmatch = 0; /* 0 if ok, 1 if skip, 2 if ok onlygroup */

	if (invaliduser(dn->d_name, 1))
	    continue;
	if (stringlist_find(exclude_users, dn->d_name) != -1)
	    continue;
	if (load_userfile(dn->d_name))
	    continue;

	/* check if we show user or nuke stats */
	if (which & (DAY_STATS | WEEK_STATS | MONTH_STATS | ALL_STATS | NUKE_STATS)) {
	    /* loop over all groups a user's in and check if we should exclude */
	    while (i < 10 && gmatch != 1) {
		if (!i && !(ug.group_user[0][0]))
		    groupname = "NoGroup";
		else if ((ug.group_user[i][0]))
		    groupname = &ug.group_user[i][0];
		else
		    break;	/* no more groups */

		if (stringlist_find(exclude_groups, groupname) != -1)
		    gmatch = 1;	/* don't include this user */

		if (onlygroups && stringlist_find(only_groups, groupname) != -1)
		    gmatch = 2;	/* has group to be shown */

		++i;
	    }

	    if ((!onlygroups && gmatch == 0) || (onlygroups && gmatch == 2)) {
		usr = user_new(ug.name, ug.tagline);
		ustat = &ug.statsection[section];
		usr->nukes = ustat->times_nuked;
		usr->bytes_nuked = ustat->bytes_nuked;
		usr->bytes_up = ustat->bytes_up;

		if (which & DAY_STATS)
		    xferstat_set(&usr->day, ustat->bytes_up_day, ustat->bytes_down_day,
				ustat->seconds_up_day, ustat->seconds_down_day,
				ustat->files_up_day, ustat->files_down_day);
		if (which & WEEK_STATS)
		    xferstat_set(&usr->week, ustat->bytes_up_wk, ustat->bytes_down_wk,
				ustat->seconds_up_wk, ustat->seconds_down_wk,
				ustat->files_up_wk, ustat->files_down_wk);
		if (which & MONTH_STATS)
		    xferstat_set(&usr->month, ustat->bytes_up_month, ustat->bytes_down_month,
				ustat->seconds_up_month, ustat->seconds_down_month,
				ustat->files_up_month, ustat->files_down_month);
		if (which & ALL_STATS)
		    xferstat_set(&usr->all, ustat->bytes_up, ustat->bytes_down,
				ustat->seconds_up, ustat->seconds_down,
				ustat->files_up, ustat->files_down);
	    }
	}
	/* check if we show group stats */
	if (which & (GRP_DAY_STATS | GRP_WEEK_STATS | GRP_MONTH_STATS | GRP_ALL_STATS)) {
	    /* loop over all groups a user's in again and get groupstats */
	    for (i = 0; i < 10; ++i) {
		/* Only check for NoGroup once */
		if (!i && !(ug.group_user[0][0]))
		    groupname = "NoGroup";
		else if ((ug.group_user[i][0]))
		    groupname = &ug.group_user[i][0];
		else
		    break;	/* no more groups */
		if (stringlist_find(exclude_groups, groupname) != -1)
		    continue;	/* don't include this group */

		if (onlygroups && stringlist_find(only_groups, groupname) == -1)
		    continue;	/* not a group to be shown */

		grp = group_get(groupname);
		if (!grp)
		    grp = group_new(groupname);

		++(grp->members);
		ustat = &ug.statsection[section];
		grp->bytes_nuked += ustat->bytes_nuked;
		grp->bytes_up += ustat->bytes_up;
		grp->nukes += ustat->times_nuked;

		if (which & GRP_DAY_STATS)
		    xferstat_add(&grp->day, ustat->bytes_up_day, ustat->bytes_down_day,
				ustat->seconds_up_day, ustat->seconds_down_day,
				ustat->files_up_day, ustat->files_down_day);
		if (which & GRP_WEEK_STATS)
		    xferstat_add(&grp->week, ustat->bytes_up_wk, ustat->bytes_down_wk,
				ustat->seconds_up_wk, ustat->seconds_down_wk,
				ustat->files_up_wk, ustat->files_down_wk);
		if (which & GRP_MONTH_STATS)
		    xferstat_add(&grp->month, ustat->bytes_up_month, ustat->bytes_down_month,
				ustat->seconds_up_month, ustat->seconds_down_month,
				ustat->files_up_month, ustat->files_down_month);
		if (which & GRP_ALL_STATS)
		    xferstat_add(&grp->all, ustat->bytes_up, ustat->bytes_down,
				ustat->seconds_up, ustat->seconds_down,
				ustat->files_up, ustat->files_down);
	    }
	}
    }
    closedir(dirf);
    return 0;
}

int main(int argc, char **argv)
{
    int c;
    int end = 0;
    int exit_code = 0;
    int match = 0;
    int report_count = 0;
    char title[1024];
    extern char *optarg;
    static const struct option long_opts[] = {
	{"json", no_argument, NULL, 'j'},
	{"help", no_argument, NULL, 'h'},
	{NULL, 0, NULL, 0}
    };

    int which = 0;

    while ((c = getopt_long(argc, argv, ":r:x:s:e:g:o:0jwtmaAWnNTMuUdDhH?", long_opts, NULL)) != -1) {
	switch (c) {
	case 'e':
	    stringlist_pushfront(&exclude_users, optarg);
	    break;
	case 'g':
	    stringlist_pushfront(&exclude_groups, optarg);
	    break;
	case '0':
	    print_zero_bytes = 0;
	    break;
	case 'j':
	    json_output = 1;
	    break;
	case 'r':
	    config_file = optarg;
	    match = 1;
	    break;
	case 'x':
	    display_num = atoi(optarg);
	    match = 1;
	    break;
	case 'w':
	    which |= WEEK_STATS;
	    match = 1;
	    break;
	case 't':
	    which |= DAY_STATS;
	    match = 1;
	    break;
	case 'm':
	    which |= MONTH_STATS;
	    match = 1;
	    break;
	case 'a':
	    which |= ALL_STATS;
	    match = 1;
	    break;
	case 'A':
	    which |= GRP_ALL_STATS;
	    match = 1;
	    break;
	case 'W':
	    which |= GRP_WEEK_STATS;
	    match = 1;
	    break;
	case 'n':
	case 'N':
	    which |= NUKE_STATS;
	    match = 1;
	    break;
	case 'T':
	    which |= GRP_DAY_STATS;
	    match = 1;
	    break;
	case 'M':
	    which |= GRP_MONTH_STATS;
	    match = 1;
	    break;
	case 'u':
	case 'U':
	    direction = UPLOAD;
	    match = 1;
	    break;
	case 'd':
	case 'D':
	    direction = DOWNLOAD;
	    match = 1;
	    break;
	case 's':
	    section = atoi(optarg);
	    if (section < 0 || section >= (int) (sizeof(ug.statsection) / sizeof(ug.statsection[0]))) {
		fprintf(stderr, "Invalid section %d (valid range: 0-%zu)\n",
			section, (sizeof(ug.statsection) / sizeof(ug.statsection[0])) - 1);
		exit_code = 1;
		end = 1;
		break;
	    }
	    match = 1;
	    break;
	case 'o':
	    stringlist_pushfront(&only_groups, optarg);
	    onlygroups = 1;
	    break;
	case ':':
	    fprintf(stderr, "You forgot an argument to an option\n");
	    usage();
	    exit_code = 1;
	    end = 1;
	    break;
	case 'h':
	case 'H':
	case '?':
	default:
	    usage();
	    end = 1;
	    break;
	}
    }

    if (end) {
	cleanup_stats();
	return exit_code;
    }

    if (argc < 2 || !match) {
	usage();
	cleanup_stats();
	return 0;
    }

    sysconfig();
    getunits();

    if (display_num < 1)
	display_num = 10;

    if (build_info(which) != 0) {
	cleanup_stats();
	return 1;
    }

    if (json_output) {
	printf("{\n  \"section\": %d,\n  \"direction\": \"%s\",\n  \"limit\": %d,\n  \"omit_zero\": %s,\n  \"reports\": {",
	       section, direction_json_name(direction), display_num, print_zero_bytes ? "false" : "true");
	if (which)
	    fputc('\n', stdout);
    }

    if (which & DAY_STATS) {
	usr_compare = userstat_compare_bytes_day_asc;
	users_sort();
	if (json_output) {
	    print_userstat_json("day", DAY_STATS, &report_count);
	} else {
	    snprintf(title, sizeof(title), "Today's Top (%s)", direction_name(direction));
	    print_userstat(title, DAY_STATS);
	}
    }
    if (which & WEEK_STATS) {
	usr_compare = userstat_compare_bytes_week_asc;
	users_sort();
	if (json_output) {
	    print_userstat_json("week", WEEK_STATS, &report_count);
	} else {
	    snprintf(title, sizeof(title), "Week Top (%s)", direction_name(direction));
	    print_userstat(title, WEEK_STATS);
	}
    }
    if (which & MONTH_STATS) {
	usr_compare = userstat_compare_bytes_month_asc;
	users_sort();
	if (json_output) {
	    print_userstat_json("month", MONTH_STATS, &report_count);
	} else {
	    snprintf(title, sizeof(title), "Month Top (%s)", direction_name(direction));
	    print_userstat(title, MONTH_STATS);
	}
    }
    if (which & ALL_STATS) {
	usr_compare = userstat_compare_bytes_all_asc;
	users_sort();
	if (json_output) {
	    print_userstat_json("all", ALL_STATS, &report_count);
	} else {
	    snprintf(title, sizeof(title), "All Time Top (%s)", direction_name(direction));
	    print_userstat(title, ALL_STATS);
	}
    }

    if (which & GRP_DAY_STATS) {
	grp_compare = groupstat_compare_bytes_day_asc;
	groups_sort();
	if (json_output) {
	    print_groupstat_json("group_day", GRP_DAY_STATS, &report_count);
	} else {
	    snprintf(title, sizeof(title), "Group Today Top (%s)", direction_name(direction));
	    print_groupstat(title, GRP_DAY_STATS);
	}
    }
    if (which & GRP_WEEK_STATS) {
	grp_compare = groupstat_compare_bytes_week_asc;
	groups_sort();
	if (json_output) {
	    print_groupstat_json("group_week", GRP_WEEK_STATS, &report_count);
	} else {
	    snprintf(title, sizeof(title), "Group Week Top (%s)", direction_name(direction));
	    print_groupstat(title, GRP_WEEK_STATS);
	}
    }
    if (which & GRP_MONTH_STATS) {
	grp_compare = groupstat_compare_bytes_month_asc;
	groups_sort();
	if (json_output) {
	    print_groupstat_json("group_month", GRP_MONTH_STATS, &report_count);
	} else {
	    snprintf(title, sizeof(title), "Group Month Top (%s)", direction_name(direction));
	    print_groupstat(title, GRP_MONTH_STATS);
	}
    }
    if (which & GRP_ALL_STATS) {
	grp_compare = groupstat_compare_bytes_all_asc;
	groups_sort();
	if (json_output) {
	    print_groupstat_json("group_all", GRP_ALL_STATS, &report_count);
	} else {
	    snprintf(title, sizeof(title), "Group All Time Top (%s)", direction_name(direction));
	    print_groupstat(title, GRP_ALL_STATS);
	}
    }

    if (which & NUKE_STATS) {
	usr_compare = userstat_nukes;
	users_sort();
	if (json_output)
	    print_user_nukes_json(&report_count);
	else
	    print_user_nukes();
    }

    if (json_output) {
	if (report_count > 0)
	    fputs("\n  }\n}\n", stdout);
	else
	    fputs("}\n}\n", stdout);
    }

    cleanup_stats();
    return 0;
}
