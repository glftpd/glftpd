#include "online.h"
#include "extensions.h"
#include <curses.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <sys/time.h>
#include <time.h>
#include <sys/types.h>
#include <signal.h>
#include <netinet/in.h>
#include <netdb.h>
#include <ctype.h>
#include <inttypes.h>

#define YLINES 6

extern char *trim(char *str);
extern void hms_format(time_t dirtime);
extern double calc_time(int pid);
extern int max_users;
extern char dhmbuf[];
extern char ssl_status[15];
extern char *version;
void display_userdata(int row, int user);
void display_userinfo(void);
void display_helpscreen(void);
void display_time(void);
void update_ssl(int ssl_flag);
void erase_middlebox(void);
void clear_window(int row);
void mvparse(int track_pid);
void cleanup_menu(void);

int sort_mode = SORT_USERNAME;
int hide_empty = 1;
int sort_reverse = 0;

int currentuser = -1, vpos = 0, hpos = 1, numlines = 3, max = 0;
int max_y, max_x;

double upload_speed, download_speed, total_speed;
unsigned int upload_num, download_num, total_num;

static WINDOW *infowin = NULL;
static WINDOW *mainmenu = NULL;
int delay = 900000;
static int display_uinfo = 0;	/* Display user info box. */
static int display_help = 0;

static int *disp_users = NULL;
static int disp_capacity = 0;
static int num_displayed = 0;
static int sel_index = 0;
static pid_t tracked_pid = 0;

#define USER_COL        1
#define USER_WIDTH      12
#define DIVIDER1_COL    13
#define GRP_COL         15
#define GRP_WIDTH       10
#define DIVIDER2_COL    25
#define ACTION_COL      27

static const char *sort_names[SORT_MAX] = {
    "Slot",
    "User",
    "Group",
    "PID",
    "Activity",
    "Speed",
    "Idle"
};

#define STYLE_NORMAL    1
#define STYLE_GREEN     2
#define STYLE_BLUE      3
#define STYLE_RED       4

static void cursor_move(int delta)
{
    int page_size = max_y - YLINES;
    if (page_size < 1)
        page_size = 1;

    if (num_displayed <= 0) {
        sel_index = 0;
        max = 0;
        vpos = 0;
        currentuser = -1;
        tracked_pid = 0;
        return;
    }

    sel_index += delta;
    if (sel_index < 0)
        sel_index = 0;
    if (sel_index >= num_displayed)
        sel_index = num_displayed - 1;

    if (num_displayed <= page_size) {
        max = 0;
    } else {
        if (sel_index < max)
            max = sel_index;
        if (sel_index >= max + page_size)
            max = sel_index - page_size + 1;
        if (max > num_displayed - page_size)
            max = num_displayed - page_size;
        if (max < 0)
            max = 0;
    }

    vpos = sel_index - max;
    currentuser = disp_users[sel_index];
    tracked_pid = (online[currentuser].procid > 0) ? online[currentuser].procid : 0;
}

static void page_scroll(int delta_pages)
{
    int page_size = max_y - YLINES;
    if (page_size < 1)
        page_size = 1;

    if (num_displayed <= 0) {
        sel_index = 0;
        max = 0;
        vpos = 0;
        currentuser = -1;
        tracked_pid = 0;
        return;
    }

    if (num_displayed <= page_size) {
        if (delta_pages < 0)
            sel_index = 0;
        else
            sel_index = num_displayed - 1;
        max = 0;
        vpos = sel_index;
    } else {
        int delta = delta_pages * page_size;
        max += delta;
        sel_index += delta;

        if (max > num_displayed - page_size)
            max = num_displayed - page_size;
        if (max < 0)
            max = 0;

        if (sel_index >= num_displayed)
            sel_index = num_displayed - 1;
        if (sel_index < 0)
            sel_index = 0;

        if (sel_index < max)
            sel_index = max;
        if (sel_index >= max + page_size)
            sel_index = max + page_size - 1;

        vpos = sel_index - max;
    }

    currentuser = disp_users[sel_index];
    tracked_pid = (online[currentuser].procid > 0) ? online[currentuser].procid : 0;
}

static void cursor_set(int target)
{
    int page_size = max_y - YLINES;
    if (page_size < 1)
        page_size = 1;

    if (num_displayed <= 0) {
        sel_index = 0;
        max = 0;
        vpos = 0;
        currentuser = -1;
        tracked_pid = 0;
        return;
    }

    sel_index = target;
    if (sel_index < 0)
        sel_index = 0;
    if (sel_index >= num_displayed)
        sel_index = num_displayed - 1;

    if (num_displayed <= page_size) {
        max = 0;
    } else {
        if (sel_index == 0) {
            max = 0;
        } else if (sel_index == num_displayed - 1) {
            max = num_displayed - page_size;
        } else {
            if (sel_index < max)
                max = sel_index;
            if (sel_index >= max + page_size)
                max = sel_index - page_size + 1;
        }
        if (max > num_displayed - page_size)
            max = num_displayed - page_size;
        if (max < 0)
            max = 0;
    }

    vpos = sel_index - max;
    currentuser = disp_users[sel_index];
    tracked_pid = (online[currentuser].procid > 0) ? online[currentuser].procid : 0;
}

static int get_activity_rank(int idx)
{
    if (online[idx].procid == 0)
        return 5;
    if ((!strncasecmp(online[idx].status, "STOR", 4) || !strncasecmp(online[idx].status, "APPE", 4)) && online[idx].bytes_xfer != 0)
        return 1;
    if (!strncasecmp(online[idx].status, "RETR", 4) && online[idx].bytes_xfer != 0)
        return 2;
    if ((time(NULL) - online[idx].tstart.tv_sec) <= 5)
        return 3;
    return 4;
}

static int spy_user_cmp(const void *p1, const void *p2)
{
    int i1 = *(const int *)p1;
    int i2 = *(const int *)p2;
    int cmp = 0;

    switch (sort_mode) {
    case SORT_USERNAME:
        cmp = strcasecmp(online[i1].username, online[i2].username);
        if (cmp == 0)
            cmp = (i1 - i2);
        break;

    case SORT_GROUP: {
        char g1[32], g2[32];
        get_group_name(online[i1].groupid, g1, sizeof(g1));
        get_group_name(online[i2].groupid, g2, sizeof(g2));
        cmp = strcasecmp(g1, g2);
        if (cmp == 0)
            cmp = strcasecmp(online[i1].username, online[i2].username);
        if (cmp == 0)
            cmp = (i1 - i2);
        break;
    }

    case SORT_PID:
        if (online[i1].procid != online[i2].procid)
            cmp = (online[i1].procid < online[i2].procid) ? -1 : 1;
        else
            cmp = (i1 - i2);
        break;

    case SORT_ACTIVITY: {
        int r1 = get_activity_rank(i1);
        int r2 = get_activity_rank(i2);
        if (r1 != r2) {
            cmp = (r1 - r2);
        } else {
            if (r1 == 1 || r1 == 2) {
                double s1 = calc_time(i1);
                double s2 = calc_time(i2);
                if (s1 != s2)
                    cmp = (s1 > s2) ? -1 : 1;
            } else if (r1 == 4) {
                time_t t1 = online[i1].tstart.tv_sec;
                time_t t2 = online[i2].tstart.tv_sec;
                if (t1 != t2)
                    cmp = (t1 > t2) ? -1 : 1;
            }
            if (cmp == 0)
                cmp = strcasecmp(online[i1].username, online[i2].username);
        }
        break;
    }

    case SORT_SPEED: {
        double s1 = calc_time(i1);
        double s2 = calc_time(i2);
        if (s1 != s2)
            cmp = (s1 > s2) ? -1 : 1;
        else
            cmp = strcasecmp(online[i1].username, online[i2].username);
        break;
    }

    case SORT_IDLE_TIME: {
        time_t t1 = online[i1].tstart.tv_sec;
        time_t t2 = online[i2].tstart.tv_sec;
        if (t1 != t2)
            cmp = (t1 > t2) ? -1 : 1;
        else
            cmp = strcasecmp(online[i1].username, online[i2].username);
        break;
    }

    case SORT_DEFAULT:
    default:
        cmp = (i1 - i2);
        break;
    }

    if (cmp == 0)
        cmp = (i1 - i2);

    if (sort_reverse)
        cmp = -cmp;

    return cmp;
}

void cleanup_menu(void)
{
    if (disp_users) {
        free(disp_users);
        disp_users = NULL;
        disp_capacity = 0;
    }
    tracked_pid = 0;
    num_displayed = 0;
    sel_index = 0;
    max = 0;
    vpos = 0;
    currentuser = -1;
}

void mainMenu(void)
{
    int ch;
#ifndef LINUX
    int retval;
    struct timeval tv;
    fd_set rfds;
#endif

/*-----------------------------------------------------------------------
SCREEN INITIALIZATION
-------------------------------------------------------------------------*/
  screen_init:
    initscr();
    cbreak();
    nonl();
    intrflush(stdscr, FALSE);
    keypad(stdscr, TRUE);
    clear();
    noecho();
    curs_set(0);
/*-------------------------------------------------------------------------
COLOR INITIALIZATION
--------------------------------------------------------------------------*/
    start_color();
    init_pair(STYLE_NORMAL, COLOR_CYAN, COLOR_BLACK);
    init_pair(STYLE_GREEN, COLOR_BLACK, COLOR_CYAN);
    init_pair(STYLE_BLUE, COLOR_BLUE, COLOR_BLACK);
    init_pair(STYLE_RED, COLOR_RED, COLOR_BLACK);
/*------------------------------------------------------------------------*/

    mainmenu = newwin(0, 0, 0, 0);
    getmaxyx(mainmenu, max_y, max_x);
    delwin(mainmenu);

    mainmenu = newwin(max_y, max_x, 0, 0);
    keypad(mainmenu, TRUE);
    wattron(mainmenu, COLOR_PAIR(STYLE_NORMAL));
    wborder(mainmenu, 0, 0, 0, 0, 0, 0, 0, 0);
    wattron(mainmenu, COLOR_PAIR(STYLE_NORMAL));
    mvwprintw(mainmenu, 1, 2, "glftpd spy %s", version);
    mvwprintw(mainmenu, 1, (max_x < 80) ? (max_x / 5) : 20, "Refresh(%02d/32)", 33 - (int) delay / 100000);
    wattroff(mainmenu, COLOR_PAIR(STYLE_NORMAL));
    wattron(mainmenu, A_BOLD);
    mvwhline(mainmenu, 2, 1, 0, max_x - 2);
    mvwvline(mainmenu, 3, DIVIDER1_COL, 0, max_y - YLINES);
    mvwvline(mainmenu, 3, DIVIDER2_COL, 0, max_y - YLINES);
    mvwhline(mainmenu, max_y - YLINES + 3, 1, 0, max_x - 2);
    wattroff(mainmenu, A_BOLD);
    leaveok(mainmenu, TRUE);
    mvparse(0);

    while (1) {
#ifdef LINUX
	halfdelay(delay / 100000);
	untouchwin(stdscr);
	ch = getch();
#else
	tv.tv_sec = 0;
	tv.tv_usec = delay;
	FD_ZERO(&rfds);
	FD_SET(0, &rfds);
	retval = select(1, &rfds, NULL, NULL, &tv);
	if (retval)
	    ch = getch();
	else
	    ch = ERR;
#endif
	untouchwin(stdscr);
	switch (ch) {
	case ERR:
	    mvparse(1);
	    break;

	case 13:
#ifdef KEY_ENTER
	case KEY_ENTER:
#endif
	    if (display_uinfo) {
		erase_middlebox();
		display_uinfo = 0;
	    } else {
		if (display_help) {
		    erase_middlebox();
		    display_help = 0;
		}
		if (currentuser >= 0 && currentuser < max_users && online[currentuser].procid != 0) {
		    display_uinfo = 1;
		    display_userinfo();
		}
	    }
	    break;

	case 'h':
	case 'H':
	case '?':
	    if (display_help) {
		erase_middlebox();
		display_help = 0;
	    } else {
		if (display_uinfo) {
		    erase_middlebox();
		    display_uinfo = 0;
		}
		display_help = 1;
		display_helpscreen();
	    }
	    break;

	case ',':
	case '<':
	    delay += 400000;
	case '-':
	case '_':
	    delay += 100000;
	    if (delay >= 3200000)
		delay = 3200000;
	    wattron(mainmenu, COLOR_PAIR(STYLE_NORMAL));
	    mvwprintw(mainmenu, 1, (max_x < 80) ? (max_x / 5) : 20, "Refresh(%02d/32)", 33 - (int) delay / 100000);
	    wattroff(mainmenu, COLOR_PAIR(STYLE_NORMAL));
	    break;

	case '.':
	case '>':
	    delay -= 400000;
	case '+':
	case '=':
	    delay -= 100000;
	    if (delay <= 100000)
		delay = 100000;
	    wattron(mainmenu, COLOR_PAIR(STYLE_NORMAL));
	    mvwprintw(mainmenu, 1, (max_x < 80) ? (max_x / 5) : 20, "Refresh(%02d/32)", 33 - (int) delay / 100000);
	    wattroff(mainmenu, COLOR_PAIR(STYLE_NORMAL));
	    break;

	case KEY_UP:
	    cursor_move(-1);
	    mvparse(0);
	    break;

	case KEY_DOWN:
	    cursor_move(1);
	    mvparse(0);
	    break;

#ifdef KEY_PPAGE
	case KEY_PPAGE:
	    page_scroll(-1);
	    mvparse(0);
	    break;
#endif

#ifdef KEY_NPAGE
	case KEY_NPAGE:
	    page_scroll(1);
	    mvparse(0);
	    break;
#endif

	case KEY_HOME:
	    cursor_set(0);
	    mvparse(0);
	    break;

#ifdef KEY_END
	case KEY_END:
	    cursor_set(num_displayed - 1);
	    mvparse(0);
	    break;
#endif

#ifdef KEY_RESIZE
	case KEY_RESIZE:
	    if (display_uinfo || display_help)
		erase_middlebox();
	    clear();
	    refresh();
	    delwin(mainmenu);
	    endwin();
	    goto screen_init;
	    break;
#endif

	case 's':
	    sort_mode = (sort_mode + 1) % SORT_MAX;
	    mvparse(1);
	    break;

	case 'S':
	    sort_mode = (sort_mode - 1 + SORT_MAX) % SORT_MAX;
	    mvparse(1);
	    break;

	case 'o':
	case 'O':
	    sort_reverse = !sort_reverse;
	    mvparse(1);
	    break;

	case 'u':
	case 'U':
	    sort_mode = SORT_USERNAME;
	    mvparse(1);
	    break;

	case 'g':
	case 'G':
	    sort_mode = SORT_GROUP;
	    mvparse(1);
	    break;

	case 'p':
	case 'P':
	    sort_mode = SORT_PID;
	    mvparse(1);
	    break;

	case 'a':
	case 'A':
	    sort_mode = SORT_ACTIVITY;
	    mvparse(1);
	    break;

	case 'b':
	case 'B':
	    sort_mode = SORT_SPEED;
	    mvparse(1);
	    break;

	case 'i':
	case 'I':
	    sort_mode = SORT_IDLE_TIME;
	    mvparse(1);
	    break;

	case '0':
	    sort_mode = SORT_DEFAULT;
	    mvparse(1);
	    break;

	case 'e':
	case 'E':
	    hide_empty = !hide_empty;
	    mvparse(1);
	    break;

	case 'k':
	case 'K':
	    if (geteuid() == 0 && currentuser >= 0 && currentuser < max_users && online[currentuser].procid > 0) {
		kill(online[currentuser].procid, SIGTERM);
	    }
	    mvparse(1);
	    break;

	case 'r':
	case 'R':
	    if (display_uinfo || display_help)
		erase_middlebox();
	    clear();
	    refresh();
	    delwin(mainmenu);
	    endwin();
	    goto screen_init;
	    break;

	case 27: /* ESC */
	    if (display_uinfo || display_help) {
		erase_middlebox();
		display_uinfo = 0;
		display_help = 0;
		break;
	    }
	    /* else fall through to quit */
	case 'q':
	    clear();
	    refresh();
	    def_prog_mode();
	    endwin();
	    return;
	    break;

	default:
	    break;
	}
    }
}

/*-----------------------------------------------------------------------*/
void mvparse(int track_pid)
{
    int i, col;
    int page_size;
    int num_online = 0;
    int length;
    char str_online[50];
    char str_totalspeed[128];
    char sort_desc[32];
    int col_refresh;
    int col_sort;
    int col_users;

    page_size = max_y - YLINES;
    if (page_size < 1)
        page_size = 1;

    /* Ensure buffer capacity */
    if (disp_capacity < max_users) {
        if (disp_users)
            free(disp_users);
        disp_capacity = (max_users > 16) ? max_users : 16;
        disp_users = (int *) malloc(disp_capacity * sizeof(int));
    }

    num_displayed = 0;
    num_online = 0;
    upload_speed = 0.0;
    download_speed = 0.0;
    total_speed = 0.0;
    upload_num = 0;
    download_num = 0;
    total_num = 0;

    for (i = 0; i < max_users; i++) {
        if (online[i].procid != 0 && online[i].username[0] != '\0') {
            num_online++;
            if ((!strncasecmp(online[i].status, "STOR", 4) || !strncasecmp(online[i].status, "APPE", 4)) && online[i].bytes_xfer != 0) {
                double sp = calc_time(i);
                upload_speed += sp;
                total_speed += sp;
                upload_num++;
                total_num++;
            } else if (strncasecmp(online[i].status, "RETR", 4) == 0 && online[i].bytes_xfer != 0) {
                double sp = calc_time(i);
                download_speed += sp;
                total_speed += sp;
                download_num++;
                total_num++;
            }
            if (hide_empty) {
                disp_users[num_displayed++] = i;
            }
        }
        if (!hide_empty) {
            disp_users[num_displayed++] = i;
        }
    }

    /* Sort displayed entries */
    if (num_displayed > 1 && (sort_mode != SORT_DEFAULT || sort_reverse)) {
        qsort(disp_users, num_displayed, sizeof(int), spy_user_cmp);
    }

    /* Selection tracking and viewport adjustment */
    if (num_displayed == 0) {
        sel_index = 0;
        max = 0;
        vpos = 0;
        currentuser = -1;
        tracked_pid = 0;
    } else {
        if (track_pid && tracked_pid > 0) {
            int found = 0;
            for (i = 0; i < num_displayed; i++) {
                if (online[disp_users[i]].procid == tracked_pid) {
                    sel_index = i;
                    found = 1;
                    break;
                }
            }
            if (!found) {
                tracked_pid = 0;
            }
        }

        if (sel_index < 0)
            sel_index = 0;
        if (sel_index >= num_displayed)
            sel_index = num_displayed - 1;

        if (num_displayed <= page_size) {
            max = 0;
        } else {
            if (sel_index < max)
                max = sel_index;
            if (sel_index >= max + page_size)
                max = sel_index - page_size + 1;
            if (max > num_displayed - page_size)
                max = num_displayed - page_size;
            if (max < 0)
                max = 0;
        }

        vpos = sel_index - max;
        currentuser = disp_users[sel_index];
        if (online[currentuser].procid > 0)
            tracked_pid = online[currentuser].procid;
    }

    /* Render displayed rows */
    for (col = 0; col < page_size; col++) {
        int row = numlines + col;
        clear_window(row);
        if (col + max < num_displayed) {
            int u = disp_users[col + max];
            char grp[32];
            if (online[u].procid != 0 && online[u].username[0] != '\0') {
                get_group_name(online[u].groupid, grp, sizeof(grp));
            } else {
                grp[0] = '\0';
            }
            if (col == vpos && num_displayed > 0) {
                wattron(mainmenu, A_REVERSE);
                mvwprintw(mainmenu, row, USER_COL, "%-12.12s", online[u].username);
                mvwprintw(mainmenu, row, GRP_COL, "%-10.10s", grp);
                wattroff(mainmenu, A_REVERSE);
            } else {
                mvwprintw(mainmenu, row, USER_COL, "%-12.12s", online[u].username);
                mvwprintw(mainmenu, row, GRP_COL, "%-10.10s", grp);
            }
            display_userdata(row, u);
        } else {
            mvwprintw(mainmenu, row, USER_COL, "            ");
            mvwprintw(mainmenu, row, GRP_COL, "          ");
            if (num_displayed == 0 && col == 0) {
                mvwprintw(mainmenu, row, ACTION_COL, "No users online");
            }
        }
    }

    col_refresh = (max_x < 80) ? (max_x / 5) : 20;
    col_sort = (max_x < 80) ? ((2 * max_x) / 5) : 38;
    col_users = (max_x < 80) ? ((3 * max_x) / 5) : 56;

    /* Top header row */
    wattron(mainmenu, COLOR_PAIR(STYLE_NORMAL));
    mvwprintw(mainmenu, 1, 2, "glftpd spy %s", version);
    mvwprintw(mainmenu, 1, col_refresh, "Refresh(%02d/32)", 33 - (int) delay / 100000);

    snprintf(sort_desc, sizeof(sort_desc), "Sort:[%s%s]",
             sort_names[sort_mode],
             sort_reverse ? " v" : "");
    mvwprintw(mainmenu, 1, col_sort, "%-16.16s", sort_desc);

    length = sprintf(str_online, "Users [%02d/%02d]", num_online, max_users);
    mvwprintw(mainmenu, 1, col_users, "%s", str_online);

    wattroff(mainmenu, COLOR_PAIR(STYLE_NORMAL));

    /* Bottom footer stats */
    wattron(mainmenu, COLOR_PAIR(STYLE_NORMAL));
    snprintf(str_totalspeed, sizeof(str_totalspeed), "Total Up: %7.1f M/s", upload_speed);
    mvwprintw(mainmenu, max_y - YLINES + 4, 2, "%s", str_totalspeed);

    length = snprintf(str_totalspeed, sizeof(str_totalspeed), "Total Down: %7.1f M/s", download_speed);
    if (length < 0)
        length = 0;
    else if ((size_t) length >= sizeof(str_totalspeed))
        length = (int) sizeof(str_totalspeed) - 1;
    mvwprintw(mainmenu, max_y - YLINES + 4, ((max_x / 2) - (length / 2) - 3), "%s", str_totalspeed);

    length = snprintf(str_totalspeed, sizeof(str_totalspeed), "Total Bandwidth: %7.1f M/s", total_speed);
    if (length < 0)
        length = 0;
    else if ((size_t) length >= sizeof(str_totalspeed))
        length = (int) sizeof(str_totalspeed) - 1;
    mvwprintw(mainmenu, max_y - YLINES + 4, (max_x - length - 2), "%s", str_totalspeed);
    wattroff(mainmenu, COLOR_PAIR(STYLE_NORMAL));

    display_time();
    if (display_uinfo) {
        if (currentuser >= 0 && currentuser < max_users && online[currentuser].procid != 0)
            display_userinfo();
        else {
            erase_middlebox();
            display_uinfo = 0;
        }
    }
    if (display_help)
        display_helpscreen();
    wrefresh(mainmenu);
}

/*------------------------------------------------------------------------*/
void display_userdata(int row, int user)
{
    char action[BUFSIZ];
    char filename[100];
    int len;

    if (user < 0 || user >= max_users)
        return;

    memset(action, '\0', sizeof(action));
    memset(filename, '\0', sizeof(filename));
    strncpy(action, online[user].status, sizeof(action) - 1);
    len = strlen(action);
    while (len > 0 && (action[len - 1] == '\r' || action[len - 1] == '\n'))
        action[--len] = '\0';

    if ((!strncasecmp(action, "STOR", 4) || !strncasecmp(action, "APPE", 4)) && online[user].bytes_xfer != 0) {
        const char *path = (strlen(action) > 5) ? action + 5 : "";
        if (strrchr(path, '/') != NULL)
            strncpy(filename, strrchr(path, '/') + 1, sizeof(filename) - 1);
        else
            strncpy(filename, path, sizeof(filename) - 1);
        filename[sizeof(filename) - 1] = '\0';
        snprintf(action, (max_x > ACTION_COL) ? (max_x - ACTION_COL) : 0, "UL: %" PRIu64 "MB @ %.1fM/s, %-s",
                 (online[user].bytes_xfer / (1024L*1024L)), (double) calc_time(user), filename);
        trim(action);
        mvwprintw(mainmenu, row, ACTION_COL, "%s", action);
        wattron(mainmenu, A_BOLD);
        wattron(mainmenu, COLOR_PAIR(STYLE_RED));
        mvwaddch(mainmenu, row, ACTION_COL, 'U');
        mvwaddch(mainmenu, row, ACTION_COL + 1, 'L');
        wattroff(mainmenu, COLOR_PAIR(STYLE_RED));
        wattron(mainmenu, COLOR_PAIR(STYLE_NORMAL));
        mvwaddch(mainmenu, row, ACTION_COL + 2, ':');
        wattroff(mainmenu, COLOR_PAIR(STYLE_NORMAL));
        wattroff(mainmenu, A_BOLD);
    } else if (strncasecmp(action, "RETR", 4) == 0 && online[user].bytes_xfer != 0) {
        const char *path = (strlen(action) > 5) ? action + 5 : "";
        if (strrchr(path, '/') != NULL)
            strncpy(filename, strrchr(path, '/') + 1, sizeof(filename) - 1);
        else
            strncpy(filename, path, sizeof(filename) - 1);
        filename[sizeof(filename) - 1] = '\0';
        snprintf(action, (max_x > ACTION_COL) ? (max_x - ACTION_COL) : 0, "DL: %" PRIu64 "MB @ %.1fM/s, %s",
                 (online[user].bytes_xfer / (1024L*1024L)), (double) calc_time(user), filename);
        trim(action);
        mvwprintw(mainmenu, row, ACTION_COL, "%s", action);
        wattron(mainmenu, A_BOLD);
        wattron(mainmenu, COLOR_PAIR(STYLE_BLUE));
        mvwaddch(mainmenu, row, ACTION_COL, 'D');
        mvwaddch(mainmenu, row, ACTION_COL + 1, 'L');
        wattroff(mainmenu, COLOR_PAIR(STYLE_BLUE));
        wattron(mainmenu, COLOR_PAIR(STYLE_NORMAL));
        mvwaddch(mainmenu, row, ACTION_COL + 2, ':');
        wattroff(mainmenu, COLOR_PAIR(STYLE_NORMAL));
        wattroff(mainmenu, A_BOLD);
    } else if (online[user].procid != 0 && (time(NULL) - online[user].tstart.tv_sec) > 5) {
        hms_format(online[user].tstart.tv_sec);
        trim(dhmbuf);
        snprintf(action, (max_x > ACTION_COL) ? (max_x - ACTION_COL) : 0, "IDLE for %-s", dhmbuf);
        trim(action);
        mvwprintw(mainmenu, row, ACTION_COL, "%s", action);
    } else if (online[user].procid != 0) {
        trim(action);
        mvwprintw(mainmenu, row, ACTION_COL, "%-*.*s", (max_x - ACTION_COL - 2), (max_x - ACTION_COL - 2), action);
    }
}

/*-----------------------------------------------------------------------*/
void clear_window(int row)
{
    int x;

    for (x = 1; x < DIVIDER1_COL; x++)
        mvwaddch(mainmenu, row, x, ' ');
    for (x = DIVIDER1_COL + 1; x < DIVIDER2_COL; x++)
        mvwaddch(mainmenu, row, x, ' ');
    for (x = DIVIDER2_COL + 1; x < (max_x - 1); x++)
        mvwaddch(mainmenu, row, x, ' ');
}

/*------------------------------------------------------------------------*/
void display_userinfo(void)
{
    int h = 10, w = 62;
    int y, x;
    time_t tm;
    char *ct;
    char grp[32];

    if (display_uinfo == 0 || currentuser < 0 || currentuser >= max_users || online[currentuser].procid == 0)
        return;

    if (h > max_y - 2) h = max_y - 2;
    if (w > max_x - 2) w = max_x - 2;
    y = (max_y - h) / 2;
    x = (max_x - w) / 2;
    if (y < 1) y = 1;
    if (x < 1) x = 1;

    if (!infowin) {
        infowin = subwin(mainmenu, h, w, y, x);
        touchwin(stdscr);
    }
    wbkgdset(infowin, ' ' | COLOR_PAIR(STYLE_GREEN));
    werase(infowin);
    wbkgdset(infowin, ' ');
    wattrset(infowin, COLOR_PAIR(STYLE_GREEN));
    box(infowin, 0, 0);
    get_group_name(online[currentuser].groupid, grp, sizeof(grp));
    mvwprintw(infowin, 1, 3, "User: %-20.20s Group: %-15.15s", online[currentuser].username, grp);
    mvwprintw(infowin, 2, 3, "TAG: %-46.46s", online[currentuser].tagline);
    mvwprintw(infowin, 3, 3, "PiD: %"PRId32, online[currentuser].procid);
    mvwprintw(infowin, 4, 3, "CWD: %-51.51s", online[currentuser].currentdir);
    mvwprintw(infowin, 5, 3, "RHost: %-49.49s", online[currentuser].host);
    tm = (time_t) online[currentuser].login_time;
    {
        char cbuf[32];
        ct = ctime_r(&tm, cbuf);
        mvwprintw(infowin, 6, 3, "Login: %-49.49s", ct ? trim(ct) : "Unknown");
    }
    update_ssl(online[currentuser].ssl_flag);
    mvwprintw(infowin, 7, 3, "SSL: %s", ssl_status);
    hms_format(online[currentuser].login_time);
    mvwprintw(infowin, 8, 3, "Time Online: %-s", trim(dhmbuf));
    wattrset(infowin, A_NORMAL);
    wnoutrefresh(infowin);
    doupdate();
}

void display_helpscreen(void)
{
    int h = 14, w = 64;
    int y, x;

    if (display_help == 0)
        return;

    if (h > max_y - 2) h = max_y - 2;
    if (w > max_x - 2) w = max_x - 2;
    y = (max_y - h) / 2;
    x = (max_x - w) / 2;
    if (y < 1) y = 1;
    if (x < 1) x = 1;

    if (!infowin) {
        infowin = subwin(mainmenu, h, w, y, x);
        touchwin(stdscr);
    }
    wbkgdset(infowin, ' ' | COLOR_PAIR(STYLE_GREEN));
    werase(infowin);
    wbkgdset(infowin, ' ');
    wattrset(infowin, COLOR_PAIR(STYLE_GREEN));
    box(infowin, 0, 0);
    wattron(infowin, COLOR_PAIR(STYLE_GREEN));
    mvwprintw(infowin, 1, 2, "+ / - : Refresh rate +/- 1      > / < : Refresh rate +/- 5");
    mvwprintw(infowin, 2, 2, "s / S : Cycle sort mode         o / O : Reverse sort order");
    mvwprintw(infowin, 3, 2, "u     : Sort by Username        g     : Sort by Group");
    mvwprintw(infowin, 4, 2, "p     : Sort by PID             a     : Sort by Activity");
    mvwprintw(infowin, 5, 2, "b     : Sort by Speed           i     : Sort by Idle time");
    mvwprintw(infowin, 6, 2, "0     : Sort by Slot            e     : Toggle empty slots");
    mvwprintw(infowin, 7, 2, "Up/Dn : Navigate users          PgUp/PgDn : Page scroll");
    mvwprintw(infowin, 8, 2, "Home  : Jump to top             End       : Jump to bottom");
    mvwprintw(infowin, 9, 2, "Enter : Toggle detailed user view");
    mvwprintw(infowin, 10, 2, "k     : Kick highlighted user (must be root)");
    mvwprintw(infowin, 11, 2, "r     : Re-draw screen");
    mvwprintw(infowin, 12, 2, "h / ? : Toggle help screen      q / ESC   : Quit");
    wattrset(infowin, A_NORMAL);
    wnoutrefresh(infowin);
    doupdate();
}

/*------------------------------------------------------------------------*/
void erase_middlebox(void)
{
    int page_size = max_y - YLINES;
    if (page_size < 1)
        page_size = 1;

    if (infowin) {
        werase(infowin);
        delwin(infowin);
        infowin = NULL;
    }
    wattron(mainmenu, A_BOLD);
    mvwhline(mainmenu, 2, 1, 0, max_x - 2);
    mvwvline(mainmenu, 3, DIVIDER1_COL, 0, page_size);
    mvwvline(mainmenu, 3, DIVIDER2_COL, 0, page_size);
    mvwhline(mainmenu, max_y - YLINES + 3, 1, 0, max_x - 2);
    wattroff(mainmenu, A_BOLD);
    touchwin(mainmenu);
    wrefresh(mainmenu);
}

/**************************************************************************/
void display_time(void)
{
    time_t timebuff;
    struct tm tm_buf;
    char currtime[10];

    timebuff = time(NULL);
    if (localtime_r(&timebuff, &tm_buf) != NULL)
        strftime(currtime, sizeof(currtime), "%H:%M:%S", &tm_buf);
    else
        snprintf(currtime, sizeof(currtime), "--:--:--");

    wattron(mainmenu, COLOR_PAIR(STYLE_NORMAL));
    mvwprintw(mainmenu, 1, max_x - 10, "%s", currtime);
    wattroff(mainmenu, COLOR_PAIR(STYLE_NORMAL));
}

/**************************************************************************/
void update_ssl(int ssl_flag)
{
    if (ssl_flag == 0)
        snprintf(ssl_status, sizeof(ssl_status), "None");
    else if (ssl_flag == 1)
        snprintf(ssl_status, sizeof(ssl_status), "Control");
    else if (ssl_flag == 2)
        snprintf(ssl_status, sizeof(ssl_status), "Both");
    else
        snprintf(ssl_status, sizeof(ssl_status), "Unknown");
}
