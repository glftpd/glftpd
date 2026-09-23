#ifndef README_H_INCLUDED
#define README_H_INCLUDED

#include <extensions.h>

#include <sys/types.h>
#include <sys/stat.h>

void ll_hms_format(time_t dirtime);
void cookiefmt(int msgcode, char *inbuf, char *outbuf, size_t outsize, struct stat *st);
int show_flag_equal(int msgcode, char *fname);
int show_group_equal(int msgcode, char *fname);
int show_file(int msgcode, char *showname);
int display_file(int msgcode, char *showname);
int show_log(int msgcode, char *args, char *logname);
int show_message(int msgcode, char *msgname);
void show_userfile(int msgcode, char *user);
void show_help(int msgcode, const char *fmt, ...);
int show_text(int msgcode, char *fmt, ...);
void exec_cookie(int msgcode, char *filename);
void init_cookie(void);
char *hrsize(char *string, int replacestring);

extern struct cookie_struct cc;

#endif                          // README_H_INCLUDED
