#ifndef UTIL_H_INCLUDED
#define UTIL_H_INCLUDED

// util.c

extern char	*config_file;
extern char	*rootpath;
extern char	*datapath;
extern int	zonecorr;
extern int	euro;
extern int	logged_in;

void sysconfig();

// logwtmp.c

void log_wtmp( char *line, ... );

// dirlog.c

void dirlog_edit(char *dirpath, char *newpath, int update);

// nukelog.c

void nukelog_update(char *nuker, char *nukee, unsigned short mult, float bytes, char *nukedir, char *reason);
void nukelog_edit(char *dirpath, char *unnuker, char *reason);


char * trim(char *str);

#endif // UTIL_H_INCLUDED
