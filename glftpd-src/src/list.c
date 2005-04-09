#include <config.h>
#include <sys/param.h>
#include <extensions.h>
#include <online.h>
#include <ftp.h>

#include <stdio.h>
#include <string.h>
#include <setjmp.h>
#include <errno.h>
#include <sys/stat.h>
#include <dirent.h>
#include <stdarg.h>

#ifdef TLS
#include "tlsutil.h"
#define READ	tls_read
#define WRITE	tls_write
#define GETC	tls_fgetc
#define PUTC	tls_fputc
#define FFLUSH	tls_fflush
#define CLOSE	tls_close
#define FCLOSE	tls_fclose
#define PRINTF	tls_printf
#define FPRINTF	tls_fprintf
#define VPRINTF	tls_vprintf
#else
#define READ	read
#define WRITE	write
#define GETC	getc
#define FFLUSH	fflush
#define PUTC	putc
#define CLOSE	close
#define FCLOSE	fclose
#define PRINTF	printf
#define FPRINTF	fprintf
#define VPRINTF	vprintf
#endif				/* !TLS */

extern int PID;
extern off_t byte_count;
extern int transflag;
extern sigjmp_buf urgcatch_list;
extern int data;
extern int pdata;
extern int type;
extern int usecolor;
extern char *home;
extern char maxstars;
struct ONLINE *online;

extern char ascii_sendbuffer[];
extern off_t ascii_sendoffset;


extern void lreply_always(int n, char *fmt, ...);
extern FILE *dataconn(char *name, off_t size, char *mode, char direction);
extern ssize_t ascii_buffered_printf(int netfd, const char *fmt, ...);
extern ssize_t flush_write_buffer(void *buffer, size_t bufsize, off_t * offset, int netfd);
extern void reply(int n, char *fmt, ...);
extern void lreply(int n, char *fmt, ...);
extern void stringreply(int msgcode, int stringnum, char lreply_only, ...);
extern struct aclmember *getaclentry(char *keyword, struct aclmember **next);
extern int check_lfile(const char *checkfile);
extern int check_gpath(const char *checkpath);
extern void attach(char *dest, const char *dirname, const char *name);
extern void show_stats(int use_lreply);
extern int blkfree(char **av0);
extern void perror_reply(int code, char *string);
extern int ls(char *cmd, int nls);
/* extern char *real_path(const char *path, const char *resolved); */
extern char *gl_real_path(char *pathname, char *result, int sresolv);

char *restrict_home(char *file, char *dest);

int ls_fd;
static char *onefile[] = { "", 0 };

void list(char *path, int nls)
{
/*  char *strpbrk(const char *, const char *); */
    static char **sdirlist;
    char **dirlist, *file;
    DIR *dirp;
    FILE *out;
    struct stat st;
    struct dirent *dir;
    int simple = 0, stars = 0;
    char *dos;

#ifdef __GNUC__
    /* Avoid vfork clobbering */
    (void) &dirp;
    (void) &out;
    (void) &simple;
#endif

    dos = path;
    if (maxstars) {
	while (dos && *dos) {
	    if (*dos == '*')
		stars++;
	    dos++;
	}
	if (stars > maxstars) {
	    stringreply(550, 253, 0);
	    /*reply(550, "Illegal arguments."); */
	    return;
	}
    }
    dirp = NULL;
    out = NULL;
    sdirlist = NULL;
    if (strpbrk(path, "~{[*?") != NULL) {
	extern char **ftpglob(register char *v), *globerr;

	globerr = NULL;
	dirlist = ftpglob(path);
	sdirlist = dirlist;
	if (globerr != NULL) {
	    reply(550, "%s", globerr);
	    goto globfree;
	} else if (dirlist == NULL) {
	    errno = ENOENT;
	    perror_reply(550, path);
	    return;
	}
    } else {
	onefile[0] = path;
	dirlist = onefile;
	simple = 1;
    }

    if (sigsetjmp(urgcatch_list, 1))
	goto done;

    /* Make sure the sendbuffer ofset starts at the beginning */
    ascii_sendoffset = 0;

    if (!nls) {
	out = dataconn("directory listing", (off_t) - 1, "w", -1);
	if (out == NULL)
	    goto globfree;
	FFLUSH(out);		//make sure its flushed when using fileno
	ls_fd = fileno(out);
	transflag = 3;
	while ((file = *dirlist++) != NULL)
	    ls(file, nls);
    } else {
	while ((file = *dirlist++) != NULL) {
	    char file_home[MAXPATHLEN];
	    restrict_home(file, file_home);
	    if (file[0] == '-' || stat(file_home, &st) < 0) {
		if (file[0] == '-' && *dirlist == NULL && transflag == 0) {
		    if (out == NULL) {
			out = dataconn("file listing", (off_t) - 1, "w", -1);
			if (out == NULL)
			    goto globfree;
			FFLUSH(out);	//make sure its flushed when using fileno
			ls_fd = fileno(out);
			transflag = 3;
		    }
		    ls(file, nls);
		    flush_write_buffer(ascii_sendbuffer, ASCII_TRANSFER_BUFSIZE, &ascii_sendoffset, ls_fd);
		    online[PID].bytes_xfer = byte_count;
		    show_stats(0);
		    goto done;
		}
		perror_reply(550, file);
		goto done;
	    }

	    if ((st.st_mode & S_IFMT) == S_IFREG) {
		if (out == NULL) {
		    out = dataconn("file listing", (off_t) - 1, "w", -1);
		    if (out == NULL)
			goto globfree;
		    FFLUSH(out);	//make sure its flushed when using fileno
		    ls_fd = fileno(out);
		    transflag = 3;
		}
		ascii_buffered_printf(ls_fd, "%s%s\n", file, type == TYPE_A ? "\r" : "");
		byte_count += strlen(file) + 1;
		continue;
	    } else if ((st.st_mode & S_IFMT) != S_IFDIR)
		continue;

	    if ((dirp = opendir(file_home)) == NULL)
		continue;

	    while ((dir = readdir(dirp)) != NULL) {
		char nbuf[MAXPATHLEN];
		if (dir->d_name[0] == '.' && strlen(dir->d_name) == 1)
		    continue;

		if ((strlen(dir->d_name) == 2) && dir->d_name[0] == '.' && dir->d_name[1] == '.')
		    continue;

		if (strlen(file_home) + strlen(dir->d_name) + 2 > MAXPATHLEN)
		    continue;

		attach(nbuf, file_home, dir->d_name);
		if (!check_gpath(nbuf))
		    continue;

		attach(nbuf, file, dir->d_name);
		if (!check_lfile(dir->d_name))
		    continue;

		if (simple || (stat(nbuf, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG)) {
		    if (out == NULL) {
			out = dataconn("file listing", (off_t) - 1, "w", -1);
			if (out == NULL) {
			    (void) closedir(dirp);
			    goto globfree;
			}
			FFLUSH(out);	//make sure its flushed when using fileno
			ls_fd = fileno(out);
			transflag = 3;
		    }
		    if (nbuf[0] == '.' && nbuf[1] == '/')
			ascii_buffered_printf(ls_fd, "%s%s\n", &nbuf[2], type == TYPE_A ? "\r" : "");
		    else
			ascii_buffered_printf(ls_fd, "%s%s\n", nbuf, type == TYPE_A ? "\r" : "");
		    byte_count += strlen(nbuf) + 1;
		}
	    }
	    (void) closedir(dirp);
	    dirp = NULL;
	}
	if (out == NULL) {
	    stringreply(550, 254, 0);
	    /*reply(550, "No files found."); */
	    goto done;
	} else if (ferror(out) != 0) {
	    perror_reply(550, "Data connection");
	    goto done;
	}
    }
    flush_write_buffer(ascii_sendbuffer, ASCII_TRANSFER_BUFSIZE, &ascii_sendoffset, ls_fd);
    online[PID].bytes_xfer = byte_count;
    show_stats(0);
  done:
    if (out != NULL)
	(void) FCLOSE(out);
    else {
	if (pdata >= 0)
	    CLOSE(pdata);
    }
    if (dirp != NULL)
	(void) closedir(dirp);
    transflag = 0;
    data = -1;
    pdata = -1;
  globfree:
    if (sdirlist) {
	blkfree(sdirlist);
	free((char *) sdirlist);
    }
}

void statfilecmd(char *filename)
{
    char line[BUFSIZ];
    int color = usecolor;

    (void) snprintf(line, sizeof(line), "%s", filename);
    usecolor = 0;		/* Colors not allowed */
    //stringreply(213, 255, 1, filename);
    lreply_always(213, "status of %s:", filename);
    FFLUSH(stdout);
    ls_fd = fileno(stdout);
//   out = stdout;
    ls(line, 0);
    flush_write_buffer(ascii_sendbuffer, ASCII_TRANSFER_BUFSIZE, &ascii_sendoffset, ls_fd);
    usecolor = color;
    stringreply(213, 256, 0);
    /*reply(213, "End of Status"); */
}

char *restrict_home(char *file, char *dest)
{
/*	char *ptr = file;
	register char *path; */
    char workbuf[MAXPATHLEN + 1];

    /* first check to see if file is equal to the homedir */
/*	if (strcmp(file, home) == 0) {
	    strcpy(dest, file);
	    return (dest);
	}
*/
    /* checks if filename is within the homedir, if true, returns the
       valid filename */
/*
	if (strncmp(file, home, strlen(home)) == 0) {
		if (*(file + strlen(home)) == '/') {
		    strcpy(dest, file);
		    return (dest);
		}
	}
*/
    /* checks if filename references the home dir, and if so creates
       pathname out of the homedir and the file */
/*	if (ptr[0] == '/') {
		while (*ptr == '/') ptr++;
		path = (char *) alloca(strlen(home) + strlen(ptr) + 2);
		attach(path, home, ptr);	
		ptr = path;
	}
*/
    /* converts the path with . and .. to an absolute path in variable
       workbuf */
/*	real_path(ptr, workbuf); */
    gl_real_path(file, workbuf, 1);
    if (strncmp(workbuf, home, strlen(home)) == 0) {	/* if it was an absolute link, it might not start with homedir */
	/*if ((*(workbuf + strlen(home)) == '/') && (*(home + strlen(home))=='\0')) { */
	if ((strcmp(home, "/") == 0) ||	/* all paths are allowed in this case */
	    /* we have to be careful not to allow /blah if homedir is /bl,
	       we just allow /bl/....  */
	    (*(workbuf + strlen(home)) == '/')) {
	    strcpy(dest, workbuf);
	    return (dest);
	}
    }
    /* if all else fails, return the homedir */
    strcpy(dest, home);
    return (dest);
}

int check_home(const char *dirpath)
{
    if (strncmp(dirpath, home, strlen(home)) == 0)
	return 1;		/* comparison is a success */
    else
	return 0;
}
