#include <config.h>
#include "headers.h"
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

#include "tlsutil.h"
#define READ	tls_read
#define WRITE	tls_write
#define FFLUSH	tls_fflush
#define CLOSE	tls_close
#define FCLOSE	tls_fclose

struct ONLINE *online;




int ls_fd;
static char *onefile[] = { "", 0 };

void list(char *path, int nls)
{
/*  char *strpbrk(const char *, const char *); */
    static char **sdirlist;
    char **volatile dirlist;
    char *file;
    DIR *volatile dirp;
    struct stat st;
    struct dirent *dir;
    volatile int simple = 0;
    int stars = 0;
    char *dos;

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

    ASSERT(ls_fd == -1);

    ls_fd = -1;
    dirp = NULL;
    sdirlist = NULL;
    if (strpbrk(path, "~{[*?") != NULL) {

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

    if (sigsetjmp(urgcatch_list, 1)) {
        alarm(timeout);
        goto done;
    }

    /* Make sure the sendbuffer ofset starts at the beginning */
    ascii_sendoffset = 0;

    if (!nls) {
        ls_fd = dataconn("directory listing", (off_t) - 1, -1, NULL, NULL);
        if (ls_fd == -1)
            goto globfree;
        transflag = 3;
        while ((file = *dirlist++) != NULL)
            ls(file, nls);
    } else {
        while ((file = *dirlist++) != NULL) {
            char file_home[MAXPATHLEN];
            restrict_home(file, file_home);
            if (file[0] == '-' || stat(file_home, &st) < 0) {
                if (file[0] == '-' && *dirlist == NULL && transflag == 0) {
                    if (ls_fd == -1) {
                        ls_fd = dataconn("file listing", (off_t) - 1, -1, NULL, NULL);
                        if (ls_fd == -1)
                            goto globfree;
                        transflag = 3;
                    }
                    ls(file, nls);
                    gl_flush(ls_fd);
                    online[PID].bytes_xfer = byte_count;
                    show_stats(0);
                    goto done;
                }
                perror_reply(550, file);
                goto done;
            }

            if ((st.st_mode & S_IFMT) == S_IFREG) {
                if (ls_fd == -1) {
                    ls_fd = dataconn("file listing", (off_t) - 1, -1, NULL, NULL);
                    if (ls_fd == -1)
                        goto globfree;
                    transflag = 3;
                }
                gl_printf(ls_fd, "%s%s\n", file, type == TYPE_A ? "\r" : "");
                byte_count += strlen(file) + 1;
                continue;
            } else if ((st.st_mode & S_IFMT) != S_IFDIR)
                continue;

            if ((dirp = opendir(file_home)) == NULL)
                continue;

            while ((dir = readdir(dirp)) != NULL) {
                char nbuf[MAXPATHLEN];
                /* skip . and .. */
                if (dir->d_name[0] == '.' && (!(dir->d_name[1]) || (dir->d_name[1] == '.' && !(dir->d_name[2]))))
                    continue;

                if (strlen(file_home) + strlen(dir->d_name) + 2 > MAXPATHLEN)
                    continue;

                attach(nbuf, file_home, dir->d_name);
                if (!check_gpath(nbuf))
                    continue;

                attach(nbuf, file, dir->d_name);
                if (!check_lfile(file, dir->d_name))
                    continue;

                if (simple || (stat(nbuf, &st) == 0 && (st.st_mode & S_IFMT) == S_IFREG)) {
                    if (ls_fd == -1) {
                        ls_fd = dataconn("file listing", (off_t) - 1, -1, NULL, NULL);
                        if (ls_fd == -1) {
                            closedir(dirp);
                            goto globfree;
                        }
                        transflag = 3;
                    }
                    if (nbuf[0] == '.' && nbuf[1] == '/')
                        gl_printf(ls_fd, "%s%s\n", &nbuf[2], type == TYPE_A ? "\r" : "");
                    else
                        gl_printf(ls_fd, "%s%s\n", nbuf, type == TYPE_A ? "\r" : "");
                    byte_count += strlen(nbuf) + 1;
                }
            }
            (void) closedir(dirp);
            dirp = NULL;
        }
        if (ls_fd == -1) {
            stringreply(550, 254, 0);
            /*reply(550, "No files found."); */
            goto done;
        }                       /*else if (ferror(out) != 0) {
                                   perror_reply(550, "Data connection");
                                   goto done;
                                   } */
    }
    gl_flush(ls_fd);
    online[PID].bytes_xfer = byte_count;
    show_stats(0);
  done:
    if (ls_fd != -1)
        gl_close(ls_fd);
    else {
        close_pdata_fd();
    }
    if (dirp != NULL)
        (void) closedir(dirp);
    data_fd = -1;
    pdata_fd = -1;
  globfree:
    transflag = 0;
    if (sdirlist) {
        blkfree(sdirlist);
        free(sdirlist);
    }
}

void statfilecmd(char *filename)
{
    char line[BUFSIZ];
    int color = usecolor;

    (void) snprintf(line, sizeof(line), "%s", filename);
    usecolor = 0;               /* Colors not allowed */
    //stringreply(213, 255, 1, filename);
    lreply_always(213, "status of %s:", filename);
    ls_fd = stdout_fd;
    ls(line, 0);
    gl_flush(ls_fd);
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
    /* converts the path with . and .. to an absolute path in variable workbuf */
/*	real_path(ptr, workbuf); */
    gl_real_path(file, workbuf, 1);
    int len = strlen(home);
    if (strncmp(workbuf, home, len) == 0) {
        /* if it was an absolute link, it might not start with homedir */
        /*if ((*(workbuf + strlen(home)) == '/') && (*(home + strlen(home))=='\0')) { */
        if ((strcmp(home, "/") == 0) || /* all paths are allowed in this case */
            /* we have to be careful not to allow /blah if homedir is /bl,
               we just allow /bl/....  */
            (*(workbuf + len) == '/')) {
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
        return 1;               /* comparison is a success */
    else
        return 0;
}
