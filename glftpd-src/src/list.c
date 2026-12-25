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
#include <fcntl.h>
#include <dirent.h>
#include <ctype.h>
#include <stdarg.h>

#include "tlsutil.h"
#include "alarm.h"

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

    ASSERT(data_conn_status == DATA_CONN_STATUS_EMPTY || data_conn_status == DATA_CONN_STATUS_PASV_LISTENING);
    int ls_connected = 0;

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

    static struct dir_acl_filter dir_filter = { 0 };

    ASSERT(transflag == TRANSFLAG_EMPTY);

    if (sigsetjmp(urgcatch_list, 1)) {
        try_clean_toolong();
        alarm(timeout);
        goto done;
    }

    if (!nls) {
        transflag = TRANSFLAG_DIRLIST;
        int res = dataconn("directory listing", (off_t) - 1, DATA_CONN_DIRECTION_DIRLIST, NULL, NULL);
        if (res == -1)
            goto globfree;
        ls_connected = 1;
        urgcatch_active = URGCATCH_LIST;
        gl_activate_buffer(&data_conn, 1);

        while ((file = *dirlist++) != NULL)
            ls(&data_conn, file, nls);
    } else {
        while ((file = *dirlist++) != NULL) {
            char file_home[MAXPATHLEN];
            restrict_home(file, file_home);
            /* Globbed files bypass ls(), so check the resolved path here. */
            if (file[0] != '-' && !check_gpath(file_home))
                continue;
            if (file[0] == '-' || stat(file_home, &st) < 0) {
                if (file[0] == '-' && *dirlist == NULL && transflag == 0) {
                    if (ls_connected == 0) {
                        transflag = TRANSFLAG_DIRLIST;
                        int res = dataconn("file listing", (off_t) - 1, DATA_CONN_DIRECTION_DIRLIST, NULL, NULL);
                        if (res == -1)
                            goto globfree;
                        ls_connected = 1;
                        urgcatch_active = URGCATCH_LIST;
                        gl_activate_buffer(&data_conn, 1);
                    }
                    ls(&data_conn, file, nls);
                    gl_flush(&data_conn);
                    online[PID].bytes_xfer = byte_count;
                    show_stats(0);
                    online[PID].bytes_txfer = online[PID].bytes_xfer = byte_count = 0;
                    goto done;
                }
                perror_reply(550, file);
                goto done;
            }

            if ((st.st_mode & S_IFMT) == S_IFREG) {
                if (ls_connected == 0) {
                    transflag = TRANSFLAG_DIRLIST;
                    int res = dataconn("file listing", (off_t) - 1, DATA_CONN_DIRECTION_DIRLIST, NULL, NULL);
                    if (res == -1)
                        goto globfree;
                    ls_connected = 1;
                    urgcatch_active = URGCATCH_LIST;
                    gl_activate_buffer(&data_conn, 1);
                }
                char sfile[MAXPATHLEN];
                gl_trunc_strcpy(sfile, file, sizeof(sfile));
                for (int i = 0; sfile[i]; i++) {
                    if (iscntrl((unsigned char) sfile[i]))
                        sfile[i] = '?';
                }
                gl_printf(&data_conn, "%s%s\n", sfile, type == TYPE_A ? "\r" : "");
                byte_count += strlen(sfile) + 1;
                continue;
            } else if ((st.st_mode & S_IFMT) != S_IFDIR)
                continue;

            if ((dirp = opendir(file_home)) == NULL)
                continue;

            {
                int dfd = dirfd(dirp);
                dir_acl_filter_free(&dir_filter);
                dir_acl_filter_init(&dir_filter, file_home);

                if (dir_filter.fallback || dir_filter.priv_default || dir_filter.priv_count > 0) {
                    while ((dir = readdir(dirp)) != NULL) {
                        char nbuf[MAXPATHLEN];
                        /* skip . and .. */
                        if (dir->d_name[0] == '.' && (!(dir->d_name[1]) || (dir->d_name[1] == '.' && !(dir->d_name[2]))))
                            continue;

                        if (!dir_filter.fallback) {
                            if (!dir_acl_filter_allow(&dir_filter, dir->d_name))
                                continue;
                        } else {
                            if (strlen(file_home) + strlen(dir->d_name) + 2 > MAXPATHLEN)
                                continue;
                            attach(nbuf, file_home, dir->d_name);
                            if (!check_gpath(nbuf))
                                continue;
                            if (!check_lfile(dir->d_name, nbuf))
                                continue;
                        }

                        if (!simple) {
#ifdef DT_REG
                            if (dir->d_type == DT_REG) {
                                /* known regular file from dirent */
                            } else if (dir->d_type == DT_UNKNOWN || dir->d_type == DT_LNK) {
                                if (dfd >= 0) {
                                    if (fstatat(dfd, dir->d_name, &st, 0) != 0 || !S_ISREG(st.st_mode))
                                        continue;
                                } else {
                                    if (strlen(file) + strlen(dir->d_name) + 2 > MAXPATHLEN)
                                        continue;
                                    attach(nbuf, file, dir->d_name);
                                    if (stat(nbuf, &st) != 0 || !S_ISREG(st.st_mode))
                                        continue;
                                }
                            } else {
                                continue;
                            }
#else
                            if (dfd >= 0) {
                                if (fstatat(dfd, dir->d_name, &st, 0) != 0 || !S_ISREG(st.st_mode))
                                    continue;
                            } else {
                                if (strlen(file) + strlen(dir->d_name) + 2 > MAXPATHLEN)
                                    continue;
                                attach(nbuf, file, dir->d_name);
                                if (stat(nbuf, &st) != 0 || !S_ISREG(st.st_mode))
                                    continue;
                            }
#endif
                        }

                        if (strlen(file) + strlen(dir->d_name) + 2 > MAXPATHLEN)
                            continue;
                        attach(nbuf, file, dir->d_name);

                        if (ls_connected == 0) {
                            transflag = TRANSFLAG_DIRLIST;
                            int res = dataconn("file listing", (off_t) - 1, DATA_CONN_DIRECTION_DIRLIST, NULL, NULL);
                            if (res == -1) {
                                dir_acl_filter_free(&dir_filter);
                                closedir(dirp);
                                dirp = NULL;
                                goto globfree;
                            }
                            ls_connected = 1;
                            urgcatch_active = URGCATCH_LIST;
                            gl_activate_buffer(&data_conn, 1);
                        }
                        char sname[MAXPATHLEN];
                        const char *rawname = (nbuf[0] == '.' && nbuf[1] == '/') ? &nbuf[2] : nbuf;
                        gl_trunc_strcpy(sname, rawname, sizeof(sname));
                        for (int i = 0; sname[i]; i++) {
                            if (iscntrl((unsigned char) sname[i]))
                                sname[i] = '?';
                        }
                        gl_printf(&data_conn, "%s%s\n", sname, type == TYPE_A ? "\r" : "");
                        byte_count += strlen(sname) + 1;
                    }
                }
                dir_acl_filter_free(&dir_filter);
            }
            (void) closedir(dirp);
            dirp = NULL;
        }
        if (ls_connected == 0) {
            stringreply(550, 254, 0);
            /*reply(550, "No files found."); */
            goto done;
        }                       /*else if (ferror(out) != 0) {
                                   perror_reply(550, "Data connection");
                                   goto done;
                                   } */
    }
    gl_flush(&data_conn);
    online[PID].bytes_xfer = byte_count;
    show_stats(0);
    online[PID].bytes_txfer = online[PID].bytes_xfer = byte_count = 0;
  done:
    urgcatch_active = URGCATCH_NONE;
    dir_acl_filter_free(&dir_filter);

    if (ls_connected) {
        gl_activate_buffer(&data_conn, 0);
    }

    // close data conn or listening conn
    gl_close_data();

    if (dirp != NULL)
        (void) closedir(dirp);
  globfree:
    urgcatch_active = URGCATCH_NONE;
    transflag = TRANSFLAG_EMPTY;
    if (sdirlist) {
        blkfree(sdirlist);
        free(sdirlist);
    }
}

void statfilecmd(char *filename)
{
    int color = usecolor;
    char sfilename[MAXPATHLEN];

    usecolor = 0;               /* Colors not allowed */
    gl_trunc_strcpy(sfilename, filename, sizeof(sfilename));
    for (int i = 0; sfilename[i]; i++) {
        if (iscntrl((unsigned char) sfilename[i]))
            sfilename[i] = '?';
    }
    //stringreply(213, 255, 1, filename);
    lreply_always(213, "status of %s:", sfilename);
    ls(&ctrl_conn, filename, 0);
    gl_flush(&ctrl_conn);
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
            gl_trunc_strcpy(dest, workbuf, MAXPATHLEN);
            return (dest);
        }
    }
    /* if all else fails, return the homedir */
    gl_trunc_strcpy(dest, home, MAXPATHLEN);
    return (dest);
}

int check_home(const char *dirpath)
{
    size_t len = strlen(home);
    if (strncmp(dirpath, home, len) != 0)
        return 0;
    /* home ending in '/' (incl. "/") already carries the boundary */
    if (len && home[len - 1] == '/')
        return 1;
    /* require a path-component boundary: accept only home itself or a true
     * descendant (home + '/'...), so '/home/bob' does not match '/home/bob2' */
    char c = dirpath[len];
    return (c == '/' || c == '\0');
}
