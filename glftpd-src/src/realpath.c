#include <config.h>

#include <sys/param.h>
#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifndef MAXSYMLINKS
#define MAXSYMLINKS 10
#endif

extern char *home;
extern char currentdir[];

extern void attach(char *dest,const char *dirname, const char *name);
extern int delay_signaling();
extern int enable_signaling();

/*char *real_path(const char *path, char *resolved); */
int symlinkcount = 0;

void gl_readlink(char *source, char *dest, int dest_size) {
  char sourcebuf[MAXPATHLEN], tempbuf[MAXPATHLEN];
  char *nextpathptr, *ptr;

  memset(dest, 0, dest_size);
  dest[0] = '/'; /*add slash to beginning of dest */
  ptr = source + strlen(source) - 1;  /* position at end */
  if (*ptr == '/') *ptr = '\0';  /* remove last slash */
  if (*source == '/') source++;  /* skip first slash */
  strncpy(sourcebuf, source, sizeof(sourcebuf)); /* copy source to sourcebuf */

  nextpathptr = strchr(sourcebuf, '/');
  if (nextpathptr)  /* more than one component */
    *nextpathptr++ = '\0';  /* separate them and point to next component */

  while (sourcebuf[0]) {  /* while the component isn't null */
    strncat(dest, sourcebuf, dest_size - strlen(dest) - 1); /* append component to dest */
    memset(tempbuf, 0, sizeof(tempbuf));
    if (readlink(dest, tempbuf, sizeof(tempbuf)) <= 0) { /* dest is a link? - no */
      strncat(dest, "/", dest_size - strlen(dest) - 1); /* add slash to end of dest */
      if (nextpathptr)  /* if there is another component */
        strcpy(sourcebuf, nextpathptr); /* put it at the beginning of sourcebuf */
    } else if (tempbuf[0] == '/') {  /* if dest is an absolute link */
      symlinkcount++;
      gl_readlink(tempbuf, dest, dest_size); /* use recursion to resolve tempbuf into dest */
/*      strncat(dest, "/", dest_size - strlen(dest) - 1);*/ /* add slash to end of dest */
      if (nextpathptr)  /* if there is another component */
        strcpy(sourcebuf, nextpathptr); /* put it at the beginning of sourcebuf */
    } else { /* if relative link */
      symlinkcount++;
      /* create new sourcebuf: relativelink/restofsourcebuf */
      if (nextpathptr) {  /* if there is another component, append rest of sourcebuf to tempbuf */
        strncat(tempbuf, "/", sizeof(tempbuf) - strlen(tempbuf) - 1);
        strncat(tempbuf, nextpathptr, sizeof(tempbuf) - strlen(tempbuf) - 1);
      }
      strncpy(sourcebuf, tempbuf, sizeof(sourcebuf)); /* replace sourcebuf */
      nextpathptr = sourcebuf; /* start at the beginning */

      ptr = dest + strlen(dest) - 1;  /* find end of dest */
      while (ptr > dest && *ptr && *ptr != '/') /* find beginning of component */
        ptr--;
      *++ptr = '\0'; /* erase it, to be replaced by link that's now in sourcebuf */
    }
    if (!nextpathptr || sourcebuf[0] == '\0') break; /* no more components in sourcebuf */
    if (symlinkcount > MAXSYMLINKS) {
      strcpy(dest, "/toomanysymlinks");
      return;
    }

    //fixes symlink ending with /
    while ((ptr = strstr(sourcebuf,"//")) != NULL)
    {
 	   *ptr = 0;
           strcat(ptr,ptr+1);
    }

    /* now copy next component to tempbuf */
    nextpathptr = strchr(sourcebuf, '/');
    if (nextpathptr)  /* more than one component */
      *nextpathptr++ = '\0';  /* separate them and point to next one */
    /* else only one more component left, so nextpathptr should stay null */

  }  /* while */

}

char * gl_real_path(const char *pathname, char *result, int sresolv) {
/* NOTE: size of result should always be >= MAXPATHLEN  !!! */
	const char *ptr = pathname;
	char *workptr, *workptr2, *pathptr, tempbuf[MAXPATHLEN];

	symlinkcount = 0;
	/* Add the realpath to whats been given */  
	if (ptr[0] == '/') {
		while(*ptr == '/') ptr++;
		pathptr = (char *) alloca(strlen(home) + strlen(ptr) + 2);
		attach(pathptr, home, ptr);
	}  else {
		pathptr = (char *) alloca(strlen(currentdir) + strlen(ptr) + 2);
		attach(pathptr, currentdir, ptr); 
	} 

	/* Check if there are any symlinks and if so, resolve them if sresolv is true */
	if (sresolv) {
	    gl_readlink(pathptr, tempbuf, sizeof(tempbuf));
	    pathptr = tempbuf;
	}
	
	/* Remove '/./' and '/../' from the path */ 
	while ((workptr = strstr(pathptr,"/../")) != NULL) { 
	    *workptr = 0; /* remove the first / from /../ */
	    workptr += 3;
	    workptr2 = strrchr(pathptr,'/');
	    if (workptr2 == NULL || /* couldn't find a slash - replace from the beginning */
	        workptr2 < pathptr + strlen(home)) /* we're outside of homedir */
	      workptr2 = pathptr + strlen(home);
	    if (workptr > workptr2)  /* stuff to copy is further down the buffer */
              strcpy(workptr2, workptr); /* same-buffer copy */
	}
	while ((workptr = strstr(pathptr,"/./")) != NULL) { 
	    *workptr = 0;
	    strcat(workptr,workptr+2);
	}
	
	workptr = pathptr + strlen(pathptr) - 1;  /* position at the end */
	while (workptr > pathptr && *workptr == '/')
	  *workptr-- = '\0';   /* remove trailing slashes */

	strncpy(result, pathptr, MAXPATHLEN);
	return (result); 
}

/*char * wu_real_path(const char *pathname, char *result) {
	const char *ptr = pathname;
	register char *path;

	if (ptr[0] == '/') {
		while(*ptr == '/') ptr++;
		path = (char *) alloca(strlen(home) + strlen(ptr) + 2);
		attach(path, home, ptr);
		ptr = path;
	} 
	real_path(ptr, result);
	return (result);
}

/*
 * Find the real name of path, by removing all ".", ".." and symlink
 * components.  Returns (resolved) on success, or (NULL) on failure,
 * in which case the path which caused trouble is left in (resolved).
 */
/*char *real_path(const char *path, char *resolved) {
	struct stat sb;
	int fd, n, rootd, serrno;
	char *p, *q, wbuf[MAXPATHLEN];
	int symlinks = 0;
	int resultcode;
#ifdef HAS_NO_FCHDIR
/* AIX Has no fchdir() so we hope the getcwd() call doesn't overrun the buffer! */
/*	char cwd[MAXPATHLEN+1];
	char *pcwd;
#endif

	/* Save the starting point. */
/*	errno = 0;
#ifdef HAS_NO_FCHDIR
	pcwd = getcwd(cwd, sizeof (cwd));
#else
	fd = open(".", O_RDONLY);
#endif
	if (EACCES == errno) {
		uid_t userid = geteuid();
		delay_signaling(); /* we can't allow any signals while euid==0: kinch */
/*		seteuid(0);
#ifdef HAS_NO_FCHDIR
		pcwd = getcwd(cwd, sizeof (cwd));
#else
		fd = open(".", O_RDONLY);
#endif
		seteuid(userid);
		enable_signaling(); /* we can allow signals once again: kinch */
/*	}
#ifdef HAS_NO_FCHDIR
	if (pcwd == NULL)
#else
	if (fd < 0)
#endif
	{
		(void)strcpy(resolved, ".");
		return (NULL);
	}

	/*
	 * Find the dirname and basename from the path to be resolved.
	 * Change directory to the dirname component.
	 * lstat the basename part.
	 *     if it is a symlink, read in the value and loop.
	 *     if it is a directory, then change to that directory.
	 * get the current directory name and append the basename.
	 */
/*	(void)strncpy(resolved, path, MAXPATHLEN - 1);
	resolved[MAXPATHLEN - 1] = '\0';
loop:
	q = strrchr(resolved, '/');
	if (q != NULL) {
		p = q + 1;
		if (q == resolved)
			q = "/";
		else {
			do {
				--q;
			} while (q > resolved && *q == '/');
			q[1] = '\0';
			q = resolved;
		}
		errno = 0;
		resultcode = chdir(q);
		if (EACCES == errno) {
			uid_t userid = geteuid();
			delay_signaling(); /* we can't allow any signals while euid==0: kinch */
/*			seteuid(0);
			errno = 0;
			resultcode = chdir(q);
			seteuid(userid);
			enable_signaling(); /* we can allow signals once again: kinch */
/*		}
		if (resultcode < 0)
			goto err1;
	} else
		p = resolved;

	/* Deal with the last component. */
/*	if (*p != '\0') {
		errno = 0;
		resultcode = lstat(p, &sb);
		if (EACCES == errno) {
			uid_t userid = geteuid();
			delay_signaling(); /* we can't allow any signals while euid==0: kinch */
/*			seteuid(0);
			errno = 0;
			resultcode = lstat(p, &sb);
			seteuid(userid);
			enable_signaling(); /* we can allow signals once again: kinch */
/*		}
		if (resultcode == 0) {
			if (S_ISLNK(sb.st_mode)) {
				if (++symlinks > MAXSYMLINKS) {
					errno = ELOOP;
					goto err1;
				}
				errno = 0;
{
size_t len = strlen (p);
char *tmp = calloc (len + 1, sizeof (char));
if (tmp == 0) {
  serrno = errno;
  goto err1;
  }
strcpy (tmp, p);
p = tmp;
}
				n = readlink(p, resolved, MAXPATHLEN);
				if (EACCES == errno) {
					uid_t userid = geteuid();
					delay_signaling(); /* we can't allow any signals while euid==0: kinch */
/*					seteuid(0);
					errno = 0;
					n = readlink(p, resolved, MAXPATHLEN);
					seteuid(userid);
					enable_signaling(); /* we can allow signals once again: kinch */
/*				}
				if (n < 0) {
free (p);
					goto err1;
}
free (p);
				resolved[n] = '\0';
				goto loop;
			}
			if (S_ISDIR(sb.st_mode)) {
				errno = 0;
				resultcode = chdir(p);
				if (EACCES == errno) {
					uid_t userid = geteuid();
					delay_signaling(); /* we can't allow any signals while euid==0: kinch */
/*					seteuid(0);
					errno = 0;
					resultcode = chdir(p);
					seteuid(userid);
					enable_signaling(); /* we can allow signals once again: kinch */
/*				}
				if (resultcode < 0)
					goto err1;
				p = "";
			}
		}
	}

	/*
	 * Save the last component name and get the full pathname of
	 * the current directory.
	 */
/*	(void)strcpy(wbuf, p);
	errno = 0;
	resultcode = getcwd(resolved, MAXPATHLEN) == NULL ? 0 : 1;
	if (EACCES == errno) {
		uid_t userid = geteuid();
		delay_signaling(); /* we can't allow any signals while euid==0: kinch */
/*		seteuid(0);
		errno = 0;
		resultcode = getcwd(resolved, MAXPATHLEN) == NULL ? 0 : 1;
		seteuid(userid);
		enable_signaling(); /* we can allow signals once again: kinch */
/*	}
	if (resultcode == 0)
		goto err1;

	/*
	 * Join the two strings together, ensuring that the right thing
	 * happens if the last component is empty, or the dirname is root.
	 */
/*	if (resolved[0] == '/' && resolved[1] == '\0')
		rootd = 1;
	else
		rootd = 0;

	if (*wbuf) {
		if (strlen(resolved) + strlen(wbuf) + rootd + 1 > MAXPATHLEN) {
			errno = ENAMETOOLONG;
			goto err1;
		}
		if (rootd == 0)
			(void)strcat(resolved, "/");
		(void)strcat(resolved, wbuf);
	}

	/* Go back to where we came from. */
/*	errno = 0;
#ifdef HAS_NO_FCHDIR
	resultcode = chdir(cwd);
#else
	resultcode = fchdir(fd);
#endif
	if (EACCES == errno) {
		uid_t userid = geteuid();
		delay_signaling(); /* we can't allow any signals while euid==0: kinch */
/*		seteuid(0);
		errno = 0;
#ifdef HAS_NO_FCHDIR
		resultcode = chdir(cwd);
#else
		resultcode = fchdir(fd);
#endif
		seteuid(userid);
		enable_signaling(); /* we can allow signals once again: kinch */
/*	}
	if (resultcode < 0) {
		serrno = errno;
		goto err2;
	}

#ifndef HAS_NO_FCHDIR
	/* It's okay if the close fails, what's an fd more or less? */
/*	(void)close(fd);
#endif
	return (resolved);

err1:	serrno = errno;
#ifdef HAS_NO_FCHDIR
	(void)chdir(cwd);
#else
	(void)fchdir(fd);
#endif
	if (EACCES == errno) {
		uid_t userid = geteuid();
		delay_signaling(); /* we can't allow any signals while euid==0: kinch */
/*		seteuid(0);
#ifdef HAS_NO_FCHDIR
		(void)chdir(cwd);
#else
		(void)fchdir(fd);
#endif
		seteuid(userid);
		enable_signaling(); /* we can allow signals once again: kinch */
/*	}
#ifdef HAS_NO_FCHDIR
err2:	errno = serrno;
#else
err2:	(void)close(fd);
	errno = serrno;
#endif
	return (NULL);
}
*/
