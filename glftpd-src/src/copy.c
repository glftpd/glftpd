#include <config.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifdef HAVE_SENDFILE
#ifdef BSD
#include <sys/uio.h>
#else
#include <sys/sendfile.h>
#endif
#endif /* HAVE_SENDFILE */
#include <sys/param.h>
#include <string.h>
#include <dirent.h>
#include <stdio.h>
#include <stdarg.h>
#include <errno.h>

extern void errorlog(char *fmt, ...);
extern void perror_reply(int code, char *string);
extern void lreply(int n, char *fmt, ...);
extern void reply (int n, char *fmt,...);

int filecopy(char *source, char *dest, struct stat *st);
int glcopy(char *source, char *dest);
int glrename(char *source,char *dest);

int filecopy(char *source, char *dest, struct stat *st) {
	int in_fd, out_fd;

	in_fd = open(source, O_RDONLY);
	if(in_fd < 0) {
		perror_reply(550, "filecopy, read failed");
		return 0;
	}

	out_fd = open(dest, O_CREAT|O_WRONLY|O_APPEND);
	if(out_fd < 0) {
		perror_reply(550, "filecopy, write failed");
		return 0;
	}

#ifdef HAVE_SENDFILE
	if(sendfile(out_fd, in_fd, (off_t)0, st->st_size)==-1) {
		perror_reply(550, "filecopy, sendfile failed");
		return 0;
	}
#else
	{
		int bytes;
		char buf[4096];

		while((bytes = read(in_fd,buf,4096)) > 0) {
			if(write(out_fd,buf,bytes)!=bytes) {
				perror_reply(550, "filecopy, short write");
				errorlog("short write copying %s: %s",source,strerror(errno));
				return 0;
			}
		}
		if(bytes < 0) {
			perror_reply(550, "filecopy, error reading");
			return 0;
		}
	}
#endif
	if (chmod(dest, st->st_mode) != 0)
		lreply(550, "CHMOD failed!!");
	if (chown(dest, st->st_uid, st->st_gid) != 0)
		lreply(550, "CHOWN failed!!");

	close(out_fd);
	close(in_fd);

	return 1;
}

/* glcopy() will copy the file or dir with files and subdirs 
 * to the new location. */
int glcopy(char *source, char *dest) {
	DIR *dp;
	struct dirent *dir;
	struct stat st,dest_st;
	char filebuf[MAXPATHLEN];
	char destbuf[MAXPATHLEN];

	if (stat(source, &st) != 0) {
		/* Stat failed, exit with error */
		errorlog("glcopy() stat(%s): %s",source,strerror(errno));
		return 0;
	}

	/* Test if the destination is a dir, if so .. make it if it does not exist */

	if (S_ISDIR(st.st_mode)) { 
		/* The source is a dir */
		if(stat(dest,&dest_st) < 0)
		{
			if(mkdir(dest,st.st_mode) < 0)
			{
				errorlog("mkdir(%s): %s",destbuf,strerror(errno));
				return 0;
			}
			chown(destbuf,st.st_uid,st.st_gid);
		}
		else
			if(!S_ISDIR(dest_st.st_mode))
			{
				errorlog("%s already exists but isn't a directory",destbuf);
				return 0;
			}

		if ((dp = opendir(source)) == NULL)
			return 0;
		while((dir = readdir(dp))) {
			if(strncmp(dir->d_name,".",1)==0 || strncmp(dir->d_name,"..",2)==0)
				continue;
			snprintf(filebuf, MAXPATHLEN, "%s/%s", source, dir->d_name);
			if (stat(filebuf, &st ) != 0) /* this should not happen, but quit with error if it does */
				return 0;
			if (S_ISDIR(st.st_mode)) { /* We have a subdir, run glcopy() for the subdir now */
				snprintf(destbuf, MAXPATHLEN, "%s/%s", dest, dir->d_name);
				glcopy(filebuf, destbuf);
			}
			else
			{
				// 1-level recursion less
				snprintf(destbuf,MAXPATHLEN,"%s/%s",dest,dir->d_name);
				snprintf(filebuf,MAXPATHLEN,"%s/%s",source,dir->d_name);
				if(filecopy(filebuf,destbuf,&st)==0)
					return 0;
			}
		}
	} else {
		/* The source is a file, do a single copy */
		if(filecopy(source, dest, &st)==0)
			return 0;
	}

	return 1;
}

/* glrename() will copy the file or dir with files and subdirs 
 * to the new location and delete the source dir in the process */
int glrename(char *source, char *dest) {
	DIR *dp;
	struct dirent *dir;
	struct stat st,dest_st;
	char filebuf[MAXPATHLEN];
	char destbuf[MAXPATHLEN];

	if (stat(source, &st) != 0) {
		/* Stat failed, exit with error */
		perror_reply(550, "glrename, stat failed");
		return 0;
	}

	/* Test if the destination is a dir, if so .. make it if it does not exist */

	if (S_ISDIR(st.st_mode)) { 
		/* The source is a dir */
		if(stat(dest,&dest_st) < 0) {
			if(mkdir(dest,st.st_mode) < 0) {
				perror_reply(550, "glrename, failed creating the new dir");
				return 0;
			}
			if (chown(dest, st.st_uid, st.st_gid) != 0)
				lreply(550, "CHOWN on dest dir failed!! (%s)", strerror(errno));
		} else {
			if(!S_ISDIR(dest_st.st_mode)) {
				reply(550, "The destination %s already exists but isn't a directory.", destbuf);
				return 0;
			}
		}

		if ((dp = opendir(source)) == NULL)
			return 0;
		while((dir = readdir(dp))) {
			if(strncmp(dir->d_name,".",1)==0 || strncmp(dir->d_name,"..",2)==0)
				continue;
			snprintf(filebuf, MAXPATHLEN, "%s/%s", source, dir->d_name);
			if (stat(filebuf, &st ) != 0)
				return 0;

			if (S_ISDIR(st.st_mode)) 
			{
				snprintf(destbuf, MAXPATHLEN, "%s/%s", dest, dir->d_name);
				if(glrename(filebuf, destbuf)==0)
					return 0;
				rmdir(filebuf);
			} else {
				/* 1-level recursion less */
				snprintf(destbuf,MAXPATHLEN,"%s/%s",dest,dir->d_name);
				snprintf(filebuf,MAXPATHLEN,"%s/%s",source,dir->d_name);
				if(filecopy(filebuf,destbuf,&st)==0)
					return 0;
				if(unlink(filebuf) < 0) {
					errorlog("unlink(%s): %s",filebuf,strerror(errno));
					return 0;
				}
			}
		}
		rmdir(source);
	} else {
		/* The source is a file, do a single copy */
		if(filecopy(source, dest, &st)==0)
			return 0;
		if (unlink(source) < 0) {
			reply(550, "Deletion of the source failed!!");
			return 0;
		}
	}

	return 1;
}
