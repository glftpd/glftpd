SSLINCLUDE =
SSLLIBS    =
SSLCFLAG   =
SSLLIBES   =
SSLOBJS    =
CC 	= gcc -static -D_FILE_OFFSET_BITS=64 -D_LARGEFILE_SOURCE -D_REGEX_RE_COMP -Wall -Wno-format-y2k 
IFLAGS 	= -I../include ${SSLINCLUDE}
LFLAGS 	= ${SSLLIBS}
CFLAGS 	= -O2 -fomit-frame-pointer -fno-strength-reduce ${SSLCFLAG} ${IFLAGS} ${LFLAGS}   
LIBES 	= -lcrypt ${SSLLIBES}
LINTFLAGS	=
LIBC	= 
LKERB 	=

OBJS = 	  ftpd.o realpath.o dirlog.o nukelog.o strings.o dupelog.o \
	  rfc931.o color.o sigfix.o dupe.o ftpcmd.o glob.o \
	  group.o ip.o ls.o newfive.o nuke.o oneliners.o pids.o \
	  popen.o readme.o sitecmd.o acl.o cookie.o remoteadmin.o list.o \
	  userfile.o logs.o zipcheck.o stats.o update.o vers.o\
	  chpasswd.o pwio.o pwent.o encrypt.o grent.o \
	  groupio.o groupadd.o purge.o request.o lastonline.o flags.o \
	  filemode.o groupfile.o copy.o ${SSLOBJS}



glftpd:	${OBJS} ${LIBC}
	${CC} ${CFLAGS} -o $@ ${OBJS} ${LIBES}
#	strip glftpd
	cp -f glftpd /gl/glftpd2/bin/

clean:
	rm -f *.o glftpd ftpcmd.c

