SSLINCLUDE = -I/include
SSLLIBS    = -L/lib
SSLCFLAG   = -DTLS
SSLLIBES   = -lssl -lcrypto
SSLOBJS    = tlsutil.o x509_to_user.o
CC 	= gcc
IFLAGS 	= -I../include ${SSLINCLUDE} -DOPENSSL_NO_KRB5
LFLAGS 	= ${SSLLIBS}
CFLAGS 	= -O2 -static -fomit-frame-pointer -fno-strength-reduce ${SSLCFLAG} ${IFLAGS} ${LFLAGS}   
LIBES 	= -lcrypt  ${SSLLIBES}  -L/usr/kerberos/lib -lkrb5 -lk5crypto -lcom_err  -ldl
LINTFLAGS	=
LIBC	= 
LKERB 	=

OBJS = 	  ftpd.o realpath.o dirlog.o nukelog.o strings.o dupelog.o \
	  rfc931.o color.o sigfix.o dupe.o ftpcmd.o glob.o \
	  group.o ip.o ls.o newfive.o nuke.o unnuke.o oneliners.o pids.o \
	  popen.o readme.o sitecmd.o acl.o cookie.o remoteadmin.o list.o \
	  userfile.o logs.o zipcheck.o stats.o update.o vers.o\
	  chpasswd.o pwio.o pwent.o encrypt.o grent.o \
	  groupio.o groupadd.o purge.o request.o lastonline.o flags.o \
	  filemode.o ${SSLOBJS}



glftpd:	${OBJS} ${LIBC}
	${CC} ${CFLAGS} -o $@ ${OBJS} ${LIBES}
#	strip glftpd
#	cp -f glftpd /glftpd/bin

clean:
	rm -f *.o glftpd ftpcmd.c

