CC = gcc
CFLAGS= -O2 -static 
LDFLAGS=
LIBES= 
OBJS 	= nuker.o \
	userfile.o \
	pwent.o \
	acl.o \
	flags.o \
	glob.o \
	realpath.o \
	logwtmp.o \
	reply.o \
	dirlog.o \
	nukelog.o \
	nuke.o \
	unnuke.o \
	vers.o

nuker:  ${OBJS} 
	${CC} ${CFLAGS} ${LDFLAGS} -o $@ ${OBJS} ${LIBES}
	strip $@
 
clean: 
		rm -f *.o nuker
