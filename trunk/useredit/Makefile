CC = gcc
CFLAGS= -O2 -DTERMCAP_FILE
LDFLAGS= -static
LIBES= -lncurses 
#LIBES= -lcurses
OBJS 	= useredit.o \
	userfile.o \
	acl.o \
	menu.o \
	vers.o

useredit:  ${OBJS} 
	${CC} ${CFLAGS} ${LDFLAGS} -o $@ ${OBJS} ${LIBES}
	strip $@

clean:
	rm -f *.o useredit
