CC = gcc 
CFLAGS= -O3 -DLINUX
LDFLAGS= -static 
LIBES= -lncurses
OBJS 	= spy.o \
	acl.o \
	menu.o 

gl_spy:  ${OBJS} 
	${CC} ${CFLAGS} ${LDFLAGS} -o $@ ${OBJS} ${LIBES}
	strip $@

clean:
	rm -f *.o gl_spy
