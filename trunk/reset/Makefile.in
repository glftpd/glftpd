CC = gcc
CFLAGS= -O2 -static
LDFLAGS=
LIBES= 
OBJS 	= reset.o \
	userfile.o \
	acl.o \
	snprintf.o \
	compare.o 

reset:  ${OBJS} 
	${CC} ${CFLAGS} ${LDFLAGS} -o $@ ${OBJS} ${LIBES}
	strip $@

clean:
	rm -f *.o reset
