CC = gcc
CFLAGS=-O3
LDFLAGS= -static

OBJS 	= stats.o \
	userfile.o 

stats: 	${OBJS} 
	${CC} ${LDFLAGS} -o $@ ${OBJS}
	strip stats

clean:
	rm -f *.o stats