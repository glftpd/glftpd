CC = gcc
CFLAGS = -Wall

all: glcompile glstrings.bin

glcompile: glcompile.c
	${CC} ${CFLAGS} -o $@ glcompile.c

glstrings.bin: glstrings.txt
	./glcompile

