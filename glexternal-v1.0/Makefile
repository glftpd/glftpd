#CFLAGS=-Iinclude -O2 -Wall -ggdb
CC=gcc -fstack-protector
CFLAGS=-Iinclude -O2 -fomit-frame-pointer -fstrength-reduce -Wall
LDFLAGS=-static
BINDIR=bin

STRIP=strip -R '.note' -R '.comment' -R '.eh_frame'

NUKER_OBJ=nuker/nuke.o nuker/nuker.o common/userfile.o common/acl.o common/compare.o common/util.o common/realpath.o common/dirlog.o common/flags.o common/logwtmp.o common/nukelog.o
USEREDIT_OBJ=useredit/useredit.o common/acl.o common/userfile.o common/compare.o useredit/menu.o common/util.o common/flags.o
STATS_OBJ=stats/stats.o common/userfile.o common/acl.o common/compare.o common/util.o common/groupfile.o common/flags.o
RESET_OBJ=reset/reset.o common/acl.o common/userfile.o common/compare.o common/util.o common/flags.o
SPY_OBJ=spy/spy.o spy/menu.o common/acl.o common/compare.o common/util.o common/flags.o common/userfile.o

all: $(BINDIR)/reset $(BINDIR)/gl_spy $(BINDIR)/useredit $(BINDIR)/stats $(BINDIR)/nuker $(BINDIR)/glcompile $(BINDIR)/gldump $(BINDIR)/glstrings.bin

common/acl.o: common/acl.c include/acl.h
	$(CC) $(CFLAGS) -c -o $@ common/acl.c

common/userfile.o: common/userfile.c include/userfile.h
	$(CC) $(CFLAGS) -c -o $@ common/userfile.c

common/compare.o: common/compare.c include/compare.h
	$(CC) $(CFLAGS) -c -o $@ common/compare.c

common/groupfile.o: common/groupfile.c include/groupfile.h include/util.h
	$(CC) $(CFLAGS) -c -o $@ common/groupfile.c

common/util.o: common/util.c include/util.h
	$(CC) $(CFLAGS) -c -o $@ common/util.c

common/flags.o: common/flags.c include/flagdefs.h include/acl.h
	$(CC) $(CFLAGS) -c -o $@ common/flags.c


reset/reset.o: reset/reset.c
	$(CC) $(CFLAGS) -c -o $@ reset/reset.c

spy/spy.o: spy/spy.c
	$(CC) $(CFLAGS) -c -o $@ spy/spy.c

spy/menu.o: spy/menu.c
	$(CC) $(CFLAGS) -c -o $@ spy/menu.c

useredit/useredit.o: useredit/useredit.c useredit/userdata.h
	$(CC) $(CFLAGS) -c -o $@ useredit/useredit.c

useredit/menu.o: useredit/menu.c useredit/userdata.h
	$(CC) $(CFLAGS) -c -o $@ useredit/menu.c

stats/stats.o: stats/stats.c stats/stats.h
	$(CC) $(CFLAGS) -c -o $@ stats/stats.c

nuker/nuke.o: nuker/nuke.c
	$(CC) $(CFLAGS) -c -o $@ nuker/nuke.c

nuker/nuker.o: nuker/nuker.c
	$(CC) $(CFLAGS) -c -o $@ nuker/nuker.c

common/realpath.o: common/realpath.c
	$(CC) $(CFLAGS) -c -o $@ common/realpath.c

common/dirlog.o: common/dirlog.c
	$(CC) $(CFLAGS) -c -o $@ common/dirlog.c

common/logwtmp.o: common/logwtmp.c
	$(CC) $(CFLAGS) -c -o $@ common/logwtmp.c

common/nukelog.o: common/nukelog.c
	$(CC) $(CFLAGS) -c -o $@ common/nukelog.c

$(BINDIR)/reset: $(RESET_OBJ) 
	$(CC) $(LDFLAGS) -o $@ $(RESET_OBJ) ; $(STRIP) $@

$(BINDIR)/gl_spy: $(SPY_OBJ) 
	$(CC) $(LDFLAGS) -o $@ $(SPY_OBJ) -lncurses ; $(STRIP) $@

$(BINDIR)/useredit:  $(USEREDIT_OBJ)
	$(CC) $(LDFLAGS) -o $@ $(USEREDIT_OBJ) -lncurses ; $(STRIP) $@

$(BINDIR)/stats: $(STATS_OBJ) 
	$(CC) $(LDFLAGS) -o $@ $(STATS_OBJ) ; $(STRIP) $@

$(BINDIR)/nuker: $(NUKER_OBJ) 
	$(CC) $(LDFLAGS) -o $@ $(NUKER_OBJ) ; $(STRIP) $@

$(BINDIR)/glcompile: glstrings/glcompile.c
	$(CC) $(LDFLAGS) $(CFLAGS) -o $@ glstrings/glcompile.c ; $(STRIP) $@

$(BINDIR)/gldump: glstrings/gldump.c
	$(CC) $(LDFLAGS) $(CFLAGS) -o $@ glstrings/gldump.c ; $(STRIP) $@

$(BINDIR)/glstrings.bin: $(BINDIR)/glcompile glstrings/glstrings.txt
	$(BINDIR)/glcompile glstrings/glstrings.txt $@

clean:
	rm common/*.o reset/*.o spy/*.o useredit/*.o stats/*.o nuker/*.o bin/* 
