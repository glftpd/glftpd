#pragma once
#include <signal.h>
#include <setjmp.h>

#ifndef sighandler_t
typedef void (*sighandler_t)(int);
#endif

extern sigjmp_buf toolong_jmp;

void check_sigalrm(void);
void toolong(int);
void debug_alarm(const char *function);

void init_toolong(int timeout_max);
void clean_toolong(void);
void try_clean_toolong(void);
void reset_toolong_timer(void);
