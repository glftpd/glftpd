#pragma once
#include <signal.h>

#ifndef sighandler_t
    typedef void (*sighandler_t)(int);
#endif
     
void check_sigalrm(void);
void toolong(int);
