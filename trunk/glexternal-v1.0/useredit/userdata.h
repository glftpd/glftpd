#ifndef USERDATA_H_INCLUDED
#define USERDATA_H_INCLUDED

#include <sys/param.h>

struct USERDATA {
	char username[24];
	int  num;
	struct USERDATA *next;
	struct USERDATA *prev;
};

#endif // USERDATA_H_INCLUDED
