#include <sys/param.h>

struct USERDATA {
	char username[24];
	int  num;
	struct USERDATA *next;
	struct USERDATA *prev;
};
