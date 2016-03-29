#include <unistd.h>
#include <stdlib.h>
#include <ctype.h>
#include <string.h>

#include <compare.h>

int comparedir(char *wildcard, char *filename, int csens) {
    char *ptr;
    int compare_result;
    ptr = filename;
    while (*ptr)
	ptr++;
    if (*(ptr - 1) != '/') {
	ptr = (char *) malloc(strlen(filename) + 2);
	if (!ptr)
	    return 0;
	strcpy(ptr, filename);
	compare_result = strlen(ptr);   /* temporary use of compare_result */
	ptr[compare_result] = '/';
	ptr[compare_result + 1] = '\0';
    } else
	ptr = filename;
    compare_result = compare(wildcard, ptr, csens);
    if (ptr != filename)
	free(ptr);
    return compare_result;
}

int compare (char *wildcard, char *filename, int csens) {
    unsigned char c1;
    unsigned char c2;
    unsigned char c3 = '\0';
    unsigned char c4 = '\0';
    unsigned char *name = (unsigned char *) filename;
    unsigned char *wc = (unsigned char *) wildcard;

    if (!*wc)
	return 1;
    while (*name && *wc) {
	switch (*wc) {
	case '?':
	    break;
	case '*':
	    if ((char *) name == filename) {
		if (*filename == '.')
		    return 0;
		name++;
	    }
	    switch (*(++wc)) {
	    case '\0':
		return 1;
	    case '*':
	    case '?':
		c1 = 0;
		c2 = 255;
		break;
	    case '[':
		if ((strlen((char*)wc) < 5) || (*(wc + 2) != '-') || (*(wc + 4) != ']'))
		    return 0;
		c1 = *(wc + 1);
		c2 = *(wc + 3);
		if (!csens) {
		    c1 = toupper (c1);
		    c2 = toupper (c2);
		    c3 = tolower (c1);
		    c4 = tolower (c2);
		}
		wc += 4;
		break;
	    default:
		c1 = c2 = *wc;
		if (!csens) {
		    c1 = c2 = toupper (c1);
		    c3 = c4 = tolower (c1);
		}
	    }
	    if (csens) {
		while (*name && ((*name < c1) || (*name > c2)))
		    name++;
	    } else {
		while (*name && ((*name < c1) || (*name > c2))
		  && ((*name < c3) || (*name > c4)))
		    name++;
	    }
	    if (!*name)
		return 0;
	    break;
	case '[':
	    if ((strlen ((char*)wc) < 5) || (*(wc + 2) != '-') || (*(wc + 4) != ']')
	      || (*name < *(wc + 1)) || (*name > *(wc + 3)))
		return 0;
	    wc += 4;
	    break;
	default:
	    if (csens) {
		if (*wc != *name)
		    return 0;
	    } else {
		if (tolower (*wc) != tolower (*name))
		    return 0;
	    }
	}
	name++;
	wc++;
    }
    if (csens)
	return (*name == *wc) || (!strcmp ((char*)wc, "*"));
    else
	return (tolower (*name) == tolower (*wc)) || (!strcmp ((char*)wc, "*"));
}

int imatch(char *s, char *p) {
    int scc, c, cc, ok, lc;

    for (;;) {
	/* only allow first 128 ASCII chars */
	scc = *s++ & 0x7F;
	switch (c = *p++) {
	case '[':
	    ok = 0;
	    lc = 077777;
	    while ((cc = *p++)) {
		if (cc == ']') {
		    if (ok)
			break;
		    return 0;
		}
		if (cc == '-') {
		    if (lc <= scc && scc <= *p++)
			ok++;
		} else if (scc == (lc = cc))
		    ok++;
	    }
	    if (cc == 0) {
		if (ok)
		    p--;
		else
		    return 0;
	    }
	    continue;
	case '*':
	    if (!*p)
		return 1;
	    s--;
	    do {
		if (imatch(s, p))
		    return 1;
	    } while (*s++);
	    return 0;
	case '?':
	    if (scc == 0)
		return 0;
	    continue;
	case 0:
	    return (scc == 0);
	default:
	    if (c != scc)
		return 0;
	    continue;
	}
    }
}
