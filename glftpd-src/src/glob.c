#include <config.h>
#include <ctype.h>
//#include <pwd.h>
#include <userfile.h>
#include <sys/param.h>
#include <sys/stat.h>

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "headers.h"

#define OUR_ARG_MAX sysconf(_SC_ARG_MAX)
#define	QUOTE 0200
#define	TRIM 0177
#define	eq(a,b)		(strcmp(a, b)==0)
#define	GAVSIZ		(OUR_ARG_MAX/6)
#define	isdir(d)	((d.st_mode & S_IFMT) == S_IFDIR)
static char **gargv;            /* Pointer to the (stack) arglist */
static int gargc;               /* Number args in gargv */
static int gnleft;
static short gflag;
#define MAX_BRACE_DEPTH 32      /* NV hardening: bound expand()/execbrc() brace-nesting recursion */
#define MAX_GLOB_WORK 8192      /* Bound aggregate brace branches and probes per request */
static int brace_depth;
static unsigned int glob_work;
static int glob_budget_active;
static int glob_has_brace;
static int tglob(register char c);
char *globerr = NULL;
char *home = NULL;

static char *strspl(register char *cp, register char *dp);
static char **copyblk(register char **v);
static void acollect(register char *as);
static void collect(register char *as);
static int amatch(register char *s, register char *p);
static void Gcat(register char *s1, register char *s2);
static int execbrc(char *p, char *s);
static void addpath(char c);
static void expand(char *as);
static void matchdir(char *pattern);
static int globstep(void);
static int has_glob_brace(register char *pattern);
static void sort(void);
static void rscan(register char **t, int (*f)(char));
static void ginit(char **agargv);

int any(register int c, register char *s);
int letter(register char);
int digit(register char);
static int globcnt;
int match(char *s, char *p);
char *globchars = "`{[*?";
static char *gpath, *gpathp, *lastgpathp;
static int globbed;
static char *entp;
static char **sortbas;

char **ftpglob(register char *v)
{
    static char agpath[BUFSIZ];    /* GL-31: static so gpath does not dangle after ftpglob() returns */
    char *agargv[GAVSIZ];
    char *vv[2];
    vv[0] = v;
    vv[1] = 0;
    gflag = 0;
    rscan(vv, tglob);
    if (gflag == 0) {
        vv[0] = strspl(v, "");
        return (copyblk(vv));
    }
    globerr = 0;
    brace_depth = 0;
    glob_work = 0;
    glob_has_brace = has_glob_brace(v);
    gpath = agpath;
    gpathp = gpath;
    *gpathp = 0;
    lastgpathp = &gpath[sizeof agpath - 2];
    ginit(agargv);
    globcnt = 0;
    glob_budget_active = 1;
    collect(v);
    glob_budget_active = 0;
    if (globcnt == 0 && (gflag & 1)) {
        blkfree(gargv), gargv = 0;
        return (0);
    } else
        return (gargv = copyblk(gargv));
}

static void ginit(char **agargv)
{
    agargv[0] = 0;
    gargv = agargv;
    sortbas = agargv;
    gargc = 0;
    gnleft = OUR_ARG_MAX - 4;
}

static void collect(register char *as)
{
    if (eq(as, "{") || eq(as, "{}")) {
        Gcat(as, "");
        sort();
    } else
        acollect(as);
}

static void acollect(register char *as)
{
    register int ogargc = gargc;
    gpathp = gpath;
    *gpathp = 0;
    globbed = 0;
    expand(as);
    if (gargc != ogargc)
        sort();
}

static void sort()
{
    register char **p1, **p2, *c;
    char **Gvp = &gargv[gargc];

    /* don't try to sort nothing and prevent NULL-1 in the while-loop */
    if (!Gvp)
        return;

    p1 = sortbas;
    while (p1 < Gvp - 1) {
        p2 = p1;
        while (++p2 < Gvp)
            if (strcmp(*p1, *p2) > 0)
                c = *p1, *p1 = *p2, *p2 = c;
        p1++;
    }
    sortbas = Gvp;
}

static void expand(char *as)
{
    register char *cs;
    register char *sgpathp, *oldcs;
    struct stat stb;
    if (glob_budget_active && globerr != NULL)
        return;
    sgpathp = gpathp;
    if (*as == '~')             /* we don't do homedirs */
        *as = '/';
    cs = as;

/*	if (*cs == '~' && gpathp == gpath) {
		addpath('~');
		for (cs++; letter(*cs) || digit(*cs) || *cs == '-';)
			addpath(*cs++);
		if (!*cs || *cs == '/') {
			if (gpathp != gpath + 1) {
				*gpathp = 0;
				if (gethdir(gpath + 1))
					globerr = "Unknown user name after ~";
				(void) strcpy(gpath, gpath + 1);
			} else
				(void) strcpy(gpath, home);
			gpathp = strend(gpath);
		}
	} */
    while (!any(*cs, globchars)) {
        if (*cs == 0) {
            if (!globbed)
                Gcat(gpath, "");

            else if (stat(gpath, &stb) >= 0) {
                Gcat(gpath, "");
                globcnt++;
            }
            goto endit;
        }
        addpath(*cs++);
    }
    oldcs = cs;
    while (cs > as && *cs != '/')
        cs--, gpathp--;
    if (*cs == '/')
        cs++, gpathp++;
    *gpathp = 0;
    if (*oldcs == '{') {
        if (++brace_depth > MAX_BRACE_DEPTH) {  /* NV hardening: bounded brace-nesting cap */
            brace_depth--;
            globerr = "Illegal arguments.";
            goto endit;
        }
        (void) execbrc(cs, ((char *) 0));
        brace_depth--;
        return;
    }
    matchdir(cs);
  endit:gpathp = sgpathp;
    *gpathp = 0;
}

static void matchdir(char *pattern)
{
    struct stat stb;
    DIR *dirptr;
    register struct dirent *dp;
    dirptr = opendir(*gpath == '\0' ? "." : gpath);
    if (dirptr == NULL) {
        if (globbed)
            return;
        goto patherr2;
    }
    if (stat(*gpath == '\0' ? "." : gpath, &stb) < 0)
        goto patherr1;
    if (!isdir(stb)) {
        errno = ENOTDIR;
        goto patherr1;
    }
    while ((!glob_budget_active || globerr == NULL) && (dp = readdir(dirptr)) != NULL) {
        if (glob_budget_active && glob_has_brace && !globstep())
            break;
        if (dp->d_ino == 0)
            continue;
        if (match(dp->d_name, pattern)) {
            Gcat(gpath, dp->d_name);
            globcnt++;
        }
    }
    closedir(dirptr);
    return;
  patherr1:
    closedir(dirptr);
  patherr2:
    globerr = "Bad directory components";
}

static int execbrc(char *p, char *s)
{
    char restbuf[BUFSIZ + 2];
    register char *pe, *pm, *pl;
    int brclev = 0;
    char *lm, savec, *sgpathp;
    if (glob_budget_active && globerr != NULL)
        return (0);
    for (lm = restbuf; *p != '{'; *lm++ = *p++)
        continue;
    for (pe = ++p; *pe; pe++)
        switch (*pe) {
        case '{':
            brclev++;
            continue;
        case '}':
            if (brclev == 0)
                goto pend;
            brclev--;
            continue;
        case '[':
            for (pe++; *pe && *pe != ']'; pe++)
                continue;
            if (!*pe)           /* GL-32: unterminated '[' inside '{...}'; don't run pe past NUL */
                pe--;
            continue;
        }
  pend:brclev = 0;
    for (pl = pm = p; pm <= pe; pm++)
        switch (*pm & (QUOTE | TRIM)) {
        case '{':
            brclev++;
            continue;
        case '}':
            if (brclev) {
                brclev--;
                continue;
            }
            goto doit;
        case ',' | QUOTE:
        case ',':
            if (brclev)
                continue;
          doit:if (!globstep())
                return (0);
            savec = *pm;
            *pm = 0;
            (void) strcpy(lm, pl);
            (void) strcat(restbuf, *pe ? pe + 1 : pe);   /* GL-32: don't read past NUL */
            *pm = savec;
            if (s == 0) {
                sgpathp = gpathp;
                expand(restbuf);
                gpathp = sgpathp;
                *gpathp = 0;
            } else if (amatch(s, restbuf))
                return (1);
            if (glob_budget_active && globerr != NULL)
                return (0);
            sort();
            pl = pm + 1;
            if (brclev)
                return (0);
            continue;
        case '[':
            for (pm++; *pm && *pm != ']'; pm++)
                continue;
            if (!*pm)
                pm--;
            continue;
        }
    if (brclev) {
        if (pm > pe)        /* GL-32: unterminated '{' left pm past the buffer */
            pm = pe;
        goto doit;
    }
    return (0);
}

int match(char *s, char *p)
{
    register int c;
    register char *sentp;
    char sglobbed = globbed;
    if (*s == '.' && *p != '.')
        return (0);
    sentp = entp;
    entp = s;
    c = amatch(s, p);
    entp = sentp;
    globbed = sglobbed;
    return (c);
}

static int amatch(register char *s, register char *p)
{
    register int scc;
    int ok, lc;
    char *sgpathp;
    struct stat stb;
    int c, cc;
    globbed = 1;
    for (;;) {
        scc = *s++ & TRIM;
        switch (c = *p++) {
        case '{':
            if (glob_budget_active) {
                if (++brace_depth > MAX_BRACE_DEPTH) {
                    brace_depth--;
                    globerr = "Illegal arguments.";
                    return (0);
                }
            }
            c = execbrc(p - 1, s - 1);
            if (glob_budget_active)
                brace_depth--;
            return (c);
        case '[':
            ok = 0;
            lc = 077777;
            while ((cc = *p++)) {
                if (cc == ']') {
                    if (ok)
                        break;
                    return (0);
                }
                if (cc == '-' && *p && *p != ']') {    /* GL-13: '-' at class end is literal; don't read past NUL */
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
                return (1);
            if (*p == '/') {
                p++;
                goto slash;
            }
            s--;

            do {
                if (amatch(s, p))
                    return (1);
            } while (*s++);
            return (0);
        case 0:
            return (scc == 0);
        default:
            if (c != scc)
                return (0);
            continue;
        case '?':
            if (scc == 0)
                return (0);
            continue;
        case '/':
            if (scc)
                return (0);
          slash:
            if (gpath == 0)     /* GL-31: standalone match() (ip/acl/dupe) has no glob
                                   path buffer; the filesystem walk below would deref
                                   NULL. Treat as no-match instead of crashing. */
                return (0);
            s = entp;
            sgpathp = gpathp;
            while (*s)
                addpath(*s++);
            addpath('/');
            if (stat(gpath, &stb) == 0 && isdir(stb)) {
                if (*p == 0) {
                    Gcat(gpath, "");
                    globcnt++;
                } else
                    expand(p);
            }
            gpathp = sgpathp;
            *gpathp = 0;
            return (0);
        }
    }
}


/*static int Gmatch(register char *s, register char *p)
{
    register int scc;
    int ok, lc;
    int c, cc;

    for (;;) {
	scc = *s++ & TRIM;
	switch (c = *p++) {

	case '[':
	    ok = 0;
	    lc = 077777;
	    while ((cc = *p++)) {
		if (cc == ']') {
		    if (ok)
			break;
		    return (0);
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
		return (1);
	    for (s--; *s; s++)
		if (Gmatch(s, p))
		    return (1);
	    return (0);

	case 0:
	    return (scc == 0);

	default:
	    if ((c & TRIM) != scc)
		return (0);
	    continue;

	case '?':
	    if (scc == 0)
		return (0);
	    continue;

	}
    }
}*/
static void Gcat(register char *s1, register char *s2)
{
    register int len = strlen(s1) + strlen(s2) + 1;
    if (len >= gnleft || gargc >= GAVSIZ - 1)
        globerr = "Arguments too long";

    else {
        gargc++;
        gnleft -= len;
        gargv[gargc] = 0;
        gargv[gargc - 1] = strspl(s1, s2);
    }
}

static int globstep(void)
{
    if (!glob_budget_active)
        return (1);
    if (globerr != NULL)
        return (0);
    if (++glob_work > MAX_GLOB_WORK) {
        globerr = "Glob expansion work limit exceeded";
        return (0);
    }
    return (1);
}

static int has_glob_brace(register char *pattern)
{
    register unsigned char *p = (unsigned char *) pattern;
    int in_class = 0;
    while (*p) {
        if (*p & QUOTE) {
            p++;
            continue;
        }
        switch (*p & TRIM) {
        case '[':
            if (!in_class)
                in_class = 1;
            break;
        case ']':
            if (in_class)
                in_class = 0;
            break;
        case '{':
            if (!in_class)
                return (1);
            break;
        }
        p++;
    }
    return (0);
}

static void addpath(char c)
{
    if (gpathp >= lastgpathp)
        globerr = "Pathname too long";

    else {
        *gpathp++ = c;
        *gpathp = 0;
    }
}

static void rscan(register char **t, int (*f)(char))
{
    register char *p, c;
    while ((p = *t++)) {
        if (f == (void *) tglob) {
            if (*p == '~')
                gflag |= 2;

            else if (eq(p, "{") || eq(p, "{}"))
                continue;
        }
        while ((c = *p++))
            (*f) (c);
    }
}


/*
static scan(register char **t, int (*f)()) {
	register char *p, c;

	while (p = *t++)
		while (c = *p)
			*p++ = (*f)(c);
} */
static int tglob(register char c)
{
    if (any(c, globchars))
        gflag |= c == '{' ? 2 : 1;
    return (c);
}


/*
static
trim(c)
	char c;
{

	return (c & TRIM);
} */
int letter(register char c)
{
    return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c == '_'));
}

int digit(register char c)
{
    return (c >= '0' && c <= '9');
}

int any(register int c, register char *s)
{
    while (*s)
        if (*s++ == c)
            return (1);
    return (0);
}

int blklen(register char **av)
{
    register int i = 0;
    while (*av++)
        i++;
    return (i);
}

char **blkcpy(char **oav, register char **bv)
{
    register char **av = oav;
    while ((*av++ = *bv++))
        continue;
    return (oav);
}

int blkfree(char **av0)
{
    register char **av = av0;
    register char *del_av;
    while (*av) {
        del_av = *av;
        av++;
        free(del_av);
    }
    return 0;
}

char *strspl(register char *cp, register char *dp)
{
    register char *ep = (char *) malloc((unsigned) (strlen(cp) + strlen(dp) + 1));
    if (ep == (char *) 0)
        fatal("Out of memory");
    (void) strcpy(ep, cp);
    (void) strcat(ep, dp);
    return (ep);
}

char **copyblk(register char **v)
{
    register char **nv = (char **) malloc((unsigned) ((blklen(v) + 1) * sizeof(char **)));
    if (nv == (char **) 0)
        fatal("Out of memory");
    return (blkcpy(nv, v));
}


/*static char *strend(register char *cp) {
	while (*cp)
		cp++;
	return (cp);
}
*/
/*
 * Extract a home directory from the password file
 * The argument points to a buffer where the name of the
 * user whose home directory is sought is currently.
 * We write the home directory of the user back there.
 */
/*
gethdir(char *home) {
	register struct passwd *pp = pw_locate(home);

	if (!pp || home + strlen(pp->pw_dir) >= lastgpathp)
		return (1);
	(void) strcpy(home, pp->pw_dir);
	return (0);
}
*/
int comparedir(char *wildcard, char *filename, int csens)
{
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

int compare(const char *wildcard, const char *filename, int csens)
{

/* if csens == 1, this is case-sensitive, so ab and Ab won't match (i think) */
    unsigned char c1, c2, c3 = '\0', c4 = '\0';
    const unsigned char *name = (const unsigned char *) filename;
    const unsigned char *wc = (const unsigned char *) wildcard;
    char *star_string = "*";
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
                if ((strlen((char *) wc) < 5) || (*(wc + 2) != '-') || (*(wc + 4) != ']'))
                    return 0;
                c1 = *(wc + 1);
                c2 = *(wc + 3);
                if (!csens) {
                    c1 = toupper(c1);
                    c2 = toupper(c2);
                    c3 = tolower(c1);
                    c4 = tolower(c2);
                }
                wc += 4;
                break;
            default:
                c1 = c2 = *wc;
                if (!csens) {
                    c1 = c2 = toupper(c1);
                    c3 = c4 = tolower(c1);
                }
            }
            if (csens) {
                while (*name && ((*name < c1) || (*name > c2)))
                    name++;
            } else {
                while (*name && ((*name < c1) || (*name > c2)) && ((*name < c3) || (*name > c4)))
                    name++;
            }
            if (!*name)
                return 0;
            break;
        case '[':
            if ((strlen((char *) wc) < 5) || (*(wc + 2) != '-') || (*(wc + 4) != ']') || (*name < *(wc + 1)) || (*name > *(wc + 3)))
                return 0;
            wc += 4;
            break;
        default:
            if (csens) {
                if (*wc != *name)
                    return 0;
            } else {
                if (tolower((char) *wc) != tolower((char) *name))
                    return 0;
            }
        }
        name++;
        wc++;
    }
    if (csens)
        return (*name == *wc) || (!strcmp((char *) wc, star_string));

    else
        return (tolower(*name) == tolower(*wc)) || (!strcmp((char *) wc, star_string));
}

int statsection_match(char *wildcard, char *path)
{
    char workbuf[MAXPATHLEN * 5], *ptr, *ptr2;
    gl_auto_check_strcpy(workbuf, wildcard, sizeof(workbuf));
    ptr = workbuf;
    while (ptr && *ptr) {       /* will always work first time */
        if ((ptr2 = strstr(ptr, "[:and:]"))) {  /* if it's more than one path then... */
            *ptr2 = '\0';       /* replace [ by \0 */
            ptr2 += 7;          /* point to next path */
        }
        if (compare(ptr, path, 0))      /* ptr is a string with only one path */
            return 1;
        ptr = ptr2;             /* point to next path or become NULL if no next path */
    }
    return 0;
}


/* checks if a string ends correctly with NULL within it's provisioned space,
 * returns 0 if it has a NULL, 1 otherwise
 */
int string_has_no_null(char *str, int len)
{
    while (len--) {
        if (!str[len])
            return 0;
    }
    return 1;
}

void strrep(char *str, char c_old, char c_new)
{
    while (*str) {
        if (*str == c_old)
            *str = c_new;
        ++str;
    }
}
