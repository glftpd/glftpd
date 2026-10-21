#include <config.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>

#include "headers.h"

struct glstringrec {
    int stringnum;
    int textlength;
    int numlines;
};

struct textnode {
    char *text;
    struct textnode *next;
};

struct stringnode {
    int stringnum;
    struct textnode textn;
    struct stringnode *next;
};

struct stringnode *strings_head = NULL;
struct stringnode *strings_tail = NULL;

int read_stringfile(char *filename)
{
    struct glstringrec rec;
    struct stringnode *tempnode;
    struct textnode *textnodeptr;
    FILE *stringfile;
    char text[20481], *tokptr;
    int cnt;

    if ((stringfile = fopen(filename, "rb")) == NULL)
        return 1;

    while (fread(&rec, sizeof(rec), 1, stringfile) == 1) {
        if (rec.stringnum < 1 || rec.stringnum > 20000 ||       /* sanity checks */
            rec.numlines < 1 || rec.numlines > 50 || rec.textlength < 1 || rec.textlength > 20480) {
            errorlog("glstrings record #%d corrupted", rec.stringnum);
            return 1;
        }

        tempnode = (struct stringnode *) malloc(sizeof(struct stringnode));
        if (tempnode == NULL) {
            errorlog("malloc failed\n");
            return 1;
        }
        tempnode->stringnum = rec.stringnum;
        if (fread(text, rec.textlength, 1, stringfile) != 1) {
            errorlog("glstrings record #%d corrupted", rec.stringnum);
            return 1;
        }
        text[rec.textlength] = '\0';
        tokptr = strtok(text, "\n");    /* split it into individual lines */
        textnodeptr = &(tempnode->textn);
        textnodeptr->text = NULL;
        textnodeptr->next = NULL;
        for (cnt = 0; cnt < rec.numlines; cnt++) {
            if (tokptr == NULL) {
                errorlog("glstrings missing text: corrupted record #%d", rec.stringnum);
                return 1;
            }
            if (textnodeptr->text == NULL) {
                textnodeptr->text = strdup(tokptr);     /* fill the textnode */
                if (textnodeptr->text == NULL) {
                    errorlog("strdup failed");
                    return 1;
                }
            } else if (textnodeptr->next == NULL) {
                /* this is last textnode in list, and text is filled, so we
                   create a new textnode and link it at the end */
                textnodeptr->next = (struct textnode *) malloc(sizeof(struct textnode));
                if (textnodeptr->next == NULL) {
                    errorlog("malloc failed");
                    return 1;
                }
                textnodeptr = textnodeptr->next;
                textnodeptr->text = strdup(tokptr);
                if (textnodeptr->text == NULL) {
                    errorlog("strdup failed");
                    return 1;
                }
                textnodeptr->next = NULL;
            } else {            /* text is full, so we skip to next textnode */
                textnodeptr = textnodeptr->next;
                cnt--;          /* this will take us back to the beginning of this if */
                continue;
            }
            while ((tokptr = strstr(textnodeptr->text, "\\r\\n"))) {
                tokptr[0] = '\x1e';
                memmove(tokptr + 1, tokptr + 4, strlen(tokptr + 4) + 1);
            }
            while ((tokptr = strstr(textnodeptr->text, "\r\n"))) {
                tokptr[0] = '\x1e';
                memmove(tokptr + 1, tokptr + 2, strlen(tokptr + 2) + 1);
            }
            tokptr = strtok(NULL, "\n");
        }                       /* for */
        if (strings_head == NULL)       /* first node */
            strings_head = strings_tail = tempnode;
        else {
            strings_tail->next = tempnode;
            strings_tail = strings_tail->next;
        }
    }                           /* while */
    return 0;
}

static void emit_stringreply_lines(int msgcode, void (*first_replyfunc)(int, char *, ...), char *formatted)
{
    char *cur = formatted;
    int first = 1;
    while (cur) {
        char *next = strchr(cur, '\x1e');
        if (next)
            *next = '\0';
        if (first) {
            first_replyfunc(msgcode, "%s", cur);
            first = 0;
        } else {
            lreply(0, "%s", cur);
        }
        cur = next ? next + 1 : NULL;
    }
}

void stringreply(int msgcode, int stringnum, char lreply_only, ...)
{
    struct stringnode *list1;
    struct textnode *list2;
    va_list argp;
    char outbuf[BUFSIZ];
    void (*replyfunc)(int msgcode, char *fmt, ...);

    if (lreply_only)
        replyfunc = &lreply;
    else
        replyfunc = &reply;

    list1 = strings_head;
    while (list1) {
        if (list1->stringnum == stringnum) {    /* found it */
            list2 = &(list1->textn);
            while (list2) {
                if (list2->next == NULL) {      /* last line of text */
                    if (strncmp(list2->text, "%file:/", 7) == 0) {      /* display file */
                        if (show_message(msgcode, list2->text + 6) < 1) {       /* unsuccessful */
                            replyfunc(msgcode, "Invalid file %s", list2->text + 6);
                        } else if (lreply_only == 0) {  /* successfully shown file */
                            reply(msgcode, " ");        /* finish the replies */
                        }
                    } else {    /* not a file, so we print the string */
                        va_start(argp, lreply_only);    /* process variable arguments */
                        vsnprintf(outbuf, sizeof(outbuf), list2->text, argp);
                        va_end(argp);
                        if (strchr(outbuf, '\x1e') != NULL)
                            emit_stringreply_lines(msgcode, replyfunc, outbuf);
                        else
                            replyfunc(msgcode, "%s", outbuf);
                    }
                    return;
                }
                /* if we're here, this node isn't last, so we show it and move down */
                if (strncmp(list2->text, "%file:/", 7) == 0) {  /* display file */
                    if (show_message(msgcode, list2->text + 6) < 1)
                        lreply(msgcode, "Invalid file %s", list2->text + 6);
                } else {
                    if (strchr(list2->text, '\x1e') != NULL) {
                        char tmp[BUFSIZ];
                        gl_trunc_strcpy(tmp, list2->text, sizeof(tmp));
                        emit_stringreply_lines(msgcode, lreply, tmp);
                    } else {
                        lreply(msgcode, "%s", list2->text);
                    }
                }
                list2 = list2->next;
            }
            return;             /* should never get here, but what the hell */
        }
        list1 = list1->next;    /* wrong stringnum, move down the list */
    }
    replyfunc(msgcode, "No such string (number %d) found!", stringnum);
}
