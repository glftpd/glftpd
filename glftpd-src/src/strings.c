#include <config.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <sys/stat.h>

#include "headers.h"

#define STRING_INDEX_SIZE 1024
#define MAX_STRINGFILE_SIZE (16 * 1024 * 1024)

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
static struct stringnode *strings_by_num[STRING_INDEX_SIZE];
static struct stringnode *strings_nodes_pool = NULL;
static struct textnode *strings_extra_pool = NULL;
static char *strings_text_pool = NULL;

int read_stringfile(char *filename)
{
    struct glstringrec rec;
    struct stat st;
    FILE *stringfile;
    char *filebuf = NULL;
    struct stringnode *nodes_pool = NULL, *head = NULL, *tail = NULL;
    struct textnode *extra_pool = NULL;
    char *text_pool = NULL;
    size_t file_size, pos, num_records = 0, num_extra_nodes = 0, total_text_bytes = 0;
    size_t rec_idx = 0, extra_idx = 0, text_off = 0;

    if ((stringfile = fopen(filename, "rb")) == NULL)
        return 1;

    if (fstat(fileno(stringfile), &st) != 0 || st.st_size < 0 ||
        (uintmax_t) st.st_size > (uintmax_t) MAX_STRINGFILE_SIZE) {
        fclose(stringfile);
        return 1;
    }

    file_size = (size_t) st.st_size;
    if (file_size == 0) {
        fclose(stringfile);
        return 0;
    }

    filebuf = (char *) malloc(file_size);
    if (filebuf == NULL) {
        errorlog("malloc failed\n");
        fclose(stringfile);
        return 1;
    }

    if (fread(filebuf, 1, file_size, stringfile) != file_size) {
        errorlog("error reading glstrings file");
        free(filebuf);
        fclose(stringfile);
        return 1;
    }
    fclose(stringfile);

    /* Pass 1: validate all records and compute exact arena sizes before allocating. */
    pos = 0;
    while (file_size - pos >= sizeof(rec)) {
        memcpy(&rec, filebuf + pos, sizeof(rec));
        pos += sizeof(rec);
        if (rec.stringnum < 1 || rec.stringnum > 20000 ||       /* sanity checks */
            rec.numlines < 1 || rec.numlines > 50 || rec.textlength < 1 || rec.textlength > 20480) {
            errorlog("glstrings record #%d corrupted", rec.stringnum);
            free(filebuf);
            return 1;
        }
        if ((size_t) rec.textlength > file_size - pos) {
            errorlog("glstrings record #%d corrupted", rec.stringnum);
            free(filebuf);
            return 1;
        }
        pos += (size_t) rec.textlength;
        num_records++;
        num_extra_nodes += (size_t) (rec.numlines - 1);
        total_text_bytes += (size_t) rec.textlength + 1;
    }

    if (num_records == 0) {
        free(filebuf);
        return 0;
    }

    nodes_pool = (struct stringnode *) calloc(num_records, sizeof(struct stringnode));
    if (num_extra_nodes > 0)
        extra_pool = (struct textnode *) calloc(num_extra_nodes, sizeof(struct textnode));
    text_pool = (char *) malloc(total_text_bytes);
    if (nodes_pool == NULL || (num_extra_nodes > 0 && extra_pool == NULL) || text_pool == NULL) {
        errorlog("malloc failed\n");
        free(nodes_pool);
        free(extra_pool);
        free(text_pool);
        free(filebuf);
        return 1;
    }

    /* Pass 2: populate contiguous pools and build linked list + O(1) index. */
    pos = 0;
    while (rec_idx < num_records) {
        struct stringnode *tempnode = &nodes_pool[rec_idx++];
        struct textnode *textnodeptr = &(tempnode->textn);
        char *rec_text = text_pool + text_off;
        char *saveptr = NULL, *tokptr;
        int cnt;

        memcpy(&rec, filebuf + pos, sizeof(rec));
        pos += sizeof(rec);
        memcpy(rec_text, filebuf + pos, (size_t) rec.textlength);
        rec_text[rec.textlength] = '\0';
        pos += (size_t) rec.textlength;
        text_off += (size_t) rec.textlength + 1;

        tempnode->stringnum = rec.stringnum;
        tokptr = strtok_r(rec_text, "\n", &saveptr);    /* split it into individual lines */
        for (cnt = 0; cnt < rec.numlines; cnt++) {
            char *esc;

            if (tokptr == NULL) {
                errorlog("glstrings missing text: corrupted record #%d", rec.stringnum);
                free(nodes_pool);
                free(extra_pool);
                free(text_pool);
                free(filebuf);
                return 1;
            }
            if (cnt > 0) {
                textnodeptr->next = &extra_pool[extra_idx++];
                textnodeptr = textnodeptr->next;
            }
            textnodeptr->text = tokptr;
            while ((esc = strstr(textnodeptr->text, "\\r\\n")) != NULL) {
                esc[0] = '\x1e';
                memmove(esc + 1, esc + 4, strlen(esc + 4) + 1);
            }
            while ((esc = strstr(textnodeptr->text, "\r\n")) != NULL) {
                esc[0] = '\x1e';
                memmove(esc + 1, esc + 2, strlen(esc + 2) + 1);
            }
            tokptr = strtok_r(NULL, "\n", &saveptr);
        }

        if (head == NULL)       /* first node */
            head = tail = tempnode;
        else {
            tail->next = tempnode;
            tail = tempnode;
        }
    }

    free(filebuf);
    free(strings_nodes_pool);
    free(strings_extra_pool);
    free(strings_text_pool);
    strings_nodes_pool = nodes_pool;
    strings_extra_pool = extra_pool;
    strings_text_pool = text_pool;
    strings_head = head;
    strings_tail = tail;

    memset(strings_by_num, 0, sizeof(strings_by_num));
    for (head = strings_head; head != NULL; head = head->next) {
        if (head->stringnum > 0 && head->stringnum < STRING_INDEX_SIZE &&
            strings_by_num[head->stringnum] == NULL)
            strings_by_num[head->stringnum] = head;
    }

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

    if (stringnum > 0 && stringnum < STRING_INDEX_SIZE) {
        list1 = strings_by_num[stringnum];
    } else {
        list1 = strings_head;
        while (list1 != NULL && list1->stringnum != stringnum)
            list1 = list1->next;
    }

    if (list1 != NULL) {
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
    replyfunc(msgcode, "No such string (number %d) found!", stringnum);
}
