#ifndef GLSECURITY_H
#define GLSECURITY_H

#include <string.h>
#include <glassert.h>

static inline char *gl_strdup(const char *str)
{
    if (str == NULL)
        return NULL;
    return strdup(str);
}

static inline char *gl_strncpy(char *dest, const char *src, size_t n)
{
    if (n == 0) {
        return dest;
    }
    strncpy(dest, src, n - 1);
    dest[n - 1] = '\0';
    return dest;
}

static inline char *gl_strlcat(char *dest, const char *src, size_t n)
{
    strncat(dest, src, n - strlen(dest) - 1);   //-1 is needed so we dont write out of the string
    return dest;
}

// It breaks popen.c for sure, external scripts wont work normally anymore
#include <stdlib.h>
#undef free
#define free(x) ({assert(x);free(x);x=NULL;})

#endif
