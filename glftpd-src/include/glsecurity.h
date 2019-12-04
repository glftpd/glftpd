#ifndef GLSECURITY_H
#define GLSECURITY_H

#include "glassert.h"
#include <string.h>
#include <stdarg.h>
#include <stdio.h>

//_auto_ functions will use sizeof() to guess buffer size
//_auto_check_ functions will compare the auto guessed buffer size with passed size and wont compile if not correct
//_trunc_ functions will allow text truncating but make sure they dont overflow buffer
//other gl_functions will ASSERT() on truncation as we never really handle those correctly anyway

#define gl_auto_check_sprintf(dest, size, format, ...) do { static_assert(size==sizeof(dest),"size doesnt match");gl_sprintf(dest, size, format, __VA_ARGS__);} while(0)
#define gl_auto_sprintf(dest, format, ...) gl_sprintf(dest, sizeof(dest), format, __VA_ARGS__)

static inline void gl_sprintf(char *dest, size_t dest_size, const char *format, ...)
{
    va_list list;
    va_start(list, format);
    int res = vsnprintf(dest, dest_size, format, list);
    va_end(list);
    ASSERT(res > 0);
    ASSERT((size_t) res + 1 <= dest_size);
}

static inline void gl_trunc_sprintf(char *dest, size_t dest_size, const char *format, ...)
{
    va_list list;
    va_start(list, format);
    int res = vsnprintf(dest, dest_size, format, list);
    va_end(list);
    ASSERT(res > 0);
}

//asserts on memory alloc error
static inline char *gl_strdup(const char *str)
{
    if (str == NULL)
        return NULL;

    char *ret = strdup(str);
    // malloc failed
    ASSERT(ret != NULL);
    return ret;
}

#define gl_auto_check_strcpy(dest, src, size) do { static_assert(size==sizeof(dest), "size doesnt match");gl_strcpy(dest,src,size);} while(0)
#define gl_auto_strcpy(dest, src) gl_strcpy(dest,src,sizeof(dest))


static inline void gl_trunc_strcpy(char *dest, const char *src, size_t dest_size)
{
    size_t srclen = strlen(src);
    if (srclen == 0 || dest_size == 0) {
        return;
    }
    if (srclen + 1 > dest_size) {
        //truncate
        memcpy(dest, src, dest_size - 1);
        dest[dest_size - 1] = '\0';
    } else {
        memcpy(dest, src, srclen + 1);
    }
}

static inline void gl_strcpy(char *dest, const char *src, size_t dest_size)
{
    size_t srclen = strlen(src);
    if (srclen == 0) {
        return;
    }
    ASSERT(srclen + 1 <= dest_size);    // can we fit into dest ?
    memcpy(dest, src, srclen + 1);
}

#define gl_auto_check_strcat(dest, src, size) do { static_assert(size==sizeof(dest),"size doesnt match");gl_strcat(dest,src,size); } while(0)
#define gl_auto_strcat(dest,src) gl_strcat(dest,src,sizeof(dest))

static inline void gl_strcat(char *dest, const char *src, size_t dest_size)
{
    size_t srclen = strlen(src);
    if (srclen == 0) {
        return;
    }
    size_t destlen = strlen(dest);
    ASSERT(srclen + destlen + 1 <= dest_size);
    memcpy(dest + destlen, src, srclen + 1);
}

static inline void gl_trunc_strcat(char *dest, const char *src, size_t dest_size)
{
    size_t srclen = strlen(src);
    if (srclen == 0) {
        return;
    }
    size_t destlen = strlen(dest);
    if (srclen + destlen + 1 > dest_size) {
        memcpy(dest + destlen, src, dest_size - destlen - 1);
        dest[dest_size - 1] = '\0';
    } else {
        memcpy(dest + destlen, src, srclen + 1);
    }
}

// It breaks popen.c for sure, external scripts wont work normally anymore
#include <stdlib.h>
#undef free
#define free(x) ({assert(x);free(x);x=NULL;})

#endif
