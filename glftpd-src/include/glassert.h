#ifndef GLASSERT_H
#define GLASSERT_H

#include <assert.h>

#ifndef static_assert
#error this compiler doesnt seem to support static_assert ?
#endif

//defines our own assert()
extern void my_assert_fail(const char *__assertion, const char *__file, unsigned int __line, const char *__func);

#ifdef assert
#undef assert
#endif

#define assert(expr) ((void) ((expr) ? 0 : (my_assert_fail (__STRING(expr), __FILE__, __LINE__, __func__),0)))
#define ASSERT(expr) (assert(expr))

#endif
