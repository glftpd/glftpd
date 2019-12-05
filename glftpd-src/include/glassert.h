#ifndef GLASSERT_H
#define GLASSERT_H

#include <assert.h>

#ifndef static_assert
#define static_assert(X,Y) ({ extern int __attribute__((error("assertion failure: '" #X "' not true - " #Y))) compile_time_check(); ((X)?0:compile_time_check()),0; })

#endif

//defines our own assert()
extern void my_assert_fail(const char *__assertion, const char *__file, unsigned int __line, const char *__func);

#ifdef assert
#undef assert
#endif

#define assert(expr) ((void) ((expr) ? 0 : (my_assert_fail (__STRING(expr), __FILE__, __LINE__, __func__),0)))
#define ASSERT(expr) (assert(expr))

#define assert_line(file, line, expr) ((void) ((expr) ? 0 : (my_assert_fail (__STRING(expr), file, line, __func__),0)))
#define ASSERT_LINE(file, line, expr) (assert_line(file, line, expr))

#endif
