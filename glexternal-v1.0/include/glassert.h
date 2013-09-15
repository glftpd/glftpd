#ifndef GLASSERT_H
#define GLASSERT_H
//defines our own assert()
extern void my_assert_fail(const char *__assertion, const char *__file, unsigned int __line, const char *__func);

#define assert(expr) ((void) ((expr) ? 0 : (my_assert_fail (__STRING(expr), __FILE__, __LINE__, __func__),0)))
#define ASSERT(expr) (assert(expr))
#ifdef DEBUG
#define DBG(f) (f)
#else
#define DBG(f) ((void)0)
#endif

#endif
