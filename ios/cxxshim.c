// Minimal C++ runtime shims để link libdobby.a bằng clang thuần (không libc++)
// (darwin prefix 1 underscore: _Znwm -> symbol __Znwm)
#include <stdlib.h>

void *_Znwm(unsigned long n) {
    void *p = malloc(n);
    if (!p) abort();
    return p;
}

void _ZdlPv(void *p) { free(p); }
void _ZdlPvm(void *p, unsigned long sz) { (void)sz; free(p); }

int __cxa_guard_acquire(long long *guard) { return *guard ? 0 : 1; }
void __cxa_guard_release(long long *guard) { *guard = 1; }
void __cxa_guard_abort(long long *guard) { (void)guard; }

void __cxa_pure_virtual(void) { abort(); }
