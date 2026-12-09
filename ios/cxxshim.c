// Minimal C++ runtime shims để link libdobby.a bằng clang thuần (không libc++)
#include <stdlib.h>

void *__Znwm(unsigned long n) {
    void *p = malloc(n);
    if (!p) abort();
    return p;
}

void __ZdlPv(void *p) { free(p); }
void __ZdlPvm(void *p, unsigned long sz) { (void)sz; free(p); }

int ___cxa_guard_acquire(long long *guard) { return *guard ? 0 : 1; }
void ___cxa_guard_release(long long *guard) { *guard = 1; }
void ___cxa_guard_abort(long long *guard) { (void)guard; }

void ___cxa_pure_virtual(void) { abort(); }
