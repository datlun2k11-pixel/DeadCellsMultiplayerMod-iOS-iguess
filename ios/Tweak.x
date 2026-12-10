#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <sys/stat.h>
#import <stdarg.h>
#import <stdio.h>
#import <string.h>

#ifdef COOP_STANDALONE
#import "dobby.h"
#endif

// substrate fallback
static void *g_substrate = NULL;
typedef void (*ms_hook_fn_t)(void *, void *, void **);
static ms_hook_fn_t g_ms_hook = NULL;
static bool coop_have_substrate(void) {
    if (g_substrate) return g_ms_hook != NULL;
    const char *cands[] = { "libsubstrate.dylib", "/var/jb/usr/lib/libsubstrate.dylib",
        "/var/jb/Library/Frameworks/CydiaSubstrate.framework/CydiaSubstrate",
        "libellekit.dylib", "/var/jb/usr/lib/libellekit.dylib", NULL };
    for (int i = 0; cands[i]; i++) {
        void *h = dlopen(cands[i], RTLD_NOW | RTLD_GLOBAL);
        if (!h) continue;
        void *s = dlsym(h, "MSHookFunction");
        if (s) { g_substrate = h; g_ms_hook = (ms_hook_fn_t)s; return true; }
        dlclose(h);
    }
    return false;
}

static bool coop_hook(void *target, void *replacement, void **orig) {
#ifdef COOP_STANDALONE
    // try Dobby first (needs dynamic-codesigning entitlement)
    dobby_set_options(false, NULL);
    int r = DobbyHook(target, replacement, orig);
    coop_logf("[coop] DobbyHook(%p) -> %d orig=%p\n", target, r, orig ? *orig : 0);
    if (r == 0) return true;
#endif
    if (coop_have_substrate()) {
        g_ms_hook(target, replacement, orig);
        coop_logf("[coop] substrate hook @%p\n", target);
        return true;
    }
    coop_logf("[coop] no hook backend available @%p\n", target);
    return false;
}

// ==== RE offsets ====
static const uintptr_t kMethodDispatcherOffset = 0xE1D3C0;

static intptr_t g_gameSlide = 0;
static bool g_gameFound = false;

static void coop_logf(const char *fmt, ...) __attribute__((format(printf,1,2)));
static void coop_logf(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    static char path[512] = {0};
    if (!path[0]) {
        const char *home = getenv("HOME");
        if (!home) home = "/tmp";
        snprintf(path, sizeof(path), "%s/Documents/DeadCellsCoop.log", home);
    }
    FILE *f = fopen(path, "a");
    if (f) { fputs(msg, f); fclose(f); }
}

static void coop_log(NSString *line) {
    NSLog(@"%@", line);
    coop_logf("%s\n", line.UTF8String);
}

#ifdef COOP_STANDALONE
static int dummy_target(int x) { return x + 1; }
static int dummy_replacement(int x) { return x + 1000; }
static int (*orig_dummy)(int) = NULL;
static void doSelfTest(void) {
    dobby_set_options(false, NULL);
    int r = DobbyHook((void*)dummy_target, (void*)dummy_replacement, (void**)&orig_dummy);
    coop_logf("[coop] selftest DobbyHook -> %d, call=%d (expect 1001)\n", r, dummy_target(1));
}
#else
static void doSelfTest(void) {}
#endif
static void (*orig_methodDispatcher)(void *self, void *args) = NULL;

static NSMutableDictionary<NSString *, NSNumber *> *g_methodCounts = nil;
static dispatch_queue_t g_countQueue = nil;
static unsigned long long g_totalDispatch = 0;
static unsigned long long g_lastLogged = 0;

static void hook_methodDispatcher(void *self, void *args) {
    char buf[64];
    const char *utf8 = "<nil>";
    @try {
        if (args) {
            void *namePtr = *(void **)((char *)args + 8);
            int nameLen = *(int *)((char *)args + 0x10);
            if (namePtr && nameLen > 0 && nameLen < 32) {
                unsigned short *u = (unsigned short *)namePtr;
                int n = 0;
                for (; n < nameLen && n < 60; n++) {
                    buf[n] = (char)(u[n] & 0xFF);
                    if (u[n] > 0x7E) buf[n] = '?';
                }
                buf[n] = 0;
                utf8 = buf;
            }
        }
    } @catch (NSException *e) { utf8 = "<exc>"; }

    static __thread int in_hook = 0;
    if (!in_hook) {
        in_hook = 1;
        bool skip = (strcmp(utf8, "update") == 0 || strcmp(utf8, "fixedUpdate") == 0);
        if (!skip) {
            g_totalDispatch++;
            dispatch_async(g_countQueue, ^{
                NSString *key = @(utf8);
                g_methodCounts[key] = @([g_methodCounts[key] unsignedLongLongValue] + 1);
                if (g_totalDispatch - g_lastLogged >= 100) {
                    g_lastLogged = g_totalDispatch;
                    NSMutableString *line = [NSMutableString string];
                    [line appendFormat:@"[coop] dispatch total=%llu:", g_totalDispatch];
                    [g_methodCounts enumerateKeysAndObjectsUsingBlock:^(NSString *k, NSNumber *v, BOOL *stop) {
                        [line appendFormat:@" %@=%llu", k, v.unsignedLongLongValue];
                    }];
                    [line appendString:@"\n"];
                    coop_logf("%s\n", line.UTF8String);
                }
            });
        }
        in_hook = 0;
    }
    if (orig_methodDispatcher) orig_methodDispatcher(self, args);
}

static bool isGameBinary(const char *path) {
    if (!path) return false;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return strncmp(base, "DeadCells", 9) == 0 && (base[9] == 0 || base[9] == '.');
}

static void hookGameImage(void *mh, intptr_t slide) {
    if (g_gameFound) return;
    g_gameSlide = slide;
    g_gameFound = true;
    void *disp = (void *)((char *)mh + kMethodDispatcherOffset);
    if (coop_hook(disp, (void *)hook_methodDispatcher, (void **)&orig_methodDispatcher)) {
        coop_log([NSString stringWithFormat:@"[coop] hooked dispatcher @%p (offset 0x%lx)\n",
                  disp, (unsigned long)kMethodDispatcherOffset]);
    } else {
        g_gameFound = false;
        coop_logf("[coop] hook FAILED @%p (substrate=%s)\n", disp, coop_have_substrate() ? "yes" : "NO");
    }
}

static void gameAddImageCb(const struct mach_header *mh, intptr_t slide) {
    if (g_gameFound) return;
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *p = _dyld_get_image_name(i);
        if (isGameBinary(p) && _dyld_get_image_header(i) == (void *)mh) {
            coop_logf("[coop] add-image %s base=%p slide=0x%lx\n", p, (void *)mh, (unsigned long)slide);
            uint32_t magic = *(uint32_t *)mh;
            if (magic == MH_MAGIC_64 || magic == MH_CIGAM_64) {
                hookGameImage((void *)mh, slide);
            }
            return;
        }
    }
}

%ctor {
    doSelfTest();
    g_methodCounts = [NSMutableDictionary new];
    g_countQueue = dispatch_queue_create("coop.count", DISPATCH_QUEUE_SERIAL);
    uint32_t n = _dyld_image_count();
    coop_log([NSString stringWithFormat:@"[DeadCellsCoop] %@ ctor, %u images (substrate=%s)\n",
              [NSDate date], n, coop_have_substrate() ? "yes" : "NO"]);
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!isGameBinary(name)) continue;
        void *base = (void *)_dyld_get_image_header(i);
        intptr_t slide = (intptr_t)_dyld_get_image_vmaddr_slide(i);
        coop_log([NSString stringWithFormat:@"[coop] image[%u] %s base=%p slide=0x%lx\n",
                  i, name, base, (unsigned long)slide]);
        uint32_t magic = *(uint32_t *)base;
        if (magic == MH_MAGIC_64 || magic == MH_CIGAM_64) {
            hookGameImage(base, slide);
        }
    }
    if (!g_gameFound) {
        coop_log(@"[coop] game not mapped yet, waiting via add-image callback\n");
        _dyld_register_func_for_add_image(gameAddImageCb);
    }
}
