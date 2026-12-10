#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <sys/stat.h>
#import <stdarg.h>
#import <stdio.h>

#ifdef COOP_STANDALONE
#import "dobby.h"
#else
#import <substrate.h>
#endif

// ==== RE offsets (Ghidra, image base 0x100000000; runtime = offset + slide) ====
// FUN_100e1d3c0: dynamic method dispatcher (interactive entities) — so sánh tên
// method (L"init"/L"kill"/L"open"/L"rocks"...) rồi gọi implementation thật.
// Hook để log mọi dynamic call → dữ liệu chọn hook điểm gameplay tiếp theo.
// (FUN_10003b220 @0x3B220 = registry toàn bộ field name — chưa cần hook)
static const uintptr_t kMethodDispatcherOffset = 0xE1D3C0;

static intptr_t g_gameSlide = 0;
static bool g_gameFound = false;

// append-only, dùng được cả trong hot path (không NSLog, không đọc lại file)
static void coop_logf(const char *fmt, ...) NS_FORMAT_FUNCTION(1, 2);

static void coop_log(NSString *line) {
    NSLog(@"%@", line);
    coop_logf("%s\n", line.UTF8String);
}
static void coop_logf(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    static char path[512] = {0};
    if (!path[0]) {
        snprintf(path, sizeof(path), "%s/Documents/DeadCellsCoop.log", getenv("HOME") ?: "/tmp");
        FILE *probe = fopen(path, "a"); // tạo cùng thư mục Documents nếu chưa có
        if (!probe) {
            mkdir(NSHomeDirectory().UTF8String, 0755);
            char dirbuf[512];
            snprintf(dirbuf, sizeof(dirbuf), "%s/Documents", getenv("HOME") ?: "/tmp");
            mkdir(dirbuf, 0755);
            probe = fopen(path, "a");
        }
        if (probe) fclose(probe);
    }
    FILE *f = fopen(path, "a");
    if (f) { fputs(msg, f); fclose(f); }
}

#ifdef COOP_STANDALONE
// self-test Dobby
static int dummy_target(int x) { return x + 1; }
static int dummy_replacement(int x) { return x + 1000; }
static int (*orig_dummy)(int) = NULL;

static void doSelfTest(void) {
    dobby_set_options(false, NULL);
    int r = DobbyHook((void*)dummy_target, (void*)dummy_replacement, (void**)&orig_dummy);
    coop_logf("[coop] selftest DobbyHook -> %d, call=%d (expect 1001)\n", r, dummy_target(1));
}
#else
static void doSelfTest(void) { }
#endif

#ifdef COOP_STANDALONE
static bool coop_hook(void *target, void *replacement, void **orig) {
    dobby_set_options(false, NULL);
    int r = DobbyHook(target, replacement, orig);
    coop_logf("[coop] DobbyHook(%p) -> %d orig=%p\n", target, r, orig ? *orig : 0);
    return r == 0;
}
#else
static bool coop_hook(void *target, void *replacement, void **orig) {
    MSHookFunction(target, replacement, orig); // Theos substrate shim: trả void
    return true;
}
#endif

// dispatcher(void *self, void *args) — args: {name_ptr(+8), name_len(+0x10), ...}
static void (*orig_methodDispatcher)(void *self, void *args);

// đếm gọi theo tên method; log lần đầu mỗi tên, tổng count định kỳ
static NSMutableDictionary<NSString *, NSNumber *> *g_methodCounts = nil;
static dispatch_queue_t g_countQueue = nil;
static unsigned long long g_totalDispatch = 0;
static unsigned long long g_lastLogged = 0;

static void hook_methodDispatcher(void *self, void *args) {
    const char *utf8 = "<nil>";
    char buf[64];
    @try {
        if (args) {
            void *namePtr = *(void **)((char *)args + 8);
            int nameLen = *(int *)((char *)args + 0x10);
            if (namePtr && nameLen > 0 && nameLen < 32) {
                // UTF-16LE, ASCII nhanh: đủ cho tên method
                unsigned short *u = (unsigned short *)namePtr;
                int n = 0;
                for (; n < nameLen && n < 60; n++) {
                    buf[n] = (char)(u[n] & 0xFF);
                    if (u[n] > 0x7E) { buf[n] = '?'; }
                }
                buf[n] = 0;
                utf8 = buf;
            }
        }
    } @catch (NSException *e) { utf8 = "<exc>"; }

    static __thread int in_hook = 0; // đề phòng re-entry do log gây dispatch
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
    orig_methodDispatcher(self, args);
}

static void hookGameImage(void *mh, intptr_t slide) {
    if (g_gameFound) return;
    g_gameSlide = slide;
    g_gameFound = true;
    // runtime addr = vmaddr + slide; mh (mach header) chính là vmaddr+slide
    void *disp = (void *)((char *)mh + kMethodDispatcherOffset);
    if (coop_hook(disp, (void *)hook_methodDispatcher, (void **)&orig_methodDispatcher)) {
        coop_log([NSString stringWithFormat:@"[coop] hooked dispatcher @%p (offset 0x%lx)\n",
                  disp, (unsigned long)kMethodDispatcherOffset]);
    } else {
        g_gameFound = false;
        coop_log([NSString stringWithFormat:@"[coop] hook FAILED @%p\n", disp]);
    }
}

// basename(path) == "DeadCells" (chính xác, không phải DeadCellsCoop hay path khác)
static bool isGameBinary(const char *path) {
    if (!path) return false;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    return strncmp(base, "DeadCells", 9) == 0 && (base[9] == 0 || base[9] == '.');
}

static void gameAddImageCb(const struct mach_header *mh, intptr_t slide) {
    if (g_gameFound) return;
    // tìm image vừa thêm: quét ngắn — ổn vì callback hiếm
    uint32_t n = _dyld_image_count();
    for (uint32_t i = 0; i < n; i++) {
        const char *p = _dyld_get_image_name(i);
        if (isGameBinary(p) && _dyld_get_image_header(i) == (void *)mh) {
            coop_log([NSString stringWithFormat:@"[coop] add-image %s base=%p slide=0x%lx\n",
                      p, (void *)mh, (unsigned long)slide]);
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
    // quét toàn bộ images — khi chạy qua LiveContainer, image 0 là host, không phải game
    uint32_t n = _dyld_image_count();
    coop_log([NSString stringWithFormat:@"[DeadCellsCoop] %@ ctor, %u images\n",
              [NSDate date], n]);
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!isGameBinary(name)) continue;
        void *base = (void *)_dyld_get_image_header(i);
        intptr_t slide = (intptr_t)_dyld_get_image_vmaddr_slide(i);
        coop_log([NSString stringWithFormat:@"[coop] image[%u] %s base=%p slide=0x%lx\n",
                  i, name, base, (unsigned long)slide]);
        // xác nhận là Mach-O thật (không phải resource trùng tên)
        uint32_t magic = *(uint32_t *)base;
        if (magic == MH_MAGIC_64 || magic == MH_CIGAM_64) {
            hookGameImage(base, slide);
        }
    }
    if (!g_gameFound) {
        // LiveContainer nạp tweak trước khi map game — chờ image game xuất hiện
        coop_log(@"[coop] game not mapped yet, waiting via add-image callback\n");
        _dyld_register_func_for_add_image(gameAddImageCb);
    }
}
