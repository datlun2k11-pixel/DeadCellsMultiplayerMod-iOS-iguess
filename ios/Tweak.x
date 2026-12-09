#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>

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

static void coop_log(NSString *line) {
    NSLog(@"%@", line);

    // file log, xem qua Files app / Finder (UIFileSharingEnabled do patch_ipa.sh bật)
    NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir
                              withIntermediateDirectories:YES attributes:nil error:NULL];
    NSString *path = [dir stringByAppendingPathComponent:@"DeadCellsCoop.log"];
    NSString *cur = [[NSString alloc] initWithContentsOfFile:path encoding:NSUTF8StringEncoding error:NULL];
    NSString *next = cur ? [cur stringByAppendingString:line] : line;
    [next writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
}

// ==== hooks ====

#ifdef COOP_STANDALONE
static bool coop_hook(void *target, void *replacement, void **orig) {
    return DobbyHook(target, replacement, orig) == 0;
}
#else
static bool coop_hook(void *target, void *replacement, void **orig) {
    MSHookFunction(target, replacement, orig); // Theos substrate shim: trả void
    return true;
}
#endif

// dispatcher(void *self, void *args) — args: {name_ptr(+8), name_len(+0x10), ...}
static void (*orig_methodDispatcher)(void *self, void *args);
static void hook_methodDispatcher(void *self, void *args) {
    NSString *info = @"";
    @try {
        if (args) {
            void *namePtr = *(void **)((char *)args + 8);
            int nameLen = *(int *)((char *)args + 0x10);
            if (namePtr && nameLen > 0 && nameLen < 64) {
                NSString *m = [[NSString alloc]
                    initWithBytes:namePtr length:nameLen * 2
                         encoding:NSUTF16LittleEndianStringEncoding];
                info = m ?: @"?";
            }
        }
    } @catch (NSException *e) { info = @"<exc>"; }
    if (![info isEqualToString:@"update"] && ![info isEqualToString:@"fixedUpdate"]) {
        // update/fixedUpdate quá dày — chỉ log các call khác
        coop_log([NSString stringWithFormat:@"[coop] dispatch self=%p method=%@\n",
                  self, info]);
    }
    orig_methodDispatcher(self, args);
}

static void hookGameImage(void *mh, intptr_t slide) {
    g_gameSlide = slide;
    g_gameFound = true;
    // runtime addr = vmaddr + slide; mh (mach header) chính là vmaddr+slide
    void *disp = (void *)((char *)mh + kMethodDispatcherOffset);
    if (coop_hook(disp, (void *)hook_methodDispatcher, (void **)&orig_methodDispatcher)) {
        coop_log([NSString stringWithFormat:@"[coop] hooked dispatcher @%p (offset 0x%lx)\n",
                  disp, (unsigned long)kMethodDispatcherOffset]);
    } else {
        coop_log([NSString stringWithFormat:@"[coop] hook FAILED @%p\n", disp]);
    }
}

%ctor {
    // quét toàn bộ images — khi chạy qua LiveContainer, image 0 là host, không phải game
    uint32_t n = _dyld_image_count();
    coop_log([NSString stringWithFormat:@"[DeadCellsCoop] %@ ctor, %u images\n",
              [NSDate date], n]);
    for (uint32_t i = 0; i < n; i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || !strstr(name, "DeadCells")) continue;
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
}
