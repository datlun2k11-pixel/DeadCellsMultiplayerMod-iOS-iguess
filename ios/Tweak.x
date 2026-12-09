#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <mach-o/dyld.h>

#ifndef COOP_STANDALONE
#import <substrate.h>
#endif

// TODO Phase 1: thay bằng offset thật từ Ghidra, vd:
//   static const uintptr_t kSomeFuncOffset = 0x12345678;
//
// Jailbreak (bản tweak, có MSHookFunction):
//   static void (*orig_fn)(void *self, float dt);
//   static void hook_fn(void *self, float dt) { orig_fn(self, dt); }
//   // trong %ctor:
//   uintptr_t slide = (uintptr_t)_dyld_get_image_vmaddr_slide(0);
//   MSHookFunction((void *)(slide + kSomeFuncOffset), (void *)hook_fn, (void **)&orig_fn);
//
// TrollStore/sideload (bản standalone, không có substrate): dùng Dobby
// (DobbyHook cùng công thức base+offset), vendored vào project khi tới Phase 1.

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
        coop_log([NSString stringWithFormat:@"[DeadCellsCoop] image[%u] %s base=%p slide=0x%lx\n",
                  i, name, base, (unsigned long)slide]);
    }
}

    // file log, xem qua Files app / Finder (UIFileSharingEnabled do patch_ipa.sh bật)
    NSString *dir = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir
                              withIntermediateDirectories:YES attributes:nil error:NULL];
    NSString *path = [dir stringByAppendingPathComponent:@"DeadCellsCoop.log"];
    NSFileHandle *fh = [NSFileHandle fileHandleForUpdatingAtPath:path];
    if (fh) {
        [fh seekToEndOfFile];
        [fh writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [fh closeFile];
    } else {
        [line writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
    }
}
