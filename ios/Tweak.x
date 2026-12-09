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

%ctor {
    void *base = (void *)_dyld_get_image_header(0);
    intptr_t slide = (intptr_t)_dyld_get_image_vmaddr_slide(0);
    Dl_info info;
    dladdr(base, &info);
    NSString *line = [NSString stringWithFormat:
        @"[DeadCellsCoop] %@ loaded, base=%p slide=0x%lx exec=%s\n",
        [NSDate date], base, (unsigned long)slide,
        info.dli_fname ? info.dli_fname : "?"];
    NSLog(@"%@", line);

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
