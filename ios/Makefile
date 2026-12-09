TARGET := iphone:clang:latest:14.0
ARCHS := arm64
THEOS_PACKAGE_SCHEME := rootless
INSTALL_TARGET_PROCESSES := DeadCells

# tweak   -> build .deb cho jailbreak (link libsubstrate)
# standalone -> build .dylib thuần để inject vào IPA (TrollStore/sideload)
COOP_MODE ?= tweak

include $(THEOS)/makefiles/common.mk

ifeq ($(COOP_MODE),standalone)
LIBRARY_NAME := DeadCellsCoop
DeadCellsCoop_FILES := Tweak.x cxxshim.c
DeadCellsCoop_CFLAGS := -fobjc-arc -DCOOP_STANDALONE -I$(PWD)/dobby
DeadCellsCoop_LDFLAGS := -L$(PWD)/dobby
DeadCellsCoop_LIBRARIES := dobby
include $(THEOS_MAKE_PATH)/library.mk
else
TWEAK_NAME := DeadCellsCoop
DeadCellsCoop_FILES := Tweak.x cxxshim.c
DeadCellsCoop_CFLAGS := -fobjc-arc
include $(THEOS_MAKE_PATH)/tweak.mk

after-install::
	install.exec "killall -9 DeadCells" || true
endif
