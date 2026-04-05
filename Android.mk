# Android.mk - Build configuration for super_dumper
# Supports arm64-v8a and armeabi-v7a

LOCAL_PATH := $(call my-dir)

# Build super_dumper (advanced version with all features)
include $(CLEAR_VARS)
LOCAL_MODULE    := super_dumper
LOCAL_SRC_FILES := super_dumper.cpp
LOCAL_CFLAGS    := -Wall -O2 -fPIE -std=c++17
LOCAL_CPPFLAGS  := -std=c++17 -fPIE -fno-exceptions -fno-rtti
LOCAL_LDFLAGS   := -pie -static-libstdc++
LOCAL_LDLIBS    := -lc
include $(BUILD_EXECUTABLE)

# Build original dumper_fix (backward compatibility)
include $(CLEAR_VARS)
LOCAL_MODULE    := dumper_fix
LOCAL_SRC_FILES := dumper_fix.cpp
LOCAL_CFLAGS    := -Wall -O2 -fPIE -std=c++17
LOCAL_CPPFLAGS  := -std=c++17 -fPIE
LOCAL_LDFLAGS   := -pie
include $(BUILD_EXECUTABLE)
