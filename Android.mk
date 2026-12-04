LOCAL_PATH := $(call my-dir)
include $(CLEAR_VARS)
LOCAL_MODULE    := gillamod
LOCAL_SRC_FILES := gillaMod.cpp
LOCAL_LDLIBS    := -llog -ldl
LOCAL_CPP_FEATURES := exceptions
include $(BUILD_SHARED_LIBRARY)
