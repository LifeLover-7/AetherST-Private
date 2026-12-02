LOCAL_PATH := $(call my-dir)
MY_LOCAL_PATH := $(LOCAL_PATH)

include $(MY_LOCAL_PATH)/cloak/Android.mk

# 1. Include the upstream hev-socks5-tunnel
# Build the pinned upstream HEV snapshot source tree prepared under app/build/generated.
HEV_SOURCE_DIR ?= $(MY_LOCAL_PATH)/../../../build/generated/hev-socks5-tunnel-snapshot-607882e
include $(HEV_SOURCE_DIR)/Android.mk

# 2. Define the main JNI module
LOCAL_PATH := $(MY_LOCAL_PATH)
include $(CLEAR_VARS)

LOCAL_MODULE := hev-tun2socks-jni
LOCAL_SRC_FILES := hev_tun2socks_jni.c

LOCAL_C_INCLUDES := \
    $(LOCAL_PATH) \
    $(HEV_SOURCE_DIR)/src \
    $(HEV_SOURCE_DIR)/src/misc \
    $(HEV_SOURCE_DIR)/src/core/include

LOCAL_CFLAGS := -DFD_SET_DEFINED -DSOCKLEN_T_DEFINED -DENABLE_LIBRARY
LOCAL_CFLAGS += -DCOMMIT_ID=\"607882e\"

LOCAL_SHARED_LIBRARIES := hev-socks5-tunnel
LOCAL_LDLIBS := -llog

# Page size support
LOCAL_LDFLAGS += -Wl,-z,max-page-size=16384
LOCAL_LDFLAGS += -Wl,-z,common-page-size=16384

include $(BUILD_SHARED_LIBRARY)
