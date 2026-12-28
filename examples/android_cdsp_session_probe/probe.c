#include <jni.h>
#include <android/log.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>

#define TAG "CDSP_SESSION_PROBE"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, TAG, __VA_ARGS__)

typedef int (*remote_handle_control_fn)(uint32_t request,
                                        void *data,
                                        uint32_t data_len);

static void append_line(char *out, size_t cap, const char *line) {
    size_t used = strnlen(out, cap);
    if (used < cap - 1) {
        (void)snprintf(out + used, cap - used, "%s\n", line);
    }
}

JNIEXPORT jstring JNICALL
Java_org_hadi892_cdsp_Probe_nativeInspect(JNIEnv *env, jclass clazz) {
    (void)clazz;
    char report[2048] = {0};
    struct utsname uts;
    void *handle;
    void *symbol;
    const char *error;

    append_line(report, sizeof(report), "CDSP_SESSION_PROBE stage=library_inspection");
    append_line(report, sizeof(report), "target_domain=CDSP(3) [reference only; no request sent]");

    if (uname(&uts) == 0) {
        char line[256];
        (void)snprintf(line, sizeof(line), "kernel=%s", uts.release);
        append_line(report, sizeof(report), line);
        (void)snprintf(line, sizeof(line), "machine=%s", uts.machine);
        append_line(report, sizeof(report), line);
    }

    (void)dlerror();
    handle = dlopen("libcdsprpc.so", RTLD_NOW | RTLD_LOCAL);
    if (handle == NULL) {
        error = dlerror();
        append_line(report, sizeof(report), "status=LIBRARY_LOAD_FAILED");
        if (error != NULL) {
            append_line(report, sizeof(report), error);
            LOGE("dlopen failed: %s", error);
        }
        return (*env)->NewStringUTF(env, report);
    }

    append_line(report, sizeof(report), "library=libcdsprpc.so loaded");
    (void)dlerror();
    symbol = dlsym(handle, "remote_handle_control");
    error = dlerror();

    if (symbol == NULL || error != NULL) {
        append_line(report, sizeof(report), "status=CONTROL_SYMBOL_MISSING");
        if (error != NULL) {
            append_line(report, sizeof(report), error);
            LOGE("dlsym failed: %s", error);
        }
        (void)dlclose(handle);
        return (*env)->NewStringUTF(env, report);
    }

    /* Merely verify symbol resolution. Never call it in this ABI-unverified build. */
    {
        remote_handle_control_fn control =
            (remote_handle_control_fn)symbol;
        (void)control;
    }

    append_line(report, sizeof(report), "symbol=remote_handle_control present");
    append_line(report, sizeof(report), "status=ABI_GATE_CLOSED");
    append_line(report, sizeof(report),
                "session_query=NOT_SENT; exact firmware ABI is unverified");
    append_line(report, sizeof(report),
                "safety=no handle/no invoke/no unsigned request/no ADSP");

    LOGI("library and symbol inspection complete; session request not sent");
    (void)dlclose(handle);
    return (*env)->NewStringUTF(env, report);
}
