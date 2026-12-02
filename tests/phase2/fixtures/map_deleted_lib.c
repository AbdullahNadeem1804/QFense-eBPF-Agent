/*
 * Phase 2 fixture: map an OpenSSL-compatible library and immediately unlink the
 * file. The mapping stays alive, so /proc/<pid>/maps reports
 * "libcrypto.so.3 (deleted)". The agent must report this as unsupported instead
 * of reopening a path that no longer names the mapped object.
 *
 * usage: map_deleted_lib /tmp/dir/libcrypto.so.3
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s LIBRARY\n", argv[0]);
        return 2;
    }
    void *handle = dlopen(argv[1], RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "dlopen failed: %s\n", dlerror());
        return 1;
    }
    if (unlink(argv[1]) != 0) {
        perror("unlink");
        return 1;
    }
    printf("mapped_and_unlinked pid=%d path=%s\n", (int)getpid(), argv[1]);
    fflush(stdout);
    sleep(600);
    return 0;
}
