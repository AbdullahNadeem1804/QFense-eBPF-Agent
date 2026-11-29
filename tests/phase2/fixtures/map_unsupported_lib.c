/*
 * Phase 2 fixture: map a regular file named like the target library but with no
 * usable ELF symbols. The agent must report the unsupported library instead of
 * attaching at a bogus offset.
 *
 * usage: map_unsupported_lib /tmp/dir/libcrypto.so.3
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s FILE\n", argv[0]);
        return 2;
    }
    int fd = open(argv[1], O_RDONLY);
    if (fd < 0) {
        perror("open");
        return 1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size == 0) {
        perror("fstat");
        return 1;
    }
    void *map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (map == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    printf("mapped_unsupported pid=%d path=%s\n", (int)getpid(), argv[1]);
    fflush(stdout);
    sleep(600);
    return 0;
}
