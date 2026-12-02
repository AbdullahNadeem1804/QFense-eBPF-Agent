#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    void *h = dlopen(argv[1], RTLD_NOW);
    if (!h) { fprintf(stderr, "hold: %s\n", dlerror()); return 1; }
    sleep(argc > 2 ? atoi(argv[2]) : 30);
    return 0;
}
