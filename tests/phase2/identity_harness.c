/*
 * Phase 2 identity regression harness.
 *
 * The loader is a single translation unit with a main(). Rename that entry
 * point so the same reviewable code can be exercised directly. This is a
 * regression test for the PID-reuse and identity-cache rules, not a second
 * implementation of them.
 */
#define main qfense_loader_main
#include "../../core-agent/loader.c"
#undef main

static int failures = 0;

static void check(bool condition, const char *what) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", what);
        failures++;
    } else {
        fprintf(stdout, "PASS: %s\n", what);
    }
}

static const char *cgroup_id_for(const char *text) {
    static char value[128];
    extract_container_id(text, value, sizeof(value));
    return value;
}

int main(void) {
    init_identity_regexes();

    check(starts_match(1000, 1500), "start times within tolerance match");
    check(!starts_match(1000, 3000000000ULL),
          "different start times do not match");
    check(!starts_match(0, 1000), "missing start time never matches");

    check(
        strcmp(
            cgroup_id_for("0::/kubepods.slice/kubepods-burstable.slice/"
                          "kubepods-burstable-podda43aa25_31e2_476f_b2af_"
                          "bf12b63cc865.slice/cri-containerd-"
                          "dfcbcad3da22c715b7a7270710870bf73b9d1700d5cf5193"
                          "8e1906f379c36c0a.scope\n"),
            "dfcbcad3da22c715b7a7270710870bf73b9d1700d5cf51938e1906f379c36c0a") ==
            0,
        "container ID is extracted from a cri-containerd cgroup leaf");
    char docker_cgroup[256];
    snprintf(docker_cgroup, sizeof(docker_cgroup),
             "12:pids:/docker/%064d\n", 0);
    for (char *p = docker_cgroup; *p; p++)
        if (*p == '0') *p = 'a';
    check(
        strcmp(cgroup_id_for(docker_cgroup),
               "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") ==
            0,
        "container ID is extracted from a docker cgroup");
    check(
        strcmp(cgroup_id_for("0::/system.slice/sshd.service\n"), "UNRESOLVED") ==
            0,
        "host cgroup does not invent a container ID");

    char pod_uid[64];
    extract_pod_uid(
        "0::/kubepods.slice/kubepods-burstable.slice/"
        "kubepods-burstable-podda43aa25_31e2_476f_b2af_bf12b63cc865.slice/"
        "cri-containerd-deadbeef.scope\n",
        pod_uid, sizeof(pod_uid));
    check(strcmp(pod_uid, "da43aa25-31e2-476f-b2af-bf12b63cc865") == 0,
          "pod UID is normalised from the cgroup path");

    /* Exercise the cache path for a process that has already exited. PID 1
     * exists, so the live start time deliberately disagrees with the cached
     * synthetic one. */
    unsigned long long cached_start = 111111111ULL;
    cache_store(1, cached_start, "0::/system.slice/identity-test.service\n");

    struct process_identity ident;
    resolve_process_identity(1, cached_start, &ident);
    check(strcmp(ident.container_short, "Host Process") == 0,
          "exited process keeps its observed host identity");

    /* Same PID, different process start time: a reused PID. The cached
     * identity belongs to the previous process and must not be returned. */
    resolve_process_identity(1, cached_start + 9000000000ULL, &ident);
    check(strcmp(ident.container_short, "UNRESOLVED") == 0,
          "reused PID with a new start time is UNRESOLVED, not relabelled");
    check(strcmp(ident.container_id, "UNRESOLVED") == 0,
          "reused PID never inherits the previous container ID");

    /* Registry dedup key is (device, inode), never the path or container. */
    memset(g_libraries, 0, sizeof(g_libraries));
    g_libraries[0].active = true;
    g_libraries[0].dev = 199;
    g_libraries[0].ino = 575783;
    g_libraries[0].id = 7;
    g_libraries[0].adapter = &qf_adapter_openssl;
    check(find_by_devino(&qf_adapter_openssl, 199, 575783) == &g_libraries[0],
          "same library device/inode is found for deduplication");
    check(find_by_devino(&qf_adapter_openssl, 199, 575784) == NULL,
          "different library inode is a different attachment");
    check(find_by_id(7) == &g_libraries[0], "attachment cookie resolves to library");
    check(find_by_id(8) == NULL, "unknown attachment cookie stays unresolved");

    unsigned long long start = 0, end = 0, inode = 0;
    unsigned int maj = 0, min = 0;
    char mapped[PATH_MAX];
    int rc = parse_maps_line(
        "7f7bd4473000-7f7bd4525000 r--p 00000000 00:c7 575783 "
        "/usr/lib/x86_64-linux-gnu/libcrypto.so.3\n",
        &start, &end, &inode, &maj, &min, mapped, sizeof(mapped));
    check(rc == 0 && start == 0x7f7bd4473000ULL &&
              end == 0x7f7bd4525000ULL && inode == 575783 && maj == 0 &&
              min == 0xc7,
          "maps line parses range, device and inode");
    check(strcmp(mapped, "/usr/lib/x86_64-linux-gnu/libcrypto.so.3") == 0,
          "maps line parses the mapped path");

    if (failures) {
        fprintf(stderr, "%d identity check(s) failed\n", failures);
        return 1;
    }
    fprintf(stdout, "all identity checks passed\n");
    return 0;
}
