# Phase 8 workload image for container-local and multi-container validation.
#
# Build from the repository root after the benchmark binaries have been
# compiled (they are not committed because they are host/toolchain artifacts):
#
#   bash benchmarks/phase6b/run_all.sh   # or the targeted build lines in its README
#   docker build -f deploy/phase8/workload.Dockerfile -t qfense-phase8-workload:1 .
#
# The image deliberately ships distribution OpenSSL and GnuTLS, so the mapped
# libcrypto/libgnutls objects are container-local (different device/inode from
# the host copies).  The Go binary is static and exercises the Go adapter.
FROM ubuntu:22.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        openssl \
        libssl3 \
        libgnutls30 \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /tmp/*

COPY benchmarks/phase6b/bin/openssl-bench /usr/local/bin/openssl-bench
COPY benchmarks/phase6b/bin/gnutls-bench /usr/local/bin/gnutls-bench
COPY benchmarks/phase6b/bin/go-bench /usr/local/bin/go-bench
COPY benchmarks/phase6b/bin/hold /usr/local/bin/hold
RUN chmod 0755 /usr/local/bin/openssl-bench /usr/local/bin/gnutls-bench \
    /usr/local/bin/go-bench /usr/local/bin/hold

ENTRYPOINT ["/usr/local/bin/openssl-bench"]
CMD ["ec", "50"]
