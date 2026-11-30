FROM ubuntu:22.04

# Phase 7: the runtime image stays minimal.  Only the shared libraries the
# loader needs are installed; no compilers, curl, or package manager metadata
# remain.  The agent runs as root *inside* the container because loading BPF
# programs needs CAP_BPF/CAP_PERFMON and the kernel refuses a non-root UID even
# when those capabilities are added.  The container therefore drops every other
# capability, uses a read-only root filesystem and only receives the host mounts
# documented in deploy/phase7/daemonset-candidate.yaml.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libbpf0 \
        libelf1 \
        zlib1g \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/* /tmp/*

LABEL org.opencontainers.image.title="QFense core agent" \
      org.opencontainers.image.description="CO-RE eBPF cryptographic observability agent" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /app

# Copy the compiled loader with explicit ownership and mode.  No source,
# object files or build tooling enter the runtime layer.
COPY --chown=0:0 loader /app/loader
RUN chmod 0755 /app/loader

# The loader has no network listener.  A cheap liveness check proves the
# binary and its shared libraries are intact; the DaemonSet also probes it.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/app/loader", "--list-adapters"]

ENTRYPOINT ["/app/loader"]
CMD []
