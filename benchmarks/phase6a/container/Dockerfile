FROM qfense-core:v1

# The benchmark binary is built on the host and linked against the same
# libcrypto.so.3 that the image already provides. No package install is needed.
COPY bench-workload /usr/local/bin/bench-workload
RUN chmod 0755 /usr/local/bin/bench-workload

CMD ["sleep", "3600"]
