#!/usr/bin/env bash
set -u
export KUBECONFIG=/home/abdullah/.kube/config
OUT=/tmp/opencode/qfense-followup/gap1-clean
mkdir -p "$OUT"
POD1=qfense-local-lib
POD2=qfense-local-lib-2
REPO=/home/abdullah/QFense-eBPF-Agent

kubectl -n default delete pod "$POD1" "$POD2" --ignore-not-found >/dev/null
kubectl apply -f "$REPO/docs/evidence/phase1-followup/manifests/qfense-local-lib.yaml" \
             -f "$REPO/docs/evidence/phase1-followup/manifests/qfense-local-lib-2.yaml" >/dev/null
kubectl -n default wait --for=condition=Ready pod/"$POD1" pod/"$POD2" --timeout=180s >/dev/null

# Long-lived representative process in each container, so attachment happens
# before the measured keygens.
kubectl -n default exec "$POD1" -- /bin/sh -c 'setsid /usr/local/bin/openssl speed -seconds 600 rsa2048 >/tmp/speed.out 2>&1 </dev/null & echo $!' > "$OUT/pod1-speed-pid.txt"
kubectl -n default exec "$POD2" -- /bin/sh -c 'setsid env LD_LIBRARY_PATH=/opt/lib /usr/local/bin/openssl speed -seconds 600 rsa2048 >/tmp/speed.out 2>&1 </dev/null & echo $!' > "$OUT/pod2-speed-pid.txt"
sleep 2

for spec in "$POD1:pod1:/usr/lib/x86_64-linux-gnu/libcrypto.so.3" "$POD2:pod2:/opt/lib/libcrypto.so.3"; do
  pod=${spec%%:*}; rest=${spec#*:}; name=${rest%%:*}; lib=${rest##*:}
  kubectl -n default exec "$pod" -- /bin/sh -c "
    P=\$(pgrep -x openssl | head -1);
    echo pid=\$P;
    grep libcrypto /proc/\$P/maps | head -1;
    stat -Lc 'library dev=%d ino=%i size=%s path=%n' $lib;
    sha256sum $lib;
  " > "$OUT/$name-identity.txt" 2>&1
done
cat "$OUT/pod1-identity.txt"; cat "$OUT/pod2-identity.txt"

DS_BEFORE=$(kubectl -n kube-system logs -l app=qfense-agent --tail=-1 | wc -l)
echo "daemonset_lines_before=$DS_BEFORE" | tee "$OUT/summary.txt"

# Start the POC loader and wait until both container-local inodes are attached.
timeout 120 docker run --rm --privileged --pid=host \
  -e QFENSE_SOURCE=container-local-poc \
  -e QFENSE_NODE_NAME=qfense \
  -e QFENSE_AGENT_INSTANCE=clib-gap1-clean \
  -v /sys/kernel/tracing:/sys/kernel/tracing \
  -v /lib/modules:/lib/modules:ro \
  -v "$REPO/core-agent:/app:ro" \
  qfense-core:v1 /app/container_loader \
  --scan-interval-ms 500 --grace-seconds 8 \
  --exclude-dev-ino 64768:402806 > "$OUT/loader.out" 2>&1 &
LOADER=$!
for i in $(seq 1 40); do
  n=$(grep -c '^\[attach\]' "$OUT/loader.out" 2>/dev/null || true)
  if [ "$n" -ge 2 ]; then break; fi
  sleep 0.5
done
grep '^\[attach\]' "$OUT/loader.out" | tee -a "$OUT/summary.txt"

# Measured events, concurrently in the two independent containers.
kubectl -n default exec "$POD1" -- /bin/sh -c '
  for i in 1 2; do /usr/local/bin/openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/gap1-a-$i.pem >/dev/null 2>&1; echo "pod1_keygen=$i"; done
' > "$OUT/pod1-keygen.txt" 2>&1 &
K1=$!
kubectl -n default exec "$POD2" -- /bin/sh -c '
  for i in 1 2; do LD_LIBRARY_PATH=/opt/lib /usr/local/bin/openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/gap1-b-$i.pem >/dev/null 2>&1; echo "pod2_keygen=$i"; done
' > "$OUT/pod2-keygen.txt" 2>&1 &
K2=$!
wait "$K1"; wait "$K2"
sleep 3

# Resolve the event cgroup ids to the two live containers while both exist.
P1CID=$(kubectl -n default get pod "$POD1" -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|containerd://||')
P2CID=$(kubectl -n default get pod "$POD2" -o jsonpath='{.status.containerStatuses[0].containerID}' | sed 's|containerd://||')
(
  cd "$REPO"
  python3 - "$OUT/loader.out" "$P1CID" "$P2CID" <<'PY'
import collections, json, sys
sys.path.insert(0, ".")
import bridge
events = [json.loads(line) for line in open(sys.argv[1]) if line.startswith("{")]
counts = collections.Counter(e["cgroup_id"] for e in events)
print("pod1_cid", sys.argv[2])
print("pod2_cid", sys.argv[3])
for cg, count in sorted(counts.items()):
    path = bridge.find_cgroup_path(cg)
    container = bridge._classify_cgroup_path(path, bridge.DEFAULT_CGROUP_ROOT) if path else None
    print(f"cgroup={cg} events={count} path={path} container={container}")
PY
) | tee "$OUT/cgroup-attribution.txt"

# Host control: the DaemonSet must see this, the POC must not.
DS_BEFORE_HOST=$(kubectl -n kube-system logs -l app=qfense-agent --tail=-1 | wc -l)
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$OUT/host-control.pem" >/dev/null 2>&1
sleep 2
DS_AFTER_HOST=$(kubectl -n kube-system logs -l app=qfense-agent --tail=-1 | wc -l)

# Process-exit detach for pod1, pod-deletion detach for pod2.
kubectl -n default exec "$POD1" -- /bin/sh -c 'pkill -x openssl || true'
kubectl -n default delete pod "$POD2" --wait=false
sleep 14

kill "$LOADER" 2>/dev/null || true
wait "$LOADER" 2>/dev/null || true

DS_AFTER=$(kubectl -n kube-system logs -l app=qfense-agent --tail=-1 | wc -l)
{
  echo "daemonset_lines_after=$DS_AFTER"
  echo "daemonset_new_total=$((DS_AFTER-DS_BEFORE))"
  echo "host_control_daemonset_new=$((DS_AFTER_HOST-DS_BEFORE_HOST))"
  echo '--- detach ---'
  grep '^\[detach\]' "$OUT/loader.out" || true
  echo '--- unsupported ---'
  grep '^\[unsupported\]' "$OUT/loader.out" || true
} | tee -a "$OUT/summary.txt"
