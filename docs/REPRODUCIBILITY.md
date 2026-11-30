# Reproducible clean-checkout demonstration

This is the 17-step acceptance sequence required for `v1.0.0-rc1`. It was run
from a **clean clone** at `/tmp/opencode/phase8-clean/QFense-eBPF-Agent`, not
from the development tree. The captured transcript is
[`evidence/phase8/clean-install.log`](evidence/phase8/clean-install.log).

> The clean run must not depend on files under `/tmp/opencode` that are not
> documented here. The only external artifacts used by the BoringSSL workload
> are a locally built BoringSSL shared object and its headers, described in
> [tests/phase4/workloads/README.md](../tests/phase4/workloads/README.md).
> OpenSSL and GnuTLS workloads use distribution packages; Go is built from the
> committed source.

## 0. Environment snapshot

```bash
uname -r
cat /etc/os-release | head -3
ls -l /sys/kernel/btf/vmlinux
docker version --format '{{.Server.Version}}'
python3 --version
clang --version | head -1
```

Expected: Linux 5.15+ with BTF, Docker, Python 3.10+.

## 1. Clone

```bash
mkdir -p /tmp/opencode/phase8-clean
cd /tmp/opencode/phase8-clean
git clone --branch v1.0.0-rc1 \
  https://github.com/AbdullahNadeem1804/QFense-eBPF-Agent.git
cd QFense-eBPF-Agent
git rev-parse HEAD
git status --short
```

Expected: the release commit, clean working tree. For local verification before
the tag is published, clone the branch and `git checkout <release-commit>`.

## 2. Install prerequisites

```bash
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  build-essential clang llvm bpftool libbpf-dev libelf-dev zlib1g-dev \
  pkg-config docker.io openssl libssl-dev libgnutls28-dev python3-venv
```

## 3. Build the eBPF agent

```bash
make -C core-agent
./core-agent/loader --list-adapters
```

Expected:

```text
openssl
boringssl
gnutls
go
```

## 4. Verify kernel/BTF compatibility

```bash
test -r /sys/kernel/btf/vmlinux && echo "BTF present"
./core-agent/loader --classify /lib/x86_64-linux-gnu/libcrypto.so.3
```

Expected: `BTF present` and a line identifying the object as `openssl` with the
probe symbols. A missing BTF file stops the build at step 3.

## 5. Build the container image

```bash
docker build -t qfense-core:v1.0.0-rc1 core-agent
docker run --rm --entrypoint /app/loader qfense-core:v1.0.0-rc1 --list-adapters
docker inspect --format '{{.Id}}' qfense-core:v1.0.0-rc1
```

Record the image ID in [`evidence/phase8/image.txt`](evidence/phase8/image.txt).
This image ID is also the OCI manifest digest that the K3s containerd store
reports after import.

## 6. Deploy the agent

```bash
export KUBECONFIG="$HOME/.kube/config"
docker save qfense-core:v1.0.0-rc1 | \
  docker run --rm -i --privileged \
    -v /run/k3s/containerd/containerd.sock:/run/k3s/containerd/containerd.sock \
    -v /usr/local/bin/k3s:/k3s:ro ubuntu:22.04 \
    /k3s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import -

docker run --rm --privileged \
  -v /run/k3s/containerd/containerd.sock:/run/k3s/containerd/containerd.sock \
  -v /usr/local/bin/k3s:/k3s:ro ubuntu:22.04 \
  /k3s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images ls \
  | grep qfense-core:v1.0.0-rc1

kubectl apply -f deploy/phase8/daemonset-candidate.yaml
kubectl rollout status daemonset/qfense-agent-phase8-candidate -n kube-system --timeout=120s
kubectl get pods -n kube-system -l app=qfense-agent-phase8-candidate -o wide
```

Expected: `1/1 Running`, four adapters attached in the logs, and the containerd
listing shows tag `v1.0.0-rc1` with the manifest digest recorded in step 5.
The pod's `status.containerStatuses[0].imageID` is the containerd **config**
digest, which is a different hash from the manifest digest; compare the tag and
manifest digest, not the two hex strings directly.

## 7. Generate a host crypto workload

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/host-rsa.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/host-ec.pem
sleep 2
kubectl logs -n kube-system -l app=qfense-agent-phase8-candidate --tail=200 \
  | grep '"event_id"' | tail -6
```

Expected: events with `implementation=openssl`,
`library_path=/lib/.../libcrypto.so.3` and `container=Host Process`.

## 8. Generate a container-local workload

Build the workload binaries and image. The benchmark binaries are not
committed; compile them from the committed sources:

```bash
gcc -O2 -Wall -I/usr/include benchmarks/phase6b/workloads/gnutls_bench.c \
  -o benchmarks/phase6b/bin/gnutls-bench \
  /lib/x86_64-linux-gnu/libgnutls.so.30
gcc -O2 -Wall benchmarks/phase6b/workloads/openssl_bench.c \
  -o benchmarks/phase6b/bin/openssl-bench \
  -L/lib/x86_64-linux-gnu -l:libcrypto.so.3
( cd benchmarks/phase6b/workloads/go && CGO_ENABLED=0 \
  go build -o ../../bin/go-bench . )

docker build -f deploy/phase8/workload.Dockerfile \
  -t qfense-phase8-workload:1 .
```

The BoringSSL benchmark additionally needs a locally built BoringSSL header and
shared object; see [benchmarks/phase6b/README.md](../benchmarks/phase6b/README.md).
It is optional for this step.

Run the container-local workload and inspect the event:

```bash
docker run --rm -d --name qfense-ctr qfense-phase8-workload:1 \
  /usr/local/bin/openssl-bench --algo ec --iterations 5 --curve prime256v1
sleep 2
kubectl logs -n kube-system -l app=qfense-agent-phase8-candidate --tail=300 \
  | grep '"event_id"' | grep -v '"container":"Host Process"' | tail -5
```

Expected: `container` is a 12-character container ID (or `UNRESOLVED` if the
cgroup disappeared before resolution), and the event's library path is the
container-local object.

## 9. Generate Go/BoringSSL/GnuTLS workloads

```bash
# Go (committed source)
( cd benchmarks/phase6b/workloads/go && \
  CGO_ENABLED=0 go build -o /tmp/go-bench . )
QFENSE_START_DELAY_MS=4000 QFENSE_SKIP_TLS=1 /tmp/go-bench 5

# GnuTLS (built in step 8)
./benchmarks/phase6b/bin/gnutls-bench 5

# BoringSSL (optional; requires the locally built BoringSSL snapshot)
./benchmarks/phase6b/bin/bssl-bench 5
```

Expected: `implementation=go` keygen-start events, and
`implementation=boringssl`/`gnutls` context/start/success events. The BoringSSL
step is skipped if no BoringSSL shared object is available; the release evidence
records whether it was run.

## 10. Inspect event provenance

```bash
kubectl logs -n kube-system -l app=qfense-agent-phase8-candidate --tail=500 \
  | grep '"event_id"' | python3 -c '
import json,sys
for line in sys.stdin:
    e=json.loads(line)
    print(e["event_id"], e["schema_version"], e["source"], e["node"],
          e["agent_instance"][:8], e["implementation"], e["container"])
'
```

Expected: every line has a unique `event_id`, schema `1.2`, a source, node and
agent instance, an adapter name and a container/host state.

## 11. Ingest events

```bash
export QFENSE_INGEST_TOKEN_FILE="$HOME/.qfense/ingest.token"
python3 bridge.py --selector app=qfense-agent-phase8-candidate \
  --source kubernetes-core-agent
```

Or replay a captured file:

```bash
python3 bridge.py --log-file /tmp/captured-events.ndjson --no-spool
```

Expected: `Replay complete: {... 'delivered': N, 'lost': 0 ...}`.

## 12. View the dashboard

```bash
export QFENSE_DASHBOARD_PASSWORD_HASH='<hash>'
python3 web_dashboard.py
```

Open <http://127.0.0.1:5000>, sign in, confirm the event table and live updates.
`GET /healthz` returns `{"status":"ok",...}`.

## 13. Export CycloneDX CBOM

```bash
curl -sS -c cookies.txt http://127.0.0.1:5000/login > /dev/null
# submit the login form with the CSRF token and password, then:
curl -sS -b cookies.txt http://127.0.0.1:5000/export-cbom > cbom.json
python3 - <<'PY'
import json, cbom
cbom.validate_cbom(json.load(open("cbom.json")))
print("valid CycloneDX 1.7")
PY
```

Expected: `valid CycloneDX 1.7`; components carry the exact observed algorithm.

## 14. Run static/runtime correlation

```bash
python3 correlation.py \
  --static tests/phase3/fixtures/static_enriched.json \
  --runtime tests/phase3/fixtures/runtime_controlled.jsonl \
  --window-start-ns 1000 --window-end-ns 2000 \
  --json /tmp/correlation.json \
  --report /tmp/correlation.md \
  --cyclonedx /tmp/correlation.cdx.json
```

Expected: `MATCHED`/`STATIC_ONLY`/`RUNTIME_ONLY`/`UNRESOLVED` findings as in
[CORRELATION.md](CORRELATION.md), with no guessed identities.

## 15. Generate risk assessments

```bash
curl -sS -X POST http://127.0.0.1:5000/api/v1/assess \
  -H "Authorization: Bearer $(cat "$QFENSE_INGEST_TOKEN_FILE")" \
  -H 'Content-Type: application/json' \
  -d '{"algo":"RSA","action":"Keygen Success"}' | python3 -m json.tool | head -30
```

Expected: `severity: HIGH`, `confidence.label: medium`, explicit unknowns, a
ruleset hash and a recommendation.

## 16. Execute regression tests

```bash
python3 -m unittest discover -s tests/phase0 -p 'test_*.py'
python3 -m unittest discover -s tests/phase1 -p 'test_*.py'
bash tests/phase2/run_tests.sh
bash tests/phase3/run_tests.sh
bash tests/phase4/run_tests.sh
bash tests/phase5/run_tests.sh
./tests/phase7/run_tests.sh
```

Expected: `OK` for every suite. Counts and outputs:
[`evidence/phase8/test-summary.txt`](evidence/phase8/test-summary.txt).

## 17. Reproduce selected benchmarks

```bash
cd benchmarks/phase6b
python3 bench_ingest.py --replay-events 50 --replay-trials 1 \
  --high-events 50 --high-trials 1 --posts 20 --sse-events 10 \
  --sse-burst 10 --recovery-events 20 --recovery-trials 1 \
  --out /tmp/qfense-phase8-ingest
python3 analyze.py        # re-analyse the committed raw data
```

Expected: zero loss, non-zero throughput, and the same qualitative results as
[PERFORMANCE.md](PERFORMANCE.md). The full `run_all.sh` rewrites
`benchmarks/phase6b/raw`; do that only in a disposable clone.

## Rollback

```bash
export KUBECONFIG="$HOME/.kube/config"
kubectl delete -f deploy/phase8/daemonset-candidate.yaml
kubectl get pods -n kube-system -l app=qfense-agent-phase8-candidate   # none
```

The stable `qfense-agent` (if present) is untouched.
