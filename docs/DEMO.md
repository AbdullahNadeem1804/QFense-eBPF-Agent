# Demonstration plan and screenshot checklist

This is the exact demonstration used for the Phase 8 release. Screenshots must
be genuine captures of the working implementation. Do not paste fabricated
event JSON into a terminal or mock a dashboard.

The machine-readable transcripts are in
[`evidence/phase8/`](evidence/phase8/). Screenshots, when captured, go in
[`evidence/phase8/screenshots/`](evidence/phase8/screenshots/) with the names
below.

## 1. Preconditions

- clean clone at the release commit;
- agent built and imported as `qfense-core:v1.0.0-rc1`;
- candidate DaemonSet running and `1/1 Ready`;
- dashboard and bridge running with a token and password;
- a browser window at 1440×900 (or larger) with the dashboard open;
- three terminals: agent/K8s, bridge/dashboard, workloads.

Record the environment first:

```bash
uname -a
git rev-parse HEAD
docker inspect --format '{{.Id}}' qfense-core:v1.0.0-rc1
```

## 2. Recording script

| # | Action | Expected output | Capture |
|---|---|---|---|
| 1 | Open `docs/ARCHITECTURE.md` diagram | three-layer architecture | `01-architecture.png` |
| 2 | `make -C core-agent && ./core-agent/loader --list-adapters` | four adapters, build success | `02-build.png` |
| 3 | `kubectl apply -f deploy/phase8/daemonset-candidate.yaml` | `created`, rollout status | `03-daemonset.png` |
| 4 | `kubectl get pods ... -o wide` and `kubectl logs ... --tail=20` | `1/1 Running`, attach lines | `04-attach.png` |
| 5 | `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048` | `[attach] adapter=openssl`, host events | `05-host-openssl.png` |
| 6 | run the container-local OpenSSL workload | event with a 12-char container ID | `06-container-local.png` |
| 7 | run three containers at once (OpenSSL/GnuTLS/Go) | three distinct container IDs | `07-multi-container.png` |
| 8 | run Go, BoringSSL and GnuTLS workloads | `implementation=go/boringssl/gnutls` | `08-multilibrary.png` |
| 9 | open the dashboard and sign in | live event table and stream | `09-dashboard.png` |
| 10 | `curl ... /export-cbom > cbom.json` + validation | `valid CycloneDX 1.7` | `10-cbom.png` |
| 11 | `correlation.py` controlled fixture | matched/drift report | `11-correlation.png` |
| 12 | `POST /api/v1/assess` RSA success | HIGH + medium confidence + unknowns | `12-risk.png` |
| 13 | `docs/PERFORMANCE.md` table or `analyze.py` summary | paired deltas and loss | `13-performance.png` |
| 14 | `docs/COMPATIBILITY.md` / PHASE8 matrix | supported/unsupported rows | `14-compatibility.png` |

## 3. Exact commands

### Architecture

Open `docs/ARCHITECTURE.md` in a Markdown renderer that renders Mermaid, or use
the ASCII diagram in `README.md`. Capture the rendered diagram, not a mock-up.

### Build

```bash
cd /tmp/opencode/phase8-clean/QFense-eBPF-Agent
make -C core-agent
./core-agent/loader --list-adapters
```

### DaemonSet and attachment

```bash
export KUBECONFIG="$HOME/.kube/config"
kubectl apply -f deploy/phase8/daemonset-candidate.yaml
kubectl rollout status daemonset/qfense-agent-phase8-candidate -n kube-system --timeout=120s
kubectl get pods -n kube-system -l app=qfense-agent-phase8-candidate -o wide
kubectl logs -n kube-system -l app=qfense-agent-phase8-candidate --tail=30
```

### Host OpenSSL

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out /tmp/demo-ec.pem
sleep 2
kubectl logs -n kube-system -l app=qfense-agent-phase8-candidate --tail=100 \
  | grep '"event_id"' | tail -3
```

### Container-local and multi-container

Build the benchmark binaries (not committed) and the validation workload image
once, following the commands in [REPRODUCIBILITY.md](REPRODUCIBILITY.md) steps
8–9, then import it:

```bash
docker build -t qfense-phase8-workload:1 -f deploy/phase8/workload.Dockerfile .
docker save qfense-phase8-workload:1 | \
  docker run --rm -i --privileged \
    -v /run/k3s/containerd/containerd.sock:/run/k3s/containerd/containerd.sock \
    -v /usr/local/bin/k3s:/k3s:ro ubuntu:22.04 \
    /k3s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import -
```

Deploy the three-container workload (OpenSSL, GnuTLS, Go):

```bash
kubectl apply -f deploy/phase8/workload-multicontainer.yaml
kubectl get pods -n default -l app=qfense-phase8-workload -o wide
```

### Dashboard

```bash
export QFENSE_INGEST_TOKEN_FILE="$HOME/.qfense/ingest.token"
export QFENSE_DASHBOARD_PASSWORD_HASH='<hash>'
python3 web_dashboard.py
```

Open `http://127.0.0.1:5000`, sign in, and capture the event table while a
workload is running.

### CBOM

```bash
# sign in with a browser, then copy the session cookie, or use the test client:
curl -sS -c /tmp/cookies.txt http://127.0.0.1:5000/login > /tmp/login.html
# extract the CSRF token from /tmp/login.html and POST the password, then:
curl -sS -b /tmp/cookies.txt http://127.0.0.1:5000/export-cbom > /tmp/cbom.json
python3 - <<'PY'
import json, cbom
cbom.validate_cbom(json.load(open("/tmp/cbom.json")))
print("valid CycloneDX 1.7")
PY
```

### Correlation

```bash
python3 correlation.py \
  --static tests/phase3/fixtures/static_enriched.json \
  --runtime tests/phase3/fixtures/runtime_controlled.jsonl \
  --window-start-ns 1000 --window-end-ns 2000 \
  --json /tmp/correlation.json --report /tmp/correlation.md
```

### Risk

```bash
curl -sS -X POST http://127.0.0.1:5000/api/v1/assess \
  -H "Authorization: Bearer $(cat "$QFENSE_INGEST_TOKEN_FILE")" \
  -H 'Content-Type: application/json' \
  -d '{"algo":"RSA","action":"Keygen Success"}' | python3 -m json.tool
```

### Performance and compatibility

Open `docs/PERFORMANCE.md` and `docs/COMPATIBILITY.md`, or run:

```bash
cd benchmarks/phase6b && python3 analyze.py && sed -n '1,80p' raw/summary.md
```

## 4. Screenshot checklist

- [ ] architecture diagram
- [ ] clean build and four adapters
- [ ] DaemonSet rollout
- [ ] agent attachment log
- [ ] host OpenSSL event
- [ ] container-local event with container ID
- [ ] three containers with three container IDs
- [ ] Go event
- [ ] BoringSSL event
- [ ] GnuTLS event
- [ ] dashboard with live events
- [ ] CBOM export and validation
- [ ] correlation report
- [ ] risk assessment
- [ ] performance table
- [ ] compatibility matrix

## 5. Honesty rules

- The dashboard screenshot must show real rows stored by the running control
  plane, not an HTML mock-up.
- Event screenshots must come from the running agent's stdout or the live
  dashboard. Do not edit JSON to add a field.
- If a capability is unsupported, show the unsupported report; do not simulate a
  success.
- If a screenshot cannot be captured in the current environment, leave the item
  unchecked and say so in the evidence index.
