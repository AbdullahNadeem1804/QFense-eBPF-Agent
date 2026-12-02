# Deployment guide

Validated deployment: one Linux node, one K3s cluster, one DaemonSet, one
bridge and one dashboard. Multi-node and HA deployment are out of scope for
`v1.0.0-rc1`.

> **Never deploy an unverified image over the stable DaemonSet.** Use the
> candidate manifest, run the acceptance checks, then promote explicitly. The
> Phase 8 validation kept the stable `qfense-agent` running and deployed
> `qfense-agent-phase8-candidate` beside it.

## 1. Build and import

```bash
make -C core-agent
docker build -t qfense-core:v1.0.0-rc1 core-agent
docker run --rm --entrypoint /app/loader qfense-core:v1.0.0-rc1 --list-adapters
```

Import into the K3s containerd store (root or the validated privileged helper):

```bash
docker save qfense-core:v1.0.0-rc1 | \
  docker run --rm -i --privileged \
    -v /run/k3s/containerd/containerd.sock:/run/k3s/containerd/containerd.sock \
    -v /usr/local/bin/k3s:/k3s:ro ubuntu:22.04 \
    /k3s ctr -a /run/k3s/containerd/containerd.sock -n k8s.io images import -
```

Record the image ID:

```bash
docker inspect --format '{{.Id}}' qfense-core:v1.0.0-rc1
```

Compare it with `docs/evidence/phase8/image.txt` for the validated release.

## 2. Candidate DaemonSet (required for testing)

```bash
export KUBECONFIG="$HOME/.kube/config"
kubectl apply -f deploy/phase8/daemonset-candidate.yaml
kubectl rollout status daemonset/qfense-agent-phase8-candidate -n kube-system --timeout=120s
kubectl get pods -n kube-system -l app=qfense-agent-phase8-candidate -o wide
```

Expected logs:

```text
[*] QFense CO-RE agent: source=kubernetes-core-agent node=... agent_instance=...
[attach] adapter=openssl ...
[attach] adapter=gnutls ...
```

Confirm the server-side security context:

```bash
POD=$(kubectl get pod -n kube-system -l app=qfense-agent-phase8-candidate \
  -o jsonpath='{.items[0].metadata.name}')
kubectl get pod -n kube-system "$POD" \
  -o jsonpath='{.spec.containers[0].securityContext}'; echo
kubectl get pod -n kube-system "$POD" \
  -o jsonpath='{.status.containerStatuses[0].imageID}'; echo
```

The image ID must match the imported candidate image. `privileged` must be
absent, `readOnlyRootFilesystem` must be `true`, `hostNetwork` must be absent,
and capabilities must be exactly the six documented in
[SECURITY.md](SECURITY.md).

## 3. Acceptance checks

| Check | Command | Expected |
|---|---|---|
| pod ready | `kubectl get pods -n kube-system -l app=qfense-agent-phase8-candidate` | `1/1 Running` |
| adapters enumerated | `kubectl exec ... -- /app/loader --list-adapters` | four adapter names |
| host OpenSSL capture | run `openssl genpkey -algorithm EC ...` on the host | events with `implementation=openssl`, `library_path=/lib/...` |
| container capture | run a workload in a pod/container | events with a 12-char `container` |
| multi-container attribution | run three containers at once | each event attributed to its own container ID |
| resource use | `kubectl top pod ...` | under requests/limits |
| restart | delete the pod, wait for DaemonSet recreation | returns `1/1`, 0 restarts |
| image identity | `imageID` on the pod | matches the built candidate |

The exact Phase 8 transcript is in
[`evidence/phase8/k8s-validation.log`](evidence/phase8/k8s-validation.log).

## 4. Bridge

Host process with a kubeconfig (validated path):

```bash
export QFENSE_INGEST_TOKEN_FILE="$HOME/.qfense/ingest.token"
python3 bridge.py --kubeconfig "$HOME/.kube/config" \
  --selector app=qfense-agent-phase8-candidate \
  --source kubernetes-core-agent
```

In-cluster bridge (optional) uses the read-only Role:

```bash
kubectl apply -f deploy/phase7/rbac-bridge.yaml
kubectl create deployment qfense-bridge -n kube-system \
  --image=<your bridge image> -- sleep infinity   # illustrative only
```

The Role grants only `get/list/watch` on `pods` and `get` on `pods/log` in
`kube-system`. A containerized bridge image is not part of this release; the
validated bridge runs on the host.

## 5. Dashboard

```bash
export QFENSE_INGEST_TOKEN_FILE="$HOME/.qfense/ingest.token"
export QFENSE_DASHBOARD_PASSWORD_HASH='<hash>'
python3 web_dashboard.py            # 127.0.0.1:5000
```

For a non-loopback bind both the password hash and the ingest token are
required. Behind TLS set `QFENSE_COOKIE_SECURE=1` and
`QFENSE_TRUST_PROXY=1`. The Flask development server is not a production
terminator; use a WSGI server and a TLS reverse proxy for shared deployments.

## 6. Docker-only fallback

The agent can run outside Kubernetes for evaluation:

```bash
docker run --rm -d --name qfense-agent \
  --pid=host \
  --cap-drop=ALL \
  --cap-add=BPF --cap-add=PERFMON --cap-add=SYS_ADMIN \
  --cap-add=SYS_PTRACE --cap-add=DAC_OVERRIDE --cap-add=DAC_READ_SEARCH \
  --security-opt no-new-privileges \
  --read-only \
  --security-opt seccomp=unconfined \
  --security-opt apparmor=unconfined \
  -v /sys/kernel/tracing:/sys/kernel/tracing \
  -v /lib/modules:/lib/modules:ro \
  -v /usr/src:/usr/src:ro \
  -v /lib:/host/lib:ro \
  qfense-core:v1.0.0-rc1
```

Without `hostPID` and the capabilities, the agent cannot discover or attach to
other processes. The validated Docker command used during Phases 6B/7 is in
[`docs/evidence/PHASE7.md`](evidence/PHASE7.md).

## 7. Promote to the stable name

Only after the candidate passes acceptance:

```bash
kubectl delete -f deploy/phase8/daemonset-candidate.yaml
kubectl apply -f deploy/phase8/daemonset-v1.0.0-rc1.yaml
kubectl rollout status daemonset/qfense-agent -n kube-system --timeout=120s
kubectl get pods -n kube-system -l app=qfense-agent
```

The final manifest has the same security context as the candidate; promotion is
a name/label change, not a privilege change.

## 8. Rollback

Rollback removes only the Phase 8 candidate:

```bash
export KUBECONFIG="$HOME/.kube/config"
kubectl delete -f deploy/phase8/daemonset-candidate.yaml
kubectl get pods -n kube-system -l app=qfense-agent          # stable unchanged
kubectl get pods -n kube-system -l app=qfense-agent-phase8-candidate  # none
```

If the stable manifest was promoted and must be rolled back, re-apply the
previous stable manifest or image that was recorded before promotion. Do not
delete the SQLite database, the bridge spool or historical evidence.

## 9. Resource limits

| Resource | Request | Limit |
|---|---:|---:|
| CPU | 50m | 500m |
| memory | 128Mi | 512Mi |
| ring buffer | — | 1 MiB |
| bridge spool | — | 10,000 events by default |
| dashboard body | — | 1 MiB |
| SSE subscribers | — | 32 by default |

Observed Phase 8 candidate use on the validated node was about **20m CPU /
73 MiB**, well within the requests.

## 10. Health and shutdown

- Agent liveness/readiness: `/app/loader --list-adapters`.
- Dashboard liveness: `GET /healthz`.
- Dashboard readiness: `GET /readyz` (SQLite readable).
- Graceful shutdown: dashboard SIGTERM closes SSE clients; loader SIGTERM
  drains the ring buffer, prints stats and detaches adapters.
