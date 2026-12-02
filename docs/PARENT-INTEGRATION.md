# Parent QFense suite integration proposal

Status: **proposal only.** The parent repository
`github.com/AbdullahNadeem1804/QFense` was inspected read-only. No parent
branch, submodule pointer, README or workflow was modified. This document
describes the change a maintainer should apply after the `v1.0.0-rc1` release
commit is accepted.

## 1. Current state

The parent repository is a submodule suite:

```text
QFense/
├── .gitmodules
├── README.md
├── eBPF-Agent    -> github.com/AbdullahNadeem1804/QFense-eBPF-Agent
├── CBOM-Scanner  -> github.com/AbdullahNadeem1804/QFense-CBOM-Scanner
└── Trace-Engine  -> github.com/AbdullahNadeem1804/QFense-Trace
```

At inspection time (`91be257`, "Update links in README for QFense
components"):

| Item | Value |
|---|---|
| `eBPF-Agent` gitlink | `f32edbba2bd6f9820697688c796d4ef08f80d452` |
| Distance to the Phase 8 release base | 44 commits behind `5f215c4` |
| `eBPF-Agent` release target | `v1.0.0-rc1` |
| Parent working tree | clean, read-only clone at `/tmp/opencode/phase8/QFense-parent` |

The pinned pointer predates adapter expansion, event-schema v1.1/v1.2, the risk
engine, performance evidence and security hardening. The parent README
therefore describes a system materially older than this release.

## 2. Proposed change

1. Advance the `eBPF-Agent` submodule to the `v1.0.0-rc1` commit.
2. Update the parent README's QFense eBPF Agent section so its claims match the
   evidence.
3. Add a short compatibility statement and a link to the release notes.
4. Run the parent smoke test that checks submodule checkout and the agent's
   adapter list.

Nothing in the CBOM-Scanner or Trace-Engine submodules needs to change.

## 3. Exact submodule update (maintainer action)

After the tag exists and has been reviewed:

```bash
cd QFense
git switch -c release/agent-v1.0.0-rc1
git submodule update --init --recursive

cd eBPF-Agent
git fetch origin --tags
git checkout v1.0.0-rc1
git rev-parse HEAD            # record this in the parent commit message
cd ..

git add eBPF-Agent
git commit -m "agent: advance submodule to v1.0.0-rc1

- four adapters (OpenSSL 3, BoringSSL, GnuTLS, Go crypto)
- schema v1.2 identity and adapter provenance
- evidence-aware risk engine and CycloneDX 1.7 CBOM
- Phase 7 least-privilege candidate DaemonSet
- Phase 8 clean-install and Kubernetes validation
"
```

Do not use `git submodule foreach 'git pull'` and do not commit a dirty
submodule. The gitlink must be the exact release commit, not a branch tip.

## 4. Proposed parent README section

Replace the current QFense eBPF Agent bullet list with:

```markdown
### 1. [QFense eBPF Agent](https://github.com/AbdullahNadeem1804/QFense-eBPF-Agent) (Linux)

* **Status:** Open Source (MIT), `v1.0.0-rc1` research release
* **Environment:** x86_64 Linux 5.15+ with BTF; validated on Ubuntu 22.04.5
  and K3s v1.37.2+k3s1
* **Purpose:** Runtime cryptographic observability. The agent uses CO-RE eBPF
  uprobes on supported mapped objects — OpenSSL 3, BoringSSL, GnuTLS and Go
  `crypto` — to observe key-generation operations, preserve event-time
  process/library/container identity, and feed an evidence-aware risk engine
  and a CycloneDX 1.7 CBOM.
* **Scope:** Key generation only. Signing, verification, encryption, KDF and
  TLS cipher-suite negotiation are not instrumented. Unsupported: OpenSSL
  1.1.1, NSS, statically linked C crypto and stripped Go binaries.
* **Deployment:** Single-node Kubernetes DaemonSet with a least-privilege
  candidate manifest, or Docker for evaluation. The agent requires root inside
  the container and `CAP_SYS_ADMIN` on the validated kernel.
* **Not production-hardened:** no mTLS, image signing, HA, multi-tenancy or
  multi-node aggregation. See the release notes and limitations.
```

The existing parent claims to correct:

| Parent claim | Actual validated state |
|---|---|
| "Linux (Kernel 6.x)" | Built and validated on 5.15.0-204-generic; other kernels unvalidated |
| "eBPF Uprobes and Kprobes" | Only uprobes/uretprobes; no kprobes in the validated path |
| "intercept `libcrypto.so` and `libssl.so`" | `libcrypto` only; no `libssl` probes |
| "mapping runtime legacy cryptographic assets into CBOMs" | Key-generation observations only; no traffic, certificate or cipher-suite analysis |
| No limitations listed | See `docs/LIMITATIONS.md`; the release is explicitly not production-hardened |

## 5. Compatibility statement for the parent

```text
QFense eBPF Agent v1.0.0-rc1
- Parent suite: compatible with the existing submodule layout
- Agent API: ingest/assessment endpoints are additive; no parent API is consumed
- Data format: event schema v1.2; CycloneDX 1.7 CBOM
- Runtime: single node, x86_64, Linux 5.15+ with BTF
- Not compatible with: ARM64, Windows, non-BTF kernels, OpenSSL 1.1.1
```

The agent does not import the CBOM-Scanner or Trace-Engine code. The optional
integration point is the static CBOM file consumed by `correlation.py`; the
parent should pass the scanner's output as `--static`, not couple the
repositories at runtime.

## 6. Parent test plan

Add or run these checks after the submodule update:

```bash
# 1. submodule is exactly the release commit
test "$(git -C eBPF-Agent rev-parse HEAD)" = "$(git -C eBPF-Agent rev-parse v1.0.0-rc1^{commit})"

# 2. clean submodule
test -z "$(git -C eBPF-Agent status --porcelain)"

# 3. agent builds from the parent checkout
make -C eBPF-Agent/core-agent
eBPF-Agent/core-agent/loader --list-adapters

# 4. agent suites
bash eBPF-Agent/tests/phase7/run_tests.sh

# 5. optional correlation contract with the scanner output
python3 eBPF-Agent/correlation.py \
  --static CBOM-Scanner/out/static-bom.json \
  --runtime eBPF-Agent/tests/phase3/fixtures/runtime_controlled.jsonl \
  --window-start-ns 1000 --window-end-ns 2000 \
  --json /tmp/parent-correlation.json
```

Expected: the adapter list is `openssl`, `boringssl`, `gnutls`, `go`; the
Phase 7 suite reports `OK`; correlation emits a report and never fabricates a
match. If the scanner output lacks library version or runtime identity, the
result will be mostly `UNRESOLVED` — that is the documented behaviour, not a
test failure.

## 7. Release-note paragraph for the parent

```markdown
### Agent `v1.0.0-rc1`

The eBPF Agent submodule advances from `f32edbb` to `v1.0.0-rc1`. This adds
BoringSSL, GnuTLS and Go adapters, strict event schemas v1.1/v1.2, event-time
container attribution, an evidence-aware risk engine, CycloneDX 1.7 CBOM
export, static/runtime correlation, paired-trial performance evidence and a
least-privilege candidate DaemonSet. It is a single-node research release and
is not production-hardened; see the agent's `docs/LIMITATIONS.md` and
`docs/SECURITY.md`. The parent README's kernel, kprobe, `libssl` and CBOM
claims were corrected to match the validated scope.
```

## 8. Rollback

```bash
cd QFense
git revert <parent-commit-that-bumped-the-submodule>
git submodule update --init --recursive
```

Reverting the parent commit restores the previous gitlink. Do not rewrite the
parent history, and do not delete the agent release tag if a rollback is needed;
the tag is immutable evidence.

## 9. Risks and open questions

| Risk | Mitigation |
|---|---|
| Parent CI has no BTF/kernel privileges | run only the Python suites in CI; keep the agent build/attach test on a self-hosted Linux runner |
| Scanner output has no version/identity | document `UNRESOLVED`; do not weaken the correlation contract |
| Parent README drift returns | link the compatibility table to the agent's `docs/COMPATIBILITY.md` |
| Tag not yet published | keep the submodule pointer at the final release commit; publish only with explicit approval |
| Parent release cadence differs | the agent tag can be pinned independently; no lockstep version is required |

## 10. Approval checklist

- [ ] `v1.0.0-rc1` tag reviewed and accepted
- [ ] Phase 8 evidence index reviewed
- [ ] parent README wording approved
- [ ] parent CI test plan executed
- [ ] submodule pointer is the exact release commit
- [ ] no parent `main` force-push or history rewrite
- [ ] explicit approval to push the parent change
