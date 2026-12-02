# Phase 4 — Multi-library instrumentation

Status: implemented and verified on the Phase 3 correlation core and the Phase 5
risk engine. Phase 4 stops here. No later-phase work is included.

- Branch: `phase4-multi-library` (based on `phase5-risk-intelligence` at
  `2d38f66`)
- Adapters: `core-agent/adapters/`
- BPF programs: `core-agent/probe.bpf.c`
- Event contract: `schemas/event-v1.2.schema.json`
- Tests: `tests/phase4/`
- Workloads: `tests/phase4/workloads/`
- Compatibility matrix: `docs/COMPATIBILITY.md`

## 1. Objective

Extend runtime observation beyond the host OpenSSL 3 reference implementation
without breaking it:

1. prove the OpenSSL 3 adapter is stable across the 3.0–3.5 series;
2. add a real Go `crypto/tls` observation path that does not assume
   `libcrypto.so`, Go symbol names or Go offsets;
3. add a real BoringSSL path that does not read private struct layouts;
4. add a real GnuTLS path;
5. keep one modular adapter architecture and one event contract;
6. measure event loss and document supported versions and limitations;
7. stop after Phase 4.

The Phase 0–3 OpenSSL behavior, event semantics, process identity and risk
engine inputs are preserved. Schema v1.2 only adds provenance.

## 2. Environment

| Item | Value |
|---|---|
| Host | Ubuntu 22.04.5, Linux `5.15.0-204-generic` with BTF, x86_64 |
| OpenSSL host | 3.0.2-0ubuntu1.30 |
| OpenSSL matrix | 3.0.2, 3.0.20, 3.1.0, 3.2.0, 3.3.0, 3.4.1, 3.5.5 |
| OpenSSL rejection case | 1.1.1w-0+deb11u1 |
| GnuTLS | 3.7.3-4ubuntu1.9 (`libgnutls.so.30.31.0`) |
| BoringSSL | shared-library build from a source snapshot, CMake `-DBUILD_SHARED_LIBS=1 -DOPENSSL_NO_ASM=1` |
| Go | go1.27.4 linux/amd64, `CGO_ENABLED=0` |
| Agent | `qfense-core:v1` privileged container, `--pid=host` |

The agent was run as:

```bash
docker run --rm --privileged --pid=host --network=host \
  -v /sys/kernel/tracing:/sys/kernel/tracing \
  -v /lib:/host/lib:ro \
  -v "$PWD/core-agent/loader:/app/loader:ro" \
  qfense-core:v1 ./loader --scan-interval-ms 200 --grace-seconds 5
```

`--disable-adapter NAME` isolated each adapter while measuring it.

## 3. Architecture

### 3.1 Adapter interface

`core-agent/adapters/adapter.h` defines one descriptor per observation source:

```c
struct qf_adapter {
    const char *name;
    const char *implementation;
    const char *lib_substr;     /* /proc/<pid>/maps substring, NULL for Go */
    bool static_go;
    bool (*identify)(const char *path);
    int  (*attach)(struct probe_bpf *skel, struct qf_lib *lib,
                   const struct qf_seen *seen);
};
```

The loader owns registry, discovery, identity, event emission and statistics.
An adapter only:

- identifies its object from real symbols;
- resolves each symbol in the mapped object;
- attaches the probes it can prove;
- reports a missing symbol instead of guessing.

`core-agent/adapters/common.c` provides ELF symbol/section lookup and
`st_value` → file-offset conversion through `PT_LOAD` program headers.

### 3.2 Discovery and attachment

For shared libraries:

1. scan `/proc/<pid>/maps` for the adapter's path substring;
2. open `/proc/<pid>/map_files/<start>-<end>`;
3. verify `st_dev/st_ino` against the maps line;
4. deduplicate by `(st_dev, st_ino)`;
5. attach one uprobe set per unique inode with a `bpf_cookie` carrying the
   library id and probe index.

For Go:

1. scan `/proc/<pid>/exe`;
2. detect `.gopclntab` or `.go.buildinfo`;
3. resolve each supported Go symbol in the executable;
4. attach entry probes to the resolved file offsets.

A library replacement (same inode, different size/mtime) destroys and rebuilds
the attachment. A library not seen within the grace window is detached. At
shutdown the agent drains the ring buffer, dumps per-adapter emitted/drop
counters, and destroys every link.

### 3.3 Event provenance

Schema v1.2 adds:

| Field | Meaning |
|---|---|
| `implementation` | `openssl`, `boringssl`, `gnutls`, `go`, or `UNRESOLVED` |
| `probe` | the exact resolved symbol, or `UNRESOLVED` |

The BPF cookie layout is:

```text
bits  0..15  library/object id
bits 16..23  probe/symbol index
bits 32..63  algorithm id (Go only)
```

Keeping the library id in the low 16 bits preserves the OpenSSL adapter's
historical cookie semantics. `probe` is a pure symbol name; the `action`
distinguishes entry from return.

## 4. Per-library investigation

### 4.1 OpenSSL 3 (reference adapter)

- **Implementation and linking.** Shared `libcrypto.so.3`, dynamically linked.
  The provider API is used: `EVP_PKEY_CTX_new_from_name` followed by
  `EVP_PKEY_generate`.
- **Symbols.** Both are exported dynamic symbols with version suffixes
  (`@@OPENSSL_3.0.0`), resolved by base name from `SHT_DYNSYM`.
- **Stripped symbols.** Exported dynamic symbols survive `strip`; the adapter
  uses those. A non-exported/hidden build is unsupported.
- **Inlining.** The observed entry points are exported functions, not inline
  wrappers. The internal provider keygen path is not instrumented.
- **ABI/version/offset changes.** Addresses differ across every tested release
  (table in `docs/COMPATIBILITY.md`). The adapter resolves offsets each attach;
  no offset is compiled in.
- **Instrumentation and runtime attachment.** Three probes:
  `EVP_PKEY_CTX_new_from_name` entry (algorithm name), `EVP_PKEY_generate`
  entry (start), `EVP_PKEY_generate` return (success when return value is 1).
- **Attribution.** Process identity is TGID plus thread-group-leader
  `start_boottime`; library identity is the verified inode; container identity
  is the event-time cgroup. PID reuse cannot inherit context state because the
  map key includes the process start time.
- **Lifecycle.** Registry entry, grace-based detach, link destruction on
  replacement/shutdown, ring-buffer drain before final statistics.

### 4.2 OpenSSL 1.1.1 (explicit rejection)

OpenSSL 1.1.1w exports `EVP_PKEY_CTX_new_id` and `EVP_PKEY_keygen` but not
`EVP_PKEY_CTX_new_from_name`. It is a valid real workload for the old API, and
the Phase 4 OpenSSL adapter must not attach to it.

Observed:

```text
[unsupported] openssl: missing symbols path=/matrix/1.1.1/libcrypto.so.1.1 \
  ctx=0x0 keygen=0x0 (OpenSSL 3 provider API required)
[detach] adapter=openssl ... reason=attach_failed
[FATAL] host OpenSSL attachment failed
```

Agent exit status `1`, zero events. It is also not misclassified as BoringSSL
because the BoringSSL identity requires `CBS_get_asn1`, which OpenSSL 1.1.1
does not export.

### 4.3 Go `crypto` and `crypto/tls`

- **Implementation and linking.** `CGO_ENABLED=0` produces a static ELF
  executable. Go's crypto packages are compiled in and do **not** call
  `libcrypto.so`.
- **Symbols.** The adapter resolves:
  `crypto/ecdsa.GenerateKey`, `crypto/rsa.GenerateKey`,
  `crypto/ed25519.GenerateKey`, `crypto/ecdh.(*nistCurve).GenerateKey`,
  `crypto/ecdh.(*x25519Curve).GenerateKey`.
  A TLS 1.3 handshake adds X25519 key generation through `crypto/tls`; there is
  no `crypto/tls.(*Conn).HandshakeContext` symbol in the tested build.
- **Stripped symbols.** `-ldflags="-s -w"` keeps `.gopclntab` but removes
  `.symtab`. `--classify` returns `unsupported`; the agent reports
  `go: relevant binary has no key-generation symbols (stripped?)` and attaches
  nothing.
- **Inlining.** Go can inline small functions, but the tested `GenerateKey`
  entry points remain distinct symbols. Missing names are reported and skipped;
  they are never replaced by offsets from another build.
- **ABI/version/offset changes.** Go function addresses change per build. The
  adapter converts each symbol's `st_value` to a file offset through the
  executable's program headers, at attach time.
- **Instrumentation.** Entry-only uprobes. Go goroutine stacks can move, so a
  kernel uretprobe can fire on a stale/copied stack address in the wrong
  goroutine. The adapter therefore emits `Keygen Started` only and never claims
  success or failure.
- **Attribution.** `/proc/<pid>/exe` identity, process start time, event-time
  cgroup. Containerized Go workloads were verified with a scratch image.

### 4.4 BoringSSL

- **Implementation and linking.** Shared `libcrypto.so`; BoringSSL has no
  OpenSSL 3 provider API and no `EVP_PKEY_CTX_new_from_name`.
- **Symbols.** Identity requires `CBS_get_asn1` + `EVP_PKEY_CTX_new_id` +
  `EVP_PKEY_keygen` and the absence of the provider constructor. `CBS_init` is
  inline and is not used. `CBS_get_asn1` is an exported primitive that OpenSSL
  does not provide, which prevents confusion with OpenSSL 1.1.1.
- **Stripped symbols.** Exported BoringSSL symbols survive stripping; hidden
  symbols are unsupported and reported.
- **Inlining.** The adapter only attaches to exported functions. It does not
  assume the internal provider/keygen path is callable.
- **ABI/version/offset changes.** BoringSSL publishes no library version string.
  The tested identity is the exact shared object (device, inode, build). Symbol
  addresses are resolved per object. The adapter never reads `EVP_PKEY_CTX`
  layout; the key id is carried from `EVP_PKEY_CTX_new_id` to
  `EVP_PKEY_keygen` through a BPF map keyed by context pointer + process start.
- **NIDs.** BoringSSL uses `X25519=948`, `Ed25519=949`, `Ed448=960`,
  `X448=961`; the mapping also accepts the OpenSSL values.
- **Instrumentation.** Four probes: `EVP_PKEY_CTX_new_id` entry/return and
  `EVP_PKEY_keygen` entry/return. Context is emitted at `new_id` return,
  started at `keygen` entry, outcome at `keygen` return (`ret == 1`).
- **Lifecycle.** Entry/return pairing is keyed by TID, so concurrent calls in
  different threads do not overwrite each other. The context map is LRU-bounded
  and keyed by process start identity.

### 4.5 GnuTLS

- **Implementation and linking.** Shared `libgnutls.so.30`; public abstract-key
  API `gnutls_privkey_generate2`.
- **Symbols.** Identity requires `gnutls_privkey_generate2`.
- **Stripped symbols.** Exported symbol survives stripping; hidden symbols are
  unsupported.
- **Inlining.** No inline helper is targeted.
- **ABI/version/offset changes.** Address resolved per object. The algorithm is
  a public enum argument (`gnutls_pk_algorithm_t`), so no internal context
  layout is read.
- **Instrumentation.** Entry probes emit `Context Created` and
  `Keygen Started` together (the API performs both); return emits
  `Keygen Success` when the return value is `0`, otherwise `Keygen Failed`.
- **Lifecycle.** Entry/return pairing keyed by TID; return state removed after
  use; grace-based detach.

## 5. Live verification

### 5.1 OpenSSL 3 stability matrix

Each version was attached explicitly with `--host-lib`, then the real workload
ran three rounds (four algorithms per round). Expected: 36 events per version.

| Version | Algorithms observed | Events | Expected | Ring-buffer drops | Result |
|---|---|---|---|---|---|
| 3.0.2 | RSA, EC, X25519, ED25519 | 36 | 36 | 0 | PASS |
| 3.0.20 | RSA, EC, X25519, ED25519 | 36 | 36 | 0 | PASS |
| 3.1.0 | RSA, EC, X25519, ED25519 | 36 | 36 | 0 | PASS |
| 3.2.0 | RSA, EC, X25519, ED25519 | 36 | 36 | 0 | PASS |
| 3.3.0 | RSA, EC, X25519, ED25519 | 36 | 36 | 0 | PASS |
| 3.4.1 | RSA, EC, X25519, ED25519 | 36 | 36 | 0 | PASS |
| 3.5.5 | RSA, EC, X25519, ED25519 | 36 | 36 | 0 | PASS |

3.5.5 kernel statistics:

```text
[stats] events_openssl=36 events_boringssl=0 events_gnutls=0 events_go=0 ringbuf_drops=0
```

OpenSSL 1.1.1: rejected before attachment, zero events (section 4.2).

### 5.2 BoringSSL

Host workload: 100 rounds × 4 algorithms. Each round emits three events per
algorithm (context, start, success).

```text
received: 1200
Context Created: 100 RSA, 100 EC, 100 X25519, 100 Ed25519
Keygen Started:  100 RSA, 100 EC, 100 X25519, 100 Ed25519
Keygen Success:  100 RSA, 100 EC, 100 X25519, 100 Ed25519
[stats] events_boringssl=1200 ringbuf_drops=0
```

Sample event:

```json
{"schema_version":"1.2","action":"Context Created","algo":"RSA","pid":96489,
 "process_identity":"96489:3748237296770","library_path":"/tmp/opencode/libraries/libcrypto-boringssl.so",
 "implementation":"boringssl","probe":"EVP_PKEY_CTX_new_id","container":"Host Process"}
```

Container attribution: the same workload inside an `ubuntu:22.04` container
(20 rounds) produced 240 events, all attributed to container
`3e2c7ba4e281`, with `library_path=/libs/libcrypto.so` and
`implementation=boringssl`. `ringbuf_drops=0`.

### 5.3 GnuTLS

Host workload: 100 rounds × 4 algorithms (context+start at entry, success at
return).

```text
received: 1200
Context Created: 100 RSA, 100 ECDSA, 100 X25519, 100 Ed25519
Keygen Started:  100 RSA, 100 ECDSA, 100 X25519, 100 Ed25519
Keygen Success:  100 RSA, 100 ECDSA, 100 X25519, 100 Ed25519
[stats] events_gnutls=1200 ringbuf_drops=0
```

Sample event:

```json
{"schema_version":"1.2","action":"Context Created","algo":"RSA","pid":96650,
 "process_identity":"96650:3777785385387",
 "library_path":"/usr/lib/x86_64-linux-gnu/libgnutls.so.30.31.0",
 "implementation":"gnutls","probe":"gnutls_privkey_generate2","container":"Host Process"}
```

Container attribution: 20 rounds inside `ubuntu:22.04` produced 240 events,
all attributed to container `acb809b377b0`, `implementation=gnutls`,
`ringbuf_drops=0`. The tested library inode was also mapped by a host process,
so `library_path` is the representative host path; the per-event container
identity is still correct. This path-sharing behavior is documented as a
limitation.

### 5.4 Go

Host workload: 40 rounds. Each round performs five explicit key generations
(ECDSA, RSA, Ed25519, ECDH P-256, X25519) plus a TLS 1.3 handshake that performs
two more X25519 key generations.

```text
crypto/ecdh.(*nistCurve).GenerateKey        40  ECDH
crypto/ecdh.(*x25519Curve).GenerateKey     120  X25519
crypto/ecdsa.GenerateKey                    40  ECDSA
crypto/ed25519.GenerateKey                  40  Ed25519
crypto/rsa.GenerateKey                      40  RSA
workload events: 280
other Go process (metrics-server): 8
[stats] events_go=288 ringbuf_drops=0
```

The 120 X25519 events are the 40 explicit curve generations plus 80 handshake
generations. Only `Keygen Started` is emitted; no success/failure is claimed.

Sample event:

```json
{"schema_version":"1.2","action":"Keygen Started","algo":"ECDSA","pid":97058,
 "process_identity":"97058:3851196393810","library_path":"/tmp/opencode/poc/go/workload",
 "implementation":"go","probe":"crypto/ecdsa.GenerateKey","container":"Host Process"}
```

Container attribution: a scratch image containing only the Go executable ran
20 rounds. Result: 141 workload events (ECDSA 21 because one key is generated
before the loop, RSA 20, Ed25519 20, ECDH 20, X25519 60); all attributed to
container `77c9c3fc6ff1`, `library_path=/workload`, `implementation=go`.
`ringbuf_drops=0`.

Stripped build (`-ldflags="-s -w"`):

```text
--classify workload-stripped -> unsupported
[unsupported] go: relevant binary has no key-generation symbols (stripped?)
  path=/proc/99178/exe exe=/tmp/opencode/poc/go/workload-stripped
workload events: 0
```

### 5.5 Event-loss measurement

Method:

- each workload's operation count is known (rounds × algorithms);
- each operation has a fixed expected event count per adapter;
- kernel-side `stats` counts every submitted event per adapter and every
  ring-buffer reserve failure;
- userspace line counts are compared with the kernel counters after a final
  ring-buffer drain at shutdown.

Results:

| Adapter | Workload | Expected events | Kernel emitted | Userspace received | Drops |
|---|---|---|---|---|---|
| OpenSSL 3.5.5 | 3 rounds × 4 algorithms | 36 | 36 | 36 | 0 |
| BoringSSL | 100 rounds × 4 algorithms | 1200 | 1200 | 1200 | 0 |
| GnuTLS | 100 rounds × 4 algorithms | 1200 | 1200 | 1200 | 0 |
| Go | 40 rounds + TLS | 280 workload (+8 other Go) | 288 | 288 | 0 |

No event loss was observed in these runs. The ring buffer is 1 MiB and is
polled every 100 ms. The counters are diagnostic: a non-zero
`ringbuf_drops` means the kernel could not reserve an event, not that the
userspace reader dropped one.

## 6. Schema, persistence and tests

- `schemas/event-v1.2.schema.json` requires `implementation` and `probe`.
  `implementation` is an enum; `probe` is a non-empty symbol string.
- `qfense_schema.py` validates 1.0, 1.1 and 1.2. v1.1 events remain valid and
  do not gain Phase 4 fields. A v1.1 event carrying v1.2 fields is rejected
  rather than silently downgraded.
- Dashboard migration 7 adds `implementation` and `probe` to `events` and
  `events_dedup_archive`. Existing rows stay `NULL`; no provenance is invented.
- `/api/v1/ingest` preserves both fields verbatim.
- The Phase 5 risk engine consumes v1.2 events unchanged and does not treat
  adapter provenance as algorithm or key-parameter evidence.

Test results on the Phase 4 branch:

| Suite | Tests | Result |
|---|---|---|
| Phase 0 | 26 | OK |
| Phase 1 | 95 | OK |
| Phase 2 | 17 | OK |
| Phase 3 | 49 | OK |
| Phase 4 | 20 | OK |
| Phase 5 | 83 | OK |

Phase 4 adds:

- v1.2 schema acceptance/rejection and v1.0/v1.1 compatibility;
- persistence/migration for both tables;
- risk-engine acceptance without rewriting the event;
- ELF identity fixtures for OpenSSL 3, OpenSSL 1.1.1-like, BoringSSL,
  GnuTLS, Go and stripped Go;
- adapter list and classification checks.

Run everything with:

```bash
tests/phase4/run_tests.sh
```

## 7. Limitations carried forward

- OpenSSL algorithm state is per process (preserved Phase 0 behavior).
  Concurrent different-algorithm generation in one process can cross-contaminate
  the observed name; serial use is unaffected. BoringSSL uses a context-pointer
  map and thread-keyed entry/return pairing; GnuTLS uses thread-keyed pairing.
- Go provides no outcome because return probes are unsafe with moving goroutine
  stacks.
- Static-linked OpenSSL/BoringSSL/GnuTLS is not discovered; Go is the exception.
- A stripped Go binary is reported unsupported; nothing is guessed.
- NSS has no adapter and no placeholder.
- Same-inode path sharing can make `library_path` a representative path when
  one inode is mapped in both host and container.
- x86_64 only in this evidence.

The full matrix is in `docs/COMPATIBILITY.md`.

## 8. Stop point

Phase 4 is complete at the commit that contains this document. Phase 5 and the
risk engine were only extended to accept the additive v1.2 event schema. No
later phase, optimization, deployment change or push is part of this work.
