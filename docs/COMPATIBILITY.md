# Cryptographic library compatibility matrix

Phase 4 instruments four observation sources. A library is listed as supported
only when the adapter can prove the symbols it needs exist in the exact object
that a process has mapped, attach to those resolved offsets, and observe a real
workload. Nothing below is based on a version string in a file name.

Method:

- Discovery reads `/proc/<pid>/maps`, verifies `(st_dev, st_ino)` through
  `/proc/<pid>/map_files/<start>-<end>`, and attaches once per unique inode.
- Each adapter resolves its own symbols from that object with `libelf`
  (`SHT_SYMTAB` or `SHT_DYNSYM`) and converts the virtual address to a file
  offset through the program headers. No offset is stored in source code.
- A missing symbol fails that object's attachment and is reported. It is never
  replaced by an offset from another build.
- The live evidence is in [`docs/evidence/PHASE4.md`](evidence/PHASE4.md).

## 1. Support summary

| Library | Tested identity | Status | Probes | Lifecycle emitted |
|---|---|---|---|---|
| OpenSSL 3 | 3.0.2-0ubuntu1.30, 3.0.20-1~deb12u2, 3.1.0, 3.2.0, 3.3.0, 3.4.1, 3.5.5 | Supported | 3 | Context Created, Keygen Started, Keygen Success/Failed |
| OpenSSL 1.1.1 | 1.1.1w-0+deb11u1 | Unsupported, explicit rejection | 0 | None |
| BoringSSL | shared-library build from source snapshot used for this phase (no upstream version string) | Supported | 4 | Context Created, Keygen Started, Keygen Success/Failed |
| GnuTLS | 3.7.3-4ubuntu1.9 (`libgnutls.so.30.31.0`) | Supported | 2 | Context Created + Keygen Started at entry, Keygen Success/Failed at return |
| Go `crypto` | go1.27.4 linux/amd64, static | Supported when symbols are present | 5 entry probes | Keygen Started only |
| Go stripped | go1.27.4 with `-ldflags="-s -w"` | Unsupported, explicit report | 0 | None |
| NSS | not investigated in Phase 4 | No adapter (not a placeholder) | 0 | None |

## 2. Identity rules

### OpenSSL 3

Supported when both symbols exist:

- `EVP_PKEY_CTX_new_from_name` (provider-style context construction)
- `EVP_PKEY_generate` (provider-style generation)

The name passed to `EVP_PKEY_CTX_new_from_name` is the algorithm. This is the
Phase 0–3 reference implementation, unchanged in behavior.

OpenSSL 1.1.1 has `EVP_PKEY_CTX_new_id` and `EVP_PKEY_keygen` but not the
provider constructor. It is therefore rejected. It is also not allowed to match
the BoringSSL rule, because that rule additionally requires `CBS_get_asn1`.

### BoringSSL

Supported when all of the following exist:

- `CBS_get_asn1` (a real exported BoringSSL primitive; `CBS_init` is inline and
  is not an exported symbol, so it is not used)
- `EVP_PKEY_CTX_new_id`
- `EVP_PKEY_keygen`
- `EVP_PKEY_CTX_new_from_name` is absent

This distinguishes BoringSSL from both OpenSSL 3 (has the provider constructor)
and OpenSSL 1.1.1 (has no `CBS_*` symbol). BoringSSL has no provider-style
name constructor, so a name-based probe would never fire.

The key type comes from the `EVP_PKEY_CTX_new_id` argument. The adapter carries
it to `EVP_PKEY_keygen` through a BPF map keyed by the context pointer and the
process start identity. It never reads BoringSSL's private `EVP_PKEY_CTX`
layout, so an internal layout change cannot silently produce a wrong algorithm.

BoringSSL NIDs differ from OpenSSL for the modern curves. The mapping handles
both sets:

| NID | BoringSSL | OpenSSL | Emitted |
|---|---|---|---|
| 6 | RSA | RSA | RSA |
| 28 | DH | DH | DH |
| 116 | DSA | DSA | DSA |
| 408 | EC | EC | EC |
| 948 / 1034 | X25519 | X25519 | X25519 |
| 949 / 1087 | Ed25519 | Ed25519 | Ed25519 |
| 960 / 1088 | Ed448 | Ed448 | Ed448 |
| 961 | X448 | X448 (also 1035 elsewhere) | X448 |

Only RSA, EC, X25519 and Ed25519 were exercised with a real BoringSSL
workload. The remaining rows are the public NID mapping, not a claim that a
workload was run.

### GnuTLS

Supported when `gnutls_privkey_generate2` exists. The algorithm is the
`gnutls_pk_algorithm_t` argument, read directly. No context tracking is needed
for the algorithm.

| GnuTLS enum | Value | Emitted |
|---|---|---|
| `GNUTLS_PK_RSA` | 1 | RSA |
| `GNUTLS_PK_DSA` | 2 | DSA |
| `GNUTLS_PK_DH` | 3 | DH |
| `GNUTLS_PK_ECDSA` | 4 | ECDSA |
| `GNUTLS_PK_ECDH_X25519` | 5 | X25519 |
| `GNUTLS_PK_RSA_PSS` | 6 | RSA-PSS |
| `GNUTLS_PK_EDDSA_ED25519` | 7 | Ed25519 |
| GOST values | 8–10 | GOST-01 / GOST-12-256 / GOST-12-512 |
| `GNUTLS_PK_ECDH_X448` | 11 | X448 |
| `GNUTLS_PK_EDDSA_ED448` | 12 | Ed448 |

Only RSA, ECDSA-P256, X25519 and Ed25519 were exercised with a real workload.

GnuTLS returns `0` on success. `gnutls_privkey_generate2` performs context
setup and generation in one call, so `Context Created` and `Keygen Started` are
emitted together at entry. The adapter does not pretend they happened at
different times.

### Go `crypto`

Go crypto is compiled into the executable. Go programs do not call
`libcrypto.so`, so a shared-library probe can never observe them. The adapter
scans `/proc/<pid>/exe`, detects a Go executable from `.gopclntab` or
`.go.buildinfo`, and resolves these symbols in that executable:

| Symbol | Emitted family |
|---|---|
| `crypto/ecdsa.GenerateKey` | ECDSA |
| `crypto/rsa.GenerateKey` | RSA |
| `crypto/ed25519.GenerateKey` | Ed25519 |
| `crypto/ecdh.(*nistCurve).GenerateKey` | ECDH |
| `crypto/ecdh.(*x25519Curve).GenerateKey` | X25519 |

Go symbol names and offsets change between builds and Go versions. They are
resolved from the running ELF every time; no name or offset is assumed. A
missing symbol is skipped and reported. If no supported symbol is present, the
binary is reported unsupported.

Only entry probes are installed. Go goroutine stacks can move, so a kernel
uretprobe can return to a copied/stale stack address and fire in the wrong
goroutine. The adapter therefore records `Keygen Started` and never claims
`Keygen Success` or `Keygen Failed`. The risk engine treats the incomplete
lifecycle as incomplete evidence, which is accurate.

A stripped Go binary (`-ldflags="-s -w"`) still has `.gopclntab` but no
`.symtab`. It is reported as a relevant binary without key-generation symbols
and produces no events. The adapter never guesses an address from a stripped
binary.

## 3. Version and ABI evidence

The OpenSSL symbol addresses differ on every tested build. This is why offsets
are resolved per object:

| Version | `EVP_PKEY_CTX_new_from_name` | `EVP_PKEY_generate` |
|---|---|---|
| 3.0.2 | `0x1a8370` | `0x1a9740` |
| 3.0.20 | `0x221310` | `0x21fbb0` |
| 3.1.0 | `0x20ba90` | `0x20a660` |
| 3.2.0 | `0x2190e0` | `0x217c60` |
| 3.3.0 | `0x21a760` | `0x219360` |
| 3.4.1 | `0x1fd5f0` | `0x1fc290` |
| 3.5.5 | `0x229f80` | `0x228c20` |

BoringSSL: `EVP_PKEY_CTX_new_id=0x94160`, `EVP_PKEY_keygen=0x94e60`,
`CBS_get_asn1=0x61b20` in the tested build. GnuTLS:
`gnutls_privkey_generate2=0x79080`. These values are recorded as evidence only;
the agent never reads them from this document.

## 4. Event contract mapping

Schema v1.2 adds two required fields to v1.1:

| Field | Values |
|---|---|
| `implementation` | `openssl`, `boringssl`, `gnutls`, `go`, or `UNRESOLVED` |
| `probe` | The exact resolved symbol, or `UNRESOLVED` |

`UNRESOLVED` is used only in the narrow case where an event is drained after its
attachment has already left the registry. It is never used to mean “some
library”.

The `probe` value is a pure symbol name, for example
`EVP_PKEY_CTX_new_from_name`, `EVP_PKEY_keygen`,
`gnutls_privkey_generate2`, or `crypto/ecdh.(*x25519Curve).GenerateKey`.
Entry and return probes for the same symbol share the symbol name; `action`
distinguishes what was observed.

## 5. Known limitations

- **OpenSSL algorithm state is process-keyed, not context-keyed.** The
  reference adapter preserves the validated Phase 0 behavior: the name from
  `EVP_PKEY_CTX_new_from_name` is stored per TGID/start-time, and
  `EVP_PKEY_generate` reads it. Concurrent generation of different algorithms
  from multiple threads of one process can therefore cross-contaminate the
  observed name. Serial use, the common case, is unaffected. BoringSSL and
  GnuTLS additionally key entry/return pairing by thread, and BoringSSL keys
  algorithm state by context pointer.
- **Shared libraries only for C libraries.** A statically linked OpenSSL,
  BoringSSL or GnuTLS has no mapped shared object for `/proc/<pid>/maps`
  discovery. Only Go has an executable-level adapter.
- **Fully hidden symbols are unsupported.** The adapter resolves exported
  dynamic symbols or the symbol table. A library built with hidden/removed
  symbols is reported unsupported.
- **No inline or macro instrumentation.** BoringSSL's `CBS_init` and similar
  inline helpers have no callable symbol and are not used.
- **Same inode, multiple paths.** If one library inode is mapped both on the
  host and inside a container, `library_path` is the representative path seen
  for that inode. Container identity is still resolved per event from the
  event-time cgroup.
- **Go has no outcome.** Entry-only instrumentation cannot distinguish a
  completed key generation from one that later failed.
- **No NSS adapter.** NSS was not part of Phase 4 and no placeholder is
  registered.
- **x86_64 tested.** The BPF programs use `PT_REGS_PARM*` for x86_64. Other
  architectures are not validated here.
- **BoringSSL is not formally versioned.** The tested identity is the exact
  shared object (device, inode, build). Other revisions must be re-tested; the
  symbol-based identity is designed to reject rather than guess when that
  object changes.

## 6. Reproducing the matrix

The workloads and scripts are in `tests/phase4/workloads/`. See its README for
per-library build commands. The OpenSSL matrix runner expects a directory of
`<version>/libcrypto.so.3` builds:

```bash
tests/phase4/workloads/run_openssl_matrix.sh /path/to/matrix 3
```

For the full unit and regression set:

```bash
tests/phase4/run_tests.sh
```
