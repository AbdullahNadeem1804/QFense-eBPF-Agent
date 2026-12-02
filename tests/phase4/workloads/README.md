# Phase 4 live workloads

These are the real workloads used to produce `docs/evidence/PHASE4.md`. They
call the same public APIs that production code calls; none of them is a
synthetic symbol-only fixture. The unit tests use separate ELF fixtures and do
not need any of these libraries installed.

The agent must run privileged with the host PID namespace, for example:

```bash
docker run --rm -it --privileged --pid=host --network=host \
  -v /sys/kernel/tracing:/sys/kernel/tracing \
  -v /lib:/host/lib:ro \
  -v "$PWD/core-agent/loader:/app/loader:ro" \
  qfense-core:v1 ./loader --scan-interval-ms 300 --grace-seconds 5
```

Use `--disable-adapter NAME` to isolate one adapter while testing another.

## OpenSSL 3 (`openssl3_workload.c`)

Uses `EVP_PKEY_CTX_new_from_name` + `EVP_PKEY_generate` for RSA, EC-P256,
X25519 and Ed25519.

```bash
gcc -O1 -I/path/to/openssl/include openssl3_workload.c \
  -o openssl3_workload -L/path/to/libcrypto -l:libcrypto.so.3
LD_LIBRARY_PATH=/path/to/libcrypto ./openssl3_workload 10
```

Each round emits four `Context Created`, four `Keygen Started` and four
`Keygen Success` events.

## OpenSSL 1.1.1 rejection (`openssl11_workload.c`)

Uses only the pre-provider `EVP_PKEY_CTX_new_id` + `EVP_PKEY_keygen` API. The
Phase 4 OpenSSL adapter requires the provider constructor, so this library must
be reported unsupported instead of being attached with a guessed offset:

```bash
./core-agent/loader --host-lib /path/to/libcrypto.so.1.1 --no-container-local
# [unsupported] openssl: missing symbols ... (OpenSSL 3 provider API required)
# exit status 1
```

## BoringSSL (`bssl_poc.c`)

Uses `EVP_PKEY_CTX_new_id` + `EVP_PKEY_keygen`. BoringSSL assigns different NIDs
to the modern curves (`X25519=948`, `Ed25519=949`); the workload spells those
out so it can be compiled against OpenSSL headers for convenience.

```bash
gcc -O1 -I/path/to/openssl/include bssl_poc.c \
  -o bssl_poc -L/path/to/boringssl -l:libcrypto.so -Wl,-rpath,/path/to/boringssl
LD_LIBRARY_PATH=/path/to/boringssl ./bssl_poc 10
```

Each round emits four `Context Created`, four `Keygen Started` and four
`Keygen Success` events.

## GnuTLS (`gnutls_poc.c`)

Uses `gnutls_privkey_generate2` for RSA, ECDSA-P256, X25519 and Ed25519.

```bash
gcc -O1 -I/path/to/gnutls/include gnutls_poc.c \
  -o gnutls_poc -L/lib/x86_64-linux-gnu -l:libgnutls.so.30
./gnutls_poc 10
```

GnuTLS exposes one call for the whole operation, so the adapter emits
`Context Created` and `Keygen Started` together at entry and the outcome at
return.

## Go (`go/workload.go`)

Uses `crypto/ecdsa`, `crypto/rsa`, `crypto/ed25519`, `crypto/ecdh` and
`crypto/tls`. It never calls `libcrypto.so`.

```bash
cd go
CGO_ENABLED=0 go build -o workload .
QFENSE_START_DELAY_MS=4000 ./workload 20
```

`QFENSE_START_DELAY_MS` gives the scanner time to attach to the running
executable. Only entry probes are installed: Go goroutine stacks move, so the
adapter reports `Keygen Started` and never claims an outcome.

A stripped build (`go build -ldflags="-s -w"`) has no symbol table. It must be
reported as unsupported and must produce no events:

```bash
CGO_ENABLED=0 go build -ldflags="-s -w" -o workload-stripped .
../loader --classify ./workload-stripped   # unsupported
```

## Holding a library mapped

`hold.c` loads a library with `dlopen` and sleeps. Run it while starting the
agent so discovery attaches before the short-lived workload begins:

```bash
gcc -O1 hold.c -o hold
LD_LIBRARY_PATH=/path/to/boringssl ./hold /path/to/boringssl/libcrypto.so 60 &
```

## OpenSSL version matrix

`run_openssl_matrix.sh` expects a directory whose immediate children are version
names, each containing a `libcrypto.so.3`:

```
/tmp/openssl-matrix/
  3.0.20/libcrypto.so.3
  3.1.0/libcrypto.so.3
  ...
```

```bash
tests/phase4/workloads/run_openssl_matrix.sh /tmp/openssl-matrix
```

It runs three rounds per version and asserts that all four algorithms produced
`Context Created`, `Keygen Started` and `Keygen Success`, with zero ring-buffer
drops.
