# Phase 6A analysis

- Kernel: `Linux qfense 5.15.0-203-generic #213-Ubuntu SMP Fri Oct 23 13:21:06 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux`
- CPU: 12th Gen Intel(R) Core(TM) i5-1235U (6 logical)
- OpenSSL: `OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)
built on: Thu Sep 17 14:36:24 2026 UTC
platform: debian-amd64
options:  bn(64,64)
compiler: gcc -fPIC -pthread -m64 -Wa,--noexecstack -Wall -Wa,--noexecstack -g -O2 -ffile-prefix-map=/build/openssl-cuB713/openssl-3.0.2=. -flto=auto -ffat-lto-objects -flto=auto -ffat-lto-objects -fstack-protector-strong -Wformat -Werror=format-security -DOPENSSL_TLS_SECURITY_LEVEL=2 -DOPENSSL_USE_NODELETE -DL_ENDIAN -DOPENSSL_PIC -DOPENSSL_BUILDING_OPENSSL -DNDEBUG -Wdate-time -D_FORTIFY_SOURCE=2
OPENSSLDIR: "/usr/lib/ssl"
ENGINESDIR: "/usr/lib/x86_64-linux-gnu/engines-3"
MODULESDIR: "/usr/lib/x86_64-linux-gnu/ossl-modules"
Seeding source: os-specific
CPUINFO: OPENSSL_ia32cap=0xfffa32035f8bffff:0x184007a4219c27ab`

| workload | mode | trials | median s | mean s | stdev s | p95 s |
|---|---|---:|---:|---:|---:|---:|
| concurrent_rsa | baseline | 10 | 2.176573 | 2.211269 | 0.189644 | 2.467666 |
| concurrent_rsa | agent | 10 | 2.173254 | 2.275334 | 0.412235 | 2.979928 |
| container_rsa | baseline | 10 | 2.562530 | 2.612522 | 0.206473 | 2.925873 |
| container_rsa | agent | 10 | 2.736899 | 2.795212 | 0.373989 | 3.240136 |
| ec_p256 | baseline | 10 | 0.005427 | 0.005536 | 0.000282 | 0.005957 |
| ec_p256 | agent | 10 | 0.006825 | 0.006934 | 0.000396 | 0.007588 |
| high_volume_ec | baseline | 10 | 0.041966 | 0.042095 | 0.000594 | 0.042881 |
| high_volume_ec | agent | 10 | 0.062931 | 0.062771 | 0.001210 | 0.064220 |
| openssl_sha256 | baseline | 10 | 0.106495 | 0.108921 | 0.005972 | 0.119939 |
| openssl_sha256 | agent | 10 | 0.108961 | 0.111312 | 0.009248 | 0.125665 |
| rsa2048 | baseline | 10 | 2.707595 | 2.816693 | 0.411338 | 3.458621 |
| rsa2048 | agent | 10 | 2.674995 | 2.676107 | 0.375755 | 3.206990 |
| tls_handshake | baseline | 10 | 0.160119 | 0.159566 | 0.001509 | 0.161212 |
| tls_handshake | agent | 10 | 0.157852 | 0.158111 | 0.001920 | 0.160843 |

## Paired overhead

| workload | pairs | median delta s | median overhead % | p95 overhead % |
|---|---:|---:|---:|---:|
| concurrent_rsa | 10 | 0.038302 | 1.813 | 36.875 |
| container_rsa | 10 | 0.149801 | 5.618 | 32.661 |
| ec_p256 | 10 | 0.001301 | 24.372 | 37.878 |
| high_volume_ec | 10 | 0.020931 | 49.847 | 54.792 |
| openssl_sha256 | 10 | 0.002091 | 1.958 | 7.606 |
| rsa2048 | 10 | -0.088081 | -3.019 | 12.220 |
| tls_handshake | 10 | -0.002024 | -1.263 | 2.091 |

## Agent coverage and latency

| workload | expected | observed | loss | loss % | latency p50 ms | p95 ms | p99 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| concurrent_rsa | 1200 | 1200 | 0 | 0.000 | 0.590 | 0.847 | 10.629 |
| container_rsa | 600 | 600 | 0 | 0.000 | 0.544 | 0.798 | 1.392 |
| ec_p256 | 6000 | 6000 | 0 | 0.000 | 22.361 | 43.589 | 46.044 |
| high_volume_ec | 60000 | 60000 | 0 | 0.000 | 234.967 | 440.725 | 460.389 |
| openssl_sha256 | 0 | 0 | 0 | 0.000 | n/a | n/a | n/a |
| rsa2048 | 600 | 600 | 0 | 0.000 | 0.444 | 0.650 | 0.878 |
| tls_handshake | n/a | 1600 | n/a | n/a | 0.422 | 0.837 | 1.178 |

## Bridge and dashboard

- baseline: 10 trials, median 98.9 events/s, median 20.223 s, loss 0
- agent: 10 trials, median 101.4 events/s, median 19.732 s, loss 0
- paired throughput change: 0.091% median over 10 pairs
- direct ingest: 300 posts, median 8.866 ms, p95 10.894 ms, 112.1 posts/s
