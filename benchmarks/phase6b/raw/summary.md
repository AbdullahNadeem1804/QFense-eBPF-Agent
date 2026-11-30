# Phase 6B analysis

- Generated: 2026-11-30T14:34:25.639288Z
- Trials: 240
- Git commit: `3d4a6dca6b256dc1a68727538847f9f8d19ef75b`

## Workload elapsed time

| workload | mode | trials | median s | mean s | stdev s | p95 s |
|---|---|---:|---:|---:|---:|---:|
| boringssl_full | agent | 10 | 0.806426 | 0.836440 | 0.135089 | 1.051594 |
| boringssl_full | baseline | 10 | 0.786867 | 0.809016 | 0.166358 | 1.079724 |
| boringssl_high | agent | 10 | 0.022365 | 0.022805 | 0.001752 | 0.025429 |
| boringssl_high | baseline | 10 | 0.017602 | 0.017894 | 0.000677 | 0.018986 |
| container_go | agent | 10 | 2.545642 | 2.533189 | 0.112884 | 2.663125 |
| container_go | baseline | 10 | 2.378539 | 2.380954 | 0.093908 | 2.529301 |
| containers_multi | agent | 10 | 0.089488 | 0.090504 | 0.007857 | 0.099698 |
| containers_multi | baseline | 10 | 0.077920 | 0.078037 | 0.004225 | 0.083086 |
| gnutls_full | agent | 10 | 0.392104 | 0.407036 | 0.072869 | 0.511602 |
| gnutls_full | baseline | 10 | 0.357312 | 0.376457 | 0.078571 | 0.483733 |
| gnutls_high | agent | 10 | 0.040192 | 0.041544 | 0.003055 | 0.046550 |
| gnutls_high | baseline | 10 | 0.031995 | 0.031769 | 0.000490 | 0.032302 |
| go_high | agent | 10 | 1.488159 | 1.458556 | 0.168727 | 1.667406 |
| go_high | baseline | 10 | 1.160606 | 1.192906 | 0.192147 | 1.504236 |
| go_mixed | agent | 10 | 0.405842 | 0.409286 | 0.082204 | 0.506681 |
| go_mixed | baseline | 10 | 0.399603 | 0.414879 | 0.068981 | 0.532684 |
| mixed_host | agent | 10 | 0.040262 | 0.040196 | 0.001591 | 0.042618 |
| mixed_host | baseline | 10 | 0.026447 | 0.026971 | 0.002071 | 0.029893 |
| openssl_ec | agent | 10 | 0.007721 | 0.007465 | 0.000734 | 0.008288 |
| openssl_ec | baseline | 10 | 0.005377 | 0.005466 | 0.000410 | 0.006081 |
| openssl_high | agent | 10 | 0.066579 | 0.066454 | 0.001231 | 0.068167 |
| openssl_high | baseline | 10 | 0.042708 | 0.042756 | 0.001245 | 0.044657 |
| openssl_rsa | agent | 10 | 2.819519 | 2.860928 | 0.366122 | 3.468664 |
| openssl_rsa | baseline | 10 | 2.913543 | 2.875679 | 0.367034 | 3.324764 |

## Paired overhead

| workload | pairs | median delta s | median overhead % | p95 overhead % | overhead stdev % |
|---|---:|---:|---:|---:|---:|
| boringssl_full | 10 | 0.009503 | 1.135 | 50.657 | 25.736 |
| boringssl_high | 10 | 0.004755 | 27.187 | 41.138 | 10.288 |
| container_go | 10 | 0.180628 | 7.632 | 15.984 | 7.950 |
| containers_multi | 10 | 0.009855 | 12.752 | 35.301 | 13.042 |
| gnutls_full | 10 | 0.011890 | 4.865 | 81.276 | 40.487 |
| gnutls_high | 10 | 0.008712 | 27.618 | 46.147 | 9.402 |
| go_high | 10 | 0.307981 | 25.629 | 53.925 | 20.959 |
| go_mixed | 10 | -0.020875 | -5.042 | 44.626 | 28.667 |
| mixed_host | 10 | 0.014203 | 55.781 | 60.916 | 11.565 |
| openssl_ec | 10 | 0.002359 | 40.225 | 55.658 | 16.322 |
| openssl_high | 10 | 0.023537 | 54.655 | 63.908 | 6.114 |
| openssl_rsa | 10 | -0.137332 | -4.505 | 27.029 | 16.276 |

## Coverage, throughput and observation latency

| workload | expected | observed | loss | loss % | drops | throughput ev/s | p50 ms | p95 ms | p99 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| boringssl_full | 1200 | 1200 | 0 | 0.000 | 0 | 148.812 | 0.658 | 1.233 | 1.590 |
| boringssl_high | 18000 | 18000 | 0 | 0.000 | 0 | 80481.307 | 67.211 | 123.146 | 128.018 |
| container_go | 1010 | 1013 | 0 | 0.000 | 0 | 39.685 | 53.354 | 130.912 | 144.970 |
| containers_multi | 48000 | 48000 | 0 | 0.000 | 0 | 53653.800 | 212.576 | 405.256 | 422.672 |
| gnutls_full | 1200 | 1200 | 0 | 0.000 | 0 | 306.143 | 0.664 | 1.415 | 2.046 |
| gnutls_high | 18000 | 18000 | 0 | 0.000 | 0 | 44789.315 | 64.887 | 120.727 | 125.567 |
| go_high | 1510 | 1511 | 0 | 0.000 | 0 | 101.532 | 0.579 | 74.582 | 84.754 |
| go_mixed | 510 | 510 | 0 | 0.000 | 0 | 125.763 | 0.531 | 56.757 | 56.783 |
| mixed_host | 48000 | 48000 | 0 | 0.000 | 0 | 119217.883 | 199.643 | 360.035 | 373.170 |
| openssl_ec | 6000 | 6000 | 0 | 0.000 | 0 | 77714.543 | 23.569 | 44.930 | 46.890 |
| openssl_high | 60000 | 60000 | 0 | 0.000 | 0 | 90118.715 | 227.044 | 425.594 | 445.203 |
| openssl_rsa | 600 | 600 | 0 | 0.000 | 0 | 21.282 | 0.492 | 0.814 | 1.107 |

## Resources

| workload | events/trial | workload CPU s | loader CPU s | loader RSS kB | workload CPU µs/event | loader CPU µs/event |
|---|---:|---:|---:|---:|---:|---:|
| boringssl_full | 120.0 | 0.806351 | 0.030000 | 5662.0 | 6719.592 | n/a |
| boringssl_high | 1800.0 | 0.022367 | 0.030000 | 5622.0 | 12.426 | 16.667 |
| container_go | 101.0 | 1.011512 | 3.445000 | 34820.0 | 10014.970 | n/a |
| containers_multi | 4800.0 | 0.070631 | 0.815000 | 5470.0 | 14.715 | n/a |
| gnutls_full | 120.0 | 0.392081 | 0.020000 | 5310.0 | 3267.346 | n/a |
| gnutls_high | 1800.0 | 0.040123 | 0.045000 | 5250.0 | 22.291 | 25.000 |
| go_high | 151.0 | 1.498829 | 0.580000 | 21412.0 | 9926.020 | n/a |
| go_mixed | 51.0 | 0.408549 | 0.100000 | 21420.0 | 8010.765 | n/a |
| mixed_host | 4800.0 | 0.074136 | 0.040000 | 5464.0 | 15.445 | 8.333 |
| openssl_ec | 600.0 | 0.007725 | 0.010000 | 5152.0 | 12.876 | 16.667 |
| openssl_high | 6000.0 | 0.066523 | 0.070000 | 5188.0 | 11.087 | 11.667 |
| openssl_rsa | 60.0 | 2.819373 | 0.080000 | 5234.0 | 46989.550 | n/a |

`loader CPU µs/event` is shown only for non-container runs with at least 500 events. Container lifecycle runs include scanning, attach, container start and container stop in the loader CPU delta, so a per-event quotient would describe the harness rather than probe cost.

## Lifecycle

| workload | agent start-to-attach s | stop-to-exit s | container start s | container stop s |
|---|---:|---:|---:|---:|
| boringssl_full | 0.147 | 0.171 | n/a | n/a |
| boringssl_high | 0.145 | 0.281 | n/a | n/a |
| container_go | 0.144 | 0.291 | 0.248 | n/a |
| containers_multi | 0.144 | 0.343 | 0.188 | 1.115 |
| gnutls_full | 0.146 | 0.136 | n/a | n/a |
| gnutls_high | 0.149 | 0.236 | n/a | n/a |
| go_high | 0.147 | 0.258 | n/a | n/a |
| go_mixed | 0.149 | 0.241 | n/a | n/a |
| mixed_host | 0.149 | 0.628 | n/a | n/a |
| openssl_ec | 0.147 | 0.166 | n/a | n/a |
| openssl_high | 0.151 | 0.591 | n/a | n/a |
| openssl_rsa | 0.148 | 0.149 | n/a | n/a |

## Ingestion

- bridge replay baseline: 10 trials, median 24.517 s, 81.6 events/s, loss 0, dashboard CPU 5.090 s, RSS 36692.0 kB
- bridge replay agent: 10 trials, median 24.882 s, 80.4 events/s, loss 0, dashboard CPU 5.115 s, RSS 36648.0 kB
- high-volume replay: 5 trials × 5000 events, median 60.719 s, 82.3 events/s, loss 0, dashboard CPU 12.620 s, RSS 36828 kB
- direct POST: 500 posts, median 11.966 ms, p95 38.824 ms, p99 51.628 ms
- SSE slow client: 300/300 delivered, p50 12.981 ms, p95 15.271 ms
- SSE burst: 3000/3000 delivered, loss 0 (0%), post throughput 191.908 events/s
- bridge recovery: 3 trials, 2000 spooled events, median 24.669 s, 81.074 events/s, loss 0, remaining 0

## Correlation

- Phase 3 controlled fixture: wall 101.684 ms, processing 1.768 ms, matched 6, precision 0.900, recall 1.000
- 1 components / 3 events: wall 92.19 ms, processing 0.72 ms, CPU 0.090 s, RSS 30624.0 kB, matched 1.0
- 10 components / 30 events: wall 98.09 ms, processing 4.20 ms, CPU 0.097 s, RSS 30664.0 kB, matched 10.0
- 50 components / 150 events: wall 122.51 ms, processing 19.85 ms, CPU 0.121 s, RSS 31984.0 kB, matched 50.0
- 200 components / 600 events: wall 274.86 ms, processing 79.47 ms, CPU 0.273 s, RSS 37992.0 kB, matched 200.0
- real Phase 6B events: 600 records, wall 165.28 ms, processing 71.66 ms, matched 1.0, findings 1.0

