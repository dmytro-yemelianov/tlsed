# Review fixes and performance, 2026-10-17

Both reviewed behaviors are fixed and covered by regressions. The paired timing
shows no repeat-consistent direction of change: all 27 workload repeat ranges
include parity. This is not proof of performance equivalence. The host had
substantial unrelated CPU load, and several repeats have large outliers.

## Changes and validation

- Receiving close_notify retires only the reader/read secret. It does not queue
  a reply or retire the writer. Applications can finish writes and automatic
  KeyUpdates after clean receive EOF, then explicitly call close_notify.
  Status::Closed now explicitly denotes closure of the receiving direction.
- ServerHello and HRR require legacy_version 0x0303 separately from selecting
  TLS1.3 through supported_versions. Invalid legacy versions produce the typed
  CodecError::InvalidVersion and an exact protocol_version alert (70).
- New regressions failed on baseline and pass after the changes in debug and
  release: half-close across three suites and three fragmentation sizes, remaining
  data and KeyUpdate authenticated by rustls, idempotent explicit close, and
  native ServerHello/HRR mutations for four invalid versions with terminal failure.
- Workspace format, strict Clippy, all-target tests and doctests pass. Both Lean
  builds, 171 theorem audits, 4,923 differential model cases and translation/source
  checks pass. Fuzz targets compile and pass strict Clippy; campaigns were not rerun.
  The changed endpoint/hello paths remain tested rather than linked/proved.

Exact commands and scope are in [validation.json](validation.json). Existing
translated guard source hashes remain unchanged, so no extraction was regenerated.

## Measurement setup

Apple M5, arm64, macOS 27.2, Rust 1.98.1, AC power. Before is clean commit
6afa1820ff1762cfea9f713759aafea177083bbb, built and copied before edits. After is
that commit plus [source.patch](source.patch); source and binary SHA256 values
are retained in [provenance.json](provenance.json).

Six fresh-process repeats, 100 samples per workload, 256 records per bulk sample.
Before/after version order and TLSed/rustls order alternate. Each process retains
the native rustls control with the same strict tls-pki certificate policy and
identical rustls server. Handshake includes both peers, RNG/KEX/PKI/CV/Finished;
bulk includes both peers, driver/copy work and byte checks. It measures the
in-memory pair, not isolated client CPU or network throughput. One bulk connection
is active; this run does not measure connection-count scaling.

Three profiles have paired before/after results: AES128/X25519, ChaCha/X25519,
and AES128/X25519 with 64-byte transport fragments. Additional current-build
comparisons cover AES256/X25519, AES128/P256 and AES128/HRR, plus PKI diagnostics.
All 60 timed process invocations exited successfully; all 100,800 raw observations
were retained (97,200 TLS samples and 3,600 PKI batches). No sample was excluded.

Agent builds, tests and proof checks finished before timing. Other desktop/VM
CPU work remained active and was not interrupted. Load averages were about 8–11;
there was no affinity, frequency or scheduler isolation. See
[environment-before.txt](environment-before.txt) and
[environment-after.txt](environment-after.txt). The native control helps identify
session drift but cannot remove arbitrary concurrent load.

## Before versus after

A speedup above 1 means the fixed build takes less time. These are medians of
per-repeat median ratios; they need not equal ratios of pooled medians. Repeat
min–max is descriptive and is not a confidence interval.

Across all 27 cases, raw median speedups range from 0.968 to 1.058 (roughly 3.3%
more to 5.5% less elapsed time). Every raw repeat range crosses 1. Normalized
medians range from 0.964 to 1.104, with noisy control runs. These fixes show no
stable regression signal here, but small changes cannot be resolved reliably on
this loaded host. No performance improvement is attributed to the fixes.

| Profile | Workload | Before/after speedup | Repeat min–max | Native-control-normalized speedup |
|---|---|---:|---:|---:|
| aes128-x25519 | Fresh handshake | 1.005 | 0.956–1.043 | 1.068 |
| aes128-x25519 | Lifecycle | 0.968 | 0.966–1.072 | 0.995 |
| aes128-x25519 | TX 16 KiB | 1.017 | 0.972–2.055 | 1.030 |
| aes128-x25519 | RX 16 KiB | 1.002 | 0.572–1.043 | 0.996 |
| chacha-x25519 | Fresh handshake | 0.995 | 0.972–1.428 | 1.003 |
| chacha-x25519 | Lifecycle | 1.020 | 0.990–2.328 | 1.002 |
| chacha-x25519 | TX 16 KiB | 1.031 | 0.961–1.435 | 1.034 |
| chacha-x25519 | RX 16 KiB | 1.025 | 0.954–1.048 | 0.986 |
| aes128-x25519-fragment64 | Fresh handshake | 1.006 | 0.972–1.696 | 1.012 |
| aes128-x25519-fragment64 | Lifecycle | 1.006 | 0.959–1.455 | 0.982 |
| aes128-x25519-fragment64 | TX 16 KiB | 1.025 | 0.986–1.118 | 0.992 |
| aes128-x25519-fragment64 | RX 16 KiB | 1.005 | 0.922–1.076 | 0.983 |

Full results for small and medium records are in
[paired/before-after.csv](paired/before-after.csv). This comparison exercises
normal handshakes/lifecycles and bulk traffic. It does not time the new half-close
or malformed-hello regression cases separately.

## Fixed build versus rustls

Below 1 means less pair time for TLSed. Each value is the median per-repeat
TLSed/rustls time ratio; ranges are retained in
[current-vs-rustls.csv](current-vs-rustls.csv).

| Profile | Fresh handshake | Lifecycle | TX 16 KiB | RX 16 KiB |
|---|---:|---:|---:|---:|
| aes128-x25519 | 0.954 | 1.004 | 0.996 | 0.841 |
| chacha-x25519 | 0.993 | 1.004 | 1.002 | 0.961 |
| aes128-x25519-fragment64 | 0.981 | 1.022 | 0.716 | 0.620 |
| aes256-x25519 | 0.984 | 1.001 | 1.007 | 0.883 |
| aes128-p256 | 0.924 | 0.934 | 1.026 | 0.905 |
| aes128-hrr | 0.983 | 1.007 | 1.035 | 0.875 |

Primary AES128 bulk TX at 16 KiB is at parity; RX takes about 16% less time in
this session. AES256, P256 and HRR RX take about 10–13% less time. The coalesced
16 KiB TX ratios span approximately 1.00–1.04 across these profiles. Fragmented
transport shows larger differences, which include driver and buffering costs.
These results are specific to this M5 session and one active bulk connection;
they do not supersede the existing cross-CPU/multiple-connection investigation.

PKI valid-chain pooled batch medians divide to about 27.63 microseconds per
verification for strict tls-pki versus 26.76 for native webpki policy. These
policies differ in the additional strict KeyUsage checks; the full TLS comparison
uses the same strict policy on both sides. PKI was not changed by this patch.

## Reproduction and evidence

```sh
# Before edits, from the clean baseline:
cargo build --locked --release -p tls-bench --bin client_compare
mkdir -p target/review-fixes-2026-10-17
cp target/release/client_compare target/review-fixes-2026-10-17/client_compare_before
# Apply source.patch, run validation, then build the fixed version:
cargo build --locked --release -p tls-bench --bins
cp target/release/client_compare target/review-fixes-2026-10-17/client_compare_after
# Use fresh output paths:
python3 crates/tls-bench/compare_versions.py --before target/review-fixes-2026-10-17/client_compare_before --after target/review-fixes-2026-10-17/client_compare_after --output NEW_PAIRED --repeats 6 --samples 100 --bulk-records 256
python3 crates/tls-bench/compare_clients.py --only-profiles aes256-x25519,aes128-p256,aes128-hrr --output NEW_ADDITIONAL --repeats 6 --samples 100 --bulk-records 256
```

- [paired/run.json](paired/run.json), [additional/run.json](additional/run.json):
  exact argv, binary hashes, order and exit status.
- Profile subdirectories: all raw per-process CSVs, stderr and summary CSVs.
- [model-comparison.json](model-comparison.json), [axiom-audit.json](axiom-audit.json):
  this session's model/axiom results. No new whole-endpoint proof is claimed.
