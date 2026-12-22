# der-tlv-fuzz

Structure-aware DER / ASN.1 TLV grammar fuzzing harness and hardened C99 reference decoder accompanying Kestrel Lab technical note [KSL-2026-02](https://kestrellab.net/research#ksl-2026-02).

## Overview

Unstructured byte-level mutation fuzzers spend the majority of execution cycles triggering early rejection on outer ASN.1 tag-length-value (TLV) length headers before reaching nested extension decoders. `der-tlv-fuzz` provides:

- A **C++20 `FuzzedDataProvider` TLV generator & libFuzzer entry point** (`src/der_tlv_fuzz.cc`) that maintains coherent outer DER framing while injecting targeted non-canonical edge cases (indefinite `0x80` lengths, non-minimal long-form lengths, truncated slices, and deep constructed nesting).
- A **minimal hardened C99 DER decoder** (`src/reference_decoder.c`, `include/reference_decoder.h`) demonstrating remaining-byte bounds checks (`len <= rem`), strict canonical DER enforcement, and bounded recursion depth (`KSL_DER_MAX_DEPTH = 16`).
- A standalone **ASan/UBSan unit & regression test suite** (`tests/test_decoder.cc`).

## Building & Testing

### Standalone Unit & Corpus Smoke Suite (GCC / Clang)
```bash
cmake -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
ctest --test-dir build --output-on-failure
```

### With libFuzzer + ASan/UBSan (Clang on Linux/macOS)
```bash
cmake -B build-fuzz -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ -DBUILD_LIBFUZZER=ON
cmake --build build-fuzz
./build-fuzz/der_tlv_fuzz -max_total_time=60 -max_len=1024
```

## Security & Disclosure

Report security issues in accordance with [SECURITY.md](SECURITY.md) or via `security@kestrellab.net` (OpenPGP fingerprint `D55E B86E 6B62 FF84 E148 A2DA 9388 B561 B23F 7B7E`).

## Licence

Apache License 2.0 – see [LICENSE](LICENSE).
