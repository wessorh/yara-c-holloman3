# yara-c-holloman3

YARA 4.5.7 with an in-tree **holloman** fingerprinting module.

## What is holloman?

Holloman generates compact 16-byte structural fingerprints from arbitrary files
using Hilbert curve mapping and Lanczos-3 downsampling with AVX2 SIMD
acceleration. Files with similar structure produce similar fingerprints —
unlike cryptographic hashes where a single-byte change produces a completely
different hash.

## Module Functions

```yara
import "holloman"

rule Example {
    condition:
        holloman.fingerprint() == "604755514d6062544a484d4a47464317" or
        holloman.cluster_id("k.604755514d6062544a484d4a47464317") or
        holloman.distance("604755514d6062544a484d4a47464317") < 12 or
        holloman.avx2_available()
}
```

| Function | Signature | Description |
|----------|-----------|-------------|
| `fingerprint()` | `→ s` | 32-char hex fingerprint of scanned file |
| `fingerprint_file(path)` | `s → s` | Fingerprint a file on disk |
| `cluster_id(id)` | `s → i` | Exact match against `X.<32hex>` cluster ID |
| `distance(fp)` | `s → i` | Hamming distance (0-128) to target |
| `distance_to(a, b)` | `ss → i` | Distance between two hex fingerprints |
| `avx2_available()` | `→ i` | 1 if AVX2 supported |

## Build

```bash
autoreconf -fi
./configure --enable-holloman
make -j$(nproc)
```

Requires AVX2 (Intel Haswell 2013+ or AMD Zen 2017+). All holloman5 sources
are compiled in-tree — no external library dependencies.

## Performance

~440 files/sec throughput, 89% as fast as `hash.md5` for full-file hashing.

## Upstream

Based on [YARA 4.5.7](https://github.com/virustotal/yara) by VirusTotal.
Holloman5 sources from [Support Intelligence](https://github.com/wessorh/holloman5).
