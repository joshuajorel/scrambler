# AGENTS.md

Guide for coding agents. Run commands from the repository root. The `go` line in `go.mod` is 1.26, and the module has no third-party requirements.

## What this library does

`github.com/joshuajorel/scrambler` masks sensitive values with NIST FF1 (SP 800-38G, following the Rev. 1 second public draft, February 2025) so the ciphertext keeps the plaintext's length and alphabet. FF1 is deterministic: the same key, tweak, and plaintext always produce the same ciphertext. The package implements forward AES-128/192/256 only. FF3 and FF3-1 are not provided. It has not been independently audited and is not a CAVP/CMVP module.

`mask` is the policy API. For `JoinDomain`, the tweak is a fixed marker, the scope, and the length-prefixed domain ID and policy version (`mask.Policy.tweak`). It does not include a table, column, row, or registry location, so the same canonical value under the same policy and key masks the same way everywhere it is bound. Equality joins on that value still work. `TenantDomain` and `Record` add tenant and record fields and will not match a join-domain mask. Structured layouts also append the position and text of each literal and retained part; the Luhn digit is not part of the tweak. `mask` has no unmask operation. Equal masked values stay linkable: this is pseudonymization, and FF1 does not authenticate. Every encrypted domain must satisfy radix^n >= 1,000,000.

## Layout

- `ff1` — cipher (`ff1.go`), alphabets (`alphabet.go`), length and tweak limits (`options.go`), sentinels (`errors.go`). Radix 2..65536.
- `mask` — `Compile` and `Policy` (`mask.go`), structured layouts (`layout.go`), location `Registry` (`registry.go`).
- `manifest` — versioned JSON manifests (`manifest.go`: `Load`, `Set.MaskRow`, `Detector`). Callers pass key bytes. No database drivers or KMS clients. Sample: `manifest/testdata/banking.json`.
- `tools/acvp`, `tools/wycheproof`, `tools/extract_vectors`, `tools/differential` — refresh vendored vectors under `ff1/testdata`.

## Checks

CI's `test` job runs build, vet, `gofmt`, and the race tests on Go `1.26.x` (the `go.mod` version) and `stable`. `gofmt -l .` must print nothing. Lint is `staticcheck` `2026.2.1` and `golangci-lint` v2.14.0 (the `lint` job; `golangci/golangci-lint-action` v9.3.0). There is no `.golangci.yml`.

```sh
go build ./...
go vet ./...
gofmt -l .
go test -race -count=1 ./...
go run honnef.co/go/tools/cmd/staticcheck@2026.2.1 ./...
golangci-lint run
```

The same workflow also runs:

- `GOARCH=386 go test -count=1 ./...` (`test-386`)
- `go test -run '^$' -fuzz '^FuzzRoundTrip$' -fuzztime 30s ./ff1` and the same for `FuzzNoPanic` (`fuzz`)
- `vectors`: `sh tools/acvp/fetch.sh`, `sh tools/wycheproof/fetch.sh`, `python3 tools/extract_vectors/extract.py`, and `tools/differential/generate.sh`. The job fails on any diff. For the differential JSON files it ignores `pinned.rustc` and `pinned.java`.

## Differential tests

`TestDifferential` (`ff1/differential_test.go`) checks `EncryptNumerals` and `DecryptNumerals` against vendored JSON. It does not need Java or Rust, and `go test ./...` already runs it.

| File | Oracle | Vectors | Radix |
|---|---|---|---|
| `ff1/testdata/differential_bouncycastle.json` | Bouncy Castle `bcprov-jdk18on` 1.86 | 634 | 2..65535 |
| `ff1/testdata/differential_fpe-rs.json` | Rust crate `fpe` 0.6.1 | 846 | 2..65536 |

Bouncy Castle's `SP80038G.calculateP_FF1` hardcodes `P[3] = 0`, so it mis-encodes radix 65536. The Java generator never emits that radix. It records the library's ciphertext `[6653, 42184]` for a zero key, an 8-byte zero tweak, and plaintext `[0, 1]`. This package and the Rust crate both produce `[18476, 48157]`, and the test asserts the recorded Bouncy Castle output disagrees.

```sh
go test -race -count=1 -run '^TestDifferential$' ./ff1
```

Regenerating the files needs a JDK 17+ (`java` and `javac` on `PATH`, or `JAVA_HOME`) and cargo (Rust 1.80+). From the repository root:

```sh
tools/differential/generate.sh
tools/differential/generate.sh bouncycastle
tools/differential/generate.sh fpe-rs
```

`generate.sh` downloads `bcprov-jdk18on-1.86.jar` from Maven Central into `${XDG_CACHE_HOME:-~/.cache}/scrambler-differential`, retries that download up to six times, and checks SHA-256 `2af190b300cbb0b35e248ccf5f4a06b6072030aeb3da7a98ec73abe5b4cb371f` before compiling `tools/differential/bouncycastle/GenerateVectors.java`. The Rust generator is `tools/differential/fpe-rs` (`cargo run --locked --release`). Ciphertexts are deterministic. Re-running records the local JDK and rustc in `pinned.java` and `pinned.rustc`. The `vectors` job already does this rebuild (Temurin 21 for Java), so CI has no separate differential job.

## NIST test vectors

- Nine FF1 samples in `ff1/kat_test.go` (`TestNISTSamples`), both directions, through the string and numeral APIs. AES-128/192/256. Source: the NIST CSRC FF1 examples.
- ACVP: `ff1/testdata/acvp/internalProjection.json`, 30 groups × 25 = 750 cases, every one with radix^n >= 1,000,000. `TestACVP` subtests are `tg%d/tc%d`. Unmodified `usnistgov/ACVP-Server` file `gen-val/json-files/ACVP-AES-FF1-1.0/internalProjection.json` at `975de31eb83d87039ec88934fdc47d8c312b892d`, SHA-256 `63cd6642095fbb1ce7af3fa53d7d720d725a58fe331d35ced1540b5e433668ee`. See `ff1/testdata/acvp/README.md`.

```sh
go test -race -count=1 -run '^(TestNISTSamples|TestACVP)$' ./ff1
sh tools/acvp/fetch.sh
```

`fetch.sh` re-downloads that file and checks the SHA-256 and the git blob. `TestTestdataIntegrity` fails if the committed copy changes. Wycheproof (`ff1/wycheproof_test.go`, `ff1/testdata/wycheproof`) is a separate vendored suite.

## Working rules

- Small pull requests, one concern each.
- Run the checks in this file before pushing.
- Change the crypto test-first, and add vectors for the behavior.
- Do not weaken, skip, delete, or loosen known-answer tests: the NIST samples, ACVP, Wycheproof, third-party vectors (`ff1/testdata/thirdparty_vectors.json`), differential oracles, or `ff1/golden_test.go`. Changing a golden output is a breaking change.
