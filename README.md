# eip55-checksummer

Ethereum tooling shows addresses with EIP-55 mixed-case checksums so a mistyped
character turns up before a transaction is signed. This small crate applies that
casing to any 40 digit hex string, using the original Keccak-256 padding that
Ethereum settled on rather than the later NIST SHA3-256 variant.

## Behaviour

- input may carry `0x` or not; the printed form always does
- the address is lowercased before hashing, so mixed-case input is accepted
- a hex digit is uppercased when the matching digest nibble is 8 or higher
- `--verify` recomputes the casing and compares it with what you passed in
- prefix-less input never verifies, because the prefix takes part in the compare
- non-hex characters and wrong lengths are rejected before any hashing
- exit codes: `0` printed or verified, `1` verify mismatch, `2` bad input

## Usage

```console
$ cargo run --quiet -- checksum 0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359
0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359

$ cargo run --quiet -- --verify 0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359
mismatch 0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359

$ cargo run --quiet -- --verify 0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359
ok 0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359
```

## Layout

- `src/keccak.rs` holds the Keccak-f[1600] permutation and the 256 bit sponge
- `src/checksum.rs` holds normalization, casing, and the error type
- `src/main.rs` holds argument handling and exit codes

## Caveats

The hash is Ethereum's Keccak-256, not SHA3-256: the padding byte differs, so a
SHA3 library will produce a different digest for the same address and the
checksum will not match. Only the casing is covered, so there is no EIP-1191
chain id variant and no validation of transaction payloads. The comparison is
not constant time, which is fine for public addresses and wrong for secrets.

## Tests

```console
$ cargo test
```

Unit tests cover the published EIP-55 vectors, the Keccak empty-string digest,
and the CLI exit codes.
