[![codecov](https://codecov.io/gh/Sovereign-Labs/nmt-rs/branch/master/graph/badge.svg?token=Q8U6SLAZOT)](https://codecov.io/gh/Sovereign-Labs/nmt-rs)

# NMT

An implementation of a namespaced merkle tree in Rust.

## Used by

- [Lumina](https://github.com/celestiaorg/lumina): Rust implementation of a Celestia node (`celestia-types`, `celestia-rpc`)
- [Sovereign SDK](https://github.com/Sovereign-Labs/sovereign-sdk): framework for building rollups

## Functionality

- [x] Compute merkle root  

- [x] Create index-based range proofs  

- [x] Verify index-based range proofs

- [x] Create namespace range proofs

- [x] Verify namespace range proofs

- [x] Narrow namespace range proofs: supply part of the range to generate a proof for the remaining sub-range

## Benchmarks

Benchmarks use [Criterion](https://github.com/bheisler/criterion.rs) and cover tree construction,
namespace proof generation, and proof verification/narrowing:

```sh
cargo bench                       # run everything
cargo bench -- nmt/verify         # run benchmarks matching a filter
cargo bench --bench go_parity     # counterparts of the celestiaorg/nmt Go benchmarks
```

## License

Licensed under the [Apache License, Version 2.0](./LICENSE).

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this repository by you, as defined in the Apache-2.0 license, shall be
licensed as above, without any additional terms or conditions.
