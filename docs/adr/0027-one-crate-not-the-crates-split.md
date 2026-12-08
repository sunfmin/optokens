# One crate, not agent-cli's split into pure, effect and binary crates

agent-cli at f034811 (its `crates` rule, `agent-cli help crates`) wants one cargo workspace of pure crates, one effect crate holding `handle` and a binary crate whose main is one line. optokens is one crate, its modules in `src/`, and `src/main.rs` declares them.

No sibling Rust CLI on this host splits so (docfit, slimfit, truefit, stablehand and factorium are each one crate, and `agent-cli doctor` gives each the same `crates` findings), and the rust-cli-coder role says the siblings' way holds, as in [0006](0006-no-flux.md). Decided by a factorium worker for Felix, 2026-12-07.

## Considered Options

- Split into crates, per agent-cli: a pure crate, `optokens-service` holding `handle`, and a binary crate of one line.
- The siblings' way, one crate, its pure code in modules checked by unit tests and proptest: chosen.

The departure silences all of `crates`: after a split, also a second effect library crate, and a `src/main.rs` that declares more than `main`.

Undo: split the crates as `agent-cli doctor`'s `crates` fix says, and drop the `[[departure]]` from `agent-cli.toml`.
