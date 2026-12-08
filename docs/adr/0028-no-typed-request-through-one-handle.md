# No typed `Request` through one `handle`: `Cmd` matched to a function each

agent-cli at 0694ba1 (its `handle` rule, `agent-cli help handle`) wants each command parsed into a serde `Request` defined in a pure crate (one with `[package.metadata.flux]`) and answered by one `handle(Request) -> Answer` in the effect crate. optokens has no pure crate: it departs from flux ([0006](0006-no-flux.md)) and from the crates split ([0027](0027-one-crate-not-the-crates-split.md)), so no `Request` it could define is in one.

clap parses each command into `Cmd`, and `run` in `src/cli.rs` matches it to a function of `src/commands.rs`; optokens serves no HTTP API that would share a `Request` with the CLI.

No sibling Rust CLI on this host (docfit, slimfit, truefit, stablehand, factorium) routes its commands through a typed `Request`, and the rust-cli-coder role says the siblings' way holds. Decided by a factorium worker for Felix, 2026-12-07.

## Considered Options

- A serde `Request` and `Answer` for every command and one `handle`, per agent-cli; doctor would still find it, as the `Request` would be in no pure crate until 0006 and 0027 are undone.
- The siblings' way, `Cmd` matched in `src/cli.rs` to a function each: chosen.

The departure silences all of `handle`: should optokens take `serve` or `operators`, also a `Request` that wraps untyped JSON, a command line built from a request, and an `Operated` on another type than `Request`.

Undo: undo 0027 (and 0006), define `Request` and `Answer` in the pure crate, run every command through `handle`, and drop the `[[departure]]` from `agent-cli.toml`.
