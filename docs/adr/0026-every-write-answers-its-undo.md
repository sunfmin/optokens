# Every write answers its undo, or says it is irreversible

agent-cli at 041d843 (its decision record 20, `agent-cli help state`): "A write that changed something answers `undo` beside `changed`: the command lines, in order, that put the world back as it was … A write that cannot be undone … says so in its help, and answers `"undo": null` with `irreversible` saying why." optokens' writes are `init`, `site`, `put`, `annotate`, `mv` and `rm`. Decided by a factorium worker for Felix, 2026-12-04, within this repo's invariant that a secret's value is never in any process's argv.

## Decision

A write that changed something answers `undo`, `optokens` command lines built in `src/undo.rs` from the Secret (or Site) as it was and as it is; one that changed nothing answers none. No line carries a secret value; a write that would need one back is irreversible.

- `mv`: the reverse `mv`.
- `annotate`: one `annotate` putting the Meta and Sites before back. To put back "no Meta", `--meta ""` (or `{}`) now clears it, as `--sites ""` and `--description ""` do.
- `put` of a new Secret: its `rm`. `put` that changed only the description: the `put --description` with the old one.
- `put` that changed a stored Secret's Fields, and `rm`: irreversible. Putting a value back would put it on a command line, and no command drops a Field. agent-cli has not yet said how such an undo is given without argv; when it does, these follow it.
- A `put` that only rewrote an item an earlier optokens wrote into this layout: irreversible, as no command writes the old layout.
- `site`: `site <old>`, or `site --clear` when there was none.
- `init`: irreversible. It wrote the token over the token file; the old token would come back only as a secret on a command line, or through a second `init` and a person on its link, which is no command line an agent runs. `init --check` writes nothing (the probe it creates it removes) and answers no `undo`.

Each undo line takes `--now` when the write did, so it reaches 1Password as the write did. A staged write's undo is staged too: the Copy reads as before at once, and the next push folds both into what was there.

## Considered Options

- `rm` keeping what it deletes, so its undo restores it (agent-cli: "to make a delete undoable, keep what it deletes"). Rejected for now: the restore is a write of a secret value, whose undo line agent-cli has not settled.
- `init` keeping the old token file aside and answering an undo that moves it back. Rejected: a second token file at rest, beside the first, is one more plaintext secret on disk for an undo rarely wanted.

## Consequences

Each write takes `--dry-run` (agent-cli 0.1.56, whose `doctor` asked for it as its `state` rule), which answers the `undo` the write would. `mv` now answers `changed` (always `true`) beside its `undo`.

Undo: drop `undo` and `irreversible` from the answers and `src/undo.rs`.
