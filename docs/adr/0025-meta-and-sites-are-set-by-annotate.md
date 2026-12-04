# A Secret's Meta and Sites are set by `annotate`, not `put`

agent-help at 270dd42 (its decision record 19) refuses a command with more than 9 options of its own, in `agent_help::check`: "a new job is a new command, not a flag". `put` had 11. Decided by a factorium worker for Felix, 2026-12-04, moving the agent-cli pin to 270dd42; an independent review chose the same.

## Decision

`optokens annotate <service> [--account] [--meta <json>] [--sites <Site,...>] [--now]` replaces a stored Secret's Meta or Sites, and nothing else; it refuses `not_found` for a Secret not stored. `put` loses `--meta` and `--sites`, and keeps both as stored. Each was already a job of its own: alone, for a stored Secret, it changed nothing else; and both are data about the Secret, not its Fields. `put` keeps 9 options.

## Considered Options

- Fold `--show` into `--fields` and `--field-from-stdin` into `--field-from-pipe <Label>=-`. Rejected: `--field-from-stdin` is in the owner's documented usage, and `-` is no pipe, muddying `not_a_pipe`.
- Keep 11 and drop the fault in optokens' test, as a departure. Rejected: it works around the rule its owner just wrote, with no departure mechanism in `check`.

## Consequences

A new Secret with Sites takes two commands: `annotate` it before the push that sends it. `put`'s next option needs another split.

Undo: move `--meta` and `--sites` back onto `put` once agent-help allows it.
