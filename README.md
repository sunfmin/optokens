# optokens

Keeps an agent's secrets in a 1Password vault through a service account, and takes the secret values a person enters only through a one-time link served on the tailnet. It works on a Linux, macOS or Windows server with no desktop. It is a simpler sibling of mytokens and uses the same commands and words: Secret, Field, Profile, one-time link.

It reaches 1Password through [opcore](https://github.com/sunfmin/opcore), which runs 1Password's SDK Core inside it: no 1Password CLI is needed.

`put`, `mv` and `rm` stage their change on the host, sealed, and `optokens push` sends every staged change in one batch, one process (`--now` pushes at once): changes reach 1Password and other hosts only then, and a host lost before a push loses them.

What each command spends of the service account's reads and writes and the account's daily requests is `docs/budget.md`. Install on macOS or Linux with `brew install sunfmin/tap/optokens`. On Windows run `scoop bucket add sunfmin https://github.com/sunfmin/scoop-bucket` and then `scoop install optokens`. `put --fields` and `init` also need `tailscale`.

The manual is `optokens --help`, and it is the only copy.

Build and check: `./gate.sh`.

Only when the owner asks for a release, run `sendoff plan optokens`. Review the commits, version and any refusals, then run `sendoff run <plan id>`. After it succeeds, update Scoop with `packaging/release.sh scoop vX.Y.Z` for the released tag (ADR 0029).

End to end, against a real 1Password vault, checked there through the real `op` (outside the gate: it needs the network and a token): `scripts/e2e.sh <optokens-profile> [vault]`. The optokens Profile, read by the installed optokens, holds `OP_SERVICE_ACCOUNT_TOKEN` for the vault, `sesame-scratch` unless named; the script refuses unless optokens resolves that vault, writes only the item `e2e-<n>`, and removes it on any exit.

Several generated secrets go into one `put` as `--field-from-pipe Label=<(command)`, one per value; never `Label=$(command)`, which puts the value itself on the command line (and is refused).
