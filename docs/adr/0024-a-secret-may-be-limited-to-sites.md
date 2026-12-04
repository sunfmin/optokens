# A Secret may be limited to Sites a host declares

Felix (control session, 2026-11-29), of the Secrets `claude-felix-ultra` and `claude-nate-ultra`: 「那两个 ultra 账号，我是不希望在我国内的账号电脑上用的。我只希望在日本放的电脑上面用。」 Decided by the control tech lead for Felix; an independent review chose the same.

## Context

Every host's Copy holds every Secret, and `get` and `env` answered any of them anywhere. Those hosts reach Anthropic through proxies whose exits are often in Japan, so a host's public address says nothing of where it is. Other programs read the tokens through optokens (stablehand's token command runs `optokens get`), so a rule kept in each reader would be kept many times.

## Decision

- A host's **Site** is a slug a person declares once, `optokens site <site>`, kept in the site file beside the vault file; `optokens site --clear` removes it, and `doctor` shows it. A host with no Site is in none.
- A Secret's **Sites** are optokens' own metadata of its item (decision record 9), the field `sites` of the section `optokens`, comma-separated, absent when it has none; not its Meta, which is the Secret's data for programs. `annotate --sites` replaces them (`put --sites` until decision record 25), `--sites ""` clears them, a `put` keeps them.
- `get` and `env` of a Secret with Sites refuse `wrong_site` on a host whose Site is none of them, failing closed: a host with no Site is refused. The site file is read only then, so a bad one breaks no other read. `list` shows each Secret's Sites, and still lists it.
- Nothing is left out of the Copy: the Sites guard against reading a Secret by mistake on the wrong host, not against someone who opens the Copy.

## Considered Options

- A rule in each reader (stablehand's register, per host). Rejected: kept once per reader, and a reader that forgets it reads anywhere.
- A rule on the Secret, refused at read: chosen, every reader passes there.
- Also leaving such Secrets out of the Copy on other hosts. Rejected: it changes opcore, which owns the Copy, and was not asked for.

Undo: clear the Secrets' Sites, `optokens annotate <service> --sites ""`.
