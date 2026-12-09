//! The command line, read against the manual: its commands, the manual's
//! pages, and what optokens exits with.

use crate::account;
use crate::commands;
use crate::doctor::{self, Finding, World};
use crate::init;
use crate::item;
use crate::refusal::Refusal;
use crate::secret;
use agent_help::{Help, Topic};
use clap::{FromArgMatches, Parser, Subcommand};
use serde_json::{Value, json};

/// The command ran and answered.
pub(crate) const EXIT_OK: i32 = 0;
/// The command could not run: a bad command line, or a refusal.
pub(crate) const EXIT_ERROR: i32 = 2;

/// Keeps an agent's secrets in a 1Password vault through a service account, and takes the values a person enters only through a one-time link, so it works on a Linux, macOS or Windows server with no desktop.
///
/// A CLI for AI coding agents, a simpler sibling of mytokens with its commands and words: a Secret is a named credential of one or more Fields; a Profile is a Secret whose Fields are environment variables. Run `optokens <command> --help` before a command's first run, and `optokens doctor` first on a new host.
///
/// ## What it needs
///
/// - A 1Password service account's token, with access to the vault: see [the token and the vault](help:account).
/// - For a one-time link, `tailscale` with a tailnet address: the link is served on the tailnet only.
///
/// ## Rules to know first
///
/// - A secret's value is never in any process's command line (`ps` does not show it) and never in a file in plaintext: optokens runs no program to reach 1Password (it runs 1Password's own SDK Core inside itself), and its Copy of the vault is sealed.
/// - A write that changed something answers `undo`, the `optokens` command lines that put things back as they were, in order; one that changed nothing answers none. A write that cannot be undone without a secret value on a command line answers `"undo": null` and `irreversible`, why: `rm`, a `put` that changes a Secret's Fields, and `init`.
/// - `put`, `mv` and `rm` stage their change on this host and answer at once with `"pending": true`, reaching no 1Password: the change is sealed in `{const:PENDING_FILE}` beside the Copy, `get`, `env` and `list` on this host show it at once, `list` marks its Secret `"pending": true`, and every read says on stderr, in one `warning:` line, how many changes wait, their file, and `{const:PUSH}`, which sends them. `optokens status` lists them. They reach 1Password, and other hosts, only at a push: `{const:PUSH}`, a write's `--now`, or a `--fresh`, each sending every staged change in one process, one sign-in, in batch calls (every read and write is one of the account's daily requests), each Secret's changes folded into one write. Until then they live only on this host: a host lost before a push loses them, and the file is never rebuilt. Stage a run of changes, then push once.
/// - `get`, `env` and `list` answer from the Copy, the sealed copy of the vault's Secrets in the config directory, with no network however long ago it was synced. optokens reaches 1Password only at a push, at a `get` or `env` of a Secret the Copy lacks, or when there is no Copy yet. Give `--fresh` right after a Secret was changed on another host: until then a read answers as the Copy holds it. A `get` or `env` of a Secret the Copy lacks syncs once (pushing what is staged), then answers it or refuses `not_found`; when that Sync fails (no network, 1Password down), it answers from the Copy, with one line on stderr, `warning: 1Password could not be synced (<why>); answering from the local copy synced <age> ago`. With no Copy yet, a read whose Sync fails refuses (`vault_failed`), and a write syncs first. A push makes each change on the item as 1Password holds it then: a Field another host changed meanwhile is kept, and one both changed takes this host's value, named in a `warning:` line. A change 1Password cannot take now (no network, the rate limit, 1Password down) stays staged for the next push; one it refuses for good is dropped, named in a `warning:` line.
/// - A staged write sees only what the Copy holds: a `put` of a Secret another host made since this host's last Sync makes a second item of it at the push. Run `optokens list --fresh` first, or give the write `--now`, which syncs first. `--now` and `--fresh` fail when their Sync fails, except a `put --now` or `rm --now` whose Sync cannot reach 1Password (no network, the rate limit, 1Password down): it goes on from the Copy as held, its change stays staged, and stderr says `1Password could not be reached (<why>); {const:WAITS}`.
/// - Every write (`init`, `site`, `put`, `annotate`, `mv`, `rm`) takes `--dry-run`: it answers what the write would, `changed`, `pending` and `undo` among them, and writes nothing. It decides from its arguments and the Copy as held, reaching no 1Password even with `--now` (with no Copy yet, it syncs one first, as a read does). It serves no link, so needs no tailnet: a value a person would enter on it counts as new, `changed: true`. `init --dry-run` makes none of its checks, each a write to the vault.
/// - A command that takes a value a person knows waits for it to be submitted on a one-time link, which it prints first: it does not answer until the person submits it, or the link expires. Every other command asks nothing.
///
/// ## Output
///
/// Every command prints one JSON object on stdout and exits {const:EXIT_OK}. A command that cannot run exits {const:EXIT_ERROR} with `{"error": [{"fault": "...", "fix": "..."}, ...]}`: every fault it found, each with the command or edit that fixes it. Do every fix, then run the command again.
///
/// Two commands keep mytokens' raw stdout instead, for the shell: `get` prints the value alone, for `$(optokens get ...)`, and `env` prints `export NAME='value'` lines, for `eval "$(optokens env ...)"`. Both print their error object on stderr and leave stdout empty, so a `$(...)` or an `eval` never captures an error.
#[derive(Parser)]
#[command(
    name = "optokens",
    version = env!("OPTOKENS_VERSION"),
    verbatim_doc_comment,
    disable_help_subcommand = true,
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Says whether this host can run optokens: the service account's token and vault, and `tailscale` for one-time links, each finding with its fix.
    ///
    /// ## When to run it
    ///
    /// First on a new host, and whenever a command refuses for a reason outside it. It takes a few seconds at most: each program it runs has {const:BOUND} to answer.
    ///
    /// ## What it reads and writes
    ///
    /// It finds `tailscale` on `PATH` and runs `tailscale ip` and `tailscale status --json`, without the token in their environment. It finds the token and the vault as every command does ([the token and the vault](help:account)), and this host's Site in the site file, `{const:SITE_FILE}` beside the vault file (`optokens site --help`), reading the token file's mode or access list but never printing the token. On macOS it asks the application firewall about this binary's real path, none of it needing root: `socketfilterfw --getglobalstate`, and when the firewall is on, `--getappblocked <path>`; when that gives no answer, `--listapps`; then `codesign -dv`; and with no rule found, `--getallowsigned`. It writes nothing, and runs no `tailscale cert`, which would write a certificate.
    ///
    /// ## What it answers
    ///
    /// - `found`: what it found, each `null` where it found nothing: `token` (`from`, `env` or `file`, and `at`, the variable or the file), `vault` (`name`, and `file`, the vault file, `null` for the default), `site` (`name`, this host's Site, and `file`, the site file; `null` for a host in no Site), `tailscale` (`path`, `address`, the first of `tailscale ip`), `cert` (`domains`, the names `tailscale cert` can get a certificate for), `firewall` (on macOS: `enabled`, and when it is on, `binary`, this binary's real path, `rule`, `allow` or `block` as `--getappblocked` answers (else as `--listapps` lists it), `null` for none, and `team`, the Developer ID's team that signed it, `null` for ad hoc).
    /// - `findings`: each one off, in this order, with `kind`, `fault` (what was found, and where) and `fix` (what to do). Empty when nothing is off.
    /// - `next`: the first finding's fix, or that there is nothing to fix.
    ///
    /// For example, on a host whose token file others may read:
    ///
    /// ```json
    /// {
    ///   "found": {
    ///     "token": null,
    ///     "vault": { "name": "optokens", "file": null },
    ///     "site": { "name": "jp", "file": "/home/ci/.config/optokens/site" },
    ///     "tailscale": { "path": "/usr/bin/tailscale", "address": "100.64.0.7" },
    ///     "cert": { "domains": ["build.tail1234.ts.net"] },
    ///     "firewall": null
    ///   },
    ///   "findings": [
    ///     { "kind": "token_file_open", "fault": "the token file `/home/ci/.config/optokens/token` has mode 0644, not 0600: others may read the token", "fix": "chmod 600 /home/ci/.config/optokens/token" }
    ///   ],
    ///   "next": "chmod 600 /home/ci/.config/optokens/token"
    /// }
    /// ```
    ///
    /// A site file that is not one Site is a finding too, `unreadable` or `bad_site` ([Secrets in the vault](help:secrets)).
    ///
    /// The kinds of finding about the service account, which every command that reaches 1Password may refuse with:
    ///
    /// {table:account}
    ///
    /// And about the programs optokens runs:
    ///
    /// {table:doctor}
    ///
    /// ## What it may refuse
    ///
    /// It exits {const:EXIT_OK} whenever it ran: findings are an answer, not an error. It exits {const:EXIT_ERROR} only on a bad command line.
    ///
    /// ## What trips you up
    ///
    /// - It does not sign in: a token that is there but revoked, or without access to the vault, is not a finding.
    /// - `cert` says the tailnet offers this host a certificate, not that this user may get it: on Linux `tailscale cert` needs root or the user set as the operator (`tailscale set --operator=$USER`).
    #[command(next_help_heading = "Run first, on a new host", verbatim_doc_comment)]
    Doctor,
    /// Sets this host up: takes the 1Password service account's token on a one-time link, never in a terminal, writes it and the vault's name where every command finds them, and checks that the service account can read and write the vault.
    ///
    /// ## When to run it
    ///
    /// Once on a new host, after `optokens doctor` finds `tailscale`, and again to replace the token or change the vault. `init --check` alone, after a check failed and its grant was fixed, or to see that the stored token still reaches the vault.
    ///
    /// ## The one-time link
    ///
    /// It serves one page, as `put --fields` does (`optokens put --help`): only on this host's tailnet address, HTTPS when `tailscale cert` gives a certificate, for one submission within {const:LINK_MINUTES} minutes. On stderr, while it waits, `` optokens: open this link to enter the 1Password service account token for the vault `<vault>` (it works once, within {const:LINK_MINUTES} minutes): `` and the URL on the next line. Hand that URL to the person who holds the token. The page has one password input, "{const:INIT_LABEL}".
    ///
    /// ## What it writes
    ///
    /// - The token file, `{const:TOKEN_FILE}` in the config directory ([the token and the vault](help:account)), holding the token alone: mode 0600 on Unix; on Windows an access list granting only its owner, SYSTEM and the Administrators group, set before the token is written.
    /// - The vault file, `{const:VAULT_FILE}` beside it, naming the vault (`--vault`, else `{const:DEFAULT_VAULT}`), only its owner may read too.
    /// - The config directory, made with mode 0700 on Unix when it is not there, and set to 0700 when it is.
    ///
    /// Each file is written whole under a fresh name in that directory, then renamed over the old one: never a temporary file elsewhere. Run again, it replaces both: the same input gives the same files.
    ///
    /// ## What it checks
    ///
    /// With the new token, each in this order until one fails: one Sync of the Copy, one create, a read from the Copy, one delete.
    ///
    /// {table:init}
    ///
    /// ## What it answers
    ///
    /// - `token`: `from` (`file`, or with `--check` maybe `env`) and `at`, the token file or the variable.
    /// - `vault`: `name`, and `file`, the vault file (`null` with `--check` and no vault file).
    /// - `checks`: the checks made, every one passed.
    /// - `undo`: `null`, and `irreversible`, why: it wrote a token over the token file, and the old one would come back only on a command line. Not with `--check`, which writes nothing.
    ///
    /// ```json
    /// { "token": { "from": "file", "at": "/home/ci/.config/optokens/token" }, "vault": { "name": "optokens", "file": "/home/ci/.config/optokens/vault" }, "checks": ["vault_listed", "vault_read", "probe_written", "probe_read_back", "probe_removed"], "undo": null, "irreversible": "it wrote the service account's token over the token file, ..." }
    /// ```
    ///
    /// ## What it may refuse
    ///
    /// Before it serves the link: a `--vault` that is empty or not one line, `no_config_dir` ([the token and the vault](help:account)), and without a tailnet to serve the link on, `tailscale_missing` or `no_tailnet_address` (`optokens doctor --help`). Then `link_expired`, when no one submitted the link in time, and nothing is written. Then the first check that failed, its `kind` the check's name and its fix the grant to give. The token file and the vault file are then kept: once the grant is given, `optokens init --check` checks again with no new link. `--check` refuses also with the service account's faults ([the token and the vault](help:account)).
    ///
    /// ## What trips you up
    ///
    /// - It does not answer until the person submits the link, or it expires: run it where it may wait {const:LINK_MINUTES} minutes, and read the link from its stderr.
    /// - Never ask for the token in the chat, nor pipe it in: give the person the link.
    /// - `{const:TOKEN_ENV}`, when set, wins over the token file it writes: unset it for later commands to use the file.
    #[command(next_help_heading = "Run first, on a new host", verbatim_doc_comment)]
    Init(init::InitArgs),
    /// Declares this host's Site, a short slug such as `jp` or `cn` for where the host is; `--clear` puts it in no Site. A Secret with Sites (`annotate --sites`) is read by `get` and `env` only on a host in one of them.
    ///
    /// ## When to run it
    ///
    /// Once on a new host whose place matters to a Secret, by a person who knows where the host is: optokens never guesses it (a host's public address says nothing behind a proxy). Again when the host moves.
    ///
    /// ## What it reads and writes
    ///
    /// The site file, `{const:SITE_FILE}` in the config directory, beside the vault file ([the token and the vault](help:account)), holding the Site on its one line, written whole under a fresh name and renamed over the old one, as `init` writes the vault file. `--clear` removes it. It reaches no 1Password, and needs no token. `optokens doctor` shows the Site.
    ///
    /// ## What it answers
    ///
    /// `site`, this host's Site now (`null` after `--clear`); `file`, the site file (`null` after `--clear`); `changed`, `false` when the host's Site already was that; and when it changed, `undo`, the `optokens site` line that puts the Site before back (`optokens site --clear` for none):
    ///
    /// ```json
    /// { "site": "jp", "file": "/home/ci/.config/optokens/site", "changed": true, "undo": ["optokens site --clear"] }
    /// ```
    ///
    /// ## What it may refuse
    ///
    /// `bad_site`, a Site that is not 1 to 16 lowercase letters, digits and `-` (in [Secrets in the vault](help:secrets)); `no_config_dir` ([the token and the vault](help:account)); and a site file it cannot write.
    ///
    /// ## What trips you up
    ///
    /// - A host with no Site is in none: it is refused every Secret with Sites. Declare the Site before such a Secret is first read here.
    /// - The Copy still holds a Secret whatever its Sites: they guard against reading it by mistake on the wrong host, not against someone who opens the Copy.
    #[command(next_help_heading = "Run first, on a new host", verbatim_doc_comment)]
    Site {
        /// This host's Site, such as `jp`.
        #[arg(required_unless_present = "clear", verbatim_doc_comment)]
        site: Option<String>,
        /// Puts this host in no Site: removes the site file.
        #[arg(long, conflicts_with = "site", verbatim_doc_comment)]
        clear: bool,
        #[command(flatten)]
        dry_run: agent_help::DryRun,
    },
    /// Shows one topic of this manual, or all of it.
    ///
    /// `optokens help account` shows where optokens finds the service account's token and the vault; `optokens help all` shows the whole manual.
    #[command(next_help_heading = "Run by the agent", verbatim_doc_comment)]
    Help {
        /// The topic, or `all`.
        #[arg(verbatim_doc_comment)]
        topic: Option<String>,
    },
    /// Stores a Secret, or changes it: sets the Fields it names and keeps the rest. A value a person knows is entered on a one-time link it serves on the tailnet.
    ///
    /// ## When to run it
    ///
    /// When a command needs a credential or a Profile that `optokens list` does not show, or one of its Fields must change. Make a run of changes, then `optokens push` once. Never two `put`s of one Secret at once: one's change may be lost.
    ///
    /// ## What it reads and writes
    ///
    /// It reads the Secret from the Copy, its staged changes made, merges into it what this `put` names, and stages it as one item, only when that changes it, with no network: a push sends it (`optokens --help`). With `--now` it syncs the Copy first, so it never writes over a stale item, and pushes before it answers, every change staged before it among them: for a change another host needs right away. When that Sync cannot reach 1Password, it reads the Secret from the Copy as held instead, and the change stays staged. A Field not named is kept. `--set "NAME=value"` sets a Field that is not secret, split on the first `=`, stored as plain text; repeat it. `--field-from-stdin <Label>` sets one Field to all of stdin, one trailing newline dropped, stored concealed: for a secret a command makes and pipes in, such as `openssl rand -base64 32 | optokens put deploy-db --set "Username=svc" --field-from-stdin Password`. `--field-from-pipe <Label>=<(command)` sets a Field to all the command prints, one trailing newline dropped, stored concealed; repeat it to store several generated secrets in one `put`, such as `optokens put deploy-db --set "Username=svc" --field-from-pipe Password=<(openssl rand -base64 32) --field-from-pipe SigningKey=<(openssl rand -hex 32)`. The shell (bash, zsh) runs each command and puts only its pipe's path, `/dev/fd/N`, on the command line; `put` reads each pipe to its end and refuses any path that is not a pipe, a file among them. On Windows, PowerShell has no `<(command)`: the path must be a named pipe, `\\.\pipe\<name>`, or use one `put --field-from-stdin` per value. `--description` replaces the description, the item's notes (`--description ""` clears it); alone, for a stored Secret, it changes nothing else. `put` keeps the Secret's Meta and Sites: `optokens annotate` sets them. A new Secret is `static` unless `--kind profile`. A Profile's labels are environment variables' names, for `env`. How a Secret is laid out in the vault: [Secrets in the vault](help:secrets).
    ///
    /// ## The one-time link
    ///
    /// `--fields "<Label>,..."` names the Fields a person enters, and a bare `put <service>` (no `--set`, `--field-from-stdin`, `--field-from-pipe` or `--fields`) the Secret's one value, with no label. For these `put` serves one page and waits:
    ///
    /// - **Where**: only on this host's tailnet address, from `tailscale ip`, on a port the OS picks. With no `tailscale`, or no tailnet address on this host, it stores nothing, reads no vault, and says what is missing.
    /// - **How**: HTTPS, with the certificate `tailscale cert` gives for the host's tailnet name; when that fails, plain HTTP on the tailnet, which WireGuard encrypts, with the reason and its fix printed first.
    /// - **For how long**: one submission, within {const:LINK_MINUTES} minutes; a link is a fresh random token.
    /// - **What it prints**: on stderr, while it waits, `optokens: open this link to enter the secret for <service> / <account> (it works once, within {const:LINK_MINUTES} minutes):` and the URL on the next line. Hand that URL to the person: delivering it is not optokens' job. Stdout keeps only the final JSON answer.
    /// - **The page**: the Secret, its description, a password input per Field asked (a plain text input for each `--show` label), and each stored Field this `put` keeps as "already set", never its value. A second submission, or one after expiry, answers 410.
    ///
    /// A value submitted goes from the page straight into the item, staged sealed on this host until a push sends it to 1Password, never to optokens' stdout or stderr, a log, a command line or a file in plaintext. After the submission, or at expiry, `put` stops serving and answers.
    ///
    /// ## What it answers
    ///
    /// - `secret`: `<service>/<account>`.
    /// - `changed`: whether it wrote; `false` when the Secret already held all it was given.
    /// - `pending`: `true` when the change is staged on this host for the next push: always, without `--now`, a value entered on the one-time link among them; with `--now`, when 1Password could not take it now. `false` when `--now` pushed it, or nothing was written.
    /// - `kind`: `static` or `profile`.
    /// - `fields`: the Secret's labels now, `null` for a single value.
    /// - `undo`, when it changed: for a new Secret, its `optokens rm`; for a new description, the `optokens put --description` that puts the old one back. A `put` that changed a stored Secret's Fields is irreversible, since its undo would put a value on a command line or drop a Field: `undo` is `null`, and `irreversible` says why. So is the first `put` that rewrites an item an earlier optokens wrote.
    ///
    /// ```json
    /// { "secret": "deploy-db/default", "changed": true, "pending": true, "kind": "static", "fields": ["Username", "Password"], "undo": ["optokens rm deploy-db"] }
    /// ```
    ///
    /// ## What it may refuse
    ///
    /// Every fault it finds, before it serves a link or writes anything: `bad_name`, `bad_set`, `bad_show`, `duplicate_label`, `not_env_name`, `kind_change`, `shape_change`, `stdin_terminal`, `stdin_empty`, `stdin_not_text`, `not_a_pipe`, `pipe_empty`, `pipe_not_text`, the service account's faults ([the token and the vault](help:account)), and the vault's (`not_optokens`, `ambiguous`, `vault_failed`); then `link_expired`, when no one submitted the link in time. Each is in [Secrets in the vault](help:secrets), with its fix. Without a tailnet to serve the link on, `tailscale_missing` or `no_tailnet_address`, as `optokens doctor --help` lists them, and a fault naming a tailnet address that is on no interface of this host.
    ///
    /// ## What trips you up
    ///
    /// - `put --fields` or a bare `put` does not answer until the person submits the link, or it expires: run it where it may wait {const:LINK_MINUTES} minutes, and read the link from its stderr.
    /// - Never pipe in, or `--set`, a value a person typed or pasted into the chat: give them the link.
    /// - `--set` puts its value on the command line, where `ps` shows it: only for a value that is not secret (a URL, a model, a user name).
    /// - `--field-from-pipe Label=$(command)` is wrong: `$(…)` puts the value itself on the command line, and `put` refuses it as `not_a_pipe`. Write `Label=<(command)`, unquoted or as `"Label="<(command)`. A file is refused too, such as the temporary one zsh's `=(command)` makes.
    /// - `put` never drops a Field, nor changes a kind, nor turns a single value into Fields or back: `rm`, then `put` the Secret again.
    #[command(next_help_heading = "Run by the agent", verbatim_doc_comment)]
    Put(commands::PutArgs),
    /// Replaces a stored Secret's Meta or Sites, and nothing else: what is known about the Secret, not its Fields.
    ///
    /// ## When to run it
    ///
    /// After `optokens put` stored the Secret: when a program needs data about it (a Cloudflare `account_id`), or it may be read only on some hosts. For a new Secret with Sites, run it before the `push` that sends the Secret, so no host reads it without them.
    ///
    /// ## What it reads and writes
    ///
    /// It reads the Secret from the Copy, its staged changes made, replaces what this `annotate` names, and stages it as one item, only when that changes it, with no network: a push sends it (`optokens --help`). With `--now` it syncs the Copy first and pushes before it answers, as `put --now` does. `--meta '<json>'` replaces the Secret's Meta, structured data about it for a program to read, one JSON object; anything else is refused (`bad_meta`); `--meta ""` (or `{}`) clears it. `--sites jp,cn` replaces the Sites the Secret may be read on (`optokens site --help`): `get` and `env` refuse it, `wrong_site`, on a host in none of them; `--sites ""` clears them, so it is read anywhere, as a Secret is without them. Give one or both; what it does not name is kept, its Fields, kind and description among them.
    ///
    /// ## What it answers
    ///
    /// - `secret`: `<service>/<account>`.
    /// - `changed`: whether it wrote; `false` when the Secret already held what it was given.
    /// - `pending`: `true` when the change is staged on this host for the next push (always, without `--now`); `false` when `--now` pushed it, or nothing was written.
    /// - `undo`, when it changed: the `optokens annotate` line that puts the Meta and Sites before back.
    ///
    /// ```json
    /// { "secret": "cloudflare/default", "changed": true, "pending": true, "undo": ["optokens annotate cloudflare --meta ''"] }
    /// ```
    ///
    /// ## What it may refuse
    ///
    /// Every fault it finds, before it writes anything: `bad_name`, `bad_meta`, `bad_site`, then `not_found` (`put` the Secret first), the service account's faults ([the token and the vault](help:account)), and the vault's (`not_optokens`, `ambiguous`, `vault_failed`). Each is in [Secrets in the vault](help:secrets), with its fix.
    #[command(next_help_heading = "Run by the agent", verbatim_doc_comment)]
    Annotate(commands::AnnotateArgs),
    /// Prints a Secret's value alone, with no newline, for `$(optokens get ...)`; or with `--json` the whole Secret.
    ///
    /// ## When to run it
    ///
    /// Inside the command that needs the value, such as `curl -H "Authorization: Bearer $(optokens get cloudflare)" ...`, so the value is used, not shown.
    ///
    /// ## What it reads and writes
    ///
    /// It reads the Secret from the Copy, with no network however old the Copy is, and writes nothing but the Copy. With `--fresh` it syncs first, pushing what is staged: give `--fresh` right after the Secret was changed on another host; a Sync that fails then fails it (`vault_failed`). A Secret the Copy lacks syncs once, then is answered or refused `not_found`; that Sync failing answers from the Copy, with a `warning:` line on stderr.
    ///
    /// ## What it answers
    ///
    /// The single value, or the Field `--field` names, raw on stdout with no newline. A Secret of labelled Fields needs `--field`. With `--json`, one JSON object: `service`, `account`, `kind`, `description` (or `null`), `meta`, the Meta (or `null`), `sites`, its Sites (or `null`, read anywhere), and `fields`, each label with its value (or `value`, for a single value):
    ///
    /// ```json
    /// { "service": "aws", "account": "ci", "kind": "static", "description": "CI deploy", "meta": { "region": "us-east-1" }, "sites": null, "fields": { "Access Key ID": "AKIA...", "Secret Access Key": "..." } }
    /// ```
    ///
    /// ## What it may refuse
    ///
    /// `bad_name`, `not_found`, `wrong_site` (the Secret has Sites, and this host is in none of them, or in no Site: `optokens site --help`), `bad_site` or `unreadable` for a site file that is not one Site, `no_such_field`, the service account's faults ([the token and the vault](help:account)), and the vault's (`not_optokens`, `ambiguous`, `vault_failed`), in [Secrets in the vault](help:secrets). Its error object goes to stderr, stdout left empty.
    ///
    /// ## What trips you up
    ///
    /// - Never `echo` it, print it, or run it under `set -x`: the value would be in the transcript.
    #[command(next_help_heading = "Run by the agent", verbatim_doc_comment)]
    Get {
        /// The Secret's service.
        #[arg(verbatim_doc_comment)]
        service: String,
        /// The Secret's account.
        #[arg(long, default_value = secret::DEFAULT_ACCOUNT, verbatim_doc_comment)]
        account: String,
        /// The label of the Field to print.
        #[arg(
            long,
            value_name = "Label",
            conflicts_with = "json",
            verbatim_doc_comment
        )]
        field: Option<String>,
        /// The whole Secret as one JSON object.
        #[arg(long, verbatim_doc_comment)]
        json: bool,
        /// Syncs with the vault first: right after the Secret was changed on another host.
        #[arg(long, verbatim_doc_comment)]
        fresh: bool,
    },
    /// Prints a Profile's Fields as `export NAME='value'` lines, for `(eval "$(optokens env <project>)"; <command>)`.
    ///
    /// ## When to run it
    ///
    /// To run a command with a Profile's environment variables. Scope it to a subshell, `( ... )`, so the values leave with it.
    ///
    /// ## What it reads and writes
    ///
    /// It reads the Secret from the Copy, with no network however old the Copy is, and writes nothing but the Copy. With `--fresh` it syncs first, pushing what is staged: give `--fresh` right after the Secret was changed on another host; a Sync that fails then fails it (`vault_failed`). A Secret the Copy lacks syncs once, then is answered or refused `not_found`; that Sync failing answers from the Copy, with a `warning:` line on stderr.
    ///
    /// ## What it answers
    ///
    /// One line per Field, in the Secret's order, its value in single quotes, each `'` in it written `'\''`, on every OS (for sh, bash and zsh, Git Bash and WSL included):
    ///
    /// ```sh
    /// export ANTHROPIC_BASE_URL='https://open.bigmodel.cn/api/anthropic'
    /// export ANTHROPIC_AUTH_TOKEN='...'
    /// ```
    ///
    /// ## What it may refuse
    ///
    /// `bad_name`, `not_found`, `wrong_site` and `bad_site` as `get` refuses them, `not_env` (a single value, or a label that is not a variable's name), the service account's faults ([the token and the vault](help:account)), and the vault's (`not_optokens`, `ambiguous`, `vault_failed`), in [Secrets in the vault](help:secrets). Its error object goes to stderr, stdout left empty, so `eval` runs nothing.
    #[command(next_help_heading = "Run by the agent", verbatim_doc_comment)]
    Env {
        /// The Secret's service: a Profile's project or provider.
        #[arg(verbatim_doc_comment)]
        service: String,
        /// The Secret's account.
        #[arg(long, default_value = secret::DEFAULT_ACCOUNT, verbatim_doc_comment)]
        account: String,
        /// Syncs with the vault first: right after the Profile was changed on another host.
        #[arg(long, verbatim_doc_comment)]
        fresh: bool,
    },
    /// Lists every Secret in the vault, with its kind, description, Meta, Sites and Field labels, never a value.
    ///
    /// ## When to run it
    ///
    /// Before `put`, to see whether a Secret is there, and to recall what each is for.
    ///
    /// ## What it reads and writes
    ///
    /// It reads every item tagged `optokens` from the Copy, with no network however old the Copy is, synced first only with `--fresh` or when there is no Copy yet, and writes nothing but the Copy. With `--fresh`, a Sync that fails fails it (`vault_failed`); `list --fresh` also pushes the changes staged on this host, as `optokens push` does. Items without the tag are not optokens' and not listed.
    ///
    /// ## What it answers
    ///
    /// `secrets`, by service, then account, each with `service`, `account`, `kind`, `description` (or `null`), `meta`, the Meta (or `null`), `sites`, the Sites it may be read on (or `null`, anywhere: a Secret this host may not read is listed too), and `fields`, its labels (`null` for a single value); and `pending: true` for a Secret with changes staged on this host that no push has sent (a staged `rm` hides its Secret; `optokens status` lists each change):
    ///
    /// ```json
    /// { "secrets": [ { "service": "glm", "account": "default", "kind": "profile", "description": "Claude Code to GLM", "meta": null, "sites": null, "fields": ["ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN"] }, { "service": "claude-ultra", "account": "default", "kind": "static", "description": null, "meta": null, "sites": ["jp"], "fields": ["CLAUDE_CODE_OAUTH_TOKEN"] } ] }
    /// ```
    ///
    /// ## What it may refuse
    ///
    /// The service account's faults ([the token and the vault](help:account)), `vault_failed`, and `not_optokens` for each tagged item that is not optokens' layout, in [Secrets in the vault](help:secrets).
    #[command(next_help_heading = "Run by the agent", verbatim_doc_comment)]
    List {
        /// Pushes what is staged and syncs with the vault first: right after a Secret was changed, added or removed on another host.
        #[arg(long, verbatim_doc_comment)]
        fresh: bool,
    },
    /// Renames a Secret in place: the same item in the vault, under a new service or account.
    ///
    /// ## When to run it
    ///
    /// When a Secret's service or account is named wrong or changes, instead of `get`, `put` under the new name and `rm`: the item keeps its id and its 1Password history, and no value passes through the agent.
    ///
    /// ## What it reads and writes
    ///
    /// It finds the Secret's item in the Copy, sees that the new name holds nothing there, and stages one edit of that one item: its title and its section `optokens` name the new Secret. Its Fields, their types, its kind, description, Meta, and what optokens does not own of it are kept. A push sends it (`optokens --help`). With `--now` it syncs the Copy first, failing when that Sync fails, and pushes before it answers. `--to-account` is the new account, `--account`'s when not given: `optokens mv glm glm --to-account work` moves only the account.
    ///
    /// ## What it answers
    ///
    /// `secret`, the new `<service>/<account>`; `from`, the old; `changed`, always `true`; `pending`, `true` when the edit is staged for the next push (always, without `--now`), `false` when `--now` pushed it; and `undo`, the `optokens mv` back:
    ///
    /// ```json
    /// { "secret": "claude/ultra", "from": "agent-account/default", "changed": true, "pending": true, "undo": ["optokens mv claude agent-account --account ultra --to-account default"] }
    /// ```
    ///
    /// ## What it may refuse
    ///
    /// `bad_name`, `not_found` (no Secret to move), `exists` (the new name is already a Secret, the old one among them), the service account's faults ([the token and the vault](help:account)), and the vault's (`not_optokens`, also for an item without the tag `optokens` titled as the new name; `ambiguous`; `vault_failed`), in [Secrets in the vault](help:secrets). A refusal writes nothing.
    #[command(next_help_heading = "Run by the agent", verbatim_doc_comment)]
    Mv {
        /// The Secret's service.
        #[arg(verbatim_doc_comment)]
        service: String,
        /// Its new service.
        #[arg(verbatim_doc_comment)]
        new_service: String,
        /// The Secret's account.
        #[arg(long, default_value = secret::DEFAULT_ACCOUNT, verbatim_doc_comment)]
        account: String,
        /// Its new account; `--account`'s when not given.
        #[arg(long, verbatim_doc_comment)]
        to_account: Option<String>,
        /// Pushes to 1Password before it answers: this change, and every one staged before it.
        #[arg(long, verbatim_doc_comment)]
        now: bool,
        #[command(flatten)]
        dry_run: agent_help::DryRun,
    },
    /// Removes a Secret: its item in the vault, every Field with it.
    ///
    /// ## When to run it
    ///
    /// When a credential is retired, or before a `put` that would change a Secret's kind or shape, or drop a Field.
    ///
    /// ## What it reads and writes
    ///
    /// It finds the Secret's item in the Copy and stages its delete, for good (not archived): a push sends it (`optokens --help`), and until then reads on this host no longer show the Secret. With `--now` it syncs the Copy first and pushes before it answers; when that Sync cannot reach 1Password, it finds the Secret in the Copy as held and the delete stays staged.
    ///
    /// ## What it answers
    ///
    /// `secret`, `<service>/<account>`; `changed`, `false` when there was no such Secret, which is no fault, so it can run again; `pending`, `true` when the delete is staged for the next push (always, without `--now`), `false` when `--now` pushed it, or there was nothing to delete; and when it removed one, `"undo": null` with `irreversible`, why: `rm` cannot be undone, since putting the values back would put them on a command line.
    ///
    /// ```json
    /// { "secret": "cloudflare/default", "changed": true, "pending": true, "undo": null, "irreversible": "it removed `cloudflare/default` with its values, ..." }
    /// ```
    ///
    /// ## What it may refuse
    ///
    /// `bad_name`, the service account's faults ([the token and the vault](help:account)), and the vault's (`not_optokens`, `ambiguous`, `vault_failed`), in [Secrets in the vault](help:secrets).
    #[command(next_help_heading = "Run by the agent", verbatim_doc_comment)]
    Rm {
        /// The Secret's service.
        #[arg(verbatim_doc_comment)]
        service: String,
        /// The Secret's account.
        #[arg(long, default_value = secret::DEFAULT_ACCOUNT, verbatim_doc_comment)]
        account: String,
        /// Pushes to 1Password before it answers: this change, and every one staged before it.
        #[arg(long, verbatim_doc_comment)]
        now: bool,
        #[command(flatten)]
        dry_run: agent_help::DryRun,
    },
    /// Sends every change staged on this host to 1Password in one batch, then syncs the Copy.
    ///
    /// ## When to run it
    ///
    /// After a run of `put`, `mv` and `rm`, once the changes are made: before another host needs them, and before this host may be lost. Until then they are only on this host.
    ///
    /// ## What it reads and writes
    ///
    /// One process, one sign-in, however many changes are staged, each of its reads and writes one of the account's daily requests (`docs/budget.md`): one list of the vault, one batch get of the items that changed there and of those it edits, the new Secrets in one batch create, one write per changed Secret that was there, the removals in one batch delete, then the Sync of the Copy from the same list. Each Secret's changes are folded into one write first: two `put`s of one Secret are one write, a `put` of a new Secret and its `rm` are none. Each change is made on the item as 1Password holds it then: a Field another host changed meanwhile is kept, and one both changed takes this host's value, named in a `warning:` line on stderr. A change 1Password refuses for good is dropped, with a `warning:` line naming it. With nothing staged, it reaches no 1Password: `list --fresh` syncs.
    ///
    /// ## What it answers
    ///
    /// `pushed`, how many staged changes it sent, and `pending`, how many still wait on this host (1Password could not take them now: run it again later):
    ///
    /// ```json
    /// { "pushed": 7, "pending": 0 }
    /// ```
    ///
    /// ## What it may refuse
    ///
    /// The service account's faults ([the token and the vault](help:account)), and `vault_failed` when 1Password cannot be reached or refuses (the rate limit among them, with its fix): what is staged stays staged.
    #[command(next_help_heading = "Run by the agent", verbatim_doc_comment)]
    Push,
    /// Lists the changes staged on this host that no push has sent yet, never a value.
    ///
    /// ## When to run it
    ///
    /// When a read warns that changes wait, to see which, before `optokens push`.
    ///
    /// ## What it reads and writes
    ///
    /// The staged changes, `{const:PENDING_FILE}` beside the Copy, with no network; it writes nothing.
    ///
    /// ## What it answers
    ///
    /// `pending`, oldest first, each with `secret` (`<service>/<account>`, `null` for a Secret a staged `rm` removed), `item` (its item's title), `change` (`create`, `edit` or `delete`) and `at` (when it was staged, RFC 3339 in UTC). Empty when nothing waits.
    ///
    /// ```json
    /// { "pending": [ { "secret": "db/default", "item": "db", "change": "edit", "at": "2026-11-28T09:30:05Z" } ] }
    /// ```
    ///
    /// ## What it may refuse
    ///
    /// The service account's faults ([the token and the vault](help:account)), and `vault_failed` when the staged changes do not open (another token sealed them).
    #[command(next_help_heading = "Run by the agent", verbatim_doc_comment)]
    Status,
}

/// Where optokens finds the 1Password service account's token, and the vault it keeps Secrets in: every command that reaches 1Password reads them the same way.
///
/// ## The token
///
/// 1. `{const:TOKEN_ENV}`, when it is set and not empty.
/// 2. Otherwise the token file, `{const:TOKEN_FILE}` in the config directory: `$XDG_CONFIG_HOME/optokens`, else `~/.config/optokens`; on Windows `%APPDATA%\optokens` unless `XDG_CONFIG_HOME` is set. It holds the token alone; surrounding whitespace is dropped.
///
/// Only its owner may read the token file. On Unix its mode must be exactly 0600: any other mode is refused, naming the mode and the `chmod 600 <path>` that fixes it. On Windows its access list may grant access only to its owner, SYSTEM and the Administrators group, inherited entries included: any other entry is refused, naming it and the `icacls` line that removes it.
///
/// ## The vault
///
/// The vault file, `{const:VAULT_FILE}` in the same directory, names the vault on its one line. Without it the vault is `{const:DEFAULT_VAULT}`.
///
/// ## The host's Site
///
/// The site file, `{const:SITE_FILE}` in the same directory, names this host's Site on its one line, as `optokens site` writes it; without it the host is in no Site. It is read only by a `get` or `env` of a Secret with Sites.
///
/// ## What trips you up
///
/// - `{const:TOKEN_ENV}` wins whenever it is set: a token file is then not read, nor its mode checked.
/// - The token is never on a command line nor in another process: optokens hands it to the 1Password Core it runs inside itself.
/// - The Copy, `{const:COPY_FILE}` beside the token file, is sealed with a key derived from the token: another token's Copy does not open, and is rebuilt by a Sync.
/// - The changes staged on this host, `{const:PENDING_FILE}` beside the Copy, are sealed under the token too, but are never rebuilt: do not delete the file, or what waits in it is lost. The push that sends the last of them removes the file. While it holds changes, another token reads the Copy without them, with a `warning:` line on stderr naming the file, and every `put`, `mv` or `rm` it runs is refused (`vault_failed`, naming the file) until the token that staged them is back and a push has sent them; when that token is gone for good, move the file aside, and what waits in it is lost.
#[derive(Topic)]
#[topic(name = "account")]
struct AccountTopic;

/// How optokens keeps a Secret in the vault, and every fault a command about a Secret may refuse with.
///
/// ## One item per Secret
///
/// A Secret is one item of the vault, of the category `{const:CATEGORY}`, titled `<service>`, or `<service>.<account>` when the account is not `{const:DEFAULT_ACCOUNT}`, and tagged `{const:TAG}`. The title holds no `/`, so `op read "op://<vault>/<title>/{const:VALUES}/<Label>"` reads a Field. Its values are the fields of the section `{const:VALUES}`, each labelled with its Field's label (a single value is one field, `{const:SINGLE}`). Its service (`{const:SERVICE}`), its account (`{const:ACCOUNT}`), its kind, whether it is a single value, its Meta (`{const:META_FIELD}`, one JSON object written compact, absent when it has none), and its Sites (`{const:SITES}`, comma-separated, absent when it has none) are the fields of the section `{const:META}`, so a Field may be called `kind` or `description` without a clash. An item without `{const:META_FIELD}`, as one written before Meta, is a Secret with no Meta; one whose `{const:META_FIELD}` is not a JSON object is refused (`not_optokens`), as is one whose `{const:SITES}` is not comma-separated Sites.
///
/// Its description is the item's notes, whole, which 1Password shows under the title in its list: a Secret without one has empty notes, and notes written in 1Password are its description. An item an earlier optokens or mytokens wrote keeps the description as a field `{const:DESCRIPTION}` of the section `{const:META}`: when that field is there and not empty, it is the description, and the next `put` moves it into the notes (the notes it overwrites are in 1Password's item history).
///
/// optokens takes a Secret's name from the fields `{const:SERVICE}` and `{const:ACCOUNT}`, never from the title: a service may hold a `.`, so `a.b` is the title of both `a.b` and `a --account b`, each found by its own section. An item an earlier optokens titled `<service>/<account>`, without those fields, is still read by its title; the next `put` of that Secret rewrites it, the same item, under its new title.
///
/// ## Which Fields are concealed
///
/// A Field's type in the vault follows how its value came in, and `put` sets it each time it sets the Field; a Field it does not name keeps its type:
///
/// - `{const:STRING}`, plain text: `--set "NAME=value"`, and a `--show` Field typed visibly on the link. A value on the command line is not secret.
/// - `{const:CONCEALED}`, shown like a password: `--field-from-stdin <Label>`, `--field-from-pipe <Label>=<(command)`, a `--fields` Field not in `--show`, and a bare `put`'s single value. Store a secret this way.
///
/// The type changes only how 1Password shows the field: `get`, `env` and `list` give out the same either way. An item with another type in the section `{const:VALUES}` is refused (`not_optokens`).
///
/// optokens reads only items tagged `{const:TAG}`. An item of a Secret's title (new or old) without the tag, or one whose section `{const:META}` is not this layout, is refused by name (`not_optokens`), never guessed at. Edit a Secret's values with optokens, not in 1Password. What optokens does not own is read past and kept by every `put`: the item's other tags (mytokens' `mytokens` and `mytokens-digest-<hash>`), and its other sections and their fields. `put` keeps the order of the fields in `{const:VALUES}`, which is the order `env` prints, and adds a new Field after them.
///
/// ## The faults
///
/// {table:secret}
#[derive(Topic)]
#[topic(name = "secrets")]
struct SecretsTopic;

/// How optokens is built against agent-cli's rules for a Rust CLI (`agent-cli help all`), and where it departs from them: read this before taking optokens as a precedent for a tool of your own.
///
/// ## Made by hand
///
/// optokens was made by hand before `agent-cli new`: its `agent-cli.toml` names no skeleton and no capability (`with = []`: no `serve`, no store, no `operators`), and declares `release = true`, released on every platform. `agent-cli doctor` reads it from the repository alone, and `agent-cli upgrade` writes nothing for it.
///
/// ## Its departures
///
/// Each is a `[[departure]]` of `agent-cli.toml`, decided in the record it names:
///
/// - `flux`: no crate is checked by Flux; unit tests and proptest check the pure code. `docs/adr/0006-no-flux.md`.
/// - `crates`: one crate, its modules in `src/`, not a pure crate, an `optokens-service` effect crate and a one-line binary. `docs/adr/0027-one-crate-not-the-crates-split.md`.
/// - `handle`: no serde `Request` through one `handle`; clap parses each command into `Cmd`, and `run` in `src/cli.rs` matches it to a function of `src/commands.rs`. It serves no HTTP API that would share a `Request`. `docs/adr/0028-no-typed-request-through-one-handle.md`.
///
/// Each record gives as its reason that no sibling Rust CLI on this host kept the rule when it was decided (2026-12-07). That reason dates: docfit, slimfit and stablehand have since split into a Flux-checked `-core` and a `-service` crate. These are optokens' departures, kept for a tool with no server; they are no precedent for another tool, whose own departure is decided by its own record (`agent-cli help alignment`).
///
/// ## Undo
///
/// Each record ends with its undo: make the change it names, then drop the `[[departure]]` from `agent-cli.toml`. `handle` waits on `crates` and `flux`: its `Request` needs a pure crate.
#[derive(Topic)]
#[topic(name = "build")]
struct BuildTopic;

pub(crate) fn help() -> Help {
    Help::new(<Cli as clap::CommandFactory>::command())
        .topic::<AccountTopic>()
        .topic::<SecretsTopic>()
        .topic::<BuildTopic>()
        .table::<account::Fault>("account")
        .table::<Finding>("doctor")
        .table::<secret::Fault>("secret")
        .table::<init::Check>("init")
        .constant("INIT_LABEL", init::LABEL)
        .constant("BOUND", format!("{}s", doctor::BOUND.as_secs()))
        .constant("TOKEN_ENV", account::TOKEN_ENV)
        .constant("TOKEN_FILE", account::TOKEN_FILE)
        .constant("VAULT_FILE", account::VAULT_FILE)
        .constant("DEFAULT_VAULT", account::DEFAULT_VAULT)
        .constant("CATEGORY", format!("{:?}", item::CATEGORY))
        .constant("TAG", item::TAG)
        .constant("SERVICE", item::SERVICE)
        .constant("ACCOUNT", item::ACCOUNT)
        .constant("DEFAULT_ACCOUNT", secret::DEFAULT_ACCOUNT)
        .constant("VALUES", item::VALUES)
        .constant("META", item::META)
        .constant("SINGLE", item::SINGLE)
        .constant("META_FIELD", item::META_FIELD)
        .constant("SITES", item::SITES)
        .constant("SITE_FILE", account::SITE_FILE)
        .constant("DESCRIPTION", item::DESCRIPTION)
        .constant("STRING", item::STRING)
        .constant("CONCEALED", item::CONCEALED)
        .constant("LINK_MINUTES", crate::link::LIFETIME.as_secs() / 60)
        .constant("PUSH", crate::store::PUSH)
        .constant("COPY_FILE", crate::store::COPY_FILE)
        .constant("WAITS", crate::store::WAITS)
        .constant(
            "PENDING_FILE",
            format!("{}.pending", crate::store::COPY_FILE),
        )
        .constant("EXIT_OK", EXIT_OK)
        .constant("EXIT_ERROR", EXIT_ERROR)
}

/// What a command prints on stdout and stderr, as is, and exits with.
#[derive(Debug)]
pub(crate) struct Answer {
    pub stdout: String,
    pub stderr: String,
    pub code: i32,
}

impl Answer {
    /// One JSON object on stdout.
    pub fn json(value: &Value) -> Answer {
        Answer::text(pretty(value))
    }

    /// Text on stdout, ending in one newline.
    fn text(text: String) -> Answer {
        Answer::raw(format!("{}\n", text.trim_end()))
    }

    /// Stdout exactly as given: `get`'s value, `env`'s lines.
    pub fn raw(stdout: String) -> Answer {
        Answer {
            stdout,
            stderr: String::new(),
            code: EXIT_OK,
        }
    }

    /// A command that could not run: every fault with its fix, as `error`, on stdout, exit EXIT_ERROR.
    pub fn refused(faults: Vec<Refusal>) -> Answer {
        Answer {
            code: EXIT_ERROR,
            ..Answer::json(&json!({ "error": faults }))
        }
    }

    /// As [`Answer::refused`], but on stderr, stdout left empty: for `get`
    /// and `env`, whose stdout a `$(...)` or an `eval` captures.
    pub fn refused_on_stderr(faults: Vec<Refusal>) -> Answer {
        let refused = Answer::refused(faults);
        Answer {
            stdout: String::new(),
            stderr: refused.stdout,
            code: refused.code,
        }
    }
}

/// The command line's answer. `--help`, `--version` and a command line clap
/// refuses print and exit here, as clap does.
pub(crate) fn run(args: impl IntoIterator<Item = std::ffi::OsString>) -> Answer {
    let args: Vec<_> = args.into_iter().collect();
    let help = help();
    let command = help
        .clap()
        .expect("the manual is whole: checked by its test");
    let cli = match command
        .try_get_matches_from(&args)
        .and_then(|m| Cli::from_arg_matches(&m))
    {
        Ok(cli) => cli,
        Err(e) if !e.use_stderr() => e.exit(),
        Err(e) => {
            let refusal = vec![Refusal::new(e.to_string().trim(), "run `optokens --help`")];
            // `get` and `env` keep stdout empty, whatever refuses them.
            let raw = args.get(1).is_some_and(|c| c == "get" || c == "env");
            return if raw {
                Answer::refused_on_stderr(refusal)
            } else {
                Answer::refused(refusal)
            };
        }
    };
    let env = account::Env::current();
    match cli.command {
        Cmd::Doctor => Answer::json(&doctor::doctor(&World::current())),
        Cmd::Init(args) => init::init(&env, args),
        Cmd::Site {
            site,
            clear: _,
            dry_run,
        } => commands::site(&env, site.as_deref(), dry_run.dry_run),
        Cmd::Help { topic: None } => Answer::text(help.index().expect("checked")),
        Cmd::Help { topic: Some(topic) } => match help.topic_help(&topic) {
            Ok(markdown) => Answer::text(markdown),
            Err(e) => Answer::refused(vec![Refusal::new(
                e.to_string().trim(),
                "run `optokens --help` for the topics",
            )]),
        },
        Cmd::Put(args) => {
            let stdin = std::io::stdin();
            let terminal = std::io::IsTerminal::is_terminal(&stdin);
            commands::put(&env, args, terminal, || {
                let mut bytes = Vec::new();
                let _ = std::io::Read::read_to_end(&mut stdin.lock(), &mut bytes);
                bytes
            })
        }
        Cmd::Annotate(args) => commands::annotate(&env, args),
        Cmd::Get {
            service,
            account,
            field,
            json,
            fresh,
        } => commands::get(&env, &service, &account, field.as_deref(), json, fresh),
        Cmd::Env {
            service,
            account,
            fresh,
        } => commands::env(&env, &service, &account, fresh),
        Cmd::List { fresh } => commands::list(&env, fresh),
        Cmd::Mv {
            service,
            new_service,
            account,
            to_account,
            now,
            dry_run,
        } => {
            let to = (
                new_service.as_str(),
                to_account.as_deref().unwrap_or(&account),
            );
            commands::mv(&env, (&service, &account), to, now, dry_run.dry_run)
        }
        Cmd::Rm {
            service,
            account,
            now,
            dry_run,
        } => commands::rm(&env, &service, &account, now, dry_run.dry_run),
        Cmd::Push => commands::push(&env),
        Cmd::Status => commands::status(&env),
    }
}

pub(crate) fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).expect("json")
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_manual_is_whole() {
        agent_help::check(&super::help()).unwrap();
        <super::Cli as clap::CommandFactory>::command().debug_assert();
        let manual = super::help().manual().unwrap();
        assert!(!manual.contains("{const:"), "{manual}");
    }
}
