//! `put`, `annotate`, `get`, `env`, `list`, `mv`, `rm`, `push` and `status`: each reads
//! what it needs, lets `secret` decide, and reaches the vault through
//! `store`. `put`, `annotate`, `mv` and `rm` stage their change on this host; `push`, or
//! a write's `--now`, sends what is staged (ADR 0021).

use crate::account::{self, Env};
use crate::cli::Answer;
use crate::item;
use crate::link::{self, Input};
use crate::pipe;
use crate::refusal::Refusal;
use crate::secret::{self, Field, Kind, Name, Put, Visibility};
use crate::serve::Endpoint;
use crate::store::{Found, Store, Writes, Written};
use crate::undo::{self, Undo};
use serde_json::{Value, json};

// `put`'s command line; its help is the manual's.
#[derive(clap::Args)]
pub struct PutArgs {
    /// The service the Secret is for, a slug such as `cloudflare`.
    #[arg(verbatim_doc_comment)]
    service: String,
    /// The account, when the service has several.
    #[arg(long, default_value = secret::DEFAULT_ACCOUNT, verbatim_doc_comment)]
    account: String,
    /// The kind of a new Secret; a stored Secret's kind never changes.
    #[arg(long, value_enum, verbatim_doc_comment)]
    kind: Option<Kind>,
    /// What the Secret is for, for a later agent that reads `list`.
    #[arg(long, help_heading = agent_help::FIELDS, verbatim_doc_comment)]
    description: Option<String>,
    /// `NAME=value`: a Field that is not secret, stored as plain text; repeat it for several.
    #[arg(long, value_name = "NAME=value", verbatim_doc_comment)]
    set: Vec<String>,
    /// The label of the one Field whose value is all of stdin, piped in by a command: stored concealed, for a secret.
    #[arg(long, value_name = "Label", verbatim_doc_comment)]
    field_from_stdin: Option<String>,
    /// A Field whose value is all a command prints, its path a pipe, `Label=<(command)`: stored concealed; repeat it for several.
    #[arg(long, value_name = "Label=path", verbatim_doc_comment)]
    field_from_pipe: Vec<String>,
    /// The labels of the Fields a person enters on the one-time link, comma-separated.
    #[arg(long, value_name = "Label,...", verbatim_doc_comment)]
    fields: Option<String>,
    /// Labels of `--fields` whose inputs show what is typed: for values that are not secret.
    #[arg(long, value_name = "Label,...", verbatim_doc_comment)]
    show: Option<String>,
    /// Pushes to 1Password before it answers: this change, and every one staged before it.
    #[arg(long, verbatim_doc_comment)]
    now: bool,
    #[command(flatten)]
    dry_run: agent_help::DryRun,
}

/// Upserts the Fields `args` names. `terminal` is whether stdin is one, and
/// `read` reads it whole: only for `--field-from-stdin`, never a terminal.
pub fn put(env: &Env, args: PutArgs, terminal: bool, read: impl FnOnce() -> Vec<u8>) -> Answer {
    match put_secret(env, args, terminal, read) {
        Ok(answer) => Answer::json(&answer),
        Err(faults) => Answer::refused(faults),
    }
}

/// What a flag parsed to; its refusal pushed onto `faults`.
fn parsed<T>(parse: Option<Result<T, Refusal>>, faults: &mut Vec<Refusal>) -> Option<T> {
    parse?.map_err(|refusal| faults.push(refusal)).ok()
}

/// A comma-separated list of labels, each trimmed.
fn labels(list: &str) -> Vec<String> {
    list.split(',').map(|l| l.trim().to_string()).collect()
}

fn put_secret(
    env: &Env,
    args: PutArgs,
    terminal: bool,
    read: impl FnOnce() -> Vec<u8>,
) -> Result<Value, Vec<Refusal>> {
    let mut faults = Vec::new();
    let name = Name::new(&args.service, &args.account)
        .map_err(|r| faults.push(r))
        .ok();
    let mut fields = Vec::new();
    for set in &args.set {
        match secret::parse_set(set) {
            Ok(field) => fields.push(field),
            Err(refusal) => faults.push(refusal),
        }
    }
    let asked = args.fields.as_deref().map(labels).unwrap_or_default();
    let shown = args.show.as_deref().map(labels).unwrap_or_default();
    let unasked: Vec<&String> = shown.iter().filter(|l| !asked.contains(l)).collect();
    if !unasked.is_empty() {
        faults.push(Refusal::of(
            &secret::Fault::BadShow,
            format!(
                "`--show` names {}, which `--fields` does not",
                unasked
                    .iter()
                    .map(|l| format!("`{l}`"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "name each `--show` label in `--fields` too",
        ));
    }
    if let Some(label) = &args.field_from_stdin {
        match secret::stdin_value(terminal, read) {
            Ok(value) => fields.push(Field::new(label, &value, Visibility::Concealed)),
            Err(refusal) => faults.push(refusal),
        }
    }
    // The pipes are read to their ends in turn, not at once: each
    // `<(command)` writes only to its own pipe and waits on no other, so the
    // one being read ends while the others' writers wait on theirs.
    for (i, arg) in args.field_from_pipe.iter().enumerate() {
        match secret::pipe_field(i + 1, arg, pipe::read) {
            Ok(field) => fields.push(field),
            Err(refusal) => faults.push(refusal),
        }
    }
    // A bare `put` names no Field: its one value is entered on the link,
    // unless it is a `--description` alone for a stored Secret.
    let annotated = args.description.is_some();
    let bare = args.set.is_empty()
        && args.field_from_stdin.is_none()
        && args.field_from_pipe.is_empty()
        && asked.is_empty();
    let path = std::env::var_os("PATH");
    let mut endpoint = None;
    let dry = args.dry_run.dry_run;
    if !dry && (!asked.is_empty() || (bare && !annotated)) {
        match Endpoint::open(path.as_deref()) {
            Ok(opened) => endpoint = Some(opened),
            Err(refusal) => faults.push(refusal),
        }
    }
    let (Some(name), true) = (name, faults.is_empty()) else {
        return Err(faults);
    };
    // Staged, the write is based on the Copy as held; with `--now` it
    // syncs first, and when 1Password cannot be reached goes on from the
    // Copy and stays staged.
    let mut store = Store::to_write(env, args.now, dry)?;
    let found = store.held(&name).map_err(|r| vec![r])?;
    let existing = found.as_ref().map(|f| &f.secret);
    let single = bare && (!annotated || existing.is_none());
    if !dry && single && endpoint.is_none() {
        endpoint = Some(Endpoint::open(path.as_deref()).map_err(|r| vec![r])?);
    }
    let mut put = Put {
        kind: args.kind,
        description: args.description,
        fields,
        value: single.then(String::new),
        ..Put::default()
    };
    // A Field typed into a visible input is no secret; any other is.
    put.fields.extend(asked.iter().map(|l| {
        let visibility = match shown.contains(l) {
            true => Visibility::Plain,
            false => Visibility::Concealed,
        };
        Field::new(l, "", visibility)
    }));
    // Every fault is refused before the link is served: its values fill
    // the placeholders of what is merged.
    let mut merged = secret::merge(&name, existing, &put)?;
    if let Some(endpoint) = endpoint {
        let (description, fields) = asked_on_link(existing, &put, &asked);
        let what = format!("the secret for {} / {}", name.service(), name.account());
        let mut values = endpoint
            .serve(&name.to_string(), description, fields, &what, "put")
            .map_err(|r| vec![r])?;
        match &mut merged.values {
            secret::Values::Single(value) => {
                *value = values.pop_first().map(|(_, v)| v).unwrap_or_default()
            }
            secret::Values::Fields(fields) => {
                for field in fields.iter_mut() {
                    if let Some(entered) = values.remove(&field.label) {
                        field.value = entered;
                    }
                }
            }
        }
    }
    // A dry run serves no link: a value entered on it is taken as new.
    let linked = dry && (!asked.is_empty() || single);
    let write = Write::new(args.now, dry);
    let (changed, pending) = write.over(&mut store, found.as_ref(), &name, &merged, linked)?;
    let undo = changed.then(|| undo::write(&name, existing, &merged, args.now));
    Ok(Undo::answered(
        undo,
        json!({
            "secret": name.to_string(),
            "changed": changed,
            "pending": pending,
            "kind": merged.kind.name(),
            "fields": merged.labels(),
        }),
    ))
}

/// How a write of the Store is made: with `--now`, and whether it is a
/// `--dry-run`, which decides as the write would and writes nothing.
#[derive(Clone, Copy)]
struct Write {
    now: bool,
    dry: bool,
}

impl Write {
    fn new(now: bool, dry: bool) -> Write {
        Write { now, dry }
    }

    /// Makes `write` on `store` unless this is a dry run: whether it waits
    /// for a push. A dry run answers what it would: staged without `--now`,
    /// pushed with it.
    fn made(
        self,
        store: &mut Store,
        write: impl FnOnce(&mut Store) -> Result<Written, Refusal>,
    ) -> Result<bool, Vec<Refusal>> {
        match self.dry {
            true => Ok(!self.now),
            false => Ok(write(store).map_err(|r| vec![r])?.waits()),
        }
    }

    /// Writes `merged` over `found`, the Secret `name` as held, when that
    /// changes it (`linked`: it holds a value to be entered on the link, so
    /// it does): whether it changed, and whether the write waits for a
    /// push. An item an earlier optokens wrote is rewritten in this layout,
    /// in place.
    fn over(
        self,
        store: &mut Store,
        found: Option<&Found>,
        name: &Name,
        merged: &secret::Secret,
        linked: bool,
    ) -> Result<(bool, bool), Vec<Refusal>> {
        let stale = found.is_some_and(|f| !f.current);
        let changed = linked || found.map(|f| &f.secret) != Some(merged) || stale;
        let mut pending = false;
        if changed {
            pending = self.made(store, |s| s.write(found, name, merged))?;
        }
        Ok((changed, pending))
    }
}

// `annotate`'s command line; its help is the manual's.
#[derive(clap::Args)]
pub struct AnnotateArgs {
    /// The Secret's service.
    #[arg(verbatim_doc_comment)]
    service: String,
    /// The Secret's account.
    #[arg(long, default_value = secret::DEFAULT_ACCOUNT, verbatim_doc_comment)]
    account: String,
    /// Structured data about the Secret for a program to read, one JSON object such as `{"account_id":"..."}`: it replaces the stored Meta; `""` clears it.
    #[arg(
        long,
        value_name = "JSON",
        required_unless_present = "sites",
        verbatim_doc_comment
    )]
    meta: Option<String>,
    /// The Sites the Secret may be read on, comma-separated slugs such as `jp`: it replaces the stored Sites; `""` clears them, so it is read anywhere.
    #[arg(long, value_name = "Site,...", verbatim_doc_comment)]
    sites: Option<String>,
    /// Pushes to 1Password before it answers: this change, and every one staged before it.
    #[arg(long, verbatim_doc_comment)]
    now: bool,
    #[command(flatten)]
    dry_run: agent_help::DryRun,
}

/// Replaces a stored Secret's Meta or Sites, and nothing else.
pub fn annotate(env: &Env, args: AnnotateArgs) -> Answer {
    match annotated(env, args) {
        Ok(answer) => Answer::json(&answer),
        Err(faults) => Answer::refused(faults),
    }
}

fn annotated(env: &Env, args: AnnotateArgs) -> Result<Value, Vec<Refusal>> {
    let mut faults = Vec::new();
    let name = parsed(Some(Name::new(&args.service, &args.account)), &mut faults);
    let meta = parsed(args.meta.as_deref().map(secret::parse_meta), &mut faults);
    let sites = parsed(args.sites.as_deref().map(secret::parse_sites), &mut faults);
    let (Some(name), true) = (name, faults.is_empty()) else {
        return Err(faults);
    };
    let write = Write::new(args.now, args.dry_run.dry_run);
    let mut store = Store::to_write(env, args.now, write.dry)?;
    let found = store.held(&name).map_err(|r| vec![r])?;
    let found = found.ok_or_else(|| vec![not_found(&name)])?;
    let put = Put {
        meta,
        sites,
        ..Put::default()
    };
    let merged = secret::merge(&name, Some(&found.secret), &put)?;
    let (changed, pending) = write.over(&mut store, Some(&found), &name, &merged, false)?;
    let undo = changed.then(|| undo::write(&name, Some(&found.secret), &merged, args.now));
    Ok(Undo::answered(
        undo,
        json!({
            "secret": name.to_string(),
            "changed": changed,
            "pending": pending,
        }),
    ))
}

/// The link's description and Fields: the `asked` Fields (a plain one's
/// input showing what is typed), or the bare `put`'s one value, and each
/// stored Field this `put` keeps, shown as already set.
fn asked_on_link<'a>(
    existing: Option<&'a secret::Secret>,
    put: &'a Put,
    asked: &[String],
) -> (Option<&'a str>, Vec<link::Field>) {
    let kept = match existing.map(|e| &e.values) {
        Some(secret::Values::Fields(stored)) => stored
            .iter()
            .filter(|f| !put.fields.iter().any(|p| p.label == f.label))
            .map(|f| link::Field {
                label: f.label.clone(),
                input: Input::AlreadySet,
            })
            .collect(),
        _ => Vec::new(),
    };
    let fields: Vec<link::Field> = if put.value.is_some() {
        vec![link::Field {
            label: item::SINGLE.to_string(),
            input: Input::Password,
        }]
    } else {
        put.fields
            .iter()
            .filter(|f| asked.contains(&f.label))
            .map(|f| link::Field {
                label: f.label.clone(),
                input: match f.visibility {
                    Visibility::Plain => Input::Text,
                    Visibility::Concealed => Input::Password,
                },
            })
            .chain(kept)
            .collect()
    };
    let description = put
        .description
        .as_deref()
        .or_else(|| existing.and_then(|e| e.description.as_deref()));
    (description, fields)
}

/// `name`'s Secret from the vault, or the refusal that it is not there, or
/// that its Sites exclude this host's.
fn found(
    env: &Env,
    service: &str,
    account: &str,
    fresh: bool,
) -> Result<(Name, secret::Secret), Vec<Refusal>> {
    let name = Name::new(service, account).map_err(|r| vec![r])?;
    let mut store = Store::to_read(env, fresh)?;
    let secret = match store.find(&name).map_err(|r| vec![r])? {
        Some(found) => found.secret,
        None => return Err(vec![not_found(&name)]),
    };
    // The site file is read only for a Secret with Sites: one that cannot
    // be read refuses it, never lets it through.
    if !secret.sites.is_empty() {
        let host = account::site(env).map_err(|r| vec![r])?;
        secret::readable(&name, &secret, host.as_ref().map(|s| s.name.as_str()))
            .map_err(|r| vec![r])?;
    }
    Ok((name, secret))
}

fn not_found(name: &Name) -> Refusal {
    Refusal::of(
        &secret::Fault::NotFound,
        format!("the vault has no Secret `{name}`"),
        "run `optokens list` to see what it has, or `optokens put` it",
    )
}

/// The value alone, or with `json` the whole Secret; errors on stderr.
pub fn get(
    env: &Env,
    service: &str,
    account: &str,
    field: Option<&str>,
    json: bool,
    fresh: bool,
) -> Answer {
    let (name, secret) = match found(env, service, account, fresh) {
        Ok(found) => found,
        Err(faults) => return Answer::refused_on_stderr(faults),
    };
    if json {
        return Answer::json(&secret::to_json(&name, &secret));
    }
    match secret::value(&name, &secret, field) {
        Ok(value) => Answer::raw(value.to_string()),
        Err(refusal) => Answer::refused_on_stderr(vec![refusal]),
    }
}

/// `export NAME='value'` lines; errors on stderr.
pub fn env(env: &Env, service: &str, account: &str, fresh: bool) -> Answer {
    let exports = found(env, service, account, fresh)
        .and_then(|(name, secret)| secret::exports(&name, &secret).map_err(|r| vec![r]));
    match exports {
        Ok(lines) => Answer::raw(lines),
        Err(faults) => Answer::refused_on_stderr(faults),
    }
}

/// Every Secret, never a value.
pub fn list(env: &Env, fresh: bool) -> Answer {
    match Store::to_read(env, fresh).and_then(|mut store| store.all()) {
        Ok(all) => Answer::json(&json!({
            "secrets": all.iter().map(|(n, s, pending)| {
                let mut summary = secret::summary(n, s);
                if *pending {
                    summary["pending"] = json!(true);
                }
                summary
            }).collect::<Vec<_>>(),
        })),
        Err(faults) => Answer::refused(faults),
    }
}

/// Renames the Secret `from` to `to` in place: one staged edit of its
/// item, which keeps its id, Fields, kind, description, Meta, history and
/// what optokens does not own of it; with `now`, a Sync first and a push.
pub fn mv(env: &Env, from: (&str, &str), to: (&str, &str), now: bool, dry: bool) -> Answer {
    match moved(env, from, to, Write::new(now, dry)) {
        Ok(answer) => Answer::json(&answer),
        Err(faults) => Answer::refused(faults),
    }
}

fn moved(
    env: &Env,
    from: (&str, &str),
    to: (&str, &str),
    write: Write,
) -> Result<Value, Vec<Refusal>> {
    let old = Name::new(from.0, from.1).map_err(|r| vec![r])?;
    let new = Name::new(to.0, to.1).map_err(|r| vec![r])?;
    let now = write.now;
    let writes = if now && !write.dry {
        Writes::Now
    } else {
        Writes::Staged
    };
    let mut store = Store::open(env, writes)?;
    if now && !write.dry {
        store.synced().map_err(|r| vec![r])?;
    }
    let found = store.held(&old).map_err(|r| vec![r])?;
    let found = found.ok_or_else(|| vec![not_found(&old)])?;
    if store.held(&new).map_err(|r| vec![r])?.is_some() {
        return Err(vec![Refusal::of(
            &secret::Fault::Exists,
            format!("the vault already has a Secret `{new}`"),
            "`optokens rm` it first, or `mv` onto another name",
        )]);
    }
    let pending = write.made(&mut store, |s| s.write(Some(&found), &new, &found.secret))?;
    Ok(Undo::answered(
        Some(undo::mv(&old, &new, now)),
        json!({ "secret": new.to_string(), "from": old.to_string(), "changed": true, "pending": pending }),
    ))
}

/// Removes the Secret; nothing to remove is no fault.
pub fn rm(env: &Env, service: &str, account: &str, now: bool, dry: bool) -> Answer {
    let write = Write::new(now, dry);
    let removed = Name::new(service, account)
        .map_err(|r| vec![r])
        .and_then(|name| {
            let mut store = Store::to_write(env, now, dry)?;
            let found = store.held(&name).map_err(|r| vec![r])?;
            let mut pending = false;
            if let Some(found) = &found {
                pending = write.made(&mut store, |s| s.delete(&found.item.id))?;
            }
            Ok((name, found.is_some(), pending))
        });
    match removed {
        Ok((name, changed, pending)) => Answer::json(&Undo::answered(
            changed.then(|| undo::rm_removed(&name)),
            json!({ "secret": name.to_string(), "changed": changed, "pending": pending }),
        )),
        Err(faults) => Answer::refused(faults),
    }
}

/// Sets this host's Site to `site`, or with `None` clears it.
pub fn site(env: &Env, site: Option<&str>, dry: bool) -> Answer {
    match account::save_site(env, site, dry) {
        Ok((site, changed, before)) => Answer::json(&Undo::answered(
            changed.then(|| undo::site(before.as_deref())),
            json!({
                "site": site.as_ref().map(|s| &s.name),
                "file": site.as_ref().map(|s| &s.file),
                "changed": changed,
            }),
        )),
        Err(refusal) => Answer::refused(vec![refusal]),
    }
}

/// Sends every change staged on this host in one batch, then pulls.
pub fn push(env: &Env) -> Answer {
    match Store::open(env, Writes::Staged).and_then(|mut s| s.push().map_err(|r| vec![r])) {
        Ok((sent, left)) => Answer::json(&json!({ "pushed": sent, "pending": left })),
        Err(faults) => Answer::refused(faults),
    }
}

/// Each change staged on this host, oldest first.
pub fn status(env: &Env) -> Answer {
    match Store::open(env, Writes::Staged).and_then(|mut s| s.staged().map_err(|r| vec![r])) {
        Ok(staged) => Answer::json(&json!({ "pending": staged })),
        Err(faults) => Answer::refused(faults),
    }
}
