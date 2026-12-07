//! `optokens init`: takes the service account's token on a one-time link,
//! writes it and the vault's name where every command finds them, then checks
//! with that token, through opcore, that the service account reads and writes
//! the vault.

use crate::account::{self, Env};
use crate::cli::Answer;
use crate::link::{self, Input};
use crate::refusal::Refusal;
use crate::secret::{DEFAULT_ACCOUNT, Kind, Name, Secret, Values};
use crate::serve::Endpoint;
use crate::store::{Store, Writes, Written};
use crate::undo::{self, Undo};
use agent_help::Table;
use serde_json::{Value, json};

// `init`'s command line; its help is the manual's.
#[derive(clap::Args)]
pub struct InitArgs {
    /// The vault optokens keeps its Secrets in, as 1Password names it.
    #[arg(long, default_value = account::DEFAULT_VAULT, verbatim_doc_comment)]
    vault: String,
    /// Only the checks, with the token and the vault every command finds: no link, nothing written.
    #[arg(long, conflicts_with = "vault", verbatim_doc_comment)]
    check: bool,
    #[command(flatten)]
    dry_run: agent_help::DryRun,
}

/// The one Field the link asks for.
pub const LABEL: &str = "1Password service account token";
/// The probe item's service; its account is the default.
pub const PROBE: &str = "optokens-init-probe";

/// What `init` checks with the token, in this order; the first that fails is
/// its refusal's `kind`, and no later check is made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, agent_help::Help)]
pub enum Check {
    /// 1Password lists the vault to the service account: it exists, and the service account has access to it. Fix: create the vault in 1Password if it is not there, and give the service account read and write on it, in 1Password's web UI under Developer → Service Accounts.
    VaultListed,
    /// The service account signs in and lists the vault's items, which the Copy syncs to. Fix: give the service account read on the vault, as for `vault_listed`.
    VaultRead,
    /// One create writes the probe item `optokens-init-probe`, tagged `optokens` (one edit, over one an earlier `init` left). Fix: give the service account write on the vault, as for `vault_listed`.
    ProbeWritten,
    /// The probe item, as 1Password answered the write and the Copy keeps it, holds what was written: no read of the Budget. Fix: run `optokens init --check` again.
    ProbeReadBack,
    /// One delete removes the probe item for good. Fix: give the service account write on the vault, as for `vault_listed`.
    ProbeRemoved,
}

pub fn init(env: &Env, args: InitArgs) -> Answer {
    match run(env, args) {
        Ok(answer) => Answer::json(&answer),
        Err(faults) => Answer::refused(faults),
    }
}

fn run(env: &Env, args: InitArgs) -> Result<Value, Vec<Refusal>> {
    let dry = args.dry_run.dry_run;
    let (token, vault) = if args.check {
        account::find(env)?
    } else {
        let token = enter(env, &args.vault, dry)?;
        account::save(env, &token, args.vault.trim(), dry).map_err(|r| vec![r])?
    };
    let source = token.source.clone();
    let dir = account::config_dir(env).map_err(|r| vec![r])?;
    // A dry run makes no check: each writes to the vault, the probe.
    let checked = match dry {
        true => Ok(()),
        false => checks(&mut Store::new(
            &token,
            vault.name.clone(),
            &dir,
            Writes::Now,
        )),
    };
    checked.map_err(|mut refusal| {
        if !args.check {
            refusal.fault = format!(
                "{}; the token file `{}` and the vault file are written and kept, so once it is fixed `optokens init --check` checks again with no new link",
                refusal.fault,
                source.name()
            );
        }
        vec![refusal]
    })?;
    let answer = json!({
        "token": source.json(),
        "vault": { "name": vault.name, "file": vault.file },
        "checks": Check::ENTRIES.iter().map(|e| e.name).collect::<Vec<_>>(),
    });
    // `--check` writes nothing; the probe it writes it removes.
    Ok(Undo::answered((!args.check).then(undo::init), answer))
}

/// The token a person submits on the link for `vault`, trimmed; refused,
/// before any link is served, with every fault of `vault`, the config
/// directory and the tailnet. A `dry` run serves no link, and so neither
/// opens the tailnet: its token is empty.
fn enter(env: &Env, vault: &str, dry: bool) -> Result<String, Vec<Refusal>> {
    let mut faults = Vec::new();
    let name = vault.trim();
    if name.is_empty() || name.chars().any(char::is_control) {
        faults.push(Refusal::new(
            format!("`--vault {vault:?}`: a vault's name is one line, not empty"),
            "name the vault as 1Password shows it, such as `--vault optokens`",
        ));
    }
    if let Err(refusal) = account::config_dir(env) {
        faults.push(refusal);
    }
    if dry {
        return if faults.is_empty() {
            Ok(String::new())
        } else {
            Err(faults)
        };
    }
    let endpoint = Endpoint::open(std::env::var_os("PATH").as_deref())
        .map_err(|r| faults.push(r))
        .ok();
    let (Some(endpoint), true) = (endpoint, faults.is_empty()) else {
        return Err(faults);
    };
    let field = link::Field {
        label: LABEL.to_string(),
        input: Input::Password,
    };
    let about = format!(
        "The token of the 1Password service account optokens reaches the vault `{name}` as. It is written to this host's token file, which only its owner may read."
    );
    let what = format!("the 1Password service account token for the vault `{name}`");
    let values = endpoint
        .serve("optokens init", Some(&about), vec![field], &what, "init")
        .map_err(|r| vec![r])?;
    Ok(values
        .into_values()
        .next()
        .unwrap_or_default()
        .trim()
        .to_string())
}

/// Each [`Check`] in order, with `store`'s token, until one fails: one
/// Sync, one create, a read from the Copy, one delete.
fn checks(store: &mut Store) -> Result<(), Refusal> {
    let vault = store.vault().to_string();
    let failed = |check: Check, fault: &str| {
        Refusal::of(
            &check,
            format!("check `{}`: {fault}", check.entry().name),
            format!(
                "in 1Password's web UI, under Developer → Service Accounts, give the service account read and write on the vault `{vault}` (create the vault first if it is not there), then run `optokens init --check`"
            ),
        )
    };
    let by = |check| move |refusal: Refusal| failed(check, &refusal.fault);
    // A probe write that waits in the Copy's pending file reached nothing: the
    // next check's Sync pushes it, and that check writes over it.
    let waits = |check: Check, why: String| {
        Refusal::of(
            &check,
            format!("check `{}`: {why}", check.entry().name),
            "run `optokens init --check` again once 1Password can be reached",
        )
    };
    if let Err(e) = store.sync() {
        return Err(match e {
            opcore::Error::NoVault(_) => failed(
                Check::VaultListed,
                &format!(
                    "1Password lists no vault `{vault}` to the service account: it does not exist, or the service account has no access to it"
                ),
            ),
            e => failed(Check::VaultRead, &store.refused(e).fault),
        });
    }
    let probe = Name::new(PROBE, DEFAULT_ACCOUNT).expect("a valid name");
    let left = store.find(&probe).map_err(by(Check::VaultRead))?;
    let secret = Secret {
        kind: Kind::Static,
        description: Some("optokens init's probe of read and write: it removes it at once".into()),
        meta: None,
        sites: Default::default(),
        values: Values::Single(link::random_hex(16)),
    };
    let written = store
        .write(left.as_ref(), &probe, &secret)
        .map_err(by(Check::ProbeWritten))?;
    if let Written::Waits(why) = written {
        return Err(waits(Check::ProbeWritten, why));
    }
    let back = store.find(&probe).map_err(by(Check::ProbeReadBack))?;
    let Some(back) = back.filter(|found| found.secret == secret) else {
        return Err(failed(
            Check::ProbeReadBack,
            "the probe item 1Password answered is not what was written",
        ));
    };
    match store
        .delete(&back.item.id)
        .map_err(by(Check::ProbeRemoved))?
    {
        Written::Through => Ok(()),
        Written::Waits(why) => Err(waits(Check::ProbeRemoved, why)),
    }
}
