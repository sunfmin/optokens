//! A write's `undo` (ADR 0026): the command lines that put the world back
//! as it was, decided from what the write read and wrote, or why it cannot
//! be undone. No line carries a secret value: a write that would need one
//! back is irreversible.

use crate::secret::{self, Name, Secret};
use serde_json::{Value, json};

/// How a write that changed something is taken back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Undo {
    /// These command lines, in order, each a write of optokens.
    Lines(Vec<String>),
    /// It cannot be: why.
    Irreversible(String),
}

impl Undo {
    /// The fields the write's answer carries: `undo`, and `irreversible`
    /// when `undo` is `null`.
    pub fn fields(&self) -> Value {
        match self {
            Undo::Lines(lines) => json!({ "undo": lines }),
            Undo::Irreversible(why) => json!({ "undo": null, "irreversible": why }),
        }
    }

    /// `answer` with these fields when the write `changed` something, as is
    /// when it did not.
    pub fn answered(undo: Option<Undo>, mut answer: Value) -> Value {
        if let (Some(undo), Value::Object(map)) = (undo, &mut answer)
            && let Value::Object(fields) = undo.fields()
        {
            map.extend(fields);
        }
        answer
    }
}

/// ` --now` when the write pushed, so its undo reaches 1Password too.
fn now(now: bool) -> &'static str {
    if now { " --now" } else { "" }
}

fn rm(name: &Name, push: bool) -> String {
    format!(
        "optokens rm {}{}{}",
        secret::shell_word(name.service()),
        name.flag(),
        now(push)
    )
}

/// The undo of a `put` or `annotate` that wrote `after` over `before`, the
/// Secret `name` as held (`None`: there was none).
pub fn write(name: &Name, before: Option<&Secret>, after: &Secret, push: bool) -> Undo {
    let Some(before) = before else {
        return Undo::Lines(vec![rm(name, push)]);
    };
    if before.values != after.values || before.kind != after.kind {
        return Undo::Irreversible(format!(
            "it changed the Fields of `{name}`, and putting them back would put a secret value on a command line, or drop a Field, which no command does: `optokens rm` it and `put` it again to start over"
        ));
    }
    let target = format!("{}{}", secret::shell_word(name.service()), name.flag());
    let mut lines = Vec::new();
    if before.description != after.description {
        let description = before.description.as_deref().unwrap_or_default();
        lines.push(format!(
            "optokens put {target} --description {}{}",
            secret::single_quoted(description),
            now(push)
        ));
    }
    let mut annotate = String::new();
    if before.meta != after.meta {
        let meta = before
            .meta
            .as_ref()
            .map(|m| Value::Object(m.clone()).to_string())
            .unwrap_or_default();
        annotate += &format!(" --meta {}", secret::single_quoted(&meta));
    }
    if before.sites != after.sites {
        let sites = before.sites.stored().unwrap_or_default();
        annotate += &format!(" --sites {}", secret::single_quoted(&sites));
    }
    if !annotate.is_empty() {
        lines.push(format!("optokens annotate {target}{annotate}{}", now(push)));
    }
    if lines.is_empty() {
        return Undo::Irreversible(format!(
            "it rewrote the item of `{name}`, which an earlier optokens wrote, in this optokens' layout, and no command writes the old layout"
        ));
    }
    Undo::Lines(lines)
}

/// The undo of `mv from to`: the reverse `mv`.
pub fn mv(from: &Name, to: &Name, push: bool) -> Undo {
    let mut line = format!(
        "optokens mv {} {}",
        secret::shell_word(to.service()),
        secret::shell_word(from.service())
    );
    if to.account() != secret::DEFAULT_ACCOUNT {
        line += &format!(" --account {}", secret::shell_word(to.account()));
    }
    if from.account() != to.account() {
        line += &format!(" --to-account {}", secret::shell_word(from.account()));
    }
    Undo::Lines(vec![line + now(push)])
}

/// The undo of an `rm` that removed `name`.
pub fn rm_removed(name: &Name) -> Undo {
    Undo::Irreversible(format!(
        "it removed `{name}` with its values, and putting them back would put a secret value on a command line"
    ))
}

/// The undo of `site` that changed the site file, which held `before`.
pub fn site(before: Option<&str>) -> Undo {
    match before {
        None => Undo::Lines(vec!["optokens site --clear".into()]),
        Some(site) if secret::parse_site(site, "the Site").is_ok() => {
            Undo::Lines(vec![format!("optokens site {site}")])
        }
        Some(other) => Undo::Irreversible(format!(
            "the site file held {}, which is no Site, and `optokens site` writes only a Site",
            secret::single_quoted(other)
        )),
    }
}

/// The undo of `init`, which wrote the token file and the vault file.
pub fn init() -> Undo {
    Undo::Irreversible(
        "it wrote the service account's token over the token file, and putting the old one back would need a secret value on a command line: run `optokens init` again with the old token".into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::{Field, Kind, Sites, Values, Visibility};

    fn name(service: &str, account: &str) -> Name {
        Name::new(service, account).unwrap()
    }

    fn secret(description: Option<&str>, meta: &str, sites: &str) -> Secret {
        Secret {
            kind: Kind::Static,
            description: description.map(Into::into),
            meta: (!meta.is_empty()).then(|| secret::parse_meta(meta).unwrap()),
            sites: Sites::parse(sites).unwrap(),
            values: Values::Fields(vec![Field::new("K", "v4lue", Visibility::Concealed)]),
        }
    }

    #[test]
    fn a_new_secret_is_removed() {
        let after = secret(None, "", "");
        assert_eq!(
            write(&name("db", "ci"), None, &after, true),
            Undo::Lines(vec!["optokens rm db --account ci --now".into()])
        );
    }

    #[test]
    fn a_changed_value_is_irreversible_and_never_named() {
        let before = secret(None, "", "");
        let mut after = before.clone();
        after.values = Values::Fields(vec![Field::new("K", "n3w", Visibility::Concealed)]);
        let undo = write(&name("db", "default"), Some(&before), &after, false);
        let Undo::Irreversible(why) = undo else {
            panic!("{undo:?}")
        };
        assert!(!why.contains("v4lue") && !why.contains("n3w"), "{why}");
    }

    #[test]
    fn description_meta_and_sites_are_put_back() {
        let before = secret(Some("it's old"), r#"{"a":1}"#, "");
        let after = secret(None, "", "jp,cn");
        assert_eq!(
            write(&name("db", "default"), Some(&before), &after, false),
            Undo::Lines(vec![
                r#"optokens put db --description 'it'\''s old'"#.into(),
                r#"optokens annotate db --meta '{"a":1}' --sites ''"#.into(),
            ])
        );
        assert_eq!(
            write(&name("db", "default"), Some(&after), &before, false),
            Undo::Lines(vec![
                "optokens put db --description ''".into(),
                "optokens annotate db --meta '' --sites 'cn,jp'".into(),
            ])
        );
    }

    #[test]
    fn a_layout_rewrite_alone_is_irreversible() {
        let same = secret(None, "", "");
        assert!(matches!(
            write(&name("db", "default"), Some(&same), &same, false),
            Undo::Irreversible(_)
        ));
    }

    #[test]
    fn mv_moves_back() {
        assert_eq!(
            mv(&name("a", "x"), &name("b", "y"), false),
            Undo::Lines(vec!["optokens mv b a --account y --to-account x".into()])
        );
        assert_eq!(
            mv(&name("a", "default"), &name("b", "default"), true),
            Undo::Lines(vec!["optokens mv b a --now".into()])
        );
        assert_eq!(
            mv(&name("a", "x"), &name("b", "default"), false),
            Undo::Lines(vec!["optokens mv b a --to-account x".into()])
        );
    }

    #[test]
    fn site_puts_the_old_one_back() {
        assert_eq!(
            site(None),
            Undo::Lines(vec!["optokens site --clear".into()])
        );
        assert_eq!(
            site(Some("jp")),
            Undo::Lines(vec!["optokens site jp".into()])
        );
        assert!(matches!(site(Some("J P")), Undo::Irreversible(_)));
    }

    #[test]
    fn answered_adds_the_fields_only_when_changed() {
        let answer = json!({ "changed": false });
        assert_eq!(Undo::answered(None, answer.clone()), answer);
        assert_eq!(
            Undo::answered(
                Some(rm_removed(&name("a", "default"))),
                json!({ "changed": true })
            ),
            json!({ "changed": true, "undo": null, "irreversible": "it removed `a/default` with its values, and putting them back would put a secret value on a command line" })
        );
    }
}
