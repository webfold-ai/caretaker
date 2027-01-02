//! Push policy for ephemeral runners (Orca item 186).
//!
//! A runner never holds a forge credential: it pushes through `caretakerd`, which parses the
//! `receive-pack` command list *before* any byte reaches the forge and asks this module whether the
//! push may proceed. This is the one home of that decision; the daemon only carries bytes.
//!
//! What a runner may push, and nothing else:
//!
//! * a **new** ref (old object id all zeros) under `refs/heads/run/<work-order-id>/`;
//! * so: never the default branch, never a tag, never another run's namespace, never a delete,
//!   and never an update of an existing ref — a non-fast-forward (force) update is a special case of
//!   "update", and ancestry cannot be proved without the objects, so every update is refused. A runner
//!   that wants another commit pushes another ref name.
//!
//! The command list is also checked against the worker's [`PolicyTable`]: the `git` rule must permit
//! `receive-pack`, which is the controlled push path.

use thiserror::Error;

use crate::PolicyTable;

/// Most ref commands one push may carry.
pub const MAX_COMMANDS: usize = 16;
/// Longest ref name accepted.
pub const MAX_REF_NAME_BYTES: usize = 200;

/// One `<old> <new> <ref>` command of a `receive-pack` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefCommand {
    pub old: String,
    pub new: String,
    pub name: String,
}

/// Why a push was refused. `code` is a stable, secret-free token fit for a runner-visible message
/// and for the event log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum PushDenied {
    #[error("malformed receive-pack request")]
    Malformed,
    #[error("no ref commands")]
    NoCommands,
    #[error("too many ref commands")]
    TooManyCommands,
    #[error("shallow and push-cert requests are not accepted")]
    Unsupported,
    #[error("push options are not accepted")]
    PushOptions,
    #[error("ref is outside the run namespace")]
    ForbiddenRef,
    #[error("invalid ref name")]
    BadRefName,
    #[error("deleting a ref is not allowed")]
    Delete,
    #[error("updating an existing ref (including force) is not allowed")]
    Update,
    #[error("the worker tool policy does not permit receive-pack")]
    ToolPolicy,
}

impl PushDenied {
    pub fn code(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::NoCommands => "no_commands",
            Self::TooManyCommands => "too_many_commands",
            Self::Unsupported => "unsupported",
            Self::PushOptions => "push_options",
            Self::ForbiddenRef => "forbidden_ref",
            Self::BadRefName => "bad_ref_name",
            Self::Delete => "delete",
            Self::Update => "update_or_force",
            Self::ToolPolicy => "tool_policy",
        }
    }
}

fn is_object_id(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn all_zero(s: &str) -> bool {
    s.bytes().all(|b| b == b'0')
}

/// Parse the leading pkt-line command list of a `receive-pack` request body (the pack that follows
/// the flush packet is not read).
pub fn parse_receive_pack_request(body: &[u8]) -> Result<Vec<RefCommand>, PushDenied> {
    parse_with_pack(body).map(|(commands, _)| commands)
}

/// Return only bytes following the exact flush packet consumed by the policy parser.
pub fn parse_with_pack(body: &[u8]) -> Result<(Vec<RefCommand>, &[u8]), PushDenied> {
    let mut pos = 0usize;
    let mut commands = Vec::new();
    let mut flushed = false;
    while pos < body.len() {
        let header = body.get(pos..pos + 4).ok_or(PushDenied::Malformed)?;
        let header = std::str::from_utf8(header).map_err(|_| PushDenied::Malformed)?;
        if !header.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PushDenied::Malformed);
        }
        let len = usize::from_str_radix(header, 16).map_err(|_| PushDenied::Malformed)?;
        if len == 0 {
            flushed = true;
            break;
        }
        if len < 4 {
            return Err(PushDenied::Malformed);
        }
        let payload = body.get(pos + 4..pos + len).ok_or(PushDenied::Malformed)?;
        pos += len;
        let line = std::str::from_utf8(payload).map_err(|_| PushDenied::Malformed)?;
        let line = line.strip_suffix('\n').unwrap_or(line);
        if line.starts_with("shallow ") || line.starts_with("push-cert") {
            return Err(PushDenied::Unsupported);
        }
        let (command, caps) = match line.split_once('\0') {
            Some((command, caps)) if commands.is_empty() => (command, Some(caps)),
            Some(_) => return Err(PushDenied::Malformed),
            None => (line, None),
        };
        if let Some(caps) = caps {
            if caps
                .split(' ')
                .any(|c| c.starts_with("push-options") || c.starts_with("push-cert"))
            {
                return Err(PushDenied::PushOptions);
            }
        }
        let mut parts = command.splitn(3, ' ');
        let (Some(old), Some(new), Some(name)) = (parts.next(), parts.next(), parts.next()) else {
            return Err(PushDenied::Malformed);
        };
        if !is_object_id(old) || !is_object_id(new) || old.len() != new.len() {
            return Err(PushDenied::Malformed);
        }
        if commands.len() >= MAX_COMMANDS {
            return Err(PushDenied::TooManyCommands);
        }
        commands.push(RefCommand {
            old: old.to_owned(),
            new: new.to_owned(),
            name: name.to_owned(),
        });
    }
    if !flushed {
        return Err(PushDenied::Malformed);
    }
    if commands.is_empty() {
        return Err(PushDenied::NoCommands);
    }
    Ok((commands, &body[pos + 4..]))
}

/// The ref namespace a run may create refs in.
pub fn run_namespace(work_order_id: &str) -> String {
    format!("refs/heads/run/{work_order_id}/")
}

fn safe_ref_tail(tail: &str) -> bool {
    if tail.is_empty() || tail.len() > MAX_REF_NAME_BYTES || tail.contains("..") || tail.contains("@{") {
        return false;
    }
    tail.split('/').all(|component| {
        !component.is_empty()
            && !component.starts_with('.')
            && !component.ends_with('.')
            && !component.ends_with(".lock")
            && component != "@"
            && component.bytes().all(|b| {
                b.is_ascii_graphic() && !matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
            })
    })
}

/// Decide whether `commands` may be applied for the run `work_order_id`. `work_order_id` must already
/// be a validated identifier (no `/`).
pub fn authorize_push(
    work_order_id: &str,
    commands: &[RefCommand],
    policy: &PolicyTable,
) -> Result<(), PushDenied> {
    policy
        .check("git", &["receive-pack"])
        .map_err(|_| PushDenied::ToolPolicy)?;
    if commands.is_empty() {
        return Err(PushDenied::NoCommands);
    }
    if commands.len() > MAX_COMMANDS {
        return Err(PushDenied::TooManyCommands);
    }
    let namespace = run_namespace(work_order_id);
    for command in commands {
        let Some(tail) = command.name.strip_prefix(&namespace) else {
            return Err(PushDenied::ForbiddenRef);
        };
        if !safe_ref_tail(tail) {
            return Err(PushDenied::BadRefName);
        }
        if all_zero(&command.new) {
            return Err(PushDenied::Delete);
        }
        if !all_zero(&command.old) {
            return Err(PushDenied::Update);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ZERO: &str = "0000000000000000000000000000000000000000";
    const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn pkt(payload: &str) -> String {
        format!("{:04x}{payload}", payload.len() + 4)
    }

    fn body(lines: &[&str], caps: &str) -> Vec<u8> {
        let mut out = String::new();
        for (i, line) in lines.iter().enumerate() {
            if i == 0 {
                out.push_str(&pkt(&format!("{line}\0{caps}\n")));
            } else {
                out.push_str(&pkt(&format!("{line}\n")));
            }
        }
        out.push_str("0000PACK....");
        out.into_bytes()
    }

    fn check(lines: &[&str]) -> Result<(), PushDenied> {
        let commands = parse_receive_pack_request(&body(lines, "report-status side-band-64k agent=git/2"))?;
        authorize_push("wo-1", &commands, &PolicyTable::default())
    }

    #[test]
    fn creating_a_ref_in_the_run_namespace_is_allowed() {
        let line = format!("{ZERO} {A} refs/heads/run/wo-1/attempt-1");
        assert_eq!(check(&[&line]), Ok(()));
        let two = format!("{ZERO} {B} refs/heads/run/wo-1/a/b");
        assert_eq!(check(&[&line, &two]), Ok(()));
    }

    #[test]
    fn default_branch_tags_and_foreign_namespaces_are_refused() {
        for name in [
            "refs/heads/main",
            "refs/heads/master",
            "refs/tags/v1.0.0",
            "refs/heads/run/wo-2/x",
            "refs/heads/run/wo-1",
            "refs/heads/run/wo-10/x",
            "refs/notes/x",
        ] {
            let line = format!("{ZERO} {A} {name}");
            assert_eq!(check(&[&line]), Err(PushDenied::ForbiddenRef), "{name}");
        }
    }

    #[test]
    fn update_force_and_delete_are_refused() {
        let update = format!("{A} {B} refs/heads/run/wo-1/x");
        assert_eq!(check(&[&update]), Err(PushDenied::Update));
        let delete = format!("{A} {ZERO} refs/heads/run/wo-1/x");
        assert_eq!(check(&[&delete]), Err(PushDenied::Delete));
        let delete_new = format!("{ZERO} {ZERO} refs/heads/run/wo-1/x");
        assert_eq!(check(&[&delete_new]), Err(PushDenied::Delete));
    }

    #[test]
    fn one_bad_command_refuses_the_whole_push() {
        let good = format!("{ZERO} {A} refs/heads/run/wo-1/x");
        let bad = format!("{ZERO} {B} refs/heads/main");
        assert_eq!(check(&[&good, &bad]), Err(PushDenied::ForbiddenRef));
    }

    #[test]
    fn unsafe_ref_names_are_refused() {
        for tail in [
            "",
            "a..b",
            "a/.hidden",
            "x.lock",
            "a//b",
            "a b",
            "a~1",
            "a^",
            "a:b",
            "a?",
            "a*",
            "a[",
            "a\\b",
            "@{u}",
            "a/",
            "end.",
        ] {
            let line = format!("{ZERO} {A} refs/heads/run/wo-1/{tail}");
            let result = parse_receive_pack_request(&body(&[&line], "report-status"));
            match result {
                Ok(commands) => assert_eq!(
                    authorize_push("wo-1", &commands, &PolicyTable::default()),
                    Err(PushDenied::BadRefName),
                    "{tail:?}"
                ),
                Err(e) => assert_eq!(e, PushDenied::Malformed, "{tail:?}"),
            }
        }
    }

    #[test]
    fn push_options_shallow_and_cert_are_refused() {
        let line = format!("{ZERO} {A} refs/heads/run/wo-1/x");
        assert_eq!(
            parse_receive_pack_request(&body(&[&line], "report-status push-options")),
            Err(PushDenied::PushOptions)
        );
        let mut shallow = pkt(&format!("shallow {A}\n")).into_bytes();
        shallow.extend(body(&[&line], "report-status"));
        assert_eq!(parse_receive_pack_request(&shallow), Err(PushDenied::Unsupported));
        let cert = pkt("push-cert\0report-status\n").into_bytes();
        assert_eq!(parse_receive_pack_request(&cert), Err(PushDenied::Unsupported));
    }

    #[test]
    fn malformed_and_oversized_command_lists_are_refused() {
        assert_eq!(parse_receive_pack_request(b""), Err(PushDenied::Malformed));
        assert_eq!(parse_receive_pack_request(b"0000"), Err(PushDenied::NoCommands));
        assert_eq!(parse_receive_pack_request(b"zzzz"), Err(PushDenied::Malformed));
        assert_eq!(parse_receive_pack_request(b"0003"), Err(PushDenied::Malformed));
        assert_eq!(
            parse_receive_pack_request(b"00ffshort"),
            Err(PushDenied::Malformed)
        );
        let no_flush = pkt(&format!("{ZERO} {A} refs/heads/run/wo-1/x\0report-status\n"));
        assert_eq!(
            parse_receive_pack_request(no_flush.as_bytes()),
            Err(PushDenied::Malformed)
        );
        let bad_id = body(&["xyz abc refs/heads/run/wo-1/x"], "");
        assert_eq!(parse_receive_pack_request(&bad_id), Err(PushDenied::Malformed));
        let upper = format!("{ZERO} {} refs/heads/run/wo-1/x", A.to_uppercase());
        assert_eq!(
            parse_receive_pack_request(&body(&[&upper], "")),
            Err(PushDenied::Malformed)
        );
        let lines: Vec<String> = (0..=MAX_COMMANDS)
            .map(|i| format!("{ZERO} {A} refs/heads/run/wo-1/r{i}"))
            .collect();
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        assert_eq!(
            parse_receive_pack_request(&body(&refs, "")),
            Err(PushDenied::TooManyCommands)
        );
    }

    #[test]
    fn a_table_without_receive_pack_refuses_everything() {
        let mut table = PolicyTable::default();
        table.rules.remove("git");
        let command = RefCommand {
            old: ZERO.into(),
            new: A.into(),
            name: "refs/heads/run/wo-1/x".into(),
        };
        assert_eq!(
            authorize_push("wo-1", &[command], &table),
            Err(PushDenied::ToolPolicy)
        );
    }

    #[test]
    fn pack_begins_exactly_after_flush() {
        let mut input = body(&[&format!("{ZERO} {A} refs/heads/run/wo-1/r")], "report-status");
        let start = input.len() - 8;
        input.extend_from_slice(b"PACK0000");
        let (refs, pack) = parse_with_pack(&input).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(pack, &input[start..]);
    }
}
