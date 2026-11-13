// caretaker-harness/src/scenario.rs — testscript-rs `.txtar` parser.
//
// Lifted from `imjasonh/testscript-rs` (Apache-2.0).
//   upstream:   https://github.com/imjasonh/testscript-rs
//   upstream path lifted: src/parser.rs (409 LOC, full .txtar format)
//   lifted:     2026-10-01, commit pinned in THIRD-PARTY-NOTICES.md.
//
// Scope discipline: testscript-rs is ~900 LOC total (parser + runner +
// params + environment + commands + execution + mod). We lift the
// **parser** only (the .txtar format) and ship our own minimal runner
// — `harness::run_scenario` — because testscript-rs's runner is a
// half-baked Shell executor that the upstream author notes "doesn't
// actually run anything". Our runner shells out via `tokio::process`
// (or sync std::process for the simplest cases) and supports the
// `stdout` / `stderr` / `exists` / `!` / `[condition]` directives
// from upstream. See `tests/data/*.txtar` for the supported scenario
// shape.

use thiserror::Error;

#[derive(Debug, Clone, PartialEq)]
pub struct TxtarFile {
    pub name: String,
    pub contents: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Command {
    pub name: String,
    pub args: Vec<String>,
    pub line_num: usize,
    pub condition: Option<String>,
    pub background: bool,
    pub negated: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Script {
    pub commands: Vec<Command>,
    pub files: Vec<TxtarFile>,
}

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("parse error at line {line}: {msg}")]
    Parse { line: usize, msg: String },
}

/// Parse a `.txtar` archive into a `Script`.
///
/// The `.txtar` format:
///   - Lines starting with `-- filename --` begin a file block; the
///     lines after it (until the next `-- ... --` marker or EOF) are
///     the file's content.
///   - All other lines (outside file blocks) are commands, one per line.
///   - `#` starts a comment line.
///   - Empty lines are ignored.
///   - `! cmd` means the command is expected to fail (negated).
///   - `[windows] cmd` / `[!unix] cmd` etc. attach a condition to the
///     next command (the runner decides whether to skip based on OS).
///   - `cmd &` means "run in background" (runner's responsibility).
pub fn parse(content: &str) -> Result<Script, ParseError> {
    let mut commands = Vec::new();
    let mut files = Vec::new();
    let lines: Vec<&str> = content.lines().collect();

    let mut i = 0;
    let mut current_file: Option<(String, Vec<u8>)> = None;

    while i < lines.len() {
        let line = lines[i];
        let line_num = i + 1;

        if line.trim().is_empty() {
            i += 1;
            continue;
        }

        if let Some(filename) = parse_file_header(line) {
            if let Some((name, mut contents)) = current_file.take() {
                if contents.ends_with(b"\n") {
                    contents.pop();
                }
                files.push(TxtarFile { name, contents });
            }
            current_file = Some((filename, Vec::new()));
            i += 1;
            continue;
        }

        if let Some((_, ref mut contents)) = current_file {
            contents.extend_from_slice(line.as_bytes());
            contents.push(b'\n');
            i += 1;
            continue;
        }

        if line.trim_start().starts_with('#') {
            i += 1;
            continue;
        }

        if let Some(command) = parse_command_line(line, line_num)? {
            commands.push(command);
        }

        i += 1;
    }

    if let Some((name, mut contents)) = current_file.take() {
        if contents.ends_with(b"\n") {
            contents.pop();
        }
        files.push(TxtarFile { name, contents });
    }

    Ok(Script { commands, files })
}

fn parse_file_header(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.starts_with("-- ") && trimmed.ends_with(" --") && trimmed.len() > 6 {
        Some(trimmed[3..trimmed.len() - 3].to_string())
    } else {
        None
    }
}

fn parse_command_line(line: &str, line_num: usize) -> Result<Option<Command>, ParseError> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(None);
    }

    let (condition, command_part) = if trimmed.starts_with('[') {
        if let Some(end_bracket) = trimmed.find(']') {
            let cond = &trimmed[1..end_bracket];
            let rest = trimmed[end_bracket + 1..].trim();
            (Some(cond.to_string()), rest)
        } else {
            return Err(ParseError::Parse {
                line: line_num,
                msg: "unclosed condition bracket".into(),
            });
        }
    } else {
        (None, trimmed)
    };

    let tokens = parse_tokens(command_part);
    if tokens.is_empty() {
        return Ok(None);
    }

    let (negated, name, args_start) = if tokens[0] == "!" {
        if tokens.len() < 2 {
            return Err(ParseError::Parse {
                line: line_num,
                msg: "! requires a command".into(),
            });
        }
        (true, tokens[1].clone(), 2)
    } else {
        (false, tokens[0].clone(), 1)
    };

    let mut args: Vec<String> = tokens.into_iter().skip(args_start).collect();
    let background = if args.last().map(|s| s.as_str()) == Some("&") {
        args.pop();
        true
    } else {
        false
    };

    Ok(Some(Command {
        name,
        args,
        line_num,
        condition,
        background,
        negated,
    }))
}

/// Tokenize with double-quote support. Spaces inside quotes stay in the
/// token. Backslash escapes the next character.
fn parse_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut iter = input.chars().peekable();
    while let Some(c) = iter.next() {
        if in_quotes {
            if c == '\\' {
                if let Some(&next) = iter.peek() {
                    cur.push(next);
                    iter.next();
                }
            } else if c == '"' {
                in_quotes = false;
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            in_quotes = true;
        } else if c == ' ' || c == '\t' {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else if c == '\\' {
            if let Some(&next) = iter.peek() {
                cur.push(next);
                iter.next();
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_command() {
        let s = parse("echo hello").unwrap();
        assert_eq!(s.commands.len(), 1);
        assert_eq!(s.commands[0].name, "echo");
        assert_eq!(s.commands[0].args, vec!["hello"]);
        assert!(!s.commands[0].negated);
        assert!(s.files.is_empty());
    }

    #[test]
    fn parses_quoted_args() {
        let s = parse(r#"echo "hello world" "two words""#).unwrap();
        assert_eq!(s.commands[0].args, vec!["hello world", "two words"]);
    }

    #[test]
    fn parses_negated_command() {
        let s = parse("! false").unwrap();
        assert!(s.commands[0].negated);
        assert_eq!(s.commands[0].name, "false");
    }

    #[test]
    fn parses_background_command() {
        let s = parse("sleep 5 &").unwrap();
        assert!(s.commands[0].background);
        assert_eq!(s.commands[0].args, vec!["5"]);
    }

    #[test]
    fn parses_condition_prefix() {
        let s = parse("[!windows] cmd arg").unwrap();
        assert_eq!(s.commands[0].condition.as_deref(), Some("!windows"));
        assert_eq!(s.commands[0].name, "cmd");
        assert_eq!(s.commands[0].args, vec!["arg"]);
    }

    #[test]
    fn parses_file_block() {
        let s = parse(
            "# a header\n\
                       -- config.toml --\n\
                       key = \"value\"\n\
                       other = 42\n\
                       -- expected.json --\n\
                       {\"x\": 1}\n",
        )
        .unwrap();
        assert_eq!(s.files.len(), 2);
        assert_eq!(s.files[0].name, "config.toml");
        assert_eq!(s.files[0].contents, b"key = \"value\"\nother = 42");
        assert_eq!(s.files[1].name, "expected.json");
        assert_eq!(s.files[1].contents, b"{\"x\": 1}");
        assert_eq!(s.commands.len(), 0);
    }

    #[test]
    fn comments_and_blank_lines_are_ignored() {
        let s = parse("\n# a comment\n\n   \n# another\n").unwrap();
        assert_eq!(s.commands.len(), 0);
        assert_eq!(s.files.len(), 0);
    }

    #[test]
    fn unclosed_bracket_is_an_error() {
        let s = parse("[windows cmd arg");
        assert!(s.is_err(), "expected parse error");
    }

    #[test]
    fn negated_requires_command() {
        let s = parse("!");
        assert!(s.is_err(), "expected parse error");
    }

    #[test]
    fn multiple_commands_and_files() {
        // After the first file header (`-- f1 --`) every subsequent line
        // is file content until the next `-- ... --` header. So `cmd3`
        // here is part of f1's content, not a command.
        let s = parse(
            "cmd1\n\
                       cmd2 arg\n\
                       -- f1 --\n\
                       a\n\
                       cmd3\n\
                       -- f2 --\n\
                       b\n",
        )
        .unwrap();
        assert_eq!(s.commands.len(), 2);
        assert_eq!(s.files.len(), 2);
        assert_eq!(s.files[0].name, "f1");
        assert_eq!(s.files[0].contents, b"a\ncmd3");
        assert_eq!(s.files[1].name, "f2");
        assert_eq!(s.files[1].contents, b"b");
    }
}
