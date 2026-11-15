//! Structural pre-parse limits on raw JSON text, run before any parser allocates a tree.
//!
//! Ports `enforceJsonTextLimits` (validate-findings.cjs) and `preflightJsonText`
//! (validate-coverage-ledger.cjs), cloudflare/security-audit-skill, MIT.
//! Both walk the text once with an explicit stack, so hostile nesting cannot overflow the call stack.

use crate::text::NESTING_DEPTH;

/// A structural limit was exceeded or the text is structurally malformed. The message is fixed text
/// (never parser output), so it cannot echo attacker-controlled bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct JsonStructureError(pub String);

fn is_ws(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

// ---------------------------------------------------------------------------------------------
// findings: array-item and depth limits
// ---------------------------------------------------------------------------------------------

pub const FINDINGS_ARRAY_ITEMS: usize = 1000;

struct ArrayOrObject {
    is_array: bool,
    expects_item: bool,
    items: usize,
}

/// `enforceJsonTextLimits`.
pub fn enforce_findings_text_limits(contents: &str) -> Result<(), JsonStructureError> {
    let mut containers: Vec<ArrayOrObject> = Vec::new();
    let mut in_string = false;
    let mut escaped = false;

    fn mark(containers: &mut [ArrayOrObject]) -> Result<(), JsonStructureError> {
        if let Some(top) = containers.last_mut() {
            if top.is_array && top.expects_item {
                top.expects_item = false;
                top.items += 1;
                if top.items > FINDINGS_ARRAY_ITEMS {
                    return Err(JsonStructureError(format!(
                        "input exceeds {FINDINGS_ARRAY_ITEMS} item array limit"
                    )));
                }
            }
        }
        Ok(())
    }

    for c in contents.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            continue;
        }
        match c {
            '"' => {
                mark(&mut containers)?;
                in_string = true;
            }
            '[' | '{' => {
                mark(&mut containers)?;
                if containers.len() >= NESTING_DEPTH {
                    return Err(JsonStructureError(format!(
                        "input exceeds {NESTING_DEPTH} level nesting depth limit"
                    )));
                }
                containers.push(ArrayOrObject {
                    is_array: c == '[',
                    expects_item: c == '[',
                    items: 0,
                });
            }
            ']' | '}' => {
                containers.pop();
            }
            ',' => {
                if let Some(top) = containers.last_mut() {
                    if top.is_array {
                        top.expects_item = true;
                    }
                }
            }
            c if !crate::text::js_trim(&c.to_string()).is_empty() => mark(&mut containers)?,
            _ => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// coverage ledger: full structural state machine
// ---------------------------------------------------------------------------------------------

pub const LEDGER_UNITS: usize = 10_000;
pub const LEDGER_COLLECTION_ITEMS: usize = 1000;
pub const LEDGER_OBJECT_FIELDS: usize = 1000;
pub const LEDGER_PREFLIGHT_VALUES: usize = 500_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    FirstValueOrEnd,
    Value,
    CommaOrEnd,
    FirstKeyOrEnd,
    Key,
    Colon,
}

struct Container {
    is_array: bool,
    state: State,
    count: usize,
    top_level: bool,
}

fn fail(message: &str) -> JsonStructureError {
    JsonStructureError(format!("input {message}"))
}

/// `preflightJsonText`.
pub fn preflight_ledger_text(contents: &str) -> Result<(), JsonStructureError> {
    let chars: Vec<char> = contents.chars().collect();
    let mut containers: Vec<Container> = Vec::new();
    let mut root_done = false;
    let mut in_string = false;
    let mut escaped = false;
    let mut total_values = 0usize;

    fn count_value(total: &mut usize) -> Result<(), JsonStructureError> {
        *total += 1;
        if *total > LEDGER_PREFLIGHT_VALUES {
            return Err(fail(&format!(
                "exceeds {LEDGER_PREFLIGHT_VALUES} total value limit"
            )));
        }
        Ok(())
    }

    fn begin_value(
        containers: &mut [Container],
        root_done: &mut bool,
        total: &mut usize,
    ) -> Result<(), JsonStructureError> {
        match containers.last_mut() {
            None => {
                if *root_done {
                    return Err(fail("has malformed JSON structure"));
                }
                *root_done = true;
            }
            Some(c) if c.is_array => {
                if c.state != State::FirstValueOrEnd && c.state != State::Value {
                    return Err(fail("has malformed JSON array structure"));
                }
                c.count += 1;
                let limit = if c.top_level {
                    LEDGER_UNITS
                } else {
                    LEDGER_COLLECTION_ITEMS
                };
                if c.count > limit {
                    return Err(fail(&if c.top_level {
                        format!("exceeds {limit} top-level unit limit")
                    } else {
                        format!("exceeds {limit} item array limit")
                    }));
                }
                c.state = State::CommaOrEnd;
            }
            Some(c) => {
                if c.state != State::Value {
                    return Err(fail("has malformed JSON object structure"));
                }
                c.state = State::CommaOrEnd;
            }
        }
        count_value(total)
    }

    let mut index = 0usize;
    while index < chars.len() {
        let c = chars[index];
        if in_string {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_string = false;
            }
            index += 1;
            continue;
        }
        if is_ws(c) {
            index += 1;
            continue;
        }
        match c {
            '"' => {
                let is_key = matches!(
                    containers.last(),
                    Some(top) if !top.is_array
                        && (top.state == State::FirstKeyOrEnd || top.state == State::Key)
                );
                if is_key {
                    if let Some(top) = containers.last_mut() {
                        top.count += 1;
                        if top.count > LEDGER_OBJECT_FIELDS {
                            return Err(fail(&format!(
                                "exceeds {LEDGER_OBJECT_FIELDS} field object limit"
                            )));
                        }
                        top.state = State::Colon;
                    }
                } else {
                    begin_value(&mut containers, &mut root_done, &mut total_values)?;
                }
                in_string = true;
            }
            '[' | '{' => {
                begin_value(&mut containers, &mut root_done, &mut total_values)?;
                if containers.len() >= NESTING_DEPTH {
                    return Err(fail(&format!("exceeds nesting depth limit {NESTING_DEPTH}")));
                }
                containers.push(Container {
                    is_array: c == '[',
                    state: if c == '[' {
                        State::FirstValueOrEnd
                    } else {
                        State::FirstKeyOrEnd
                    },
                    count: 0,
                    top_level: containers.is_empty(),
                });
            }
            ']' | '}' => {
                let want_array = c == ']';
                match containers.last() {
                    Some(top) if top.is_array == want_array => {
                        let can_close = if want_array {
                            top.state == State::FirstValueOrEnd || top.state == State::CommaOrEnd
                        } else {
                            top.state == State::FirstKeyOrEnd || top.state == State::CommaOrEnd
                        };
                        if !can_close {
                            return Err(fail(&format!(
                                "has malformed JSON {} structure",
                                if want_array { "array" } else { "object" }
                            )));
                        }
                        containers.pop();
                    }
                    _ => return Err(fail("has mismatched JSON containers")),
                }
            }
            ':' => match containers.last_mut() {
                Some(top) if !top.is_array && top.state == State::Colon => top.state = State::Value,
                _ => return Err(fail("has malformed JSON object structure")),
            },
            ',' => match containers.last_mut() {
                Some(top) if top.state == State::CommaOrEnd => {
                    top.state = if top.is_array { State::Value } else { State::Key };
                }
                _ => return Err(fail("has malformed JSON collection structure")),
            },
            _ => {
                begin_value(&mut containers, &mut root_done, &mut total_values)?;
                while index + 1 < chars.len() {
                    let n = chars[index + 1];
                    if is_ws(n) || matches!(n, ',' | ':' | '[' | ']' | '{' | '}' | '"') {
                        break;
                    }
                    index += 1;
                }
            }
        }
        index += 1;
    }

    if in_string {
        return Err(fail("has an unterminated JSON string"));
    }
    if !containers.is_empty() {
        return Err(fail("has truncated JSON structure"));
    }
    if !root_done {
        return Err(fail("has no JSON value"));
    }
    Ok(())
}
