//! The Mermaid `stateDiagram-v2` projection (tla-diagram's emission conventions).
//!
//! The conventions lifted from its-brilliant/tla-diagram (Apache-2.0, © 2026 Brilliant,
//! https://github.com/its-brilliant/tla-diagram; notice kept in the repository NOTICE): the
//! `stateDiagram-v2` header, `state "label" as SN` aliasing by declaration index, the
//! `[*] --> S0` initial marker, `A --> B: Action` transition labels and the generated-from
//! header comment. The lifting is of the emission shape only — no tla-diagram source is
//! included, and this renderer projects a model already held as Rust data rather than parsing a
//! checker's dot dump.

use super::StateMachine;

/// Render the machine as GitHub-native Mermaid `stateDiagram-v2`. Pure: same input, same bytes.
pub fn render(m: &StateMachine) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "%% Generated from {}.tla ({} states, {} transitions) by caretaker-verification model_diagram\n",
        m.module,
        m.states.len(),
        m.transitions.len()
    ));
    out.push_str("stateDiagram-v2\n");
    for (index, state) in m.states.iter().enumerate() {
        out.push_str(&format!("  state \"{state}\" as S{index}\n"));
    }
    out.push_str(&format!("  [*] --> {}\n", m.alias(m.initial)));
    for t in m.transitions {
        out.push_str(&format!(
            "  {} --> {}: {}\n",
            m.alias(t.from),
            m.alias(t.to),
            t.action
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::machines;
    use super::*;

    #[test]
    fn verify_gate_renders_the_documented_shape() {
        let text = render(machines::VERIFY_GATE);
        assert!(text.starts_with("%% Generated from VerifyGate.tla (9 states, 9 transitions)"));
        assert!(text.contains("stateDiagram-v2\n"));
        assert!(text.contains("  state \"Pending\" as S0\n"));
        assert!(text.contains("  [*] --> S0\n"));
        assert!(text.contains("  S0 --> S1: StartRun\n"));
        assert!(text.contains("  S1 --> S8: ReportInfrastructureError\n"));
        // Terminals are declared but have no outgoing arrows.
        assert!(!text.contains("S2 -->"));
    }

    #[test]
    fn rendering_is_byte_identical_across_runs() {
        for machine in super::super::MACHINES {
            let first = render(machine);
            let second = render(machine);
            assert_eq!(
                first, second,
                "{}: mermaid render is not deterministic",
                machine.name
            );
        }
    }
}
