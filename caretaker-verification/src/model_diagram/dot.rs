//! The Graphviz dot projection.
//!
//! Same contract as the Mermaid renderer: a pure function of the machine, byte-identical across
//! runs. Terminal states get `peripheries=2` (Graphviz's double border), the initial state hangs
//! off a point node.

use super::StateMachine;

/// Render the machine as a Graphviz dot graph. Pure: same input, same bytes.
pub fn render(m: &StateMachine) -> String {
    let mut out = String::new();
    out.push_str(&format!("digraph \"{}\" {{\n", m.module));
    out.push_str("  rankdir=LR;\n");
    out.push_str("  node [shape=ellipse];\n");
    out.push_str("  __start [shape=point];\n");
    out.push_str(&format!("  __start -> \"{}\";\n", m.initial));
    for state in m.states {
        if m.terminals.contains(state) {
            out.push_str(&format!("  \"{state}\" [peripheries=2];\n"));
        }
    }
    for t in m.transitions {
        out.push_str(&format!(
            "  \"{}\" -> \"{}\" [label=\"{}\"];\n",
            t.from, t.to, t.action
        ));
    }
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::super::machines;
    use super::*;

    #[test]
    fn remediation_renders_the_documented_shape() {
        let text = render(machines::REMEDIATION);
        assert!(text.starts_with("digraph \"Remediation\" {\n"));
        assert!(text.contains("  __start -> \"Inspecting\";\n"));
        assert!(text.contains("  \"Evidenced\" [peripheries=2];\n"));
        assert!(text.contains("  \"Planned\" -> \"Planned\" [label=\"PrintDryRun\"];\n"));
    }

    #[test]
    fn rendering_is_byte_identical_across_runs() {
        for machine in super::super::MACHINES {
            let first = render(machine);
            let second = render(machine);
            assert_eq!(first, second, "{}: dot render is not deterministic", machine.name);
        }
    }
}
