// Visual-baseline authorisation (docs/qa-checks.md, docs/security-policy.md).
//
// baseline.accept and baseline.reject are HUMAN-ONLY. No service principal
// and no agent may accept or reject a baseline, whatever else it is allowed
// to do. Agents may only PROPOSE (baseline.propose); a proposal never changes
// what a pull request is compared against and always needs a human decision.
//
// This file is the reviewable statement of the rule. `caretaker-policy`
// evaluates the same rule natively (`baseline::BaselinePolicy`), and a test
// pins the two together; no Cedar engine is linked in the default build. The
// optional `telos-review` feature of caretakerd carries a Cedar engine
// (`telos-policy`) that can load this file as an additional gate.

// Authenticated humans decide.
permit (
    principal is Caretaker::Human,
    action in [Caretaker::Action::"baseline.accept", Caretaker::Action::"baseline.reject"],
    resource is Caretaker::Baseline
);

// Only the agent-proposer service principal proposes.
permit (
    principal == Caretaker::ServicePrincipal::"agent-proposer",
    action == Caretaker::Action::"baseline.propose",
    resource is Caretaker::Baseline
);

// Nothing that is not a human decides. This forbid wins over every permit.
forbid (
    principal is Caretaker::ServicePrincipal,
    action in [Caretaker::Action::"baseline.accept", Caretaker::Action::"baseline.reject"],
    resource
);
