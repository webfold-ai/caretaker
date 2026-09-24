//! Grouping rules for plan groups. Identity placeholder for Phase 1;
//! the full rules engine lands in Phase 2.

#![allow(dead_code)]

use crate::PlanGroup;

pub fn apply(_groups: Vec<PlanGroup>) -> Vec<PlanGroup> {
    // Identity for now.
    Vec::new()
}
