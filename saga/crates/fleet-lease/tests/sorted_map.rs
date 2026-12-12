//! SYNTHETIC bounded storage equivalence and real/mutant controls.
use fleet_lease::sorted_map::{SortedMap, SortedSet};
use fleet_lease::{apply, Event, State};
use std::collections::BTreeMap;

#[derive(Clone, Copy)]
enum Op {
    Put(u64, u64),
    Remove(u64),
}

fn execute(map: &mut SortedMap<u64>, op: Op) -> Option<u64> {
    match op {
        Op::Put(k, v) => map.insert(k, v),
        Op::Remove(k) => map.remove(&k),
    }
}

// A mutant of the real storage implementation: remove the replacement
// mechanism by dropping writes whose key is already present.
fn omit_replacement(map: &mut SortedMap<u64>, op: Op) -> Option<u64> {
    match op {
        Op::Put(k, _) if map.contains_key(&k) => map.get(&k).copied(),
        _ => execute(map, op),
    }
}

fn check_trace(
    trace: &[Op],
    candidate: fn(&mut SortedMap<u64>, Op) -> Option<u64>,
) -> Result<(), &'static str> {
    let mut map = SortedMap::default();
    let mut reference = BTreeMap::new();
    for &op in trace {
        let actual = candidate(&mut map, op);
        let expected = match op {
            Op::Put(k, v) => reference.insert(k, v),
            Op::Remove(k) => reference.remove(&k),
        };
        let pairs: Vec<_> = map.iter().copied().collect();
        let reference_pairs: Vec<_> = reference.iter().map(|(&k, &v)| (k, v)).collect();
        if actual != expected || pairs != reference_pairs {
            return Err("MAP equivalence after put/remove");
        }
        if !pairs.windows(2).all(|w| w[0].0 < w[1].0) {
            return Err("MAP sorted unique keys");
        }
        for key in [0, 1, 2, u64::MAX] {
            if map.get(&key) != reference.get(&key) {
                return Err("MAP lookup");
            }
        }
    }
    Ok(())
}

#[test]
fn sorted_map_matches_btree_bounded_traces() {
    let alphabet = [
        Op::Put(0, 10),
        Op::Put(1, 20),
        Op::Put(0, 30),
        Op::Put(u64::MAX, 40),
        Op::Remove(0),
        Op::Remove(1),
        Op::Remove(u64::MAX),
    ];
    let mut frontier = vec![Vec::new()];
    while let Some(trace) = frontier.pop() {
        assert_eq!(check_trace(&trace, execute), Ok(()));
        if trace.len() < 4 {
            for op in alphabet {
                let mut next = trace.clone();
                next.push(op);
                frontier.push(next);
            }
        }
    }
}

#[test]
fn same_checker_accepts_real_and_rejects_removed_replacement() {
    let trace = [Op::Put(0, 1), Op::Put(0, 2)];
    assert_eq!(check_trace(&trace, execute), Ok(()));
    let broken = check_trace(&trace, omit_replacement);
    assert!(broken.is_err());
    assert_eq!(broken, Err("MAP equivalence after put/remove"));
}

#[test]
fn mutable_values_and_set_keep_key_order() {
    let mut map = SortedMap::default();
    for key in [u64::MAX, 2, 0, 1] {
        map.insert(key, key);
    }
    *map.get_mut(&2).unwrap() = 77;
    for value in map.values_mut() {
        *value = value.saturating_add(1);
    }
    assert_eq!(
        map.keys().copied().collect::<Vec<_>>(),
        vec![0, 1, 2, u64::MAX]
    );
    assert_eq!(map.get(&2), Some(&78));
    let mut set = SortedSet::default();
    assert!(set.insert(2));
    assert!(set.insert(0));
    assert!(!set.insert(2));
    assert_eq!(set.iter().copied().collect::<Vec<_>>(), vec![0, 2]);
}

#[test]
fn released_no_lease_does_not_enforce_fencing() {
    // This is a counterexample to a blanket T2 statement including
    // ReleasedNoLease, NOT a negative-control mutant.
    let state = State {
        next_fence: 10,
        ..State::default()
    };
    let (next, effects) = apply(
        state.clone(),
        Event::ReleasedNoLease {
            job_id: 1,
            fence: 0,
        },
    );
    assert_ne!(next, state);
    assert!(next.retired.contains(&1));
    assert!(effects.is_empty());
}
