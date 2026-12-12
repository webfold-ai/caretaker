//! Sorted, unique u64-keyed storage using only Vec and slice primitives.
//!
//! Keys are private; updates cannot alter a key. Lookup stops at the first
//! key not smaller than the query. Insertion replaces that key or inserts
//! before it; removal retains every other pair in its original order.

// Explicit matches and mem::replace are modelled by the extraction backend.
#![allow(clippy::redundant_pattern_matching, clippy::mem_replace_with_default)]

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortedMap<V> {
    entries: Vec<(u64, V)>,
}

impl<V> Default for SortedMap<V> {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
        }
    }
}

impl<V> SortedMap<V> {
    fn position(&self, key: u64) -> usize {
        let mut i = 0;
        let mut searching = true;
        while searching && i < self.entries.len() {
            match self.entries.get(i) {
                Some((stored, _)) => {
                    if *stored < key {
                        // i < len <= usize::MAX, so this cannot overflow.
                        i += 1;
                    } else {
                        searching = false;
                    }
                }
                None => searching = false,
            }
        }
        i
    }

    pub fn get(&self, key: &u64) -> Option<&V> {
        let i = self.position(*key);
        match self.entries.get(i) {
            Some((stored, value)) if *stored == *key => Some(value),
            _ => None,
        }
    }

    // Owned lookup avoids keeping a shared borrow inside an Option across
    // the caller's match (unsupported by the current Aeneas interpreter).
    pub fn get_cloned(&self, key: &u64) -> Option<V>
    where
        V: Clone,
    {
        let i = self.position(*key);
        match self.entries.get(i) {
            Some((stored, value)) if *stored == *key => Some(value.clone()),
            _ => None,
        }
    }

    pub fn get_mut(&mut self, key: &u64) -> Option<&mut V> {
        let i = self.position(*key);
        match self.entries.get_mut(i) {
            Some((stored, value)) if *stored == *key => Some(value),
            _ => None,
        }
    }

    pub fn contains_key(&self, key: &u64) -> bool {
        match self.get(key) {
            Some(_) => true,
            None => false,
        }
    }

    pub fn insert(&mut self, key: u64, value: V) -> Option<V> {
        let i = self.position(key);
        match self.entries.get_mut(i) {
            Some((stored, old)) if *stored == key => Some(std::mem::replace(old, value)),
            _ => {
                if i == self.entries.len() {
                    self.entries.push((key, value));
                } else {
                    self.entries.insert(i, (key, value));
                }
                None
            }
        }
    }

    pub fn remove(&mut self, key: &u64) -> Option<V> {
        let entries = std::mem::replace(&mut self.entries, Vec::new());
        let mut removed = None;
        for (stored, value) in entries {
            if stored == *key {
                removed = Some(value);
            } else {
                self.entries.push((stored, value));
            }
        }
        removed
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, (u64, V)> {
        self.entries.iter()
    }

    pub fn keys(&self) -> Keys<'_, V> {
        Keys(self.entries.iter())
    }

    pub fn values(&self) -> Values<'_, V> {
        Values(self.entries.iter())
    }

    pub fn values_mut(&mut self) -> ValuesMut<'_, V> {
        ValuesMut(self.entries.iter_mut())
    }
}

impl SortedMap<crate::model::Lease> {
    /// Copy only the scalar metadata needed for fencing and transitions.
    /// Keeping the projection inside the lookup avoids an Option-held borrow
    /// escaping to the caller, without cloning the lease's String.
    pub fn lease_info(&self, key: &u64) -> Option<(u64, crate::model::LeaseState, Option<u64>)> {
        let i = self.position(*key);
        match self.entries.get(i) {
            Some((stored, lease)) if *stored == *key => {
                Some((lease.fence, lease.state, lease.handle))
            }
            _ => None,
        }
    }

    /// As [`Self::lease_info`], projecting the deadline in place of the
    /// handle (what `Renewed` needs).
    pub fn renew_info(&self, key: &u64) -> Option<(u64, crate::model::LeaseState, u64)> {
        let i = self.position(*key);
        match self.entries.get(i) {
            Some((stored, lease)) if *stored == *key => {
                Some((lease.fence, lease.state, lease.deadline_tick))
            }
            _ => None,
        }
    }
}

impl<'a, V> IntoIterator for &'a SortedMap<V> {
    type Item = &'a (u64, V);
    type IntoIter = std::slice::Iter<'a, (u64, V)>;
    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

pub struct Keys<'a, V>(std::slice::Iter<'a, (u64, V)>);
impl<'a, V> Iterator for Keys<'a, V> {
    type Item = &'a u64;
    fn next(&mut self) -> Option<Self::Item> {
        match self.0.next() {
            Some((key, _)) => Some(key),
            None => None,
        }
    }
}

pub struct Values<'a, V>(std::slice::Iter<'a, (u64, V)>);
impl<'a, V> Iterator for Values<'a, V> {
    type Item = &'a V;
    fn next(&mut self) -> Option<Self::Item> {
        match self.0.next() {
            Some((_, value)) => Some(value),
            None => None,
        }
    }
}

pub struct ValuesMut<'a, V>(std::slice::IterMut<'a, (u64, V)>);
impl<'a, V> Iterator for ValuesMut<'a, V> {
    type Item = &'a mut V;
    fn next(&mut self) -> Option<Self::Item> {
        match self.0.next() {
            Some((_, value)) => Some(value),
            None => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SortedSet {
    entries: SortedMap<()>,
}

impl SortedSet {
    pub fn contains(&self, key: &u64) -> bool {
        self.entries.contains_key(key)
    }

    pub fn insert(&mut self, key: u64) -> bool {
        match self.entries.insert(key, ()) {
            Some(()) => false,
            None => true,
        }
    }

    pub fn iter(&self) -> Keys<'_, ()> {
        self.entries.keys()
    }
}
