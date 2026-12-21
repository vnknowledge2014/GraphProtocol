//! Immutable 2-level CHD-style minimal perfect hash symbol table for wait-free `O(1)`
//! operation/type/branch lookups bound to a snapshot generation
//! (`spec/20-adaptive-engine.md`, `OPT-011`, `INV-01`, `INV-02`).

use std::mem::size_of;

/// Dense generation-local interned symbol identifier (`OPT-011`, `INV-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SymbolId(pub u32);

/// Sentinel bucket value indicating a singleton bucket whose sole slot is stored directly in the
/// low bits of the seed word (`direct_slot = seed & !DIRECT_SLOT_TAG`).
const DIRECT_SLOT_TAG: u64 = 1_u64 << 63;

/// Sentinel bucket value indicating adversarial keys exceeded displacement seed attempts and are
/// stored in the sorted collision-free fallback slice.
const FALLBACK_SEED_TAG: u64 = u64::MAX;

/// Maximum deterministic displacement seeds attempted per bucket before routing to `fallback`.
const MAX_DISPLACEMENT_ATTEMPTS: u64 = 4_096;

/// Target average keys per first-level bucket.
const BUCKET_LOAD: usize = 4;

/// Sentinel stored in unoccupied second-level slots so misses short-circuit before string compare.
const EMPTY_SLOT_ID: u32 = u32::MAX;

/// Domain seed for the first-level bucket hash.
const H0_SEED: u64 = 0x517c_c1b7_2722_0a95;

#[inline]
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
const fn folded_mul(a: u64, b: u64) -> u64 {
    let prod = (a as u128).wrapping_mul(b as u128);
    (prod as u64) ^ ((prod >> 64) as u64)
}

#[inline]
fn hash_symbol(bytes: &[u8], seed: u64) -> u64 {
    let mut state = splitmix64(seed ^ (bytes.len() as u64));
    let (chunks, tail) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word = u64::from_le_bytes(*chunk);
        state = folded_mul(
            state ^ word.wrapping_add(0x9e37_79b9_7f4a_7c15),
            0xa076_1d64_78bd_642f,
        );
    }
    if !tail.is_empty() {
        let mut buf = [0_u8; 8];
        buf[..tail.len()].copy_from_slice(tail);
        let word = u64::from_le_bytes(buf);
        state = folded_mul(state ^ word, 0xe703_7ed1_a0b4_28db);
    }
    splitmix64(state ^ ((bytes.len() as u64).rotate_left(17)))
}

#[inline]
const fn fast_range(hash: u64, len: usize) -> usize {
    (((hash as u128).wrapping_mul(len as u128)) >> 64) as usize
}

#[inline]
const fn slot_hash(h0: u64, seed: u64, slot_count: usize) -> usize {
    fast_range(splitmix64(h0 ^ seed), slot_count)
}

/// Immutable minimal perfect hash symbol table constructed once at snapshot composition
/// (`OPT-011`, `INV-01`, `INV-02`).
///
/// Symbols are canonically sorted and deduplicated before assigning dense [`SymbolId`] indices,
/// guaranteeing deterministic numbering independent of input ordering. Lookup is lock-free and
/// `O(1)` with exact string verification so unknown keys always return `None`.
#[derive(Debug, Clone)]
pub struct SnapshotSymbolTable {
    symbols: Vec<String>,
    bucket_seeds: Vec<u64>,
    slots: Vec<SymbolId>,
    fallback: Vec<SymbolId>,
}

impl SnapshotSymbolTable {
    /// Builds an immutable [`SnapshotSymbolTable`] from an arbitrary slice of symbol strings.
    ///
    /// Duplicates are removed and symbols are sorted lexicographically so assigned [`SymbolId`]s
    /// are deterministic regardless of input order. Keys exceeding `u32::MAX` entries are ignored
    /// safely without panicking.
    #[must_use]
    pub fn build<S: AsRef<str>>(raw_symbols: &[S]) -> Self {
        let mut symbols: Vec<String> = raw_symbols.iter().map(|s| s.as_ref().to_owned()).collect();
        symbols.sort();
        symbols.dedup();
        if symbols.len() >= u32::MAX as usize {
            symbols.truncate((u32::MAX - 1) as usize);
        }
        let n = symbols.len();
        if n == 0 {
            return Self {
                symbols,
                bucket_seeds: Vec::new(),
                slots: Vec::new(),
                fallback: Vec::new(),
            };
        }

        // Slight load slack (1.25x) makes CHD displacement succeed rapidly across all buckets
        // (including tail buckets) while keeping lookup wait-free O(1) and compact.
        let slot_count = n.saturating_mul(5).div_ceil(4).max(n);
        let bucket_count = n.div_ceil(BUCKET_LOAD).max(1);
        let mut buckets: Vec<(usize, Vec<(u64, SymbolId)>)> =
            (0..bucket_count).map(|idx| (idx, Vec::new())).collect();

        for (idx, sym) in symbols.iter().enumerate() {
            let Ok(sym_u32) = u32::try_from(idx) else {
                break;
            };
            let h0 = hash_symbol(sym.as_bytes(), H0_SEED);
            let b_idx = fast_range(h0, bucket_count);
            if let Some(bucket) = buckets.get_mut(b_idx) {
                bucket.1.push((h0, SymbolId(sym_u32)));
            }
        }

        // CHD heuristic: place largest buckets first for rapid collision-free packing.
        buckets.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));

        let mut bucket_seeds = vec![0_u64; bucket_count];
        let mut slots = vec![SymbolId(EMPTY_SLOT_ID); slot_count];
        let mut occupied = vec![false; slot_count];
        let mut free_cursor = 0_usize;
        let mut fallback: Vec<SymbolId> = Vec::new();
        let mut trial_slots: Vec<usize> = Vec::new();

        for (bucket_idx, entries) in buckets {
            if entries.is_empty() {
                continue;
            }
            if entries.len() == 1 {
                while free_cursor < slot_count && occupied[free_cursor] {
                    free_cursor += 1;
                }
                if free_cursor < slot_count {
                    occupied[free_cursor] = true;
                    slots[free_cursor] = entries[0].1;
                    bucket_seeds[bucket_idx] = DIRECT_SLOT_TAG | (free_cursor as u64);
                    free_cursor += 1;
                } else {
                    bucket_seeds[bucket_idx] = FALLBACK_SEED_TAG;
                    fallback.push(entries[0].1);
                }
                continue;
            }

            let mut placed = false;
            for attempt in 0..MAX_DISPLACEMENT_ATTEMPTS {
                let seed = splitmix64(attempt.wrapping_add(1)) & !DIRECT_SLOT_TAG;
                if seed == FALLBACK_SEED_TAG {
                    continue;
                }
                trial_slots.clear();
                let mut ok = true;
                for &(h0, _) in &entries {
                    let s = slot_hash(h0, seed, slot_count);
                    if occupied[s] || trial_slots.contains(&s) {
                        ok = false;
                        break;
                    }
                    trial_slots.push(s);
                }
                if ok {
                    for (&s, &(_, sym_id)) in trial_slots.iter().zip(entries.iter()) {
                        occupied[s] = true;
                        slots[s] = sym_id;
                    }
                    bucket_seeds[bucket_idx] = seed;
                    placed = true;
                    break;
                }
            }

            if !placed {
                bucket_seeds[bucket_idx] = FALLBACK_SEED_TAG;
                for &(_, sym_id) in &entries {
                    fallback.push(sym_id);
                }
            }
        }

        // Sort fallback by canonical symbol string for O(log k) binary search lookup.
        fallback.sort_by_key(|a| a.0);

        symbols.shrink_to_fit();
        bucket_seeds.shrink_to_fit();
        slots.shrink_to_fit();
        fallback.shrink_to_fit();

        Self {
            symbols,
            bucket_seeds,
            slots,
            fallback,
        }
    }

    /// Resolves `symbol` to its generation-stable [`SymbolId`] in wait-free `O(1)` time (with
    /// sorted fallback for adversarial buckets), returning `None` if absent.
    #[must_use]
    pub fn lookup_id(&self, symbol: &str) -> Option<SymbolId> {
        let n = self.slots.len();
        if n == 0 || self.bucket_seeds.is_empty() {
            return None;
        }
        let h0 = hash_symbol(symbol.as_bytes(), H0_SEED);
        let bucket_idx = fast_range(h0, self.bucket_seeds.len());
        let seed = *self.bucket_seeds.get(bucket_idx)?;
        if seed == FALLBACK_SEED_TAG {
            let pos = self
                .fallback
                .binary_search_by(|id| {
                    let existing = self.symbols.get(id.0 as usize).map_or("", String::as_str);
                    existing.cmp(symbol)
                })
                .ok()?;
            return self.fallback.get(pos).copied();
        }
        let slot = if (seed & DIRECT_SLOT_TAG) != 0 {
            (seed & !DIRECT_SLOT_TAG) as usize
        } else {
            slot_hash(h0, seed, n)
        };
        let sym_id = *self.slots.get(slot)?;
        if sym_id.0 == EMPTY_SLOT_ID {
            return None;
        }
        let stored = self.symbols.get(sym_id.0 as usize)?;
        if stored.as_str() == symbol {
            Some(sym_id)
        } else {
            None
        }
    }

    /// Returns the canonical symbol string interned at `id`, or `None` if out of bounds.
    #[must_use]
    pub fn symbol_of(&self, id: SymbolId) -> Option<&str> {
        self.symbols.get(id.0 as usize).map(String::as_str)
    }

    /// Number of unique interned symbols.
    #[must_use]
    pub fn len(&self) -> usize {
        self.symbols.len()
    }

    /// Returns `true` when zero symbols are interned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.symbols.is_empty()
    }

    /// Number of symbols routed to the sorted collision-free fallback slice.
    #[must_use]
    pub fn fallback_count(&self) -> usize {
        self.fallback.len()
    }

    /// Heap memory footprint in bytes (symbol strings + MPHF tables + fallback slice).
    #[must_use]
    pub fn memory_bytes(&self) -> usize {
        let sym_bytes: usize = self
            .symbols
            .iter()
            .map(|s| s.capacity().saturating_add(size_of::<String>()))
            .sum();
        sym_bytes
            .saturating_add(self.bucket_seeds.len().saturating_mul(size_of::<u64>()))
            .saturating_add(self.slots.len().saturating_mul(size_of::<SymbolId>()))
            .saturating_add(self.fallback.len().saturating_mul(size_of::<SymbolId>()))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
mod tests {
    use super::*;

    // spec: OPT-011
    #[test]
    fn opt_011_symbol_table_bijection_determinism_and_miss_rejection() {
        let empty: &[&str] = &[];
        let empty_tbl = SnapshotSymbolTable::build(empty);
        assert!(empty_tbl.is_empty());
        assert_eq!(empty_tbl.len(), 0);
        assert_eq!(empty_tbl.lookup_id("op:billing.get"), None);
        assert_eq!(empty_tbl.symbol_of(SymbolId(0)), None);

        let mut inputs: Vec<String> = (0..1_000)
            .map(|i| format!("op:branch_{}.operation_{i:04}", i % 17))
            .collect();
        inputs.push("Query".to_owned());
        inputs.push("Mutation".to_owned());
        // Duplicates must be deduplicated cleanly.
        inputs.push("Query".to_owned());
        inputs.push("op:branch_0.operation_0000".to_owned());

        let mut reversed = inputs.clone();
        reversed.reverse();

        let tbl_a = SnapshotSymbolTable::build(&inputs);
        let tbl_b = SnapshotSymbolTable::build(&reversed);

        assert_eq!(tbl_a.len(), 1_002);
        assert_eq!(tbl_b.len(), 1_002);
        assert!(tbl_a.memory_bytes() > 0);
        assert_eq!(tbl_a.fallback_count(), 0);

        let mut seen_ids = std::collections::HashSet::new();
        for sym in &inputs {
            let id_a = tbl_a.lookup_id(sym).expect("present in tbl_a");
            let id_b = tbl_b.lookup_id(sym).expect("present in tbl_b");
            assert_eq!(id_a, id_b, "deterministic SymbolId across input orders");
            assert_eq!(tbl_a.symbol_of(id_a), Some(sym.as_str()));
            seen_ids.insert(id_a);
        }
        assert_eq!(seen_ids.len(), tbl_a.len(), "bijection without collisions");

        for missing in [
            "",
            "op:branch_0.operation_9999",
            "Subscription",
            "query",
            "op:branch_1.operation_0000",
        ] {
            assert_eq!(tbl_a.lookup_id(missing), None, "miss must return None");
        }
        assert_eq!(tbl_a.symbol_of(SymbolId(tbl_a.len() as u32)), None);
    }
}
