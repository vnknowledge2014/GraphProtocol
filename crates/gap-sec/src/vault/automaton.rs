//! Pure-Rust, `#![forbid(unsafe_code)]`, flat-array Aho-Corasick leftmost-longest automaton
//! for exact registered secret redaction (`OPT-008`, `SEC-042`, `INV-02`, `INV-15`).
//!
//! Construction sorts unique non-empty secret patterns lexicographically so trie edges per state
//! are stored in sorted CSR arrays without per-node heap allocations or hash maps. Small automata
//! (`state_count * num_classes <= MAX_DENSE_CELLS`) additionally compile a byte-class-compressed
//! dense DFA transition table for single-load-per-byte scanning in the common non-pending state.
//! Larger automata stay in compact flat CSR arrays while preserving linear-time root skipping via
//! a 256-bit first-byte bitmap (`[u64; 4]`) and an 8 KiB 2-byte prefix bitmap (`Box<[u64; 1024]>`).

use std::borrow::Cow;
use std::collections::VecDeque;
use std::fmt;

use zeroize::Zeroize;

/// Maximum dense DFA transition table size (`2,097,152 * 4B = 8 MiB`).
const MAX_DENSE_CELLS: usize = 2_097_152;

/// Sentinel index for linked-list trie construction.
const NONE_IDX: u32 = u32::MAX;

#[inline]
const fn has_zero_byte(x: u64) -> bool {
    (x.wrapping_sub(0x0101_0101_0101_0101) & !x & 0x8080_8080_8080_8080) != 0
}

#[inline]
const fn repeat_byte(b: u8) -> u64 {
    u64::from_ne_bytes([b; 8])
}

#[inline]
fn find_rare_first_byte_swar(
    bytes: &[u8],
    start: usize,
    needles: [u8; 3],
    len: u8,
) -> Option<usize> {
    let hay = bytes.get(start..)?;
    let (chunks, tail) = hay.as_chunks::<8>();
    match len {
        1 => {
            let n0 = needles[0];
            let m0 = repeat_byte(n0);
            for (ci, chunk) in chunks.iter().enumerate() {
                if has_zero_byte(u64::from_ne_bytes(*chunk) ^ m0) {
                    for (j, &b) in chunk.iter().enumerate() {
                        if b == n0 {
                            return Some(start + ci * 8 + j);
                        }
                    }
                }
            }
            let base = start + chunks.len() * 8;
            for (j, &b) in tail.iter().enumerate() {
                if b == n0 {
                    return Some(base + j);
                }
            }
            None
        }
        2 => {
            let (n0, n1) = (needles[0], needles[1]);
            let (m0, m1) = (repeat_byte(n0), repeat_byte(n1));
            for (ci, chunk) in chunks.iter().enumerate() {
                let w = u64::from_ne_bytes(*chunk);
                if has_zero_byte(w ^ m0) || has_zero_byte(w ^ m1) {
                    for (j, &b) in chunk.iter().enumerate() {
                        if b == n0 || b == n1 {
                            return Some(start + ci * 8 + j);
                        }
                    }
                }
            }
            let base = start + chunks.len() * 8;
            for (j, &b) in tail.iter().enumerate() {
                if b == n0 || b == n1 {
                    return Some(base + j);
                }
            }
            None
        }
        3 => {
            let (n0, n1, n2) = (needles[0], needles[1], needles[2]);
            let (m0, m1, m2) = (repeat_byte(n0), repeat_byte(n1), repeat_byte(n2));
            for (ci, chunk) in chunks.iter().enumerate() {
                let w = u64::from_ne_bytes(*chunk);
                if has_zero_byte(w ^ m0) || has_zero_byte(w ^ m1) || has_zero_byte(w ^ m2) {
                    for (j, &b) in chunk.iter().enumerate() {
                        if b == n0 || b == n1 || b == n2 {
                            return Some(start + ci * 8 + j);
                        }
                    }
                }
            }
            let base = start + chunks.len() * 8;
            for (j, &b) in tail.iter().enumerate() {
                if b == n0 || b == n1 || b == n2 {
                    return Some(base + j);
                }
            }
            None
        }
        _ => None,
    }
}

/// Optional compressed-alphabet dense DFA for the common `best.is_none()` scan path.
struct DenseDfa {
    num_classes: usize,
    byte_classes: [u8; 256],
    trans: Box<[u32]>,
}

impl Drop for DenseDfa {
    fn drop(&mut self) {
        self.byte_classes.zeroize();
        self.trans.zeroize();
    }
}

/// Immutable compiled Aho-Corasick automaton with leftmost-longest match replacement semantics
/// (`OPT-008`, `SEC-042`, `INV-02`).
pub struct CompiledSecretAutomaton {
    pattern_count: usize,
    min_pattern_len: usize,
    rare_first_bytes: [u8; 3],
    rare_first_len: u8,
    first_byte_mask: [u64; 4],
    prefix2_mask: Box<[u64; 1024]>,
    root_next: [u32; 256],
    edge_offsets: Box<[u32]>,
    edge_bytes: Box<[u8]>,
    edge_targets: Box<[u32]>,
    depth: Box<[u32]>,
    fail: Box<[u32]>,
    match_len: Box<[u32]>,
    terminal_longest: Box<[bool]>,
    dense: Option<DenseDfa>,
}

impl fmt::Debug for CompiledSecretAutomaton {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledSecretAutomaton")
            .field("pattern_count", &self.pattern_count)
            .field("state_count", &self.depth.len())
            .field("min_pattern_len", &self.min_pattern_len)
            .field("is_dense_dfa", &self.dense.is_some())
            .finish()
    }
}

impl Drop for CompiledSecretAutomaton {
    fn drop(&mut self) {
        self.rare_first_bytes.zeroize();
        self.first_byte_mask.zeroize();
        self.prefix2_mask.as_mut_slice().zeroize();
        self.root_next.zeroize();
        self.edge_bytes.zeroize();
        self.edge_targets.zeroize();
        self.fail.zeroize();
        self.match_len.zeroize();
    }
}

impl Default for CompiledSecretAutomaton {
    fn default() -> Self {
        Self::empty()
    }
}

impl CompiledSecretAutomaton {
    /// Returns an empty automaton that leaves all inputs untouched in `O(1)`.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            pattern_count: 0,
            min_pattern_len: 0,
            rare_first_bytes: [0_u8; 3],
            rare_first_len: 0,
            first_byte_mask: [0_u64; 4],
            prefix2_mask: Box::new([0_u64; 1024]),
            root_next: [0_u32; 256],
            edge_offsets: Box::new([0, 0]),
            edge_bytes: Box::new([]),
            edge_targets: Box::new([]),
            depth: Box::new([0]),
            fail: Box::new([0]),
            match_len: Box::new([0]),
            terminal_longest: Box::new([false]),
            dense: None,
        }
    }

    /// Compiles an immutable automaton from an iterator of UTF-8 secret patterns.
    ///
    /// Empty and duplicate patterns are ignored. Returns `None` only if the total trie state count
    /// would exceed `u32::MAX - 1`, allowing callers to fall back without silently dropping secrets.
    #[must_use]
    pub fn try_build<'a>(patterns: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        let mut sorted: Vec<&'a [u8]> = patterns
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(str::as_bytes)
            .collect();
        if sorted.is_empty() {
            return Some(Self::empty());
        }
        sorted.sort_unstable();
        sorted.dedup();

        let pattern_count = sorted.len();
        let min_pattern_len = sorted.iter().map(|p| p.len()).min().unwrap_or(0);
        let mut prefix2_mask = Box::new([0_u64; 1024]);
        if min_pattern_len >= 2 {
            for pattern in &sorted {
                if let (Some(&b0), Some(&b1)) = (pattern.first(), pattern.get(1)) {
                    let pair = (usize::from(b0) << 8) | usize::from(b1);
                    prefix2_mask[pair >> 6] |= 1_u64 << (pair & 63);
                }
            }
        }

        // First-child / last-child / next-sibling flat pools avoid per-node heap allocations.
        // Because `sorted` is in lexicographical order, every newly inserted outgoing edge byte
        // for a state is guaranteed to be >= that state's current `last_child` edge byte.
        let estimated_states = sorted
            .iter()
            .fold(1_usize, |acc, p| acc.saturating_add(p.len().min(64)));
        let mut first_child = Vec::with_capacity(estimated_states);
        let mut last_child = Vec::with_capacity(estimated_states);
        let mut next_sibling = Vec::with_capacity(estimated_states);
        let mut parent_byte = Vec::with_capacity(estimated_states);
        let mut depth = Vec::with_capacity(estimated_states);
        let mut match_len = Vec::with_capacity(estimated_states);

        // State 0 is the trie root.
        first_child.push(NONE_IDX);
        last_child.push(NONE_IDX);
        next_sibling.push(NONE_IDX);
        parent_byte.push(0_u8);
        depth.push(0_u32);
        match_len.push(0_u32);

        for pattern in &sorted {
            let mut cur = 0_usize;
            for &b in *pattern {
                let tail = *last_child.get(cur)?;
                if tail != NONE_IDX && *parent_byte.get(tail as usize)? == b {
                    cur = tail as usize;
                    continue;
                }
                let next_id = u32::try_from(depth.len()).ok()?;
                if next_id == NONE_IDX {
                    return None;
                }
                let next_depth = depth.get(cur)?.checked_add(1)?;
                first_child.push(NONE_IDX);
                last_child.push(NONE_IDX);
                next_sibling.push(NONE_IDX);
                parent_byte.push(b);
                depth.push(next_depth);
                match_len.push(0_u32);

                if tail == NONE_IDX {
                    *first_child.get_mut(cur)? = next_id;
                } else {
                    *next_sibling.get_mut(tail as usize)? = next_id;
                }
                *last_child.get_mut(cur)? = next_id;
                cur = next_id as usize;
            }
            let pat_len = u32::try_from(pattern.len()).ok()?;
            *match_len.get_mut(cur)? = pat_len;
        }

        let state_count = depth.len();
        let edge_count = state_count.checked_sub(1)?;
        let mut edge_offsets = Vec::with_capacity(state_count.checked_add(1)?);
        let mut edge_bytes = Vec::with_capacity(edge_count);
        let mut edge_targets = Vec::with_capacity(edge_count);

        for s in 0..state_count {
            let off = u32::try_from(edge_bytes.len()).ok()?;
            edge_offsets.push(off);
            let mut child = *first_child.get(s)?;
            while child != NONE_IDX {
                let c = child as usize;
                edge_bytes.push(*parent_byte.get(c)?);
                edge_targets.push(child);
                child = *next_sibling.get(c)?;
            }
        }
        edge_offsets.push(u32::try_from(edge_bytes.len()).ok()?);

        // Release construction-only linked-list vectors before allocating BFS/DFA tables.
        drop(first_child);
        drop(last_child);
        drop(next_sibling);
        drop(parent_byte);

        let mut first_byte_mask = [0_u64; 4];
        let mut root_next = [0_u32; 256];
        let mut fail = vec![0_u32; state_count];
        let mut bfs_order = Vec::with_capacity(edge_count);
        let mut queue = VecDeque::new();

        let mut rare_first_bytes = [0_u8; 3];
        let mut rare_first_len = 0_u8;
        let root_start = *edge_offsets.first()? as usize;
        let root_end = *edge_offsets.get(1)? as usize;
        for (&b, &target) in edge_bytes
            .get(root_start..root_end)?
            .iter()
            .zip(edge_targets.get(root_start..root_end)?)
        {
            if rare_first_len < 3 {
                rare_first_bytes[usize::from(rare_first_len)] = b;
                rare_first_len += 1;
            } else {
                rare_first_len = 4;
            }
            let word_idx = usize::from(b >> 6);
            first_byte_mask[word_idx] |= 1_u64 << (b & 63);
            root_next[usize::from(b)] = target;
            queue.push_back(target as usize);
            bfs_order.push(target as usize);
        }

        while let Some(u) = queue.pop_front() {
            let start = *edge_offsets.get(u)? as usize;
            let end = *edge_offsets.get(u + 1)? as usize;
            let fail_u = *fail.get(u)? as usize;
            for idx in start..end {
                let b = *edge_bytes.get(idx)?;
                let v = *edge_targets.get(idx)? as usize;
                let mut f = fail_u;
                let fv = loop {
                    if f == 0 {
                        break root_next[usize::from(b)] as usize;
                    }
                    if let Some(child) = csr_child(&edge_offsets, &edge_bytes, &edge_targets, f, b)
                    {
                        break child;
                    }
                    f = *fail.get(f)? as usize;
                };
                *fail.get_mut(v)? = u32::try_from(fv).ok()?;
                let inherited = *match_len.get(fv)?;
                let slot = match_len.get_mut(v)?;
                if inherited > *slot {
                    *slot = inherited;
                }
                queue.push_back(v);
                bfs_order.push(v);
            }
        }

        let mut terminal_longest = vec![false; state_count];
        for s in 0..state_count {
            let ml = *match_len.get(s)?;
            if ml > 0 {
                let has_children = *edge_offsets.get(s)? < *edge_offsets.get(s + 1)?;
                let fail_depth = *depth.get(*fail.get(s)? as usize)?;
                if !has_children && fail_depth < ml {
                    *terminal_longest.get_mut(s)? = true;
                }
            }
        }

        let dense = try_build_dense_dfa(
            state_count,
            &root_next,
            &edge_offsets,
            &edge_bytes,
            &edge_targets,
            &fail,
            &bfs_order,
        );

        Some(Self {
            pattern_count,
            min_pattern_len,
            rare_first_bytes,
            rare_first_len,
            first_byte_mask,
            prefix2_mask,
            root_next,
            edge_offsets: edge_offsets.into_boxed_slice(),
            edge_bytes: edge_bytes.into_boxed_slice(),
            edge_targets: edge_targets.into_boxed_slice(),
            depth: depth.into_boxed_slice(),
            fail: fail.into_boxed_slice(),
            match_len: match_len.into_boxed_slice(),
            terminal_longest: terminal_longest.into_boxed_slice(),
            dense,
        })
    }

    /// Returns the number of distinct non-empty patterns compiled into this automaton.
    #[must_use]
    pub const fn pattern_count(&self) -> usize {
        self.pattern_count
    }

    /// Returns `true` when the automaton contains no patterns.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pattern_count == 0
    }

    /// Returns the number of trie states in this automaton.
    #[must_use]
    pub fn state_count(&self) -> usize {
        self.depth.len()
    }

    /// Returns `true` when the dense byte-class-compressed DFA transition table is active.
    #[must_use]
    pub const fn is_dense_dfa(&self) -> bool {
        self.dense.is_some()
    }

    /// Replaces all non-overlapping leftmost-longest matches in `input` with `replacement`.
    ///
    /// Returns [`Cow::Borrowed`] with zero heap allocation when no pattern matches.
    #[must_use]
    pub fn replace_all_cow<'a>(&self, input: &'a str, replacement: &str) -> Cow<'a, str> {
        let bytes = input.as_bytes();
        if self.pattern_count == 0 || bytes.len() < self.min_pattern_len {
            return Cow::Borrowed(input);
        }

        let mut out: Option<String> = None;
        let mut emit_from = 0_usize;
        let mut cursor = 0_usize;
        let mut state = 0_usize;
        let mut best: Option<(usize, usize)> = None;

        loop {
            while cursor < bytes.len() {
                if let Some((bs, be)) = best {
                    let b = bytes[cursor];
                    let mut cur = state;
                    let mut next_state = None;
                    while cur != 0 && cursor.saturating_sub(self.depth_of(cur)) <= bs {
                        if let Some(child) = self.trie_child(cur, b) {
                            next_state = Some(child);
                            break;
                        }
                        cur = self.fail_of(cur);
                    }
                    if let Some(next) = next_state {
                        let ml = self.match_len_of(next);
                        if ml > 0 {
                            let cand_end = cursor + 1;
                            let cand_start = cand_end - ml;
                            if cand_start < bs || (cand_start == bs && cand_end > be) {
                                best = Some((cand_start, cand_end));
                            }
                        }
                        state = next;
                        cursor += 1;
                    } else {
                        let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                        if let Some(prefix) = input.get(emit_from..bs) {
                            buf.push_str(prefix);
                        }
                        buf.push_str(replacement);
                        emit_from = be;
                        cursor = be;
                        state = 0;
                        best = None;
                    }
                } else {
                    if state == 0 {
                        if self.rare_first_len >= 1 && self.rare_first_len <= 3 {
                            let mut no_hit = false;
                            loop {
                                let Some(hit) = find_rare_first_byte_swar(
                                    bytes,
                                    cursor,
                                    self.rare_first_bytes,
                                    self.rare_first_len,
                                ) else {
                                    cursor = bytes.len();
                                    no_hit = true;
                                    break;
                                };
                                cursor = hit;
                                if self.min_pattern_len >= 2 {
                                    if cursor + 1 >= bytes.len() {
                                        cursor = bytes.len();
                                        no_hit = true;
                                        break;
                                    }
                                    if self.starts_pattern_pair(bytes[cursor], bytes[cursor + 1]) {
                                        break;
                                    }
                                    cursor += 1;
                                } else {
                                    break;
                                }
                            }
                            if no_hit {
                                break;
                            }
                        } else if self.min_pattern_len >= 2 {
                            while cursor + 1 < bytes.len()
                                && (!self.starts_pattern(bytes[cursor])
                                    || !self.starts_pattern_pair(bytes[cursor], bytes[cursor + 1]))
                            {
                                cursor += 1;
                            }
                            if cursor + 1 >= bytes.len() {
                                break;
                            }
                        } else {
                            while cursor < bytes.len() && !self.starts_pattern(bytes[cursor]) {
                                cursor += 1;
                            }
                            if cursor >= bytes.len() {
                                break;
                            }
                        }
                    }
                    let next = self.next_state_fast(state, bytes[cursor]);
                    let ml = self.match_len_of(next);
                    if ml > 0 {
                        let cand_end = cursor + 1;
                        let cand_start = cand_end - ml;
                        if self.is_terminal_longest(next) {
                            let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                            if let Some(prefix) = input.get(emit_from..cand_start) {
                                buf.push_str(prefix);
                            }
                            buf.push_str(replacement);
                            emit_from = cand_end;
                            cursor = cand_end;
                            state = 0;
                            continue;
                        }
                        best = Some((cand_start, cand_end));
                    }
                    state = next;
                    cursor += 1;
                }
            }

            if let Some((bs, be)) = best.take() {
                let buf = out.get_or_insert_with(|| String::with_capacity(input.len()));
                if let Some(prefix) = input.get(emit_from..bs) {
                    buf.push_str(prefix);
                }
                buf.push_str(replacement);
                emit_from = be;
                cursor = be;
                state = 0;
                continue;
            }
            break;
        }

        match out {
            None => Cow::Borrowed(input),
            Some(mut buf) => {
                if let Some(tail) = input.get(emit_from..) {
                    buf.push_str(tail);
                }
                Cow::Owned(buf)
            }
        }
    }

    #[inline]
    fn starts_pattern(&self, b: u8) -> bool {
        let word = self.first_byte_mask[usize::from(b >> 6)];
        (word & (1_u64 << (b & 63))) != 0
    }

    #[inline]
    fn starts_pattern_pair(&self, b0: u8, b1: u8) -> bool {
        let pair = (usize::from(b0) << 8) | usize::from(b1);
        let word = self.prefix2_mask[pair >> 6];
        (word & (1_u64 << (pair & 63))) != 0
    }

    #[inline]
    fn next_state_fast(&self, state: usize, byte: u8) -> usize {
        if let Some(dense) = &self.dense {
            let class = usize::from(dense.byte_classes[usize::from(byte)]);
            return dense
                .trans
                .get(state * dense.num_classes + class)
                .copied()
                .unwrap_or(0) as usize;
        }
        let mut cur = state;
        loop {
            if cur == 0 {
                return self.root_next[usize::from(byte)] as usize;
            }
            if let Some(child) = self.trie_child(cur, byte) {
                return child;
            }
            cur = self.fail_of(cur);
        }
    }

    #[inline]
    fn trie_child(&self, state: usize, byte: u8) -> Option<usize> {
        if state == 0 {
            let next = self.root_next[usize::from(byte)];
            return (next != 0).then_some(next as usize);
        }
        csr_child(
            &self.edge_offsets,
            &self.edge_bytes,
            &self.edge_targets,
            state,
            byte,
        )
    }

    #[inline]
    fn depth_of(&self, state: usize) -> usize {
        self.depth.get(state).copied().unwrap_or(0) as usize
    }

    #[inline]
    fn fail_of(&self, state: usize) -> usize {
        self.fail.get(state).copied().unwrap_or(0) as usize
    }

    #[inline]
    fn match_len_of(&self, state: usize) -> usize {
        self.match_len.get(state).copied().unwrap_or(0) as usize
    }

    #[inline]
    fn is_terminal_longest(&self, state: usize) -> bool {
        self.terminal_longest.get(state).copied().unwrap_or(false)
    }
}

#[inline]
fn csr_child(
    edge_offsets: &[u32],
    edge_bytes: &[u8],
    edge_targets: &[u32],
    state: usize,
    byte: u8,
) -> Option<usize> {
    let start = *edge_offsets.get(state)? as usize;
    let end = *edge_offsets.get(state + 1)? as usize;
    let bytes = edge_bytes.get(start..end)?;
    if bytes.len() <= 16 {
        for (idx, &eb) in bytes.iter().enumerate() {
            if eb == byte {
                return edge_targets.get(start + idx).map(|&t| t as usize);
            }
            if eb > byte {
                return None;
            }
        }
        None
    } else {
        let idx = bytes.binary_search(&byte).ok()?;
        edge_targets.get(start + idx).map(|&t| t as usize)
    }
}

fn try_build_dense_dfa(
    state_count: usize,
    root_next: &[u32; 256],
    edge_offsets: &[u32],
    edge_bytes: &[u8],
    edge_targets: &[u32],
    fail: &[u32],
    bfs_order: &[usize],
) -> Option<DenseDfa> {
    let mut used = [false; 256];
    for &b in edge_bytes {
        used[usize::from(b)] = true;
    }
    let mut byte_classes = [0_u8; 256];
    // Class 0 represents all bytes absent from every pattern (always transitions to root).
    let mut num_classes = 1_usize;
    for (byte, &is_used) in used.iter().enumerate() {
        if is_used {
            let class_id = u8::try_from(num_classes).ok()?;
            byte_classes[byte] = class_id;
            num_classes = num_classes.checked_add(1)?;
        }
    }

    let cells = state_count.checked_mul(num_classes)?;
    if cells > MAX_DENSE_CELLS {
        return None;
    }

    let mut trans = vec![0_u32; cells];
    for (byte, &class_id) in byte_classes.iter().enumerate() {
        if class_id != 0 {
            let slot = trans.get_mut(usize::from(class_id))?;
            *slot = root_next[byte];
        }
    }

    // `bfs_order` visits states in non-decreasing depth order, so `fail[u]`'s row is finalized
    // before row `u` is populated.
    for &u in bfs_order {
        let fail_u = *fail.get(u)? as usize;
        let src_start = fail_u.checked_mul(num_classes)?;
        let src_end = src_start.checked_add(num_classes)?;
        let dst_start = u.checked_mul(num_classes)?;
        trans.copy_within(src_start..src_end, dst_start);

        let edge_start = *edge_offsets.get(u)? as usize;
        let edge_end = *edge_offsets.get(u + 1)? as usize;
        for (&b, &target) in edge_bytes
            .get(edge_start..edge_end)?
            .iter()
            .zip(edge_targets.get(edge_start..edge_end)?)
        {
            let class = usize::from(byte_classes[usize::from(b)]);
            let slot = trans.get_mut(dst_start + class)?;
            *slot = target;
        }
    }

    Some(DenseDfa {
        num_classes,
        byte_classes,
        trans: trans.into_boxed_slice(),
    })
}
