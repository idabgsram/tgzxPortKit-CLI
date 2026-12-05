//! Target pool + equivalence projection + reference correction.
//!
//! This is the phase-3 machinery: after `apply.rs` writes the
//! equivalence + extra_data + raw_delta stages, a final pass
//! rewrites PC-relative references inside the element so they
//! point at their new-image targets.
//!
//! # Algorithm (matches Chromium `zucchini_apply.cc` intent)
//!
//! 1. Extract references from `old` image → `old_refs`.
//! 2. Build `old_target_pool` = sorted unique set of old_ref.target.
//! 3. Build `new_target_pool` = sort_unique(
//!        project_through_equivs(old_target_pool) ∪ reference_pools_extras
//!    ).
//! 4. Extract references from the partially-applied `new` buffer →
//!    `new_refs`.
//! 5. For each new_ref in file-offset order:
//!      a. Reverse-map its location: `new_off → old_off` via the
//!         equivalence containing it.
//!      b. Look up the old_ref at `old_off`. Its `old_target` is
//!         what we'll use as a baseline.
//!      c. Predicted target = project(old_ref.old_target). Predicted
//!         label = new_target_pool.label_of(predicted_target).
//!      d. Read one signed varint from `reference_delta`; actual
//!         label = predicted_label + delta.
//!      e. Actual target = new_target_pool.target_at(actual_label).
//!      f. Re-encode the instruction at `new_off` so it points at
//!         `actual_target`.
//!
//! # Assumptions (flagged for later verification vs Chromium)
//!
//! * AArch64 ELF uses a **single pool** for all three reference
//!   groups (Immd14/19/26). We concatenate refs from all types
//!   into one location-sorted stream, one pool, one label space.
//! * `reference_pools` stream encodes extra target file offsets as
//!   delta-encoded varuints (relative to the previous extra target),
//!   one entry per pool, header = varuint(count).
//! * `reference_delta` stream is one signed varint per new_ref, in
//!   the same order new_refs are enumerated (file-offset ascending
//!   across all types in a pool).
//!
//! Any of these assumptions may be wrong vs Chromium's bit-exact
//! format — if patch decoding fails on the AOSP sample, this is
//! the first place to audit.

use super::aarch64::{self, AArch64Ref, Imm};
use super::elf::Elf64;
use super::patch::ZucchiniError;
use super::varint::{read_varint, read_varuint};

/// Sorted, deduplicated set of reference targets (file offsets).
/// A "label" is just the index into this sorted list.
#[derive(Debug, Clone, Default)]
pub struct TargetPool {
    pub targets: Vec<u64>,
}

impl TargetPool {
    pub fn from_sorted_unique(mut v: Vec<u64>) -> Self {
        v.sort_unstable();
        v.dedup();
        TargetPool { targets: v }
    }

    /// Label of a target; None if not present.
    pub fn label_of(&self, target: u64) -> Option<usize> {
        self.targets.binary_search(&target).ok()
    }

    /// Label of the target nearest to `t` (Chromium's
    /// `KeyForNearestOffset`). For an empty pool returns None.
    /// Ties break toward the lower label.
    pub fn label_of_nearest(&self, t: u64) -> Option<usize> {
        if self.targets.is_empty() {
            return None;
        }
        match self.targets.binary_search(&t) {
            Ok(i) => Some(i),
            Err(i) => {
                if i == 0 {
                    Some(0)
                } else if i == self.targets.len() {
                    Some(self.targets.len() - 1)
                } else {
                    let lo = self.targets[i - 1];
                    let hi = self.targets[i];
                    if t - lo <= hi - t { Some(i - 1) } else { Some(i) }
                }
            }
        }
    }

    /// Target at a given label; None if out of range.
    pub fn target_at(&self, label: usize) -> Option<u64> {
        self.targets.get(label).copied()
    }

    pub fn len(&self) -> usize {
        self.targets.len()
    }
}

/// One equivalence as needed for target projection — the
/// element-local fields in `apply.rs` are element-local byte
/// offsets; for reference correction we work with file-offset
/// ranges (which is element_local + elem_hdr.{old,new}_offset).
#[derive(Debug, Clone, Copy)]
pub struct FileEquivalence {
    pub src_file_off: u64,
    pub dst_file_off: u64,
    pub length: u64,
}

impl FileEquivalence {
    pub fn contains_old(&self, o: u64) -> bool {
        o >= self.src_file_off && o < self.src_file_off + self.length
    }

    pub fn contains_new(&self, n: u64) -> bool {
        n >= self.dst_file_off && n < self.dst_file_off + self.length
    }

    /// Project an old-image file offset to its new-image file
    /// offset, if it falls inside this equivalence.
    pub fn project_forward(&self, old_off: u64) -> Option<u64> {
        if self.contains_old(old_off) {
            Some(self.dst_file_off + (old_off - self.src_file_off))
        } else {
            None
        }
    }

    /// Reverse-project a new-image file offset to its old-image
    /// file offset.
    pub fn project_backward(&self, new_off: u64) -> Option<u64> {
        if self.contains_new(new_off) {
            Some(self.src_file_off + (new_off - self.dst_file_off))
        } else {
            None
        }
    }
}

/// Index an array of equivalences for fast lookup.
#[derive(Debug, Clone)]
pub struct EquivalenceIndex {
    pub equivs: Vec<FileEquivalence>,
    // equivs sorted by src for forward projection, by dst for reverse.
    by_src: Vec<usize>,
    by_dst: Vec<usize>,
}

impl EquivalenceIndex {
    pub fn new(equivs: Vec<FileEquivalence>) -> Self {
        let mut by_src: Vec<usize> = (0..equivs.len()).collect();
        let mut by_dst: Vec<usize> = (0..equivs.len()).collect();
        by_src.sort_by_key(|&i| equivs[i].src_file_off);
        by_dst.sort_by_key(|&i| equivs[i].dst_file_off);
        EquivalenceIndex {
            equivs,
            by_src,
            by_dst,
        }
    }

    /// Forward projection using binary search on by_src.
    pub fn project_forward(&self, old_off: u64) -> Option<u64> {
        let pos = self
            .by_src
            .partition_point(|&i| self.equivs[i].src_file_off <= old_off);
        if pos == 0 {
            return None;
        }
        self.equivs[self.by_src[pos - 1]].project_forward(old_off)
    }

    /// Reverse projection using binary search on by_dst.
    pub fn project_backward(&self, new_off: u64) -> Option<u64> {
        let pos = self
            .by_dst
            .partition_point(|&i| self.equivs[i].dst_file_off <= new_off);
        if pos == 0 {
            return None;
        }
        self.equivs[self.by_dst[pos - 1]].project_backward(new_off)
    }
}

/// Decode the `reference_pools` stream as sequentially-delta-coded
/// target file offsets. One pool only (AArch64-ELF convention).
///
/// Wire format (our assumption): varuint(count), then `count`
/// varuints each = (target - prev_target). Empty stream = 0 extras.
pub fn decode_reference_pools(stream: &[u8]) -> Result<Vec<u64>, ZucchiniError> {
    // Chromium's `TargetSource` is an open-ended stream: read
    // delta-varuints until EOF. No count prefix.
    let mut cur = 0usize;
    let mut out = Vec::new();
    let mut prev = 0u64;
    while cur < stream.len() {
        let (delta, used) = read_varuint(&stream[cur..]).map_err(|e| {
            ZucchiniError::Decode(format!("reference_pools entry: {:?}", e))
        })?;
        cur += used;
        prev = prev
            .checked_add(delta)
            .ok_or_else(|| ZucchiniError::Decode("reference_pools delta overflow".into()))?;
        out.push(prev);
    }
    Ok(out)
}

/// Project every target in `old_pool` through `equivs` to its
/// new-image file offset. Targets that fall outside all
/// equivalences are dropped.
pub fn project_pool(old_pool: &TargetPool, equivs: &EquivalenceIndex) -> Vec<u64> {
    old_pool
        .targets
        .iter()
        .filter_map(|&t| equivs.project_forward(t))
        .collect()
}

/// Build the new target pool = sorted_unique(projected ∪ extras).
pub fn build_new_pool(projected: Vec<u64>, extras: Vec<u64>) -> TargetPool {
    let mut all = projected;
    all.extend(extras);
    TargetPool::from_sorted_unique(all)
}

/// Apply the reference-correction stage to a partially-built new
/// element buffer. Mutates `new_elem` in place — instructions at
/// reference locations get their immediates rewritten so they point
/// at the correct new-image targets.
///
/// Arguments:
/// * `new_elem` — buffer holding the element's new-image bytes,
///   *not yet* reference-corrected. Already has equivalence-copy,
///   extra_data, and raw_delta applied.
/// * `new_elem_file_off` — file offset of `new_elem[0]` inside the
///   overall new image. References' file_offset values are
///   relative to the whole image; we subtract this to index into
///   `new_elem`.
/// * `old_refs`, `new_refs` — reference lists, pre-extracted.
/// * `old_pool`, `new_pool` — sorted target pools.
/// * `equivs` — equivalence map (file-offset form).
/// * `reference_delta` — stream of signed varints, one per new ref.
pub fn apply_reference_correction(
    new_elem: &mut [u8],
    new_elem_file_off: u64,
    old_refs: &[AArch64Ref],
    new_refs: &[AArch64Ref],
    new_pool: &TargetPool,
    equivs: &EquivalenceIndex,
    reference_delta: &[u8],
) -> Result<(), ZucchiniError> {
    let mut delta_cur = 0usize;

    // Build a map: old_file_offset → AArch64Ref for fast lookup.
    // Using a sorted array + binary search keeps allocations down.
    let mut old_by_loc: Vec<&AArch64Ref> = old_refs.iter().collect();
    old_by_loc.sort_by_key(|r| r.file_offset);
    let old_locs: Vec<u64> = old_by_loc.iter().map(|r| r.file_offset).collect();

    // Chromium iterates references by **file location** across
    // all types in a pool, not grouped by type. The
    // `reference_delta` stream follows the same order.
    let mut by_loc: Vec<&AArch64Ref> = new_refs.iter().collect();
    by_loc.sort_by_key(|r| r.file_offset);

    for new_ref in by_loc {
        // Read one signed varint delta per new ref.
        let (delta, used) = read_varint(&reference_delta[delta_cur..]).map_err(|e| {
            ZucchiniError::Decode(format!("reference_delta varint: {:?}", e))
        })?;
        delta_cur += used;

        // Compute predicted label (`KeyForNearestOffset` in
        // Chromium). Chain: reverse-map new→old to find the old
        // ref, then forward-project its target; snap to the
        // nearest key in the new pool. If any step fails, the
        // predicted label defaults to 0.
        let predicted_label: usize = (|| -> Option<usize> {
            let old_loc = equivs.project_backward(new_ref.file_offset)?;
            let idx = old_locs.binary_search(&old_loc).ok()?;
            let old_ref = old_by_loc[idx];
            let pt = equivs.project_forward(old_ref.target)?;
            new_pool.label_of_nearest(pt)
        })()
        .unwrap_or(0);

        let actual_label_i = predicted_label as i64 + delta;
        if actual_label_i < 0 || actual_label_i as usize >= new_pool.len() {
            return Err(ZucchiniError::Decode(format!(
                "ref label out of range: predicted={} delta={} pool_size={}",
                predicted_label,
                delta,
                new_pool.len()
            )));
        }
        let actual_target = new_pool
            .target_at(actual_label_i as usize)
            .expect("bounds checked");

        // Re-encode instruction: same PC, new target.
        let local_off = (new_ref.file_offset - new_elem_file_off) as usize;
        if local_off + 4 > new_elem.len() {
            return Err(ZucchiniError::Decode(format!(
                "ref local offset {} beyond new_elem {}",
                local_off,
                new_elem.len()
            )));
        }
        let word = u32::from_le_bytes(new_elem[local_off..local_off + 4].try_into().unwrap());
        // The pc_va to pass `aarch64::encode` is derivative of the
        // new image layout. Since our references are stored in
        // file-offset terms throughout this pipeline, we use the
        // file_offset itself as the "pc". This works because
        // encode() only uses (new_target - pc) for offset math —
        // as long as pc and new_target live in the same frame
        // (both file offsets), the encoded immediate is correct.
        let new_word =
            aarch64::encode(word, new_ref.file_offset, new_ref.group, actual_target)
                .map_err(|e| ZucchiniError::Decode(format!("aarch64 encode: {e}")))?;
        new_elem[local_off..local_off + 4].copy_from_slice(&new_word.to_le_bytes());
    }

    if delta_cur != reference_delta.len() {
        return Err(ZucchiniError::Decode(format!(
            "{} reference_delta bytes left over",
            reference_delta.len() - delta_cur
        )));
    }
    Ok(())
}

/// Per-type reference correction. For each of the three AArch64
/// reference types (in enumeration order Immd26, Immd19, Immd14):
///   1. Pick all old/new refs of that type.
///   2. Build its own target pool (projected old targets ∪ extras).
///   3. Read one signed varint per new ref, compute actual label,
///      encode instruction.
///
/// `pool_extras` is keyed by `pool_tag`. For AArch64 EA64 we use
/// the convention: tag 0 = Immd26, 1 = Immd19, 2 = Immd14.
pub fn apply_reference_correction_per_type(
    new_elem: &mut [u8],
    old_refs: &[AArch64Ref],
    new_refs: &[AArch64Ref],
    equivs: &EquivalenceIndex,
    reference_delta: &[u8],
    pool_extras: &std::collections::HashMap<u8, Vec<u8>>,
) -> Result<(), ZucchiniError> {
    let type_order = [
        (Imm::Immd26, 0u8),
        (Imm::Immd19, 1u8),
        (Imm::Immd14, 2u8),
    ];
    let mut delta_cur = 0usize;

    for (ty, tag) in type_order {
        let old_of_type: Vec<&AArch64Ref> =
            old_refs.iter().filter(|r| r.group == ty).collect();
        let new_of_type: Vec<&AArch64Ref> =
            new_refs.iter().filter(|r| r.group == ty).collect();

        // Build this type's old target list.
        let mut old_targets: Vec<u64> = old_of_type.iter().map(|r| r.target).collect();
        old_targets.sort_unstable();
        old_targets.dedup();

        // Project into new-image frame; drop unprojectable.
        let projected: Vec<u64> = old_targets
            .iter()
            .filter_map(|&t| equivs.project_forward(t))
            .collect();

        // Extras for this pool (if any).
        let empty: Vec<u8> = Vec::new();
        let extras_stream: &[u8] = pool_extras.get(&tag).unwrap_or(&empty);
        let extras = decode_reference_pools(extras_stream)?;
        let new_pool = build_new_pool(projected, extras);

        // For fast reverse-location → old_ref lookup inside this type.
        let mut old_by_loc: Vec<&AArch64Ref> = old_of_type.clone();
        old_by_loc.sort_by_key(|r| r.file_offset);
        let old_locs: Vec<u64> = old_by_loc.iter().map(|r| r.file_offset).collect();

        // Iterate new refs of this type in file-offset order (they
        // already are — extract_references walks by offset and our
        // filter preserves order).
        for new_ref in new_of_type {
            let (delta, used) = read_varint(&reference_delta[delta_cur..]).map_err(|e| {
                ZucchiniError::Decode(format!("reference_delta varint: {:?}", e))
            })?;
            delta_cur += used;

            let predicted_label: usize = (|| -> Option<usize> {
                let old_loc = equivs.project_backward(new_ref.file_offset)?;
                let idx = old_locs.binary_search(&old_loc).ok()?;
                let old_ref = old_by_loc[idx];
                let pt = equivs.project_forward(old_ref.target)?;
                new_pool.label_of(pt)
            })()
            .unwrap_or(0);

            let actual_label_i = predicted_label as i64 + delta;
            if actual_label_i < 0 || actual_label_i as usize >= new_pool.len() {
                return Err(ZucchiniError::Decode(format!(
                    "{:?} ref label out of range: predicted={} delta={} pool={}",
                    ty,
                    predicted_label,
                    delta,
                    new_pool.len()
                )));
            }
            let actual_target = new_pool.target_at(actual_label_i as usize).unwrap();

            let local_off = new_ref.file_offset as usize;
            if local_off + 4 > new_elem.len() {
                return Err(ZucchiniError::Decode(format!(
                    "ref local offset {} beyond new_elem {}",
                    local_off,
                    new_elem.len()
                )));
            }
            let word =
                u32::from_le_bytes(new_elem[local_off..local_off + 4].try_into().unwrap());
            let new_word =
                super::aarch64::encode(word, new_ref.file_offset, new_ref.group, actual_target)
                    .map_err(|e| ZucchiniError::Decode(format!("aarch64 encode: {e}")))?;
            new_elem[local_off..local_off + 4].copy_from_slice(&new_word.to_le_bytes());
        }
    }

    if delta_cur != reference_delta.len() {
        return Err(ZucchiniError::Decode(format!(
            "{} reference_delta bytes left over",
            reference_delta.len() - delta_cur
        )));
    }
    Ok(())
}

/// Type ordering matching Chromium's reference_type enumeration
/// order for AArch64 ELF: Immd26, Immd19, Immd14. The reference_
/// delta stream is serialised in this order, so we must read it
/// back in the same order.
fn type_order(g: Imm) -> u8 {
    match g {
        Imm::Immd26 => 0,
        Imm::Immd19 => 1,
        Imm::Immd14 => 2,
    }
}

/// Convenience: extract old refs + build old pool for an
/// AArch64 ELF old image.
pub fn extract_and_pool(image: &[u8], elf: &Elf64) -> (Vec<AArch64Ref>, TargetPool) {
    let refs = aarch64::extract_references(image, elf);
    let mut targets: Vec<u64> = refs.iter().map(|r| r.target).collect();
    targets.sort_unstable();
    targets.dedup();
    (refs, TargetPool { targets })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_pool_sorts_and_dedupes() {
        let p = TargetPool::from_sorted_unique(vec![100, 50, 100, 200, 50]);
        assert_eq!(p.targets, vec![50, 100, 200]);
        assert_eq!(p.label_of(100), Some(1));
        assert_eq!(p.label_of(999), None);
        assert_eq!(p.target_at(0), Some(50));
    }

    #[test]
    fn equivalence_forward_and_backward() {
        let eq = FileEquivalence {
            src_file_off: 0x1000,
            dst_file_off: 0x2000,
            length: 0x100,
        };
        assert_eq!(eq.project_forward(0x1020), Some(0x2020));
        assert_eq!(eq.project_forward(0x1200), None);
        assert_eq!(eq.project_backward(0x2020), Some(0x1020));
        assert_eq!(eq.project_backward(0x3000), None);
    }

    #[test]
    fn equivalence_index_picks_right_segment() {
        let idx = EquivalenceIndex::new(vec![
            FileEquivalence {
                src_file_off: 0,
                dst_file_off: 100,
                length: 20,
            },
            FileEquivalence {
                src_file_off: 50,
                dst_file_off: 200,
                length: 30,
            },
        ]);
        assert_eq!(idx.project_forward(10), Some(110));
        assert_eq!(idx.project_forward(60), Some(210));
        assert_eq!(idx.project_forward(30), None); // in gap
        assert_eq!(idx.project_backward(115), Some(15));
        assert_eq!(idx.project_backward(220), Some(70));
    }

    #[test]
    fn decode_reference_pools_empty_ok() {
        assert_eq!(decode_reference_pools(&[]).unwrap(), Vec::<u64>::new());
    }

    #[test]
    fn decode_reference_pools_three_entries() {
        // deltas: 10, 5, 7 → targets 10, 15, 22 (EOF = end of list)
        let stream = vec![10, 5, 7];
        assert_eq!(decode_reference_pools(&stream).unwrap(), vec![10, 15, 22]);
    }

    #[test]
    fn build_new_pool_merges_sorted_dedupe() {
        let projected = vec![100, 200, 300];
        let extras = vec![150, 200, 400];
        let p = build_new_pool(projected, extras);
        assert_eq!(p.targets, vec![100, 150, 200, 300, 400]);
    }
}
