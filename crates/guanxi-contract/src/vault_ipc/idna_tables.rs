//! Pure-`std` Unicode 16.0.0 normalization and combining-mark checks for RFC 5891 IDNA U-label
//! validation:
//! - General Category `M` (`Mn` | `Mc` | `Me`) for RFC 5891 §4.2.3.2 leading combining mark checks;
//! - UAX #15 exact NFC verification (canonical exclusions, combining classes, primary
//!   decompositions/compositions, and algorithmic Hangul syllable composition/decomposition) for
//!   RFC 5891 §4.2.3.1 NFC normalization checks.
//!
//! Static Unicode 16.0.0 lookup tables live separately in `idna_tables_data.rs` and are
//! deterministically generated and drift-checked by `scripts/generate_idna_tables.py`
//! (`python3 scripts/generate_idna_tables.py --check` / `--write`, requires Python 3.14+ with
//! `unicodedata` 16.0.0).

use super::idna_tables_data::{
    CCC_RANGES, GENERAL_CATEGORY_M_RANGES, NFC_EXCLUSION_RANGES, PRIMARY_COMPS, PRIMARY_DECOMPS,
};

const HANGUL_SBASE: u32 = 0xAC00;
const HANGUL_LBASE: u32 = 0x1100;
const HANGUL_VBASE: u32 = 0x1161;
const HANGUL_TBASE: u32 = 0x11A7;
const HANGUL_LCOUNT: u32 = 19;
const HANGUL_VCOUNT: u32 = 21;
const HANGUL_TCOUNT: u32 = 28;
const HANGUL_NCOUNT: u32 = HANGUL_VCOUNT * HANGUL_TCOUNT;
const HANGUL_SCOUNT: u32 = HANGUL_LCOUNT * HANGUL_NCOUNT;

fn in_ranges(cp: u32, ranges: &[(u32, u32)]) -> bool {
    ranges
        .binary_search_by(|&(start, end)| {
            if cp < start {
                std::cmp::Ordering::Greater
            } else if cp > end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Returns `true` iff `ch` has Unicode 16.0.0 General Category `Mn`, `Mc`, or `Me`.
pub(super) fn is_combining_mark(ch: char) -> bool {
    in_ranges(ch as u32, GENERAL_CATEGORY_M_RANGES)
}

fn is_nfc_exclusion(cp: u32) -> bool {
    in_ranges(cp, NFC_EXCLUSION_RANGES)
}

fn canonical_combining_class(cp: u32) -> u8 {
    match CCC_RANGES.binary_search_by(|&(start, end, _)| {
        if cp < start {
            std::cmp::Ordering::Greater
        } else if cp > end {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Equal
        }
    }) {
        Ok(idx) => CCC_RANGES[idx].2,
        Err(_) => 0,
    }
}

fn decompose_canonical(cp: u32, out: &mut Vec<u32>) {
    if (HANGUL_SBASE..HANGUL_SBASE + HANGUL_SCOUNT).contains(&cp) {
        let s_idx = cp - HANGUL_SBASE;
        let l = HANGUL_LBASE + s_idx / HANGUL_NCOUNT;
        let v = HANGUL_VBASE + (s_idx % HANGUL_NCOUNT) / HANGUL_TCOUNT;
        let t = HANGUL_TBASE + s_idx % HANGUL_TCOUNT;
        out.push(l);
        out.push(v);
        if t != HANGUL_TBASE {
            out.push(t);
        }
        return;
    }
    if let Ok(idx) = PRIMARY_DECOMPS.binary_search_by_key(&cp, |&(c, _, _)| c) {
        let (_, a, b) = PRIMARY_DECOMPS[idx];
        decompose_canonical(a, out);
        decompose_canonical(b, out);
        return;
    }
    out.push(cp);
}

fn compose_pair(first: u32, second: u32) -> Option<u32> {
    // Algorithmic Hangul L + V -> LV.
    if (HANGUL_LBASE..HANGUL_LBASE + HANGUL_LCOUNT).contains(&first)
        && (HANGUL_VBASE..HANGUL_VBASE + HANGUL_VCOUNT).contains(&second)
    {
        let l_idx = first - HANGUL_LBASE;
        let v_idx = second - HANGUL_VBASE;
        return Some(HANGUL_SBASE + (l_idx * HANGUL_VCOUNT + v_idx) * HANGUL_TCOUNT);
    }
    // Algorithmic Hangul LV + T -> LVT.
    if (HANGUL_SBASE..HANGUL_SBASE + HANGUL_SCOUNT).contains(&first)
        && (first - HANGUL_SBASE).is_multiple_of(HANGUL_TCOUNT)
        && (HANGUL_TBASE + 1..HANGUL_TBASE + HANGUL_TCOUNT).contains(&second)
    {
        return Some(first + (second - HANGUL_TBASE));
    }
    PRIMARY_COMPS
        .binary_search_by_key(&(first, second), |&(a, b, _)| (a, b))
        .ok()
        .map(|idx| PRIMARY_COMPS[idx].2)
}

/// Returns `true` iff `chars` is already in exact Unicode 16.0.0 Normalization Form C (UAX #15).
///
/// Designed for decoded DNS U-labels (`<= 63` scalars): rejects any NFC exclusion immediately,
/// then computes exact `NFD -> canonical ordering -> NFC` and compares scalar-for-scalar.
pub(super) fn is_nfc_label(chars: &[char]) -> bool {
    for &ch in chars {
        if is_nfc_exclusion(ch as u32) {
            return false;
        }
    }

    // Step 1: Canonical decomposition (NFD). Max expansion per char with NFC(c) == c is 4 scalars.
    let mut nfd = Vec::with_capacity(chars.len());
    for &ch in chars {
        decompose_canonical(ch as u32, &mut nfd);
    }

    // Step 2: Canonical ordering (stable insertion sort over contiguous ccc > 0 runs).
    let mut i = 0usize;
    while i < nfd.len() {
        if canonical_combining_class(nfd[i]) == 0 {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < nfd.len() && canonical_combining_class(nfd[j]) > 0 {
            j += 1;
        }
        for k in (i + 1)..j {
            let cur = nfd[k];
            let cur_ccc = canonical_combining_class(cur);
            let mut m = k;
            while m > i && canonical_combining_class(nfd[m - 1]) > cur_ccc {
                nfd[m] = nfd[m - 1];
                m -= 1;
            }
            nfd[m] = cur;
        }
        i = j;
    }

    // Step 3: Canonical composition (Unicode §3.11 D117).
    let mut out = Vec::with_capacity(nfd.len());
    let mut starter_idx: Option<usize> = None;
    let mut last_ccc: u8 = 0;
    for cp in nfd {
        let cc = canonical_combining_class(cp);
        let mut composed = None;
        if let Some(s_idx) = starter_idx {
            if last_ccc == 0 || last_ccc < cc {
                if let Some(c) = compose_pair(out[s_idx], cp) {
                    out[s_idx] = c;
                    composed = Some(c);
                }
            }
        }
        if composed.is_none() {
            if cc == 0 {
                starter_idx = Some(out.len());
                last_ccc = 0;
            } else {
                last_ccc = cc;
            }
            out.push(cp);
        }
    }

    out.len() == chars.len() && out.iter().zip(chars.iter()).all(|(&a, &b)| a == b as u32)
}
