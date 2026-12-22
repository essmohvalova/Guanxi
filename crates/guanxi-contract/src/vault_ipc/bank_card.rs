//! Zero-heap-allocation streaming `BANK_CARD_DENY` PAN/CVV scanner and field-name detector.

/// Deterministic `BANK_CARD_DENY` detector for free-form text (PAN + Luhn/IIN and explicit CVV/CVC/CSC).
///
/// Never logs candidate digits. Protects against false positives on Unix millisecond timestamps,
/// SHA-256 hex digests, HTTP status codes, port numbers, 12-digit RU INN, 13-digit contiguous RU
/// OGRN (`50...`), 20+ digit hyphenated keys, and words like `"acid"`.
pub fn contains_bank_card_input(text: &str) -> bool {
    contains_pan_candidate(text) || contains_cvv_candidate(text)
}

/// Deterministic `BANK_CARD_DENY` field-name / CDP attribute detector.
///
/// Splits on delimiters (`-`, `_`, whitespace, `.`, `/`, `:`), camelCase boundaries, and digit
/// boundaries so common UI/domain names such as `"panel"`, `"company"`, or `"cardholder"` never
/// false-positive while `"cVV"`, `"card1number"`, `"cardno"`, `"ccno"`, `"securitycode"`,
/// `"ccexp"`, and `"primary_account_number"` are caught.
pub fn is_sensitive_card_field(field_hint: &str) -> bool {
    let skip_tokens = tokenize_field_hint(field_hint, false);
    if tokens_are_sensitive(&skip_tokens) {
        return true;
    }
    if field_hint.chars().any(super::is_invisible_or_format_char) {
        let split_tokens = tokenize_field_hint(field_hint, true);
        return tokens_are_sensitive(&split_tokens);
    }
    false
}

fn tokens_are_sensitive(tokens: &[String]) -> bool {
    if tokens.is_empty() {
        return false;
    }

    // Note: `tokenize_field_hint_inner` splits at ASCII letter/digit boundaries, so `*2`
    // suffixes (`cvv2`, `cvc2`, `cardcvv2`, `c_vv2`, etc.) normalize to their base alpha
    // tokens before matching here.
    for token in tokens {
        if matches!(
            token.as_str(),
            "cvv"
                | "cvc"
                | "csc"
                | "pan"
                | "cardnumber"
                | "cardnum"
                | "cardno"
                | "cardexp"
                | "cardcvv"
                | "cardcvc"
                | "cardcsc"
                | "cardpan"
                | "ccnumber"
                | "cccsc"
                | "ccnum"
                | "ccno"
                | "ccexp"
                | "cccvv"
                | "cccvc"
                | "ccpan"
                | "securitycode"
                | "cardsecuritycode"
                | "ccsecuritycode"
                | "primaryaccountnumber"
        ) {
            return true;
        }
    }

    // Build alpha-only token view for handling digit-separated hints such as `card1number`.
    let alpha_tokens: Vec<&str> = tokens
        .iter()
        .map(String::as_str)
        .filter(|t| !t.bytes().all(|b| b.is_ascii_digit()))
        .collect();

    for pair in alpha_tokens.windows(2) {
        if matches!(
            (pair[0], pair[1]),
            (
                "cc",
                "number" | "csc" | "num" | "no" | "exp" | "cvv" | "cvc"
            ) | (
                "card",
                "number" | "num" | "no" | "exp" | "cvv" | "cvc" | "csc" | "pan"
            ) | ("security", "code")
                | ("c" | "\u{0441}", "vv" | "vc" | "sc")
        ) {
            return true;
        }
    }

    for triple in alpha_tokens.windows(3) {
        if matches!(
            (triple[0], triple[1], triple[2]),
            ("primary", "account", "number")
        ) {
            return true;
        }
    }

    false
}

fn fold_cyrillic_homoglyph_for_field(
    ch: char,
    prev_raw: Option<char>,
    next_raw: Option<char>,
) -> char {
    let is_latin_cvv_neighbor = |c: char| matches!(c, 'v' | 'V' | 's' | 'S' | 'c' | 'C');
    if matches!(ch, '\u{0421}' | '\u{0441}')
        && (prev_raw.is_some_and(is_latin_cvv_neighbor)
            || next_raw.is_some_and(is_latin_cvv_neighbor))
    {
        if ch == '\u{0421}' {
            'C'
        } else {
            'c'
        }
    } else {
        ch
    }
}

fn tokenize_field_hint(hint: &str, split_invisible: bool) -> Vec<String> {
    if split_invisible {
        tokenize_field_hint_inner(hint.chars(), true)
    } else {
        tokenize_field_hint_inner(
            hint.chars()
                .filter(|&c| !super::is_invisible_or_format_char(c)),
            false,
        )
    }
}

fn tokenize_field_hint_inner(
    raw_chars: impl Iterator<Item = char>,
    split_invisible: bool,
) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev_raw: Option<char> = None;
    let mut prev_was_lower = false;
    let mut prev_was_upper = false;
    let mut prev_was_digit = false;
    let mut chars = raw_chars.map(normalize_fullwidth_ascii).peekable();

    while let Some(raw_ch) = chars.next() {
        if split_invisible && super::is_invisible_or_format_char(raw_ch) {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            prev_was_lower = false;
            prev_was_upper = false;
            prev_was_digit = false;
            prev_raw = None;
            continue;
        }
        let next_raw = chars.peek().copied();
        let ch = fold_cyrillic_homoglyph_for_field(raw_ch, prev_raw, next_raw);
        if ch.is_alphanumeric() {
            let is_digit = ch.is_ascii_digit();
            let is_upper = ch.is_uppercase();
            let is_lower = ch.is_lowercase();
            let next_is_lower = next_raw.is_some_and(|next| next.is_lowercase());
            let split_camel = is_upper
                && !current.is_empty()
                && ((prev_was_lower || prev_was_digit) || (prev_was_upper && next_is_lower));
            let split_digit_boundary = !current.is_empty()
                && ((is_digit && (prev_was_lower || prev_was_upper))
                    || (!is_digit && prev_was_digit));
            if split_camel || split_digit_boundary {
                tokens.push(std::mem::take(&mut current));
            }
            for lc in ch.to_lowercase() {
                current.push(lc);
            }
            prev_was_lower = is_lower;
            prev_was_upper = is_upper;
            prev_was_digit = is_digit;
        } else {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            prev_was_lower = false;
            prev_was_upper = false;
            prev_was_digit = false;
        }
        prev_raw = Some(raw_ch);
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

#[inline]
fn normalize_fullwidth_ascii(ch: char) -> char {
    match ch {
        '\u{FF01}'..='\u{FF5E}' => char::from(((ch as u32) - 0xFEE0) as u8),
        _ => ch,
    }
}

#[inline]
fn as_normalized_ascii_digit(ch: char) -> Option<u8> {
    if ch.is_ascii_digit() {
        Some((ch as u8) - b'0')
    } else if ('\u{FF10}'..='\u{FF19}').contains(&ch) {
        Some(((ch as u32) - ('\u{FF10}' as u32)) as u8)
    } else {
        None
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SepKind {
    None,
    Space,
    Hyphen,
    SoftSingle,
}

/// Fixed-capacity stack sliding window for zero-heap-allocation PAN scanning.
///
/// Stores up to 22 groups and up to 48 buffered digits completely on the stack so arbitrarily
/// large adversarial inputs (`"1 ".repeat(500_000)`) use `0` heap allocations and constant RAM.
struct PanWindow {
    digits: [u8; 48],
    digit_len: usize,
    // Each entry: (start_in_digits, len_digits, sep_after)
    groups: [(u8, u8, SepKind); 22],
    group_count: usize,
    dropped_prev_sep: SepKind,
    dropped_prev_len: u8,
}

impl PanWindow {
    const fn new() -> Self {
        Self {
            digits: [0u8; 48],
            digit_len: 0,
            groups: [(0, 0, SepKind::None); 22],
            group_count: 0,
            dropped_prev_sep: SepKind::None,
            dropped_prev_len: 0,
        }
    }

    fn reset(&mut self) {
        self.digit_len = 0;
        self.group_count = 0;
        self.dropped_prev_sep = SepKind::None;
        self.dropped_prev_len = 0;
    }

    /// Pushes one finalized group into the run; returns `true` if a valid PAN is confirmed early.
    fn push_group(&mut self, grp: &[u8], grp_len: usize, sep_after: SepKind) -> bool {
        // Attach `sep_after` of the previous group once we know it precedes this group.
        if grp_len == 0 || grp_len > 19 {
            // Standalone overflow group breaks the run; flush pending groups first.
            let matched = self.flush_all();
            self.reset();
            return matched;
        }

        // Evict leading groups whenever adding this group would exceed fixed stack capacity,
        // checking every candidate window starting at group 0 (its right neighbor is already
        // present whenever total buffered digits exceed 19).
        while self.group_count >= self.groups.len() || self.digit_len + grp_len > self.digits.len()
        {
            if self.group_count == 0 {
                break;
            }
            if self.check_from_zero(false) {
                return true;
            }
            self.evict_front();
        }

        // Copy group digits into the compact stack array.
        let start = self.digit_len;
        self.digits[start..start + grp_len].copy_from_slice(&grp[..grp_len]);
        self.digit_len += grp_len;
        self.groups[self.group_count] = (start as u8, grp_len as u8, sep_after);
        self.group_count += 1;

        // If `self.digit_len > 19`, windows starting at group 0 already have known right neighbors.
        while self.digit_len > 19 && self.group_count > 1 {
            if self.check_from_zero(false) {
                return true;
            }
            self.evict_front();
        }

        if sep_after == SepKind::None {
            let matched = self.flush_all();
            self.reset();
            return matched;
        }
        false
    }

    fn flush_all(&mut self) -> bool {
        while self.group_count > 0 {
            if self.check_from_zero(true) {
                return true;
            }
            self.evict_front();
        }
        false
    }

    fn check_from_zero(&self, at_run_end: bool) -> bool {
        let left_sep = self.dropped_prev_sep;
        let left_len = self.dropped_prev_len;

        let start = usize::from(self.groups[0].0);
        let mut total = 0usize;
        let mut has_non_hyphen_internal = false;
        for win_end in 0..self.group_count {
            let g = self.groups[win_end];
            total += usize::from(g.1);
            if total > 19 {
                break;
            }
            if total >= 13 {
                let left_allowed = match left_sep {
                    SepKind::None | SepKind::Space | SepKind::SoftSingle => true,
                    // Allow short prefix such as `1-4111-1111-1111-1111` or mixed space+hyphen
                    // PANs such as `2026-4111 1100 0000 0005` while blocking pure hyphenated keys.
                    SepKind::Hyphen => left_len <= 2 || has_non_hyphen_internal,
                };
                let right_allowed = if win_end + 1 < self.group_count {
                    match g.2 {
                        SepKind::None | SepKind::Space | SepKind::SoftSingle => true,
                        // For pure hyphenated chains, reject balanced 20+ digit keys (`4-4-4-4-4`)
                        // while catching mixed space+hyphen PANs (`4 4 4 4-1234`, `4 4 4 4-2028`)
                        // and `-MM/YY` (`len == 2`) / `-CVV` (`len == 3`) suffixes.
                        SepKind::Hyphen => {
                            has_non_hyphen_internal || matches!(self.groups[win_end + 1].1, 2 | 3)
                        }
                    }
                } else {
                    at_run_end
                };
                if left_allowed && right_allowed {
                    let is_multi_group = win_end > 0;
                    if is_valid_card_pan(&self.digits[start..start + total], is_multi_group) {
                        return true;
                    }
                }
            }
            if matches!(g.2, SepKind::Space | SepKind::SoftSingle) {
                has_non_hyphen_internal = true;
            }
        }
        false
    }

    fn evict_front(&mut self) {
        if self.group_count == 0 {
            return;
        }
        let (_, front_len, front_sep) = self.groups[0];
        let drop_bytes = usize::from(front_len);
        self.dropped_prev_sep = front_sep;
        self.dropped_prev_len = front_len;

        self.digits.copy_within(drop_bytes..self.digit_len, 0);
        self.digit_len -= drop_bytes;
        for idx in 1..self.group_count {
            let (s, l, sep) = self.groups[idx];
            self.groups[idx - 1] = (s - front_len, l, sep);
        }
        self.group_count -= 1;
    }
}

fn contains_pan_candidate(text: &str) -> bool {
    let mut window = PanWindow::new();
    let mut grp_buf = [0u8; 20];
    let mut i = 0usize;
    let mut prev_ch: Option<char> = None;

    while i < text.len() {
        let Some(ch) = text[i..].chars().next() else {
            break;
        };
        if as_normalized_ascii_digit(ch).is_some() {
            let left_ok = prev_ch.is_none_or(|c| !is_card_boundary_alnum(c));
            let mut grp_len = 0usize;
            let mut overflow = false;
            let mut cursor = i;
            let mut last_digit_ch = ch;

            while cursor < text.len() {
                let Some(dc) = text[cursor..].chars().next() else {
                    break;
                };
                if let Some(d) = as_normalized_ascii_digit(dc) {
                    if grp_len < 20 {
                        grp_buf[grp_len] = d;
                    }
                    grp_len += 1;
                    if grp_len > 19 {
                        overflow = true;
                    }
                    last_digit_ch = dc;
                    cursor += dc.len_utf8();
                } else {
                    break;
                }
            }

            let right_tail = &text[cursor..];
            let next_ch = right_tail.chars().next();
            let exp_right_boundary = has_exp_right_boundary(right_tail);
            let right_ok = next_ch.is_none_or(|c| !is_card_boundary_alnum(c)) || exp_right_boundary;

            if left_ok && right_ok && !overflow {
                if exp_right_boundary {
                    // Close the current run cleanly (e.g. `4111 1111 1111 1111exp12/28`).
                    if window.push_group(&grp_buf, grp_len, SepKind::None) {
                        return true;
                    }
                    i = cursor;
                    prev_ch = Some(last_digit_ch);
                    continue;
                }

                // Peek the separator running to the next normalized digit group (if any).
                let (sep_kind, after_sep_idx, last_sep_ch) = scan_pan_separator(text, cursor);
                if sep_kind != SepKind::None {
                    if window.push_group(&grp_buf, grp_len, sep_kind) {
                        return true;
                    }
                    i = after_sep_idx;
                    prev_ch = last_sep_ch.or(Some(last_digit_ch));
                    continue;
                }

                if window.push_group(&grp_buf, grp_len, SepKind::None) {
                    return true;
                }
            } else {
                // Invalid edge or 20+ contiguous digits: flush prior run, drop this group.
                if window.flush_all() {
                    return true;
                }
                window.reset();
            }

            i = cursor;
            prev_ch = Some(last_digit_ch);
            continue;
        }

        // Non-digit character outside a valid group-to-group separator ends any active run.
        if window.group_count > 0 {
            if window.flush_all() {
                return true;
            }
            window.reset();
        }
        prev_ch = Some(ch);
        i += ch.len_utf8();
    }

    window.flush_all()
}

/// Returns `true` when `tail` begins with ASCII/fullwidth case-insensitive `"exp"` followed by
/// end-of-text, a digit (e.g. `exp12/28`), or a non-alphabetic separator (e.g. `exp:12/28`).
fn has_exp_right_boundary(tail: &str) -> bool {
    let mut chars = tail.chars();
    let mut zw_skipped = 0usize;
    let mut matched_any = false;

    for expected in ['e', 'x', 'p'] {
        let ch = loop {
            let Some(raw) = chars.next() else {
                return false;
            };
            if matched_any && is_cvv_zw_char(raw) {
                if zw_skipped >= MAX_CVV_ZW_SKIP {
                    return false;
                }
                zw_skipped += 1;
                continue;
            }
            break raw;
        };
        if normalize_fullwidth_ascii(ch).to_ascii_lowercase() != expected {
            return false;
        }
        matched_any = true;
    }

    loop {
        let Some(ch) = chars.next() else {
            return true;
        };
        if is_cvv_zw_char(ch) {
            if zw_skipped >= MAX_CVV_ZW_SKIP {
                return false;
            }
            zw_skipped += 1;
            continue;
        }
        return !ch.is_alphabetic();
    }
}

/// Classifies a separator between `cursor` and the immediately following normalized digit.
///
/// Rejects `\n\n`, multiple `.`/`_`/`/`, and any non-separator character (never merging across
/// paragraphs or ellipses).
fn scan_pan_separator(text: &str, start: usize) -> (SepKind, usize, Option<char>) {
    let mut cursor = start;
    let mut saw_any = false;
    let mut saw_hyphen = false;
    let mut saw_soft = 0u8;
    let mut newline_count = 0u8;
    let mut last_ch = None;

    while cursor < text.len() {
        let Some(ch) = text[cursor..].chars().next() else {
            break;
        };
        if as_normalized_ascii_digit(ch).is_some() {
            if !saw_any {
                return (SepKind::None, start, None);
            }
            let kind = if saw_soft > 0 {
                SepKind::SoftSingle
            } else if saw_hyphen {
                SepKind::Hyphen
            } else {
                SepKind::Space
            };
            return (kind, cursor, last_ch);
        }
        if is_pan_space_or_zw_char(ch) {
            saw_any = true;
            last_ch = Some(ch);
            cursor += ch.len_utf8();
        } else if matches!(
            ch,
            '\n' | '\u{000B}' | '\u{000C}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
        ) {
            newline_count = newline_count.saturating_add(1);
            if newline_count > 1 {
                return (SepKind::None, start, None);
            }
            saw_any = true;
            last_ch = Some(ch);
            cursor += ch.len_utf8();
        } else if ch == '\r' {
            newline_count = newline_count.saturating_add(1);
            if newline_count > 1 {
                return (SepKind::None, start, None);
            }
            saw_any = true;
            cursor += 1;
            if text[cursor..].starts_with('\n') {
                last_ch = Some('\n');
                cursor += 1;
            } else {
                last_ch = Some('\r');
            }
        } else if is_pan_hyphen_char(ch) {
            saw_any = true;
            saw_hyphen = true;
            last_ch = Some(ch);
            cursor += ch.len_utf8();
        } else if matches!(normalize_fullwidth_ascii(ch), '.' | '_' | '/') {
            saw_soft = saw_soft.saturating_add(1);
            if saw_soft > 1 {
                return (SepKind::None, start, None);
            }
            saw_any = true;
            last_ch = Some(ch);
            cursor += ch.len_utf8();
        } else {
            return (SepKind::None, start, None);
        }
    }

    (SepKind::None, start, None)
}

#[inline]
fn is_pan_space_or_zw_char(ch: char) -> bool {
    (ch.is_whitespace()
        && !matches!(
            ch,
            '\r' | '\n' | '\u{000B}' | '\u{000C}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
        ))
        || is_cvv_zw_char(ch)
}

#[inline]
fn is_pan_hyphen_char(ch: char) -> bool {
    matches!(
        ch,
        '-' | '\u{00AD}'
            | '\u{058A}'
            | '\u{05BE}'
            | '\u{1400}'
            | '\u{1806}'
            | '\u{2010}'
            | '\u{2011}'
            | '\u{2012}'
            | '\u{2013}'
            | '\u{2014}'
            | '\u{2015}'
            | '\u{2212}'
            | '\u{2E17}'
            | '\u{2E1A}'
            | '\u{2E3A}'
            | '\u{2E3B}'
            | '\u{2E40}'
            | '\u{2E5D}'
            | '\u{301C}'
            | '\u{3030}'
            | '\u{30A0}'
            | '\u{FE31}'
            | '\u{FE32}'
            | '\u{FE58}'
            | '\u{FE63}'
            | '\u{FF0D}'
            | '\u{10D6E}'
            | '\u{10EAD}'
    )
}

fn is_valid_card_pan(digits: &[u8], is_multi_group: bool) -> bool {
    let len = digits.len();
    if !(13..=19).contains(&len) {
        return false;
    }
    if !matches_known_card_iin(digits, is_multi_group) {
        return false;
    }
    passes_luhn_digits(digits)
}

fn prefix_val(digits: &[u8], n: usize) -> u32 {
    let mut acc = 0u32;
    for &d in &digits[..n] {
        acc = acc * 10 + u32::from(d);
    }
    acc
}

fn matches_known_card_iin(digits: &[u8], is_multi_group: bool) -> bool {
    let len = digits.len();
    let d1 = digits[0];
    let p2 = prefix_val(digits, 2);
    let p3 = prefix_val(digits, 3);
    let p4 = prefix_val(digits, 4);
    let p6 = prefix_val(digits, 6);

    // Visa: 4, len 13 | 16 | 19
    if d1 == 4 && matches!(len, 13 | 16 | 19) {
        return true;
    }
    // Mastercard: 51..=55 or 2221..=2720, len 16
    if ((51..=55).contains(&p2) || (2221..=2720).contains(&p4)) && len == 16 {
        return true;
    }
    // Mir: 2200..=2204, len 16..=19
    if (2200..=2204).contains(&p4) && (16..=19).contains(&len) {
        return true;
    }
    // Amex: 34 | 37, len 15
    if matches!(p2, 34 | 37) && len == 15 {
        return true;
    }
    // Diners Club: 300..=305, 3095, 36, 38..=39, len 14 | 16 | 19
    if ((300..=305).contains(&p3) || p4 == 3095 || p2 == 36 || (38..=39).contains(&p2))
        && matches!(len, 14 | 16 | 19)
    {
        return true;
    }
    // UnionPay: 62, len 16..=19 (also subsumes Discover 622126..=622925)
    if p2 == 62 && (16..=19).contains(&len) {
        return true;
    }
    // Discover: 6011, 644..=649, 65, len 16 | 19
    if (p4 == 6011 || (644..=649).contains(&p3) || p2 == 65) && matches!(len, 16 | 19) {
        return true;
    }
    // JCB: 3528..=3589, len 16..=19
    if (3528..=3589).contains(&p4) && (16..=19).contains(&len) {
        return true;
    }
    // Maestro: standard ISO/IEC 7812 prefixes (`50`, including `5018`/`5020`/`5038`, requires
    // len 16..=19 or card separator so contiguous 13-digit RU OGRNs starting with `50` do not
    // false-positive).
    if (p4 == 6304 || p6 == 639_002 || p2 == 67 || (56..=58).contains(&p2))
        && (13..=19).contains(&len)
    {
        return true;
    }
    if p2 == 50 && (matches!(len, 16..=19) || (is_multi_group && (13..=15).contains(&len))) {
        return true;
    }

    false
}

fn passes_luhn_digits(digits: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut double = false;
    for &raw_d in digits.iter().rev() {
        let mut d = u32::from(raw_d);
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

#[cfg(test)]
pub(super) fn passes_luhn_str(digits: &str) -> bool {
    let mut buf = [0u8; 20];
    if digits.len() > 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    for (dst, src) in buf.iter_mut().zip(digits.bytes()) {
        *dst = src - b'0';
    }
    passes_luhn_digits(&buf[..digits.len()])
}

#[inline]
fn is_cvv_zw_char(ch: char) -> bool {
    super::is_invisible_or_format_char(ch)
}

/// Returns `true` for real alphanumeric word boundaries while exempting invisible filler chars
/// (e.g. Hangul fillers `U+115F`, `U+1160`, `U+3164`, `U+FFA0`, which have Unicode category `Lo`).
#[inline]
fn is_card_boundary_alnum(ch: char) -> bool {
    ch.is_alphanumeric() && !is_cvv_zw_char(ch)
}

#[inline]
fn lowercase_single_char(ch: char) -> Option<char> {
    let mut lc = ch.to_lowercase();
    let first = lc.next()?;
    if lc.next().is_some() {
        None
    } else {
        Some(first)
    }
}

/// Zero-heap-allocation matcher for one CVV keyword starting at `start` in `text`.
///
/// Skips invisible zero-width/soft-hyphen chars inside keywords (e.g. `"C\u{200B}VV: 123"`) and
/// folds Cyrillic homoglyph `С/с` -> `c` strictly when adjacent to keyword Latin `'v' | 's' | 'c'`
/// so spoofed `СVV`/`СVС`/`СSC` match without altering unrelated Russian prose.
fn match_cvv_keyword_at(text: &str, start: usize, kw: &str) -> Option<usize> {
    let mut cursor = start;
    let mut kw_chars = kw.chars().peekable();
    let mut prev_kw: Option<char> = None;
    let mut matched_any = false;
    let mut zw_skipped = 0usize;

    while let Some(expected) = kw_chars.next() {
        if expected == ' ' {
            let mut sep_count = 0usize;
            while let Some(ch) = text[cursor..].chars().next() {
                if ch.is_whitespace()
                    || is_cvv_zw_char(ch)
                    || is_pan_hyphen_char(ch)
                    || normalize_fullwidth_ascii(ch) == '_'
                {
                    if sep_count >= MAX_CVV_SPACE_SKIP {
                        return None;
                    }
                    sep_count += 1;
                    cursor += ch.len_utf8();
                } else {
                    break;
                }
            }
            if sep_count == 0 {
                return None;
            }
            prev_kw = Some(expected);
            matched_any = true;
            continue;
        }

        let raw_ch = loop {
            let ch = text[cursor..].chars().next()?;
            if matched_any && is_cvv_zw_char(ch) {
                if zw_skipped >= MAX_CVV_ZW_SKIP {
                    return None;
                }
                zw_skipped += 1;
                cursor += ch.len_utf8();
                continue;
            }
            break ch;
        };

        let mut lc = lowercase_single_char(normalize_fullwidth_ascii(raw_ch))?;
        if expected == 'c' && lc == '\u{0441}' {
            let prev_is_cv = prev_kw.is_some_and(|p| matches!(p, 'v' | 's' | 'c'));
            let next_is_cv = kw_chars
                .peek()
                .copied()
                .is_some_and(|n| matches!(n, 'v' | 's' | 'c'));
            if prev_is_cv || next_is_cv {
                lc = 'c';
            }
        }
        if lc != expected {
            return None;
        }
        cursor += raw_ch.len_utf8();
        prev_kw = Some(expected);
        matched_any = true;
    }

    Some(cursor)
}

fn contains_cvv_candidate(text: &str) -> bool {
    const KEYWORDS: [&str; 9] = [
        "cvv2",
        "cvc2",
        "cvv",
        "cvc",
        "csc",
        "cid",
        "security code",
        "код безопасности",
        "код с оборота",
    ];

    let mut prev_ch: Option<char> = None;
    for (start, ch) in text.char_indices() {
        let left_ok = prev_ch.is_none_or(|c| !is_card_boundary_alnum(c));
        if left_ok
            && matches!(
                normalize_fullwidth_ascii(ch),
                'c' | 'C' | '\u{0441}' | '\u{0421}' | 's' | 'S' | 'к' | 'К'
            )
        {
            for kw in KEYWORDS {
                if let Some(end) = match_cvv_keyword_at(text, start, kw) {
                    let right_ok = next_char(text, end).is_none_or(|c| !is_card_boundary_alnum(c));
                    if right_ok
                        && (has_nearby_cvv_digits(&text[end..])
                            || has_preceding_cvv_digits(&text[..start]))
                    {
                        return true;
                    }
                }
            }
        }
        prev_ch = Some(ch);
    }
    false
}

const MAX_CVV_ZW_SKIP: usize = 8;
const MAX_CVV_SPACE_SKIP: usize = 64;

fn is_cvv_punct(ch: char) -> bool {
    let norm = normalize_fullwidth_ascii(ch);
    ch.is_whitespace()
        || is_cvv_zw_char(ch)
        || is_pan_hyphen_char(ch)
        || matches!(
            norm,
            ':' | '=' | '#' | '(' | ')' | '[' | ']' | ',' | ';' | '"' | '\'' | '*' | '`'
        )
}

fn strip_cvv_bridge_word(rest: &str) -> Option<(usize, usize)> {
    for bw in ["is", "code", "код"] {
        let mut cursor = 0usize;
        let mut char_len = 0usize;
        let mut zw_skipped = 0usize;
        let mut matched_any = false;
        let mut matched = true;
        for expected in bw.chars() {
            let next_ch = loop {
                let Some(c) = rest[cursor..].chars().next() else {
                    break None;
                };
                if matched_any && is_cvv_zw_char(c) {
                    if zw_skipped >= MAX_CVV_ZW_SKIP {
                        break None;
                    }
                    zw_skipped += 1;
                    cursor += c.len_utf8();
                    char_len += 1;
                    continue;
                }
                break Some(c);
            };
            let Some(ch) = next_ch else {
                matched = false;
                break;
            };
            if lowercase_single_char(normalize_fullwidth_ascii(ch)) != Some(expected) {
                matched = false;
                break;
            }
            cursor += ch.len_utf8();
            char_len += 1;
            matched_any = true;
        }
        if matched && rest[cursor..].chars().next().is_some_and(is_cvv_punct) {
            return Some((cursor, char_len));
        }
    }
    None
}

fn has_nearby_cvv_digits(after_kw: &str) -> bool {
    let mut cursor = 0usize;
    let mut skipped = 0usize;
    let mut bridge_words = 0usize;

    while cursor < after_kw.len() {
        let Some(ch) = after_kw[cursor..].chars().next() else {
            break;
        };
        if as_normalized_ascii_digit(ch).is_some() {
            let mut end = cursor;
            let mut count = 0usize;
            let mut zw_skipped = 0usize;
            for (rel, d_ch) in after_kw[cursor..].char_indices() {
                if as_normalized_ascii_digit(d_ch).is_some() {
                    count += 1;
                    if count > 4 {
                        return false;
                    }
                    end = cursor + rel + d_ch.len_utf8();
                } else if is_cvv_zw_char(d_ch) {
                    if zw_skipped >= MAX_CVV_ZW_SKIP {
                        break;
                    }
                    zw_skipped += 1;
                } else {
                    break;
                }
            }
            let right_ok = next_char(after_kw, end).is_none_or(|c| !is_card_boundary_alnum(c));
            return (3..=4).contains(&count) && right_ok;
        }
        if skipped >= 24 {
            return false;
        }
        if is_cvv_punct(ch) {
            cursor += ch.len_utf8();
            skipped += 1;
            continue;
        }
        // Allow bounded bridge words such as `cvv is 123`, `cvv code: 123`, `cvv-код: 123`.
        if bridge_words < 2 {
            if let Some((bw_bytes, bw_chars)) = strip_cvv_bridge_word(&after_kw[cursor..]) {
                cursor += bw_bytes;
                skipped += bw_chars;
                bridge_words += 1;
                continue;
            }
        }
        return false;
    }
    false
}

fn has_preceding_cvv_digits(before_kw: &str) -> bool {
    let mut rev = before_kw.chars().rev();
    let mut skipped = 0usize;

    while let Some(ch) = rev.next() {
        if as_normalized_ascii_digit(ch).is_some() {
            if skipped == 0 {
                return false;
            }
            let mut count = 1usize;
            let mut zw_skipped = 0usize;
            let mut left_ok = true;
            for d_ch in rev {
                if as_normalized_ascii_digit(d_ch).is_some() {
                    count += 1;
                    if count > 4 {
                        return false;
                    }
                } else if is_cvv_zw_char(d_ch) {
                    if zw_skipped >= MAX_CVV_ZW_SKIP {
                        break;
                    }
                    zw_skipped += 1;
                } else {
                    left_ok = !is_card_boundary_alnum(d_ch);
                    break;
                }
            }
            return (3..=4).contains(&count) && left_ok;
        }
        if skipped >= 24 || !(is_cvv_punct(ch) || normalize_fullwidth_ascii(ch) == '/') {
            return false;
        }
        skipped += 1;
    }
    false
}

fn next_char(s: &str, byte_idx: usize) -> Option<char> {
    s[byte_idx..].chars().next()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_luhn_card(prefix: &str, total_len: usize) -> String {
        assert!(total_len > prefix.len());
        let mut body = prefix.to_owned();
        while body.len() + 1 < total_len {
            body.push('0');
        }
        for check in 0..=9 {
            let candidate = format!("{body}{check}");
            if passes_luhn_str(&candidate) {
                return candidate;
            }
        }
        unreachable!("every prefix has a valid Luhn check digit")
    }

    fn to_fullwidth(s: &str) -> String {
        s.chars()
            .map(|c| {
                if c.is_ascii_digit() {
                    char::from_u32('\u{FF10}' as u32 + (c as u8 - b'0') as u32).unwrap()
                } else {
                    c
                }
            })
            .collect()
    }

    #[test]
    fn bank_card_deny_positives_and_negatives() {
        let visa = make_luhn_card("411111", 16);
        let mc = make_luhn_card("550000", 16);
        let mir = make_luhn_card("220070", 16);
        let amex = make_luhn_card("378282", 15);
        let diners = make_luhn_card("305693", 14);
        let diners_36 = make_luhn_card("360000", 14);
        let maestro_50_16 = make_luhn_card("504400", 16);
        let maestro_56 = make_luhn_card("561234", 16);
        let maestro_639 = make_luhn_card("639002", 16);
        let maestro_50_13 = make_luhn_card("502770", 13);
        let maestro_5018_13 = make_luhn_card("501800", 13);
        let maestro_5020_13 = make_luhn_card("502000", 13);
        let maestro_5038_13 = make_luhn_card("503800", 13);
        let maestro_5018_16 = make_luhn_card("501800", 16);
        let maestro_5018_13_spaced = format!(
            "{} {} {} {}",
            &maestro_5018_13[0..4],
            &maestro_5018_13[4..8],
            &maestro_5018_13[8..12],
            &maestro_5018_13[12..13]
        );

        let spaced_visa = format!(
            "{} {} {} {} 12/28",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let dashed_mir = format!(
            "{}-{}-{}-{}",
            &mir[0..4],
            &mir[4..8],
            &mir[8..12],
            &mir[12..16]
        );
        let nbsp_visa = format!(
            "{}\u{00A0}{}\u{00A0}{}\u{00A0}{}",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let endash_mir = format!(
            "{}\u{2013}{}\u{2013}{}\u{2013}{}",
            &mir[0..4],
            &mir[4..8],
            &mir[8..12],
            &mir[12..16]
        );
        let pairs_visa = format!(
            "{} {} {} {} {} {} {} {} 12/28",
            &visa[0..2],
            &visa[2..4],
            &visa[4..6],
            &visa[6..8],
            &visa[8..10],
            &visa[10..12],
            &visa[12..14],
            &visa[14..16]
        );
        let dashed_with_exp = format!(
            "{}-{}-{}-{}-12/28",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let dashed_with_cvv = format!(
            "{}-{}-{}-{}-123",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let prefixed_dashed = format!(
            "1-{}-{}-{}-{}",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let mixed_sep_cvv = format!(
            "{} {} {} {}-123",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let mixed_sep_4 = format!(
            "{} {} {} {}-1234",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let mixed_sep_year = format!(
            "{} {} {} {}-2028",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let exp_right_boundary = format!(
            "{} {} {} {}exp12/28",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );

        // Positives (including F-03 typography/ZWSP/fullwidth/IIN/mixed/CVV vectors)
        for pos in [
            visa.clone(),
            mc,
            mir,
            amex,
            diners,
            diners_36,
            maestro_50_16,
            maestro_5018_16,
            maestro_5018_13_spaced,
            maestro_56,
            maestro_639,
            spaced_visa,
            dashed_mir,
            nbsp_visa,
            endash_mir,
            to_fullwidth(&visa),
            format!(
                "{}\u{202F}{}\u{202F}{}\u{202F}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{3000}{}\u{2002}{}\u{2003}{}\u{200A}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{00AD}{}\u{2212}{}\u{00AD}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{2011}{}\u{2012}{}\u{2014}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{200B}{}\u{200C}{}\u{200D}{}\u{2060}\u{FEFF}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{2007}{}\u{205F}{}\u{034F}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{180E}{}\u{3164}{}\u{2E3A}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{115F}{}\u{1160}{}\u{FFA0}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{2E3B}{}\u{05BE}{}\u{2E3A}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}.{}.{}.{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}_{}_{}_{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}/{}/{}/{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\n{}\r\n{}\n{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            pairs_visa,
            dashed_with_exp,
            dashed_with_cvv,
            prefixed_dashed,
            mixed_sep_cvv,
            mixed_sep_4,
            mixed_sep_year,
            exp_right_boundary,
            format!(
                "{} {} {} {}",
                &maestro_50_13[0..4],
                &maestro_50_13[4..8],
                &maestro_50_13[8..12],
                &maestro_50_13[12..13]
            ),
            "CVV: 123".into(),
            "C\u{200B}VV: 123".into(),
            format!("C{}VV: 123", "\u{200B}".repeat(8)),
            "CVV\u{2212}123".into(),
            "CVV\u{2013}123".into(),
            "CVV\u{2015}123".into(),
            "CVV\u{FE58}123".into(),
            "CVV\u{FE63}123".into(),
            "CVV\u{FF0D}123".into(),
            "4111\u{FF0D}1111\u{FF0D}1111\u{FF0D}1111".into(),
            "123\u{2212}cvv".into(),
            "CVV: 1\u{200B}23".into(),
            "C\u{034F}VV: 123".into(),
            "C\u{180E}VV: 123".into(),
            "C\u{3164}VV: 123".into(),
            "CVV\u{2007}123".into(),
            "CVV\u{205F}123".into(),
            "CVV: 1\u{034F}2\u{180E}3".into(),
            "CVV: 1\u{3164}23".into(),
            "CVV\u{3164}123".into(),
            "CVV\u{115F}123".into(),
            "CVV\u{2E3A}123".into(),
            "CVV\u{2E3B}123".into(),
            "CVV\u{05BE}123".into(),
            "1\u{200B}23 (cvv)".into(),
            "cvv c\u{200B}ode: 123".into(),
            format!("cvv c{}ode: 123", "\u{200B}".repeat(8)),
            "cvv c\u{200B}\u{200B}o\u{200B}\u{200B}d\u{200B}\u{200B}e: 123".into(),
            format!("CVV: 123{}", "\u{200B}".repeat(12)),
            "123/cvv".into(),
            "CVV: **123**".into(),
            "123 (CVV)".into(),
            "cvc2=4567".into(),
            "cid 890".into(),
            "CSC: 123".into(),
            "\u{0421}VV: 123".into(),
            "\u{0421}V\u{0421}: 123".into(),
            "cvv is 123".into(),
            "cvv code: 123".into(),
            "cvv-код: 123".into(),
            r#"{"cvv": ["123"]}"#.into(),
            r#""123" (cvv)"#.into(),
            "CVV: \u{FF11}\u{FF12}\u{FF13}".into(),
            "security code: 321".into(),
            "код безопасности: 987".into(),
            "2026-4111 1100 0000 0005".into(),
            "123-4111 1100 0000 0005".into(),
            format!(
                "{}\u{200E}{}\u{200F}{}\u{061C}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{202A}{}\u{202C}{}\u{202D}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{2066}{}\u{2069}{}\u{2061}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{2062}{}\u{2063}{}\u{FE0F}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{E0100}{}\u{E0020}{}\u{2800}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{1D159}{}\u{0600}{}\u{1D173}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{13430}{}\u{1400}{}\u{301C}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{3030}{}\u{10D6E}{}\u{3030}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{2028}{}\u{2029}{}\u{0085}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            format!(
                "{}\u{000B}{}\u{000C}{}\u{2028}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            "C\u{200E}VV: 123".into(),
            "C\u{200F}VV: 123".into(),
            "C\u{061C}VV: 123".into(),
            "C\u{202A}V\u{202C}V: 123".into(),
            "C\u{202D}VV: 123".into(),
            "C\u{2066}V\u{2069}V: 123".into(),
            "C\u{2061}V\u{2062}V: 123".into(),
            "CV\u{2063}V: 123".into(),
            "C\u{FE0F}VV: 123".into(),
            "C\u{E0100}VV: 123".into(),
            "C\u{E0020}VV: 123".into(),
            "C\u{2800}VV: 123".into(),
            "C\u{1D159}VV: 123".into(),
            "C\u{0600}VV: 123".into(),
            "C\u{1D173}VV: 123".into(),
            "C\u{13430}VV: 123".into(),
            "CVV\u{1400}123".into(),
            "CVV\u{301C}123".into(),
            "CVV\u{3030}123".into(),
            "CVV\u{10D6E}123".into(),
            "код с оборота: 123".into(),
            // CR6-A-01: fullwidth ASCII letters, bridge words, exp suffix, and punctuation
            "\u{FF23}\u{FF36}\u{FF36}: 123".into(),
            "\u{FF43}\u{FF56}\u{FF56}: 123".into(),
            "\u{FF43}\u{FF56}\u{FF43}: 456".into(),
            "\u{FF43}\u{FF53}\u{FF43}: 789".into(),
            "cvv \u{FF43}\u{FF4F}\u{FF44}\u{FF45}: 123".into(),
            "4111 1100 0000 0005\u{FF45}\u{FF58}\u{FF50}12/28".into(),
            "CVV\u{FF1A}123".into(),
            "CVV\u{FF1D}123".into(),
            "123\u{FF08}CVV\u{FF09}".into(),
            // CR6-A-04: multi-word CVV keywords with NBSP / ZWSP separators
            "security\u{00A0}code: 321".into(),
            "код\u{00A0}безопасности: 987".into(),
            "код\u{00A0}с\u{00A0}оборота: 123".into(),
            "security\u{200B}code: 321".into(),
            // CR7-A-01: fullwidth '.', '_', '/' PAN separators
            "4111\u{FF0E}1100\u{FF0E}0000\u{FF0E}0005".into(),
            "4111\u{FF3F}1100\u{FF3F}0000\u{FF3F}0005".into(),
            "4111\u{FF0F}1100\u{FF0F}0000\u{FF0F}0005".into(),
            // CR7-A-06: hyphen/underscore separators in multi-word CVV labels
            r#"{"security_code": "321"}"#.into(),
            "security_code: 321".into(),
            "security-code: 321".into(),
            "security\u{2013}code: 321".into(),
            "код\u{2013}безопасности: 987".into(),
        ] {
            assert!(
                contains_bank_card_input(&pos),
                "expected BANK_CARD_DENY match for {pos:?}"
            );
        }

        // Negatives (must NOT false-positive)
        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let embedded = format!("hash{visa}tail");
        let balanced_20_key = format!(
            "{}-{}-{}-{}-1234",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let blank_line_sep = format!(
            "{}\n\n{}\n\n{}\n\n{}",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let ellipsis_sep = format!(
            "{}...{}...{}...{}",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );

        let over_zw_cvv = format!("C{}VV: 123", "\u{200B}".repeat(9));
        let over_zw_bridge = format!("cvv c{}ode: 123", "\u{200B}".repeat(9));

        for neg in [
            "1734437202000", // Unix ms timestamp
            sha256,
            &embedded,
            &balanced_20_key,
            "1234-4111-1100-0000-0005", // pure hyphenated 20-digit key/token
            &blank_line_sep,
            &format!(
                "{}\u{2028}\u{2028}{}\u{2028}\u{2028}{}\u{2028}\u{2028}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            &format!(
                "{}\u{2029}\u{2029}{}\u{2029}\u{2029}{}\u{2029}\u{2029}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            &format!(
                "{}\u{0085}\u{0085}{}\u{0085}\u{0085}{}\u{0085}\u{0085}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            &format!(
                "{}\u{000B}\u{000B}{}\u{000B}\u{000B}{}\u{000B}\u{000B}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            &format!(
                "{}\u{000C}\u{000C}{}\u{000C}\u{000C}{}\u{000C}\u{000C}{}",
                &visa[0..4],
                &visa[4..8],
                &visa[8..12],
                &visa[12..16]
            ),
            &ellipsis_sep,
            &over_zw_cvv,
            &over_zw_bridge,
            "HTTP 404",
            "port 8080",
            "2026",
            "acid 123",
            "acid\u{2212}123",
            "CVV check passed on step 123",
            "service code\u{200B}base 123",
            "security_code_review 123",
            "cvv 12345",
            "cvv 12\u{200B}345",
            "12\u{200B}345 (cvv)",
            "abc1\u{200B}23 (cvv)",
            "cvv c\u{200B}ode 12345",
            "cvv\u{2013}code\u{2013}12345",
            "500100732259",           // 12-digit RU INN
            &maestro_50_13,           // 13-digit contiguous RU OGRN starting with 50
            &maestro_5018_13,         // 13-digit contiguous RU OGRN starting with 5018
            &maestro_5020_13,         // 13-digit contiguous RU OGRN starting with 5020
            &maestro_5038_13,         // 13-digit contiguous RU OGRN starting with 5038
            "2.16.840.1.101.3.4.2.1", // OID
        ] {
            assert!(
                !contains_bank_card_input(neg),
                "expected NO BANK_CARD_DENY match for {neg:?}"
            );
        }

        // Field name sensitivity detector
        for sensitive in [
            "cc-number",
            "cc-csc",
            "cardnumber",
            "card-number",
            "cardNumber",
            "credit_card_no",
            "cardno",
            "card_no",
            "cc_no",
            "ccno",
            "securitycode",
            "ccexp",
            "card_exp",
            "primary_account_number",
            "cVV",
            "\u{0441}vv",
            "\u{0421}VV",
            "\u{0441}sc",
            "card1number",
            "cvv",
            "cvc",
            "pan",
            "payment_pan",
            "userPanField",
            "CVVCode",
            "CVVInput",
            "userCVVField",
            "PANInput",
            "paymentPANNumber",
            "CVCValue",
            "CCSecurityCode",
            "c\u{3164}vv",
            "card\u{3164}number",
            "cv\u{200B}v",
            "cs\u{200B}c",
            "p\u{200B}an",
            "cv\u{200E}v",
            "\u{FF43}\u{FF56}\u{FF56}",
            "\u{FF23}\u{FF36}\u{FF36}",
            "card\u{200B}Number",
            "c\u{200E}vvCode",
            // CR6-A-02: invisible/format word-gluing bypasses
            "card\u{3164}cvv",
            "pan\u{2800}number",
            "cvv\u{3164}code",
            "my\u{3164}cvv",
            "my\u{2800}pan",
            "primary\u{200B}account\u{200B}number",
            "card\u{200B}cvv",
            "cc\u{200B}cvv",
            "card\u{200B}pan",
            // CR7-A-02: Cyrillic '\u{0441}' split from vv/vc/sc by invisible char
            "my\u{200B}\u{0441}\u{200B}vv",
            "my\u{200B}\u{0441}\u{200B}sc",
            "card\u{200B}\u{0441}\u{200B}vv",
            // CR8-A-03 / CR9-A-01 / CR9-A-02: concatenated compound card-field tokens
            "cardexp",
            "cardcvv",
            "cardcvc",
            "cardcsc",
            "cardpan",
            "cccvv",
            "cccvc",
            "ccpan",
            "cardcvv2",
            "cardcvc2",
            "cccvv2",
            "cccvc2",
            "cardsecuritycode",
            "ccsecuritycode",
            "primaryaccountnumber",
            "c_vv2",
            "c_vc2",
        ] {
            assert!(
                is_sensitive_card_field(sensitive),
                "expected sensitive card field {sensitive:?}"
            );
        }
        for benign in [
            "panel",
            "panel_id",
            "structured_panel",
            "PanelID",
            "HTMLPanel",
            "company",
            "companyName",
            "CompanyName",
            "span",
            "SPANElement",
            "expand_all",
            "acid_level",
            "account_id",
            "account",
            "description",
            "cardholder",
            "cardholder_name",
            "сервис",
            "список",
            "статус",
            "свойство",
        ] {
            assert!(
                !is_sensitive_card_field(benign),
                "expected benign field {benign:?} not to trigger"
            );
        }
    }

    #[test]
    fn pan_scanner_handles_large_inputs_without_heap_amplification() {
        let ones = "1 ".repeat(500_000);
        assert!(!contains_bank_card_input(&ones));

        let fours = "4111 ".repeat(200_000);
        assert!(!contains_bank_card_input(&fours));

        // Valid PAN embedded after a massive prefix of non-matching groups must still trigger.
        let visa = make_luhn_card("411111", 16);
        let tail = format!(
            "{} {} {} {}",
            &visa[0..4],
            &visa[4..8],
            &visa[8..12],
            &visa[12..16]
        );
        let combined = format!("{}{tail}", "1 ".repeat(10_000));
        assert!(contains_bank_card_input(&combined));
    }
}
