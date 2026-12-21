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
    let tokens = tokenize_field_hint(field_hint);
    if tokens.is_empty() {
        return false;
    }

    for token in &tokens {
        if matches!(
            token.as_str(),
            "cvv"
                | "cvc"
                | "cvv2"
                | "cvc2"
                | "csc"
                | "pan"
                | "cardnumber"
                | "cardnum"
                | "cardno"
                | "ccnumber"
                | "cccsc"
                | "ccnum"
                | "ccno"
                | "ccexp"
                | "securitycode"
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
                | ("c", "vv" | "vc" | "sc" | "vv2" | "vc2")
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

fn tokenize_field_hint(hint: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut prev_was_lower = false;
    let mut prev_was_upper = false;
    let mut prev_was_digit = false;
    let mut chars = hint.chars().peekable();

    while let Some(raw_ch) = chars.next() {
        let ch = normalize_fullwidth_digit(raw_ch);
        if ch.is_alphanumeric() {
            let is_digit = ch.is_ascii_digit();
            let is_upper = ch.is_uppercase();
            let is_lower = ch.is_lowercase();
            let next_is_lower = chars.peek().is_some_and(|next| next.is_lowercase());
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
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

#[inline]
fn normalize_fullwidth_digit(ch: char) -> char {
    if ('\u{FF10}'..='\u{FF19}').contains(&ch) {
        let offset = (ch as u32) - ('\u{FF10}' as u32);
        char::from(b'0' + (offset as u8))
    } else {
        ch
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
        let left_allowed = match left_sep {
            SepKind::None | SepKind::Space | SepKind::SoftSingle => true,
            // Allow short prefix such as `1-4111-1111-1111-1111` while blocking balanced keys.
            SepKind::Hyphen => left_len <= 2,
        };
        if !left_allowed {
            return false;
        }

        let start = usize::from(self.groups[0].0);
        let mut total = 0usize;
        for win_end in 0..self.group_count {
            let g = self.groups[win_end];
            total += usize::from(g.1);
            if total > 19 {
                break;
            }
            if total < 13 {
                continue;
            }
            let right_allowed = if win_end + 1 < self.group_count {
                match g.2 {
                    SepKind::None | SepKind::Space | SepKind::SoftSingle => true,
                    // For hyphenated chains, reject balanced 20+ digit keys (`4-4-4-4-4`) while
                    // catching `-MM/YY` (`len == 2`) and `-CVV` (`len == 3`) suffixes.
                    SepKind::Hyphen => matches!(self.groups[win_end + 1].1, 2 | 3),
                }
            } else {
                at_run_end
            };
            if right_allowed {
                let is_multi_group = win_end > 0;
                if is_valid_card_pan(&self.digits[start..start + total], is_multi_group) {
                    return true;
                }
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
            let left_ok = prev_ch.is_none_or(|c| !c.is_alphanumeric());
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
            let right_ok = next_ch.is_none_or(|c| !c.is_alphanumeric()) || exp_right_boundary;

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

/// Returns `true` when `tail` begins with ASCII case-insensitive `"exp"` followed by end-of-text,
/// a digit (e.g. `exp12/28`), or a non-alphabetic separator (e.g. `exp:12/28`).
fn has_exp_right_boundary(tail: &str) -> bool {
    let bytes = tail.as_bytes();
    if bytes.len() < 3 {
        return false;
    }
    if !bytes[0].eq_ignore_ascii_case(&b'e')
        || !bytes[1].eq_ignore_ascii_case(&b'x')
        || !bytes[2].eq_ignore_ascii_case(&b'p')
    {
        return false;
    }
    match tail[3..].chars().next() {
        None => true,
        Some(ch) => !ch.is_alphabetic(),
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
        } else if ch == '\n' {
            newline_count = newline_count.saturating_add(1);
            if newline_count > 1 {
                return (SepKind::None, start, None);
            }
            saw_any = true;
            last_ch = Some(ch);
            cursor += 1;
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
        } else if matches!(ch, '.' | '_' | '/') {
            saw_soft = saw_soft.saturating_add(1);
            if saw_soft > 1 {
                return (SepKind::None, start, None);
            }
            saw_any = true;
            last_ch = Some(ch);
            cursor += 1;
        } else {
            return (SepKind::None, start, None);
        }
    }

    (SepKind::None, start, None)
}

#[inline]
fn is_pan_space_or_zw_char(ch: char) -> bool {
    matches!(
        ch,
        ' ' | '\t' | '\u{00A0}' | '\u{2009}' | '\u{202F}' | '\u{200B}'
            ..='\u{200D}' | '\u{2060}' | '\u{FEFF}'
    )
}

#[inline]
fn is_pan_hyphen_char(ch: char) -> bool {
    matches!(
        ch,
        '-' | '\u{2010}' | '\u{2011}' | '\u{2012}' | '\u{2013}' | '\u{2014}'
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
    // Maestro: standard ISO/IEC 7812 prefixes (`50` requires len 16..=19 or card separator so
    // contiguous 13-digit RU OGRNs starting with `50` do not false-positive).
    if (matches!(
        p4,
        5018 | 5020 | 5038 | 5893 | 6304 | 6759 | 6761 | 6762 | 6763
    ) || p6 == 639_002
        || p2 == 67
        || (56..=58).contains(&p2))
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

/// Builds a lowercased scan string normalizing fullwidth digits (`０..９` -> `0..9`) and folding
/// Cyrillic homoglyph `С/с` -> `c` strictly when adjacent to Latin `'v' | 's' | 'c'` (catching
/// spoofed `СVV`/`СVС`/`СSC` without altering unrelated Russian prose).
fn normalize_for_cvv_scan(text: &str) -> String {
    let chars: Vec<char> = text
        .chars()
        .flat_map(char::to_lowercase)
        .map(normalize_fullwidth_digit)
        .collect();
    let mut out = String::with_capacity(text.len());
    for (idx, &ch) in chars.iter().enumerate() {
        if ch == '\u{0441}' {
            let prev_is_cv = idx > 0 && matches!(chars[idx - 1], 'v' | 's' | 'c');
            let next_is_cv = idx + 1 < chars.len() && matches!(chars[idx + 1], 'v' | 's' | 'c');
            if prev_is_cv || next_is_cv {
                out.push('c');
                continue;
            }
        }
        out.push(ch);
    }
    out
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

    let lower = normalize_for_cvv_scan(text);
    for kw in KEYWORDS {
        let mut search_from = 0;
        while let Some(rel) = lower[search_from..].find(kw) {
            let start = search_from + rel;
            let end = start + kw.len();
            let left_ok = prev_char(&lower, start).is_none_or(|c| !c.is_alphanumeric());
            let right_ok = next_char(&lower, end).is_none_or(|c| !c.is_alphanumeric());
            if left_ok
                && right_ok
                && (has_nearby_cvv_digits(&lower[end..])
                    || has_preceding_cvv_digits(&lower[..start]))
            {
                return true;
            }
            if let Some(ch) = lower[start..].chars().next() {
                search_from = start + ch.len_utf8();
            } else {
                break;
            }
        }
    }
    false
}

fn is_cvv_punct(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            ':' | '='
                | '-'
                | '#'
                | '('
                | ')'
                | '['
                | ']'
                | ','
                | ';'
                | '"'
                | '\''
                | '*'
                | '`'
                | '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}'
        )
}

fn has_nearby_cvv_digits(after_kw: &str) -> bool {
    let mut cursor = 0usize;
    let mut skipped = 0usize;
    let mut bridge_words = 0usize;

    while cursor < after_kw.len() {
        let Some(ch) = after_kw[cursor..].chars().next() else {
            break;
        };
        if ch.is_ascii_digit() {
            let mut end = cursor;
            let mut count = 0usize;
            for (rel, d_ch) in after_kw[cursor..].char_indices() {
                if d_ch.is_ascii_digit() {
                    count += 1;
                    end = cursor + rel + d_ch.len_utf8();
                } else {
                    break;
                }
            }
            let right_ok = next_char(after_kw, end).is_none_or(|c| !c.is_alphanumeric());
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
            let rest = &after_kw[cursor..];
            let mut matched_bridge = None;
            for bw in ["is", "code", "код"] {
                if let Some(after_bw) = rest.strip_prefix(bw) {
                    if after_bw.chars().next().is_some_and(is_cvv_punct) {
                        matched_bridge = Some(bw.len());
                        break;
                    }
                }
            }
            if let Some(bw_len) = matched_bridge {
                cursor += bw_len;
                skipped += bw_len;
                bridge_words += 1;
                continue;
            }
        }
        return false;
    }
    false
}

fn has_preceding_cvv_digits(before_kw: &str) -> bool {
    let trimmed = before_kw.trim_end_matches(is_cvv_punct);
    if trimmed.len() == before_kw.len() {
        return false;
    }
    let bytes = trimmed.as_bytes();
    let mut start = bytes.len();
    while start > 0 && bytes[start - 1].is_ascii_digit() {
        start -= 1;
    }
    let count = bytes.len() - start;
    if !(3..=4).contains(&count) {
        return false;
    }
    prev_char(trimmed, start).is_none_or(|c| !c.is_alphanumeric())
}

fn prev_char(s: &str, byte_idx: usize) -> Option<char> {
    s[..byte_idx].chars().next_back()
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
            exp_right_boundary,
            format!(
                "{} {} {} {}",
                &maestro_50_13[0..4],
                &maestro_50_13[4..8],
                &maestro_50_13[8..12],
                &maestro_50_13[12..13]
            ),
            "CVV: 123".into(),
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
            "код с оборота: 123".into(),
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

        for neg in [
            "1734437202000", // Unix ms timestamp
            sha256,
            &embedded,
            &balanced_20_key,
            &blank_line_sep,
            &ellipsis_sep,
            "HTTP 404",
            "port 8080",
            "2026",
            "acid 123",
            "cvv 12345",
            "500100732259",           // 12-digit RU INN
            &maestro_50_13,           // 13-digit contiguous RU OGRN starting with 50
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
            "cardholder",
            "cardholder_name",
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
