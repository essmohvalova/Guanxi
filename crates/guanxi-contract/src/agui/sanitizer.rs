//! Linear `O(N)` `0 JS/HTML` text sanitizer for `StructuredPanel` (`ADR-0004`).

use super::PanelValidationError;

const NON_EVENT_ON_WORDS: [&str; 6] = ["online", "only", "once", "onto", "onward", "onboard"];

/// Strictly sorted ASCII lowercase list of known DOM inline event handler attribute names.
const KNOWN_HANDLERS: [&str; 118] = [
    "onabort",
    "onanimationcancel",
    "onanimationend",
    "onanimationiteration",
    "onanimationstart",
    "onauxclick",
    "onbeforeinput",
    "onbeforematch",
    "onbeforetoggle",
    "onbeforeunload",
    "onbegin",
    "onblur",
    "oncancel",
    "oncanplay",
    "oncanplaythrough",
    "onchange",
    "onclick",
    "onclose",
    "oncommand",
    "oncompositionend",
    "oncompositionstart",
    "oncompositionupdate",
    "oncontentvisibilityautostatechange",
    "oncontextmenu",
    "oncopy",
    "oncuechange",
    "oncut",
    "ondblclick",
    "ondrag",
    "ondragend",
    "ondragenter",
    "ondragleave",
    "ondragover",
    "ondragstart",
    "ondrop",
    "ondurationchange",
    "onemptied",
    "onend",
    "onended",
    "onerror",
    "onfocus",
    "onfocusin",
    "onfocusout",
    "onformdata",
    "onfullscreenchange",
    "onfullscreenerror",
    "ongotpointercapture",
    "onhashchange",
    "oninput",
    "oninvalid",
    "onkeydown",
    "onkeypress",
    "onkeyup",
    "onload",
    "onloadeddata",
    "onloadedmetadata",
    "onlostpointercapture",
    "onmessage",
    "onmousedown",
    "onmouseenter",
    "onmouseleave",
    "onmousemove",
    "onmouseout",
    "onmouseover",
    "onmouseup",
    "onmousewheel",
    "onoffline",
    "ononline",
    "onopen",
    "onpagehide",
    "onpageshow",
    "onpaste",
    "onpause",
    "onplay",
    "onpointercancel",
    "onpointerdown",
    "onpointerenter",
    "onpointerleave",
    "onpointermove",
    "onpointerout",
    "onpointerover",
    "onpointerrawupdate",
    "onpointerup",
    "onpopstate",
    "onprogress",
    "onratechange",
    "onrepeat",
    "onreset",
    "onresize",
    "onscroll",
    "onscrollend",
    "onscrollsnapchange",
    "onscrollsnapchanging",
    "onsearch",
    "onsecuritypolicyviolation",
    "onseeked",
    "onseeking",
    "onselect",
    "onselectionchange",
    "onselectstart",
    "onshow",
    "onstalled",
    "onsubmit",
    "onsuspend",
    "ontimeupdate",
    "ontoggle",
    "ontouchcancel",
    "ontouchend",
    "ontouchmove",
    "ontouchstart",
    "ontransitioncancel",
    "ontransitionend",
    "ontransitionrun",
    "ontransitionstart",
    "onunload",
    "onvolumechange",
    "onwaiting",
    "onwheel",
];

/// Counts lines using CommonMark §2.2 line endings (`\r\n`, `\n`, and standalone `\r`).
pub(super) fn count_markdown_lines(text: &str) -> usize {
    if text.is_empty() {
        return 0;
    }
    let bytes = text.as_bytes();
    let mut lines = 0usize;
    let mut i = 0usize;
    let mut line_has_content = false;
    while i < bytes.len() {
        match bytes[i] {
            b'\r' => {
                lines = lines.saturating_add(1);
                line_has_content = false;
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            b'\n' => {
                lines = lines.saturating_add(1);
                line_has_content = false;
                i += 1;
            }
            _ => {
                line_has_content = true;
                i += 1;
            }
        }
    }
    if line_has_content {
        lines = lines.saturating_add(1);
    }
    lines
}

pub(super) fn validate_safe_panel_text(text: &str) -> Result<(), PanelValidationError> {
    // 1. Reject NUL and Unicode BiDi override/isolate characters while building a single
    //    ASCII-lowercased scan buffer (zero extra full-string allocation on the common fast path).
    let mut lower = String::with_capacity(text.len());
    let mut has_ctrl = false;
    let mut has_amp = false;
    let mut has_backslash = false;

    for ch in text.chars() {
        if ch == '\0' {
            return Err(PanelValidationError::UnsafeTextContent("NUL byte"));
        }
        if matches!(
            ch,
            '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{061C}'
        ) {
            return Err(PanelValidationError::UnsafeTextContent(
                "Unicode BiDi override/isolate control character",
            ));
        }
        if ch.is_ascii_control() {
            has_ctrl = true;
        } else if ch == '&' {
            has_amp = true;
        } else if ch == '\\' {
            has_backslash = true;
        }
        lower.push(ch.to_ascii_lowercase());
    }

    // 2. Check forbidden HTML tags (stripping ASCII control chars only when present).
    let owned_tag_compact;
    let tag_surface: &str = if has_ctrl {
        owned_tag_compact = strip_ascii_controls(&lower);
        &owned_tag_compact
    } else {
        &lower
    };

    if contains_forbidden_html_tag(tag_surface, &lower) {
        return Err(PanelValidationError::UnsafeTextContent(
            "forbidden HTML tag (<script/<iframe>/<object>/<embed>/<meta>/<style>/<base>/<form>/<svg>/<math>)",
        ));
    }

    // 3. Check dangerous URL schemes on a single-pass, non-recursive, bounded HTML entity +
    //    CommonMark backslash-escape normalized buffer (reusing `tag_surface` when neither `&`
    //    nor `\` appears).
    let owned_scheme_surface;
    let scheme_surface: &str = if has_amp || has_backslash {
        owned_scheme_surface = normalize_for_scheme_check(&lower);
        &owned_scheme_surface
    } else {
        tag_surface
    };

    if contains_scheme_token(scheme_surface, "javascript:")
        || contains_scheme_token(scheme_surface, "vbscript:")
        || contains_active_data_scheme(scheme_surface)
        || contains_blob_http_scheme(scheme_surface)
    {
        return Err(PanelValidationError::UnsafeTextContent(
            "dangerous URL scheme (javascript:/vbscript:/active data:/blob:http)",
        ));
    }

    // 4. Check inline DOM event handlers strictly inside HTML tags `<tagname ...>` using O(N)
    //    5-state bitmask memoization, plus single-pass `on`-prefix known handler scan.
    if contains_html_tag_event_handler(&lower) || contains_known_dom_event_handler(&lower) {
        return Err(PanelValidationError::UnsafeTextContent(
            "inline DOM event handler (on*=)",
        ));
    }

    Ok(())
}

fn strip_ascii_controls(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if !ch.is_ascii_control() {
            out.push(ch);
        }
    }
    out
}

/// Single-pass, non-recursive, bounded normalizer for URL scheme inspection:
/// - strips ASCII control characters;
/// - decodes HTML decimal (`&#...;`), hex (`&#x...;`) with leading zeros & optional `;`, and
///   scheme-relevant named references (`&colon;`, `&tab;`, `&newline;`, `&sol;`), leaving
///   `&lt;`/`&gt;` untouched so doc prose like `&lt;script&gt;` remains safe;
/// - strips CommonMark §2.4 `\` escapes before ASCII punctuation (e.g. `javascript\:`).
fn normalize_for_scheme_check(lower: &str) -> String {
    let bytes = lower.as_bytes();
    let mut out = String::with_capacity(lower.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_control() {
            i += 1;
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_punctuation() {
            // CommonMark §2.4: consume backslash + escaped ASCII punctuation as literal char.
            out.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }
        if b == b'&' {
            if let Some((decoded, consumed)) = decode_scheme_html_entity(&bytes[i..]) {
                if let Some(ch) = decoded {
                    if !ch.is_ascii_control() {
                        out.push(ch.to_ascii_lowercase());
                    }
                }
                i += consumed;
                continue;
            }
        }
        // Preserve full UTF-8 character safely.
        if let Some(ch) = lower[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

/// Attempts to decode one scheme-relevant HTML character reference at the start of `slice`.
///
/// Returns `Some((Some(ch), bytes_consumed))` for a decoded character,
/// `Some((None, bytes_consumed))` for a decoded control character (`&tab;`, `&newline;`, etc.)
/// that should be stripped, or `None` when `slice` is not a recognized entity.
fn decode_scheme_html_entity(slice: &[u8]) -> Option<(Option<char>, usize)> {
    const MAX_SIG_DEC_DIGITS: usize = 8;
    const MAX_SIG_HEX_DIGITS: usize = 7;

    if slice.len() < 3 || slice[0] != b'&' {
        return None;
    }

    if slice[1] == b'#' {
        let mut cursor = 2usize;
        let is_hex = cursor < slice.len() && matches!(slice[cursor], b'x' | b'X');
        if is_hex {
            cursor += 1;
        }
        let digit_start = cursor;
        while cursor < slice.len() && slice[cursor] == b'0' {
            cursor += 1;
        }
        let saw_zero = cursor > digit_start;
        let sig_start = cursor;
        let max_sig = if is_hex {
            MAX_SIG_HEX_DIGITS
        } else {
            MAX_SIG_DEC_DIGITS
        };
        let mut value: u32 = 0;
        let mut sig_count = 0usize;
        let mut overflow = false;
        while cursor < slice.len() {
            let d = if is_hex {
                (slice[cursor] as char).to_digit(16)
            } else {
                (slice[cursor] as char).to_digit(10)
            };
            let Some(digit) = d else {
                break;
            };
            cursor += 1;
            sig_count += 1;
            if sig_count > max_sig {
                overflow = true;
            } else {
                let radix = if is_hex { 16 } else { 10 };
                value = match value.checked_mul(radix).and_then(|v| v.checked_add(digit)) {
                    Some(v) => v,
                    None => {
                        overflow = true;
                        0
                    }
                };
            }
        }
        // Must have seen at least one digit (zero or non-zero).
        if !saw_zero && cursor == sig_start {
            return None;
        }
        // Optional trailing semicolon per HTML5 numeric character reference rules.
        if cursor < slice.len() && slice[cursor] == b';' {
            cursor += 1;
        }
        if overflow || value == 0 {
            return Some((None, cursor));
        }
        let ch = char::from_u32(value)?;
        // Do not synthesize `<` or `>` from entities for scheme checks; skip control chars.
        if ch.is_ascii_control() {
            return Some((None, cursor));
        }
        return Some((Some(ch), cursor));
    }

    // Named entities relevant to URL scheme obfuscation (`lower` is already ASCII-lowercased).
    const NAMED: [(&[u8], Option<char>); 4] = [
        (b"&colon;", Some(':')),
        (b"&tab;", None),
        (b"&newline;", None),
        (b"&sol;", Some('/')),
    ];
    for (pat, decoded) in NAMED {
        if slice.starts_with(pat) {
            return Some((decoded, pat.len()));
        }
    }
    None
}

fn contains_scheme_token(surface: &str, scheme: &str) -> bool {
    let bytes = surface.as_bytes();
    let mut from = 0;
    while let Some(rel) = surface[from..].find(scheme) {
        let start = from + rel;
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        if left_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

fn contains_active_data_scheme(surface: &str) -> bool {
    const ACTIVE_DATA_MIMES: [&str; 10] = [
        "text/html",
        "image/svg+xml",
        "application/xhtml+xml",
        "text/javascript",
        "application/javascript",
        "application/ecmascript",
        "text/ecmascript",
        "text/xml",
        "application/xml",
        "text/xsl",
    ];
    let bytes = surface.as_bytes();
    let mut from = 0;
    while let Some(rel) = surface[from..].find("data:") {
        let start = from + rel;
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        if left_ok {
            let rest = surface[start + "data:".len()..].trim_start();
            if ACTIVE_DATA_MIMES.iter().any(|mime| rest.starts_with(mime)) {
                return true;
            }
        }
        from = start + 1;
    }
    false
}

fn contains_blob_http_scheme(surface: &str) -> bool {
    let bytes = surface.as_bytes();
    let mut from = 0;
    while let Some(rel) = surface[from..].find("blob:") {
        let start = from + rel;
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        if left_ok {
            let rest = surface[start + "blob:".len()..].trim_start();
            if rest.starts_with("https://") || rest.starts_with("http://") {
                return true;
            }
        }
        from = start + 1;
    }
    false
}

fn contains_forbidden_html_tag(compact_surface: &str, ws_preserved_lower: &str) -> bool {
    const ALWAYS_FORBIDDEN: [&str; 4] = ["script", "iframe", "object", "embed"];
    const BOUNDARY_FORBIDDEN: [&str; 6] = ["meta", "style", "base", "form", "svg", "math"];

    let bytes = compact_surface.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b != b'<' {
            continue;
        }
        let mut cursor = idx + 1;
        if cursor < bytes.len() && bytes[cursor] == b'/' {
            cursor += 1;
            while cursor < bytes.len() && bytes[cursor] == b' ' {
                cursor += 1;
            }
        }
        let tail = &compact_surface[cursor..];
        for tag in ALWAYS_FORBIDDEN {
            if let Some(after) = tail.strip_prefix(tag) {
                let boundary = after.as_bytes().first().is_none_or(|&next| {
                    !next.is_ascii_alphanumeric() && next != b'-' && next != b'_'
                });
                if boundary {
                    return true;
                }
            }
        }
    }

    // Extra HTML tags are scanned on the whitespace-preserving lowercased buffer so
    // `<meta\thttp-equiv=...>` and `<svg\nonload=1>` keep their attribute separator while
    // Rust generics (`Option<Meta>`, `Box<Base>`, `Arc<Style>`, `Result<Form, E>`) and math
    // expressions (`a < base && b > 0`) continue passing.
    let ws_bytes = ws_preserved_lower.as_bytes();
    for (idx, &b) in ws_bytes.iter().enumerate() {
        if b != b'<' {
            continue;
        }
        let left_ok = idx == 0 || !is_ident_byte(ws_bytes[idx - 1]);
        if !left_ok {
            continue;
        }
        let mut cursor = idx + 1;
        let mut is_closing = false;
        if cursor < ws_bytes.len() && ws_bytes[cursor] == b'/' {
            is_closing = true;
            cursor += 1;
            while cursor < ws_bytes.len() && ws_bytes[cursor].is_ascii_whitespace() {
                cursor += 1;
            }
        }
        let tail = &ws_preserved_lower[cursor..];
        for tag in BOUNDARY_FORBIDDEN {
            if let Some(after) = tail.strip_prefix(tag) {
                let ab = after.as_bytes();
                if is_closing {
                    let mut p = 0;
                    while p < ab.len() && ab[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if p == ab.len() || ab[p] == b'>' {
                        return true;
                    }
                } else if let Some(&first) = ab.first() {
                    if matches!(first, b'>' | b'/') {
                        return true;
                    }
                    if first.is_ascii_whitespace() {
                        let mut p = 1;
                        while p < ab.len() && ab[p].is_ascii_whitespace() {
                            p += 1;
                        }
                        if p < ab.len()
                            && (ab[p].is_ascii_alphabetic() || matches!(ab[p], b'/' | b'>'))
                        {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

#[inline]
fn is_html_event_attr(attr_name: &str) -> bool {
    attr_name.len() > 2
        && attr_name.starts_with("on")
        && attr_name.bytes().all(|b| b.is_ascii_alphabetic())
        && !NON_EVENT_ON_WORDS.contains(&attr_name)
}

/// Scans HTML5 start tags `<tagname ...>` using WHATWG HTML5 §13.2.5.32..38 attribute parsing
/// with lazily allocated state-bitmask memoization so every `(state, cursor)` pair is visited
/// at most once (`<= 5N` steps, eliminating the `O(N²)` backtracking DoS while maintaining
/// 100% semantic equivalence with the reference HTML5 attribute scanner).
fn contains_html_tag_event_handler(lower: &str) -> bool {
    const BIT_ATTR_START: u8 = 1;
    const BIT_BEFORE_EQ_IS_EQ: u8 = 2;
    const BIT_UNQ: u8 = 4;
    const BIT_DQ: u8 = 8;
    const BIT_SQ: u8 = 16;
    const BIT_BEFORE_EQ_NO_EQ: u8 = 32;

    let bytes = lower.as_bytes();
    let mut seen: Option<Vec<u8>> = None;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'<' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
            let mut pos = i + 2;
            while pos < bytes.len()
                && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'-' || bytes[pos] == b':')
            {
                pos += 1;
            }
            if pos >= bytes.len() || (!bytes[pos].is_ascii_whitespace() && bytes[pos] != b'/') {
                i += 1;
                continue;
            }

            let seen_buf = seen.get_or_insert_with(|| vec![0u8; bytes.len()]);
            let mut cursor = pos;
            let mut hit_seen = false;

            while cursor < bytes.len() {
                // Attribute start state: skip ASCII whitespace and '/'.
                while cursor < bytes.len()
                    && (bytes[cursor].is_ascii_whitespace() || bytes[cursor] == b'/')
                {
                    if seen_buf[cursor] & BIT_ATTR_START != 0 {
                        hit_seen = true;
                        break;
                    }
                    seen_buf[cursor] |= BIT_ATTR_START;
                    cursor += 1;
                }
                if hit_seen || cursor >= bytes.len() || bytes[cursor] == b'>' {
                    break;
                }
                if seen_buf[cursor] & BIT_ATTR_START != 0 {
                    hit_seen = true;
                    break;
                }
                if bytes[cursor] == b'<'
                    && cursor + 1 < bytes.len()
                    && (bytes[cursor + 1].is_ascii_alphabetic() || bytes[cursor + 1] == b'/')
                {
                    break;
                }
                seen_buf[cursor] |= BIT_ATTR_START;

                // Read attribute name until whitespace, '/', '=', or '>'.
                let name_start = cursor;
                while cursor < bytes.len()
                    && !bytes[cursor].is_ascii_whitespace()
                    && !matches!(bytes[cursor], b'/' | b'=' | b'>')
                {
                    cursor += 1;
                }
                let attr_name = &lower[name_start..cursor];

                // Before-attribute-value '=' state: memoize whether whitespace run leads to '='.
                let ws_start = cursor;
                let mut seen_eq_hit = false;
                let mut seen_no_eq_hit = false;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    let mask = seen_buf[cursor];
                    if mask & BIT_BEFORE_EQ_IS_EQ != 0 {
                        seen_eq_hit = true;
                        break;
                    }
                    if mask & BIT_BEFORE_EQ_NO_EQ != 0 {
                        seen_no_eq_hit = true;
                        break;
                    }
                    cursor += 1;
                }
                let has_eq = if seen_eq_hit {
                    true
                } else if seen_no_eq_hit {
                    false
                } else {
                    cursor < bytes.len() && bytes[cursor] == b'='
                };
                let eq_bit = if has_eq {
                    BIT_BEFORE_EQ_IS_EQ
                } else {
                    BIT_BEFORE_EQ_NO_EQ
                };
                for cell in &mut seen_buf[ws_start..cursor] {
                    *cell |= eq_bit;
                }
                if has_eq && is_html_event_attr(attr_name) {
                    return true;
                }
                if seen_eq_hit || seen_no_eq_hit {
                    hit_seen = true;
                    break;
                }

                if has_eq {
                    cursor += 1; // consume '='
                    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                        cursor += 1;
                    }
                    if cursor < bytes.len() && matches!(bytes[cursor], b'"' | b'\'') {
                        let quote = bytes[cursor];
                        let q_bit = if quote == b'"' { BIT_DQ } else { BIT_SQ };
                        cursor += 1;
                        while cursor < bytes.len() && bytes[cursor] != quote {
                            if seen_buf[cursor] & q_bit != 0 {
                                hit_seen = true;
                                break;
                            }
                            seen_buf[cursor] |= q_bit;
                            cursor += 1;
                        }
                        if hit_seen {
                            break;
                        }
                        if cursor < bytes.len() {
                            cursor += 1; // consume closing quote
                        }
                    } else {
                        while cursor < bytes.len()
                            && !bytes[cursor].is_ascii_whitespace()
                            && bytes[cursor] != b'>'
                        {
                            if seen_buf[cursor] & BIT_UNQ != 0 {
                                hit_seen = true;
                                break;
                            }
                            seen_buf[cursor] |= BIT_UNQ;
                            cursor += 1;
                        }
                        if hit_seen {
                            break;
                        }
                    }
                }
            }

            i = if !hit_seen && cursor < bytes.len() && bytes[cursor] == b'>' {
                cursor + 1
            } else {
                pos
            };
            continue;
        }
        i += 1;
    }
    false
}

/// Single-pass `on`-prefix word-boundary scanner against the sorted `KNOWN_HANDLERS` table.
fn contains_known_dom_event_handler(lower: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'o' && bytes[i + 1] == b'n' && (i == 0 || !is_ident_byte(bytes[i - 1])) {
            let mut end = i + 2;
            while end < bytes.len() && bytes[end].is_ascii_alphabetic() {
                end += 1;
            }
            let word = &lower[i..end];
            if KNOWN_HANDLERS.binary_search(&word).is_ok() {
                let mut cursor = end;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < bytes.len() && bytes[cursor] == b'=' {
                    return true;
                }
            }
            i = end;
            continue;
        }
        i += 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// Verbatim reference HTML5 §13.2.5.32..38 parser without memoization (differential oracle).
    fn reference_contains_html_tag_event_handler(lower: &str) -> bool {
        let bytes = lower.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'<' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_alphabetic() {
                let mut pos = i + 2;
                while pos < bytes.len()
                    && (bytes[pos].is_ascii_alphanumeric()
                        || bytes[pos] == b'-'
                        || bytes[pos] == b':')
                {
                    pos += 1;
                }
                if pos >= bytes.len() || (!bytes[pos].is_ascii_whitespace() && bytes[pos] != b'/') {
                    i += 1;
                    continue;
                }
                let mut cursor = pos;
                while cursor < bytes.len() {
                    while cursor < bytes.len()
                        && (bytes[cursor].is_ascii_whitespace() || bytes[cursor] == b'/')
                    {
                        cursor += 1;
                    }
                    if cursor >= bytes.len() || bytes[cursor] == b'>' {
                        break;
                    }
                    if bytes[cursor] == b'<'
                        && cursor + 1 < bytes.len()
                        && (bytes[cursor + 1].is_ascii_alphabetic() || bytes[cursor + 1] == b'/')
                    {
                        break;
                    }
                    let name_start = cursor;
                    while cursor < bytes.len()
                        && !bytes[cursor].is_ascii_whitespace()
                        && !matches!(bytes[cursor], b'/' | b'=' | b'>')
                    {
                        cursor += 1;
                    }
                    let attr_name = &lower[name_start..cursor];
                    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                        cursor += 1;
                    }
                    if cursor < bytes.len() && bytes[cursor] == b'=' {
                        if is_html_event_attr(attr_name) {
                            return true;
                        }
                        cursor += 1;
                        while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                            cursor += 1;
                        }
                        if cursor < bytes.len() && matches!(bytes[cursor], b'"' | b'\'') {
                            let quote = bytes[cursor];
                            cursor += 1;
                            while cursor < bytes.len() && bytes[cursor] != quote {
                                cursor += 1;
                            }
                            if cursor < bytes.len() {
                                cursor += 1;
                            }
                        } else {
                            while cursor < bytes.len()
                                && !bytes[cursor].is_ascii_whitespace()
                                && bytes[cursor] != b'>'
                            {
                                cursor += 1;
                            }
                        }
                    }
                }
                i = if cursor < bytes.len() && bytes[cursor] == b'>' {
                    cursor + 1
                } else {
                    pos
                };
                continue;
            }
            i += 1;
        }
        false
    }

    #[test]
    fn known_handlers_table_is_strictly_sorted() {
        for pair in KNOWN_HANDLERS.windows(2) {
            assert!(
                pair[0] < pair[1],
                "KNOWN_HANDLERS must be strictly sorted: {:?} >= {:?}",
                pair[0],
                pair[1]
            );
        }
        for handler in [
            "oncommand",
            "oncontentvisibilityautostatechange",
            "onpointerrawupdate",
            "onscrollsnapchange",
            "onscrollsnapchanging",
        ] {
            assert!(
                KNOWN_HANDLERS.binary_search(&handler).is_ok(),
                "missing handler {handler}"
            );
            assert!(
                validate_safe_panel_text(&format!("{handler}=alert(1)")).is_err(),
                "expected rejection for {handler}=alert(1)"
            );
        }
    }

    #[test]
    fn html_tag_scanner_is_linear_on_adversarial_inputs() {
        let mut cases = vec![
            ("<a x=".repeat(50_000), false),
            ("<a b".repeat(50_000), false),
            (format!("<a x={}", "a<b/d=".repeat(10_000)), false),
            ("<a x='<b y=\"".repeat(10_000), false),
            ("a<b c ".repeat(600), false),
            (
                format!("<a x={}<b oncustom=1", "a<b/d=".repeat(10_000)),
                true,
            ),
            (
                format!("<a x='<b y=\"{}<c oncustom=1", "z".repeat(10_000)),
                true,
            ),
        ];
        for (input, expected) in cases.drain(..) {
            let start = Instant::now();
            let got = contains_html_tag_event_handler(&input);
            let elapsed = start.elapsed();
            assert_eq!(got, expected, "unexpected result on len={}", input.len());
            assert!(
                elapsed.as_millis() < 250,
                "scanner took {elapsed:?} on input len={}, expected linear O(N)",
                input.len()
            );
        }
    }

    #[test]
    fn html_tag_scanner_matches_reference_parser_differentially() {
        const ALPHABET: &[u8] = b"<>abonc=/\"' ";
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for _ in 0..3_000 {
            let len = (next_u64() % 48) as usize;
            let mut s = String::with_capacity(len + 16);
            for _ in 0..len {
                let b = ALPHABET[(next_u64() as usize) % ALPHABET.len()];
                s.push(b as char);
            }
            if next_u64() % 3 == 0 {
                s.push_str(" oncustom=1");
            }
            let got = contains_html_tag_event_handler(&s);
            let expected = reference_contains_html_tag_event_handler(&s);
            assert_eq!(got, expected, "differential mismatch on {s:?}");
        }
    }

    #[test]
    fn html_tag_scanner_catches_before_eq_memo_edge_case() {
        let s = "<a x=a<b/oncustom   =1";
        assert_eq!(
            contains_html_tag_event_handler(s),
            reference_contains_html_tag_event_handler(s)
        );
        assert!(contains_html_tag_event_handler(s));

        // Also test order where pass 1 marks whitespace before '=' and pass 2 has event handler name
        let s2 = "<a x=1<b foo onclick  =1";
        assert_eq!(
            contains_html_tag_event_handler(s2),
            reference_contains_html_tag_event_handler(s2)
        );
        assert!(contains_html_tag_event_handler(s2));
    }

    #[test]
    fn entity_decoder_is_bounded_non_recursive_and_preserves_doc_prose() {
        assert_eq!(
            normalize_for_scheme_check("[x](javascript&#00000000000000058alert(1))"),
            "[x](javascript:alert(1))"
        );
        assert_eq!(
            normalize_for_scheme_check("[x](javascript&#x0000003a;alert(1))"),
            "[x](javascript:alert(1))"
        );
        assert_eq!(
            normalize_for_scheme_check("[x](java&tab;script&newline;&colon;alert(1))"),
            "[x](javascript:alert(1))"
        );
        // Non-recursive: &amp;#58; stays literal &#58; after one pass
        assert_eq!(normalize_for_scheme_check("&amp;#58;"), "&amp;#58;");
        // Double-backslash before ':' stays '\:' (CommonMark §2.4)
        assert_eq!(
            normalize_for_scheme_check(r"javascript\\:alert(1)"),
            r"javascript\:alert(1)"
        );
        // Doc prose stays safe
        assert!(
            validate_safe_panel_text("Use &lt;script&gt; carefully; a < base && b > 0").is_ok()
        );
        // Control-whitespace separated HTML tags and long leading-zero numeric entities
        assert!(validate_safe_panel_text("<meta\thttp-equiv=\"refresh\" content=\"0\">").is_err());
        assert!(validate_safe_panel_text("<svg\nonload=1>").is_err());
        assert_eq!(
            normalize_for_scheme_check(&format!("[x](javascript&#{}58;alert(1))", "0".repeat(64))),
            "[x](javascript:alert(1))"
        );
    }
}
