//! Monitoring UI events (`AgUiEvent`) and hardened declarative `StructuredPanel`
//! (`0 JS/HTML`, structural DoS budget, linear `O(N)` deserialization — `ADR-0004`).

use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::de;
use serde::{Deserialize, Deserializer, Serialize};

use crate::governor::ResourceSnapshot;
use crate::memory_otel::MemoryEntry;
use crate::mesh_ops::{FencingEpoch, PeerQuotaLedgerEntry};
use crate::policy::TrustLevel;
use crate::task_handoff::{TaskId, TaskJournalEntry, TaskState, VerifierVerdict};
use crate::REDACTED_DEBUG;

/// Maximum 1-indexed nesting depth of [`StructuredPanelNode`] trees (`<= 32` valid, `33` rejected).
pub const MAX_PANEL_DEPTH: usize = 32;
/// Maximum total [`StructuredPanelNode`] count inside one [`StructuredPanel`].
pub const MAX_PANEL_NODES: usize = 512;
/// Maximum data rows allowed inside a single `Table` node.
pub const MAX_TABLE_ROWS: usize = 200;
/// Maximum columns allowed inside a single `Table` node.
pub const MAX_TABLE_COLS: usize = 32;
/// Maximum total cells (including header columns) inside a single `Table` node.
pub const MAX_TABLE_CELLS: usize = 2_000;
/// Maximum fields allowed inside a single `Form` node.
pub const MAX_FORM_FIELDS: usize = 64;
/// Maximum select options allowed on a single [`FormField`].
pub const MAX_FIELD_OPTIONS: usize = 128;
/// Maximum items allowed inside a single `KeyValue` node.
pub const MAX_KV_ITEMS: usize = 128;
/// Maximum UTF-8 byte length of a single `Markdown` node body (`64 KiB`).
pub const MAX_MARKDOWN_BYTES: usize = 65_536;
/// Maximum line count inside a single `Markdown` node body.
pub const MAX_MARKDOWN_LINES: usize = 1_024;
/// Maximum cumulative UTF-8 text bytes across an entire [`StructuredPanel`] (`256 KiB`).
pub const MAX_PANEL_TEXT_BYTES: usize = 262_144;
/// Maximum cumulative DOM unit budget across an entire [`StructuredPanel`].
pub const MAX_DOM_UNITS: usize = 4_096;

/// Single key-value entry rendered inside a `KeyValue` panel node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct KeyValueItem {
    pub key: String,
    pub value: String,
}

/// Supported declarative input field types for `Form` panel nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FormFieldType {
    Text,
    Number,
    Checkbox,
    Select,
}

/// Declarative form field specification inside a `Form` panel node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FormField {
    pub name: String,
    pub label: String,
    pub field_type: FormFieldType,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub placeholder: Option<String>,
    #[serde(default)]
    pub default_value: Option<String>,
    #[serde(default)]
    pub options: Vec<String>,
}

/// Visual emphasis for a declarative `ActionButton`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ActionButtonStyle {
    #[default]
    Primary,
    Secondary,
    Danger,
}

/// Six declarative `StructuredPanel` UI primitives (`0 JS/HTML`, subset of A2UI v1.0).
///
/// Uses a manual linear `O(N)` [`Deserialize`] implementation over a single-pass
/// `serde_json::Value` and an explicit heap stack, eliminating the `O(D * N)` buffering
/// amplification of derived `#[serde(tag = "node_type")]` (`serde::__private::de::Content`)
/// while preserving `N-1` forward compatibility (unknown fields are ignored).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(tag = "node_type", rename_all = "snake_case")]
pub enum StructuredPanelNode {
    Card {
        title: String,
        #[serde(default)]
        children: Vec<StructuredPanelNode>,
    },
    Markdown {
        text: String,
    },
    Table {
        columns: Vec<String>,
        #[serde(default)]
        rows: Vec<Vec<String>>,
    },
    KeyValue {
        #[serde(default)]
        items: Vec<KeyValueItem>,
    },
    Form {
        form_id: String,
        #[serde(default)]
        fields: Vec<FormField>,
        submit_label: String,
    },
    ActionButton {
        action_id: String,
        label: String,
        #[serde(default)]
        style: ActionButtonStyle,
    },
}

impl<'de> Deserialize<'de> for StructuredPanelNode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let root = serde_json::Value::deserialize(deserializer)?;
        parse_panel_node_iterative(root).map_err(de::Error::custom)
    }
}

enum ParseNodeFrame {
    Parse(serde_json::Value),
    FinishCard {
        title: String,
        remaining_children: std::vec::IntoIter<serde_json::Value>,
        built_children: Vec<StructuredPanelNode>,
    },
}

fn parse_panel_node_iterative(root: serde_json::Value) -> Result<StructuredPanelNode, String> {
    let mut stack = vec![ParseNodeFrame::Parse(root)];
    let mut completed: Option<StructuredPanelNode> = None;

    loop {
        if let Some(node) = completed.take() {
            match stack.last_mut() {
                Some(ParseNodeFrame::FinishCard { built_children, .. }) => {
                    built_children.push(node);
                }
                None => return Ok(node),
                Some(ParseNodeFrame::Parse(_)) => {
                    return Err("internal parser state error".into());
                }
            }
        }

        let Some(frame) = stack.pop() else {
            return Err("unexpected empty parser stack".into());
        };

        match frame {
            ParseNodeFrame::Parse(val) => {
                let mut map = match val {
                    serde_json::Value::Object(m) => m,
                    _ => return Err("StructuredPanelNode must be a JSON object".into()),
                };
                let node_type = take_required_string(&mut map, "node_type")?;
                match node_type.as_str() {
                    "card" => {
                        let title = take_required_string(&mut map, "title")?;
                        let children = match map.remove("children") {
                            None => Vec::new(),
                            Some(serde_json::Value::Array(arr)) => arr,
                            Some(_) => return Err("card.children must be an array".into()),
                        };
                        let capacity = children.len();
                        stack.push(ParseNodeFrame::FinishCard {
                            title,
                            remaining_children: children.into_iter(),
                            built_children: Vec::with_capacity(capacity),
                        });
                    }
                    "markdown" => {
                        let text = take_required_string(&mut map, "text")?;
                        completed = Some(StructuredPanelNode::Markdown { text });
                    }
                    "table" => {
                        let columns_val = map
                            .remove("columns")
                            .ok_or_else(|| "missing field `columns` in table node".to_string())?;
                        let columns: Vec<String> = serde_json::from_value(columns_val)
                            .map_err(|e| format!("invalid table.columns: {e}"))?;
                        let rows: Vec<Vec<String>> = match map.remove("rows") {
                            None => Vec::new(),
                            Some(v) => serde_json::from_value(v)
                                .map_err(|e| format!("invalid table.rows: {e}"))?,
                        };
                        completed = Some(StructuredPanelNode::Table { columns, rows });
                    }
                    "key_value" => {
                        let items: Vec<KeyValueItem> = match map.remove("items") {
                            None => Vec::new(),
                            Some(v) => serde_json::from_value(v)
                                .map_err(|e| format!("invalid key_value.items: {e}"))?,
                        };
                        completed = Some(StructuredPanelNode::KeyValue { items });
                    }
                    "form" => {
                        let form_id = take_required_string(&mut map, "form_id")?;
                        let submit_label = take_required_string(&mut map, "submit_label")?;
                        let fields: Vec<FormField> = match map.remove("fields") {
                            None => Vec::new(),
                            Some(v) => serde_json::from_value(v)
                                .map_err(|e| format!("invalid form.fields: {e}"))?,
                        };
                        completed = Some(StructuredPanelNode::Form {
                            form_id,
                            fields,
                            submit_label,
                        });
                    }
                    "action_button" => {
                        let action_id = take_required_string(&mut map, "action_id")?;
                        let label = take_required_string(&mut map, "label")?;
                        let style: ActionButtonStyle = match map.remove("style") {
                            None => ActionButtonStyle::default(),
                            Some(v) => serde_json::from_value(v)
                                .map_err(|e| format!("invalid action_button.style: {e}"))?,
                        };
                        completed = Some(StructuredPanelNode::ActionButton {
                            action_id,
                            label,
                            style,
                        });
                    }
                    other => {
                        return Err(format!("unknown StructuredPanelNode node_type `{other}`"));
                    }
                }
            }
            ParseNodeFrame::FinishCard {
                title,
                mut remaining_children,
                built_children,
            } => {
                if let Some(next_child) = remaining_children.next() {
                    stack.push(ParseNodeFrame::FinishCard {
                        title,
                        remaining_children,
                        built_children,
                    });
                    stack.push(ParseNodeFrame::Parse(next_child));
                } else {
                    completed = Some(StructuredPanelNode::Card {
                        title,
                        children: built_children,
                    });
                }
            }
        }
    }
}

fn take_required_string(
    map: &mut serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<String, String> {
    match map.remove(field) {
        Some(serde_json::Value::String(s)) => Ok(s),
        Some(_) => Err(format!("field `{field}` must be a string")),
        None => Err(format!("missing field `{field}`")),
    }
}

/// Validation error returned by [`StructuredPanel::validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PanelValidationError {
    DepthExceeded { depth: usize, max: usize },
    NodesExceeded { nodes: usize, max: usize },
    TableRowsExceeded { rows: usize, max: usize },
    TableColsExceeded { cols: usize, max: usize },
    TableCellsExceeded { cells: usize, max: usize },
    FormFieldsExceeded { fields: usize, max: usize },
    FieldOptionsExceeded { options: usize, max: usize },
    KvItemsExceeded { items: usize, max: usize },
    MarkdownBytesExceeded { bytes: usize, max: usize },
    MarkdownLinesExceeded { lines: usize, max: usize },
    TextBytesExceeded { bytes: usize, max: usize },
    DomUnitsExceeded { units: usize, max: usize },
    UnsafeTextContent(&'static str),
}

impl fmt::Display for PanelValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DepthExceeded { depth, max } => {
                write!(f, "panel depth {depth} exceeds MAX_PANEL_DEPTH ({max})")
            }
            Self::NodesExceeded { nodes, max } => {
                write!(f, "panel node count {nodes} exceeds MAX_PANEL_NODES ({max})")
            }
            Self::TableRowsExceeded { rows, max } => {
                write!(f, "table row count {rows} exceeds MAX_TABLE_ROWS ({max})")
            }
            Self::TableColsExceeded { cols, max } => {
                write!(f, "table column count {cols} exceeds MAX_TABLE_COLS ({max})")
            }
            Self::TableCellsExceeded { cells, max } => {
                write!(f, "table cell count {cells} exceeds MAX_TABLE_CELLS ({max})")
            }
            Self::FormFieldsExceeded { fields, max } => {
                write!(f, "form field count {fields} exceeds MAX_FORM_FIELDS ({max})")
            }
            Self::FieldOptionsExceeded { options, max } => {
                write!(
                    f,
                    "form field option count {options} exceeds MAX_FIELD_OPTIONS ({max})"
                )
            }
            Self::KvItemsExceeded { items, max } => {
                write!(f, "key_value item count {items} exceeds MAX_KV_ITEMS ({max})")
            }
            Self::MarkdownBytesExceeded { bytes, max } => {
                write!(
                    f,
                    "markdown byte length {bytes} exceeds MAX_MARKDOWN_BYTES ({max})"
                )
            }
            Self::MarkdownLinesExceeded { lines, max } => {
                write!(
                    f,
                    "markdown line count {lines} exceeds MAX_MARKDOWN_LINES ({max})"
                )
            }
            Self::TextBytesExceeded { bytes, max } => {
                write!(
                    f,
                    "panel cumulative text bytes {bytes} exceed MAX_PANEL_TEXT_BYTES ({max})"
                )
            }
            Self::DomUnitsExceeded { units, max } => {
                write!(f, "panel DOM units {units} exceed MAX_DOM_UNITS ({max})")
            }
            Self::UnsafeTextContent(reason) => {
                write!(f, "panel contains forbidden active HTML/JS or control text: {reason}")
            }
        }
    }
}

impl std::error::Error for PanelValidationError {}

/// Declarative, UI-agnostic `StructuredPanel` rendered by compliant Control UI clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct StructuredPanel {
    pub panel_id: String,
    pub title: String,
    #[serde(default)]
    pub nodes: Vec<StructuredPanelNode>,
}

impl StructuredPanel {
    /// Iteratively (`O(1)` call-stack) validates all structural DoS limits and `0 JS/HTML`
    /// text safety invariants (`ADR-0004`).
    pub fn validate(&self) -> Result<(), PanelValidationError> {
        let mut total_nodes: usize = 0;
        let mut total_text_bytes: usize = 0;
        let mut total_dom_units: usize = 0;

        check_text_field(&self.panel_id, &mut total_text_bytes)?;
        check_text_field(&self.title, &mut total_text_bytes)?;

        if self.nodes.len() > MAX_PANEL_NODES {
            return Err(PanelValidationError::NodesExceeded {
                nodes: self.nodes.len(),
                max: MAX_PANEL_NODES,
            });
        }

        // Explicit heap stack of (node_ref, 1-indexed depth).
        let mut stack: Vec<(&StructuredPanelNode, usize)> = Vec::with_capacity(self.nodes.len());
        for node in self.nodes.iter().rev() {
            stack.push((node, 1));
        }

        while let Some((node, depth)) = stack.pop() {
            if depth > MAX_PANEL_DEPTH {
                return Err(PanelValidationError::DepthExceeded {
                    depth,
                    max: MAX_PANEL_DEPTH,
                });
            }
            total_nodes = total_nodes.saturating_add(1);
            if total_nodes > MAX_PANEL_NODES {
                return Err(PanelValidationError::NodesExceeded {
                    nodes: total_nodes,
                    max: MAX_PANEL_NODES,
                });
            }

            let node_dom_units: usize = match node {
                StructuredPanelNode::Card { title, children } => {
                    check_text_field(title, &mut total_text_bytes)?;
                    if children.len() > MAX_PANEL_NODES {
                        return Err(PanelValidationError::NodesExceeded {
                            nodes: children.len(),
                            max: MAX_PANEL_NODES,
                        });
                    }
                    for child in children.iter().rev() {
                        stack.push((child, depth + 1));
                    }
                    1
                }
                StructuredPanelNode::Markdown { text } => {
                    if text.len() > MAX_MARKDOWN_BYTES {
                        return Err(PanelValidationError::MarkdownBytesExceeded {
                            bytes: text.len(),
                            max: MAX_MARKDOWN_BYTES,
                        });
                    }
                    let lines = count_markdown_lines(text);
                    if lines > MAX_MARKDOWN_LINES {
                        return Err(PanelValidationError::MarkdownLinesExceeded {
                            lines,
                            max: MAX_MARKDOWN_LINES,
                        });
                    }
                    check_text_field(text, &mut total_text_bytes)?;
                    1usize.saturating_add(lines)
                }
                StructuredPanelNode::Table { columns, rows } => {
                    if columns.len() > MAX_TABLE_COLS {
                        return Err(PanelValidationError::TableColsExceeded {
                            cols: columns.len(),
                            max: MAX_TABLE_COLS,
                        });
                    }
                    if rows.len() > MAX_TABLE_ROWS {
                        return Err(PanelValidationError::TableRowsExceeded {
                            rows: rows.len(),
                            max: MAX_TABLE_ROWS,
                        });
                    }
                    let mut cells = columns.len();
                    for col in columns {
                        check_text_field(col, &mut total_text_bytes)?;
                    }
                    for row in rows {
                        if row.len() > MAX_TABLE_COLS {
                            return Err(PanelValidationError::TableColsExceeded {
                                cols: row.len(),
                                max: MAX_TABLE_COLS,
                            });
                        }
                        cells = cells.saturating_add(row.len());
                        if cells > MAX_TABLE_CELLS {
                            return Err(PanelValidationError::TableCellsExceeded {
                                cells,
                                max: MAX_TABLE_CELLS,
                            });
                        }
                        for cell in row {
                            check_text_field(cell, &mut total_text_bytes)?;
                        }
                    }
                    if cells > MAX_TABLE_CELLS {
                        return Err(PanelValidationError::TableCellsExceeded {
                            cells,
                            max: MAX_TABLE_CELLS,
                        });
                    }
                    1usize
                        .saturating_add(cells)
                        .saturating_add(rows.len())
                }
                StructuredPanelNode::KeyValue { items } => {
                    if items.len() > MAX_KV_ITEMS {
                        return Err(PanelValidationError::KvItemsExceeded {
                            items: items.len(),
                            max: MAX_KV_ITEMS,
                        });
                    }
                    for item in items {
                        check_text_field(&item.key, &mut total_text_bytes)?;
                        check_text_field(&item.value, &mut total_text_bytes)?;
                    }
                    1usize.saturating_add(items.len())
                }
                StructuredPanelNode::Form {
                    form_id,
                    fields,
                    submit_label,
                } => {
                    if fields.len() > MAX_FORM_FIELDS {
                        return Err(PanelValidationError::FormFieldsExceeded {
                            fields: fields.len(),
                            max: MAX_FORM_FIELDS,
                        });
                    }
                    check_text_field(form_id, &mut total_text_bytes)?;
                    check_text_field(submit_label, &mut total_text_bytes)?;
                    let mut option_units = 0usize;
                    for field in fields {
                        if field.options.len() > MAX_FIELD_OPTIONS {
                            return Err(PanelValidationError::FieldOptionsExceeded {
                                options: field.options.len(),
                                max: MAX_FIELD_OPTIONS,
                            });
                        }
                        check_text_field(&field.name, &mut total_text_bytes)?;
                        check_text_field(&field.label, &mut total_text_bytes)?;
                        if let Some(ref ph) = field.placeholder {
                            check_text_field(ph, &mut total_text_bytes)?;
                        }
                        if let Some(ref dv) = field.default_value {
                            check_text_field(dv, &mut total_text_bytes)?;
                        }
                        for opt in &field.options {
                            check_text_field(opt, &mut total_text_bytes)?;
                        }
                        option_units = option_units.saturating_add(field.options.len());
                    }
                    1usize
                        .saturating_add(fields.len())
                        .saturating_add(option_units)
                }
                StructuredPanelNode::ActionButton {
                    action_id, label, ..
                } => {
                    check_text_field(action_id, &mut total_text_bytes)?;
                    check_text_field(label, &mut total_text_bytes)?;
                    1
                }
            };

            total_dom_units = total_dom_units.saturating_add(node_dom_units);
            if total_dom_units > MAX_DOM_UNITS {
                return Err(PanelValidationError::DomUnitsExceeded {
                    units: total_dom_units,
                    max: MAX_DOM_UNITS,
                });
            }
        }

        Ok(())
    }
}

/// Counts lines using CommonMark §2.2 line endings (`\r\n`, `\n`, and standalone `\r`).
fn count_markdown_lines(text: &str) -> usize {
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

fn check_text_field(text: &str, total_text_bytes: &mut usize) -> Result<(), PanelValidationError> {
    *total_text_bytes = total_text_bytes.saturating_add(text.len());
    if *total_text_bytes > MAX_PANEL_TEXT_BYTES {
        return Err(PanelValidationError::TextBytesExceeded {
            bytes: *total_text_bytes,
            max: MAX_PANEL_TEXT_BYTES,
        });
    }
    validate_safe_panel_text(text)
}

fn validate_safe_panel_text(text: &str) -> Result<(), PanelValidationError> {
    // 1. Reject NUL and Unicode BiDi override/isolate characters.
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
    }

    // 2. Strip ASCII control chars (e.g. tabs/newlines smuggled inside URL schemes) and lowercase
    //    for scheme & forbidden HTML tag checks.
    let mut compact = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch.is_ascii_control() {
            continue;
        }
        compact.push(ch.to_ascii_lowercase());
    }

    if contains_scheme_token(&compact, "javascript:")
        || contains_scheme_token(&compact, "vbscript:")
        || contains_data_html_scheme(&compact)
    {
        return Err(PanelValidationError::UnsafeTextContent(
            "dangerous URL scheme (javascript:/vbscript:/data:text/html)",
        ));
    }

    if contains_forbidden_html_tag(&compact) {
        return Err(PanelValidationError::UnsafeTextContent(
            "forbidden HTML tag (<script/<iframe>/<object>/<embed>)",
        ));
    }

    // 3. Check inline DOM event handlers strictly inside HTML tags `<tagname ...>` or by explicit
    //    known DOM handler names at word boundaries (avoiding false positives on `version=0.9.0`,
    //    `option=1`, `online=true`, `config=prod`, `Vec<String>`, `a < b`).
    let lower_preserved = text.to_ascii_lowercase();
    if contains_html_tag_event_handler(&lower_preserved)
        || contains_known_dom_event_handler(&lower_preserved)
    {
        return Err(PanelValidationError::UnsafeTextContent(
            "inline DOM event handler (on*=)",
        ));
    }

    Ok(())
}

fn contains_scheme_token(compact_lower: &str, scheme: &str) -> bool {
    let bytes = compact_lower.as_bytes();
    let mut from = 0;
    while let Some(rel) = compact_lower[from..].find(scheme) {
        let start = from + rel;
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        if left_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

fn contains_data_html_scheme(compact_lower: &str) -> bool {
    let bytes = compact_lower.as_bytes();
    let mut from = 0;
    while let Some(rel) = compact_lower[from..].find("data:") {
        let start = from + rel;
        let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
        if left_ok {
            let rest = compact_lower[start + "data:".len()..].trim_start();
            if rest.starts_with("text/html") {
                return true;
            }
        }
        from = start + 1;
    }
    false
}

fn contains_forbidden_html_tag(compact_lower: &str) -> bool {
    const TAGS: [&str; 4] = ["script", "iframe", "object", "embed"];
    let bytes = compact_lower.as_bytes();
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
        let tail = &compact_lower[cursor..];
        for tag in TAGS {
            if let Some(after) = tail.strip_prefix(tag) {
                let boundary = after
                    .as_bytes()
                    .first()
                    .is_none_or(|&next| !next.is_ascii_alphanumeric() && next != b'-' && next != b'_');
                if boundary {
                    return true;
                }
            }
        }
    }
    false
}

/// Scans HTML5 start tags `<tagname ...>` using WHATWG HTML5 §13.2.5.32..38 attribute parsing:
/// quotes only open a quoted attribute value immediately after `=` (+ optional whitespace), so
/// unquoted quotes (`values=a'`) or non-tag `<` (`src=x<1`) never hide subsequent `on*=` handlers.
fn contains_html_tag_event_handler(lower: &str) -> bool {
    const NON_EVENT_ON_WORDS: [&str; 6] = ["online", "only", "once", "onto", "onward", "onboard"];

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
            // Tag name must be followed by ASCII whitespace or '/' to carry attributes.
            if pos >= bytes.len() || (!bytes[pos].is_ascii_whitespace() && bytes[pos] != b'/') {
                i += 1;
                continue;
            }

            // Parse attributes sequentially per HTML5 §13.2.5.32..38 until '>' or a new tag start.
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
                // Stop if a new HTML tag begins (outer loop will inspect it).
                if bytes[cursor] == b'<'
                    && cursor + 1 < bytes.len()
                    && (bytes[cursor + 1].is_ascii_alphabetic() || bytes[cursor + 1] == b'/')
                {
                    break;
                }

                // Read attribute name until whitespace, '/', '=', or '>'.
                let name_start = cursor;
                while cursor < bytes.len()
                    && !bytes[cursor].is_ascii_whitespace()
                    && !matches!(bytes[cursor], b'/' | b'=' | b'>')
                {
                    cursor += 1;
                }
                let attr_name = &lower[name_start..cursor];

                // Skip optional whitespace before '='.
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < bytes.len() && bytes[cursor] == b'=' {
                    if attr_name.len() > 2
                        && attr_name.starts_with("on")
                        && attr_name.bytes().all(|b| b.is_ascii_alphabetic())
                        && !NON_EVENT_ON_WORDS.contains(&attr_name)
                    {
                        return true;
                    }
                    cursor += 1; // consume '='
                    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                        cursor += 1;
                    }
                    if cursor < bytes.len() && matches!(bytes[cursor], b'"' | b'\'') {
                        // Quoted attribute value (HTML5 §13.2.5.36/37): consume until matching quote.
                        let quote = bytes[cursor];
                        cursor += 1;
                        while cursor < bytes.len() && bytes[cursor] != quote {
                            cursor += 1;
                        }
                        if cursor < bytes.len() {
                            cursor += 1; // consume closing quote
                        }
                    } else {
                        // Unquoted attribute value (HTML5 §13.2.5.38): ends at whitespace or '>'.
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

fn contains_known_dom_event_handler(lower: &str) -> bool {
    const KNOWN_HANDLERS: [&str; 98] = [
        "onabort",
        "onanimationcancel",
        "onanimationend",
        "onanimationiteration",
        "onanimationstart",
        "onauxclick",
        "onbeforeinput",
        "onbeforetoggle",
        "onbeforeunload",
        "onbegin",
        "onblur",
        "oncanplay",
        "oncanplaythrough",
        "onchange",
        "onclick",
        "onclose",
        "oncompositionend",
        "oncompositionstart",
        "oncompositionupdate",
        "oncontextmenu",
        "oncopy",
        "oncuechange",
        "oncut",
        "ondblclick",
        "ondrag",
        "ondrop",
        "ondurationchange",
        "onemptied",
        "onend",
        "onended",
        "onerror",
        "onfocus",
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
        "onpointerup",
        "onpopstate",
        "onprogress",
        "onratechange",
        "onrepeat",
        "onreset",
        "onresize",
        "onscroll",
        "onsearch",
        "onsecuritypolicyviolation",
        "onseeked",
        "onseeking",
        "onselect",
        "onselectionchange",
        "onselectstart",
        "onsubmit",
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

    let bytes = lower.as_bytes();
    for handler in KNOWN_HANDLERS {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(handler) {
            let start = from + rel;
            let end = start + handler.len();
            let left_ok = start == 0 || !is_ident_byte(bytes[start - 1]);
            if left_ok {
                let mut cursor = end;
                while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
                    cursor += 1;
                }
                if cursor < bytes.len() && bytes[cursor] == b'=' {
                    return true;
                }
            }
            from = start + 1;
        }
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Callback submitted when the user clicks an `ActionButton` or submits a `Form`.
///
/// The custom [`fmt::Debug`] implementation redacts raw `form_values` so user-submitted form
/// inputs never leak into diagnostic logs or panic output.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PanelActionCallback {
    pub panel_id: String,
    pub action_id: String,
    #[serde(default)]
    pub form_values: BTreeMap<String, String>,
    pub submitted_at_ms: u64,
}

impl fmt::Debug for PanelActionCallback {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PanelActionCallback")
            .field("panel_id", &self.panel_id)
            .field("action_id", &self.action_id)
            .field("form_values", &REDACTED_DEBUG)
            .field("submitted_at_ms", &self.submitted_at_ms)
            .finish()
    }
}

/// Acknowledgement returned by `agui.submit_panel_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct PanelActionAck {
    pub accepted: bool,
    #[serde(default)]
    pub message: Option<String>,
}

/// Typed AG-UI monitoring and interactive panel event stream (`8` tagged struct variants).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "event_type", rename_all = "snake_case")]
pub enum AgUiEvent {
    TaskStatusUpdated {
        task_id: TaskId,
        state: TaskState,
        fencing_epoch: FencingEpoch,
    },
    AgentActionLogged {
        task_id: TaskId,
        entry: TaskJournalEntry,
    },
    VerifierVerdictEmitted {
        task_id: TaskId,
        verdict: VerifierVerdict,
    },
    ResourceSnapshotUpdated {
        snapshot: ResourceSnapshot,
    },
    StructuredPanelRendered {
        panel: StructuredPanel,
    },
    ApprovalRequested {
        approval_id: String,
        task_id: TaskId,
        action_sha256: String,
        localized_reason: String,
        trust_level: TrustLevel,
    },
    T2ProposalQueued {
        entry: MemoryEntry,
    },
    PeerQuotaUpdated {
        entry: PeerQuotaLedgerEntry,
    },
}

/// Sequenced envelope delivered by `agui.poll_events`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AgUiEnvelope {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event: AgUiEvent,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_nested_card_panel(depth: usize) -> StructuredPanel {
        assert!(depth >= 1);
        let mut node = StructuredPanelNode::Card {
            title: format!("level-{depth}"),
            children: vec![],
        };
        for level in (1..depth).rev() {
            node = StructuredPanelNode::Card {
                title: format!("level-{level}"),
                children: vec![node],
            };
        }
        StructuredPanel {
            panel_id: "panel-depth".into(),
            title: "Depth Test".into(),
            nodes: vec![node],
        }
    }

    #[test]
    fn structured_panel_depth_limits_and_linear_debug_60_parse() {
        // depth = 32 -> OK (round-trip + validate)
        let p32 = build_nested_card_panel(MAX_PANEL_DEPTH);
        let json32 = serde_json::to_string(&p32).unwrap();
        let parsed32: StructuredPanel = serde_json::from_str(&json32).unwrap();
        assert_eq!(parsed32, p32);
        assert!(parsed32.validate().is_ok());

        // depth = 33 -> Err(DepthExceeded)
        let p33 = build_nested_card_panel(MAX_PANEL_DEPTH + 1);
        let json33 = serde_json::to_string(&p33).unwrap();
        let parsed33: StructuredPanel = serde_json::from_str(&json33).unwrap();
        assert_eq!(
            parsed33.validate(),
            Err(PanelValidationError::DepthExceeded {
                depth: 33,
                max: 32
            })
        );

        // depth = 60 in debug build: linear O(N) deserialization succeeds without stack overflow or OOM,
        // and iterative validate() rejects depth 33 cleanly.
        let p60 = build_nested_card_panel(60);
        let json60 = serde_json::to_string(&p60).unwrap();
        let parsed60: StructuredPanel = serde_json::from_str(&json60).unwrap();
        assert_eq!(parsed60, p60);
        assert_eq!(
            parsed60.validate(),
            Err(PanelValidationError::DepthExceeded {
                depth: 33,
                max: 32
            })
        );
    }

    #[test]
    fn structured_panel_enforces_nodes_table_cells_markdown_lines_and_dom_units() {
        // nodes = 512 OK, 513 Err
        let make_buttons = |n: usize| StructuredPanel {
            panel_id: "panel-nodes".into(),
            title: "Nodes".into(),
            nodes: (0..n)
                .map(|i| StructuredPanelNode::ActionButton {
                    action_id: format!("act-{i}"),
                    label: "Go".into(),
                    style: ActionButtonStyle::Primary,
                })
                .collect(),
        };
        assert!(make_buttons(MAX_PANEL_NODES).validate().is_ok());
        assert_eq!(
            make_buttons(MAX_PANEL_NODES + 1).validate(),
            Err(PanelValidationError::NodesExceeded {
                nodes: 513,
                max: 512
            })
        );

        // MAX_TABLE_CELLS = 2_000 (including headers): 20 cols + 99 rows * 20 cols = 2000 OK; +1 row Err
        let cols: Vec<String> = (0..20).map(|i| format!("c{i}")).collect();
        let row: Vec<String> = (0..20).map(|_| "v".into()).collect();
        let table_ok = StructuredPanel {
            panel_id: "t-ok".into(),
            title: "T".into(),
            nodes: vec![StructuredPanelNode::Table {
                columns: cols.clone(),
                rows: vec![row.clone(); 99],
            }],
        };
        assert!(table_ok.validate().is_ok());
        let table_err = StructuredPanel {
            panel_id: "t-err".into(),
            title: "T".into(),
            nodes: vec![StructuredPanelNode::Table {
                columns: cols.clone(),
                rows: vec![row.clone(); 100], // 20 + 2000 = 2020 cells
            }],
        };
        assert!(matches!(
            table_err.validate(),
            Err(PanelValidationError::TableCellsExceeded { .. })
        ));

        // MAX_MARKDOWN_LINES = 1_024 OK, 1_025 Err
        let md_ok = StructuredPanel {
            panel_id: "md-ok".into(),
            title: "MD".into(),
            nodes: vec![StructuredPanelNode::Markdown {
                text: "line\n".repeat(MAX_MARKDOWN_LINES),
            }],
        };
        assert!(md_ok.validate().is_ok());
        let md_err = StructuredPanel {
            panel_id: "md-err".into(),
            title: "MD".into(),
            nodes: vec![StructuredPanelNode::Markdown {
                text: "line\n".repeat(MAX_MARKDOWN_LINES + 1),
            }],
        };
        assert_eq!(
            md_err.validate(),
            Err(PanelValidationError::MarkdownLinesExceeded {
                lines: 1_025,
                max: 1_024
            })
        );

        // CommonMark §2.2 standalone '\r' line endings must not bypass MAX_MARKDOWN_LINES / DOM budget
        let md_cr_err = StructuredPanel {
            panel_id: "md-cr-err".into(),
            title: "MD CR".into(),
            nodes: vec![StructuredPanelNode::Markdown {
                text: "- x\r".repeat(MAX_MARKDOWN_LINES + 1),
            }],
        };
        assert_eq!(
            md_cr_err.validate(),
            Err(PanelValidationError::MarkdownLinesExceeded {
                lines: 1_025,
                max: 1_024
            })
        );

        // MAX_DOM_UNITS = 4_096: 3 valid tables of 1_500 cells each exceed 4_096 DOM units
        let small_row: Vec<String> = (0..15).map(|_| "x".into()).collect();
        let small_cols: Vec<String> = (0..15).map(|i| format!("h{i}")).collect();
        let dom_boom = StructuredPanel {
            panel_id: "dom-boom".into(),
            title: "DOM".into(),
            nodes: (0..3)
                .map(|_| StructuredPanelNode::Table {
                    columns: small_cols.clone(),
                    rows: vec![small_row.clone(); 99], // 15 + 1485 = 1500 cells + 99 + 1 = 1600 units * 3 = 4800 > 4096
                })
                .collect(),
        };
        assert!(matches!(
            dom_boom.validate(),
            Err(PanelValidationError::DomUnitsExceeded { .. })
        ));
    }

    #[test]
    fn structured_panel_zero_js_html_without_false_positives() {
        // Benign technical prose MUST pass
        let benign = StructuredPanel {
            panel_id: "panel-safe".into(),
            title: "Status version=0.9.0".into(),
            nodes: vec![
                StructuredPanelNode::Markdown {
                    text: "Check version=0.9.0, option=1, online=true, config=prod, Vec<String>, a < b && c > d, and Compare x<y && online=true && z>0.".into(),
                },
                StructuredPanelNode::KeyValue {
                    items: vec![
                        KeyValueItem {
                            key: "type".into(),
                            value: "Result<Vec<String>, Error>".into(),
                        },
                        KeyValueItem {
                            key: "online".into(),
                            value: "online=true".into(),
                        },
                    ],
                },
            ],
        };
        assert!(benign.validate().is_ok());

        // Malicious active HTML/JS (including HTML5 unquoted quote/'<' attribute tricks) and BiDi/NUL MUST fail
        for payload in [
            "<script>alert(1)</script>",
            "</script>",
            "<iframe src='https://evil.example'></iframe>",
            "<object data='x'></object>",
            "<embed src='x'>",
            "javascript:alert(1)",
            "java\tscript:alert(1)",
            "vbscript:msgbox(1)",
            "data:text/html,<p>hi</p>",
            "onclick=alert(1)",
            "onerror = alert(1)",
            "onload=foo()",
            "onmouseover=bar()",
            "onfocus=baz()",
            "<img src=x oncustom=alert(1)>",
            "<img alt=\">\" oncustom=alert(1)>",
            "<img src=\"x\"oncustom=alert(1)>",
            "<svg><animate values=a' onbegin=alert(1)>",
            "<body title=x' onpageshow=alert(1)>",
            "<details open alt=a'b onbeforetoggle=alert(1)>",
            "<img src=\"x\" alt=a'b onloadeddata=alert(1)>",
            "<img src=x<1 onbegin=alert(1)>",
            "hidden\0nul",
            "bidi \u{202E} override",
        ] {
            let panel = StructuredPanel {
                panel_id: "panel-bad".into(),
                title: "Safe Title".into(),
                nodes: vec![StructuredPanelNode::Markdown {
                    text: payload.into(),
                }],
            };
            assert!(
                matches!(
                    panel.validate(),
                    Err(PanelValidationError::UnsafeTextContent(_))
                ),
                "expected rejection for unsafe payload {payload:?}"
            );
        }
    }

    #[test]
    fn structured_panel_node_n_minus_1_ignores_unknown_fields_and_defaults() {
        let json = r#"{
            "node_type": "action_button",
            "action_id": "approve",
            "label": "Approve",
            "future_tooltip": "safe to ignore"
        }"#;
        let node: StructuredPanelNode = serde_json::from_str(json).unwrap();
        assert_eq!(
            node,
            StructuredPanelNode::ActionButton {
                action_id: "approve".into(),
                label: "Approve".into(),
                style: ActionButtonStyle::Primary,
            }
        );
    }

    #[test]
    fn structured_panel_node_all_six_variants_order_and_errors() {
        let panel = StructuredPanel {
            panel_id: "panel-all-6".into(),
            title: "All 6 Primitives".into(),
            nodes: vec![StructuredPanelNode::Card {
                title: "Outer".into(),
                children: vec![
                    StructuredPanelNode::Markdown {
                        text: "Hello **world**".into(),
                    },
                    StructuredPanelNode::Table {
                        columns: vec!["Key".into(), "Val".into()],
                        rows: vec![vec!["a".into(), "1".into()], vec!["b".into(), "2".into()]],
                    },
                    StructuredPanelNode::KeyValue {
                        items: vec![KeyValueItem {
                            key: "status".into(),
                            value: "ok".into(),
                        }],
                    },
                    StructuredPanelNode::Form {
                        form_id: "confirm-form".into(),
                        fields: vec![FormField {
                            name: "mode".into(),
                            label: "Mode".into(),
                            field_type: FormFieldType::Select,
                            required: true,
                            placeholder: Some("Choose".into()),
                            default_value: Some("fast".into()),
                            options: vec!["fast".into(), "safe".into()],
                        }],
                        submit_label: "Submit".into(),
                    },
                    StructuredPanelNode::ActionButton {
                        action_id: "cancel".into(),
                        label: "Cancel".into(),
                        style: ActionButtonStyle::Danger,
                    },
                    StructuredPanelNode::Card {
                        title: "Nested".into(),
                        children: vec![],
                    },
                ],
            }],
        };

        assert!(panel.validate().is_ok());
        let json = serde_json::to_string(&panel).unwrap();
        let decoded: StructuredPanel = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, panel);

        // Round-trip inside AgUiEvent::StructuredPanelRendered + PanelActionCallback/Ack
        let rendered = AgUiEvent::StructuredPanelRendered { panel: panel.clone() };
        let rendered_json = serde_json::to_string(&rendered).unwrap();
        assert_eq!(
            serde_json::from_str::<AgUiEvent>(&rendered_json).unwrap(),
            rendered
        );
        let cb = PanelActionCallback {
            panel_id: "panel-all-6".into(),
            action_id: "confirm-form".into(),
            form_values: BTreeMap::from([("mode".into(), "FORM_SECRET_DO_NOT_LOG".into())]),
            submitted_at_ms: 1_734_437_202_000,
        };
        assert!(!format!("{cb:?}").contains("FORM_SECRET_DO_NOT_LOG"));
        assert!(!format!("{cb:#?}").contains("FORM_SECRET_DO_NOT_LOG"));
        assert!(format!("{cb:?}").contains("<redacted>"));
        let cb_json = serde_json::to_string(&cb).unwrap();
        assert!(cb_json.contains("FORM_SECRET_DO_NOT_LOG"));
        assert_eq!(serde_json::from_str::<PanelActionCallback>(&cb_json).unwrap(), cb);
        let ack = PanelActionAck {
            accepted: true,
            message: Some("queued".into()),
        };
        assert_eq!(
            serde_json::from_str::<PanelActionAck>(&serde_json::to_string(&ack).unwrap()).unwrap(),
            ack
        );

        // Malformed StructuredPanelNode inputs MUST fail cleanly
        for bad in [
            r#"123"#,
            r#"{}"#,
            r#"{"node_type":"unknown_widget"}"#,
            r#"{"node_type":"card"}"#,
            r#"{"node_type":"card","title":"x","children":"not-an-array"}"#,
            r#"{"node_type":"markdown"}"#,
            r#"{"node_type":"table"}"#,
            r#"{"node_type":"form","form_id":"f"}"#,
            r#"{"node_type":"action_button","action_id":"a"}"#,
        ] {
            assert!(
                serde_json::from_str::<StructuredPanelNode>(bad).is_err(),
                "expected deserialization error for malformed node {bad}"
            );
        }
    }

    #[test]
    fn agui_event_round_trip_and_tag() {
        let env = AgUiEnvelope {
            seq: 1,
            timestamp_ms: 1_734_437_202_000,
            event: AgUiEvent::TaskStatusUpdated {
                task_id: TaskId::new("task-1").unwrap(),
                state: TaskState::Running,
                fencing_epoch: FencingEpoch::new(2),
            },
        };
        let val = serde_json::to_value(&env).unwrap();
        assert_eq!(val["event"]["event_type"], "task_status_updated");
        let decoded: AgUiEnvelope = serde_json::from_value(val).unwrap();
        assert_eq!(decoded, env);
    }
}
