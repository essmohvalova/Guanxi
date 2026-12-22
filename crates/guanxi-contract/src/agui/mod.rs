//! Monitoring UI events (`AgUiEvent`) and hardened declarative `StructuredPanel`
//! (`0 JS/HTML`, structural DoS budget, linear `O(N)` deserialization — `ADR-0004`).

mod panel_parser;
mod sanitizer;

use std::collections::BTreeMap;
use std::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::governor::{ResourceSnapshot, ResourceSnapshotError};
use crate::memory_otel::{MemoryEntry, MemoryEntryError};
use crate::mesh_ops::{FencingEpoch, PeerQuotaLedgerEntry};
use crate::policy::TrustLevel;
use crate::task_handoff::{TaskId, TaskJournalEntry, TaskState, VerifierVerdict};
use crate::{is_js_safe_u64, MAX_SAFE_JS_INT, REDACTED_DEBUG};

/// Maximum 1-indexed nesting depth of `StructuredPanelNode` trees (`<= 32` valid, `33` rejected).
pub const MAX_PANEL_DEPTH: usize = 32;
/// Maximum total `StructuredPanelNode` count inside one `StructuredPanel`.
pub const MAX_PANEL_NODES: usize = 512;
/// Maximum data rows allowed inside a single `Table` node.
pub const MAX_TABLE_ROWS: usize = 200;
/// Maximum columns allowed inside a single `Table` node.
pub const MAX_TABLE_COLS: usize = 32;
/// Maximum total cells (including header columns) inside a single `Table` node.
pub const MAX_TABLE_CELLS: usize = 2_000;
/// Maximum fields allowed inside a single `Form` node.
pub const MAX_FORM_FIELDS: usize = 64;
/// Maximum select options allowed on a single `FormField`.
pub const MAX_FIELD_OPTIONS: usize = 128;
/// Maximum items allowed inside a single `KeyValue` node.
pub const MAX_KV_ITEMS: usize = 128;
/// Maximum UTF-8 byte length of a single `Markdown` node body (`64 KiB`).
pub const MAX_MARKDOWN_BYTES: usize = 65_536;
/// Maximum line count inside a single `Markdown` node body.
pub const MAX_MARKDOWN_LINES: usize = 1_024;
/// Maximum cumulative UTF-8 text bytes across an entire `StructuredPanel` (`256 KiB`).
pub const MAX_PANEL_TEXT_BYTES: usize = 262_144;
/// Maximum cumulative DOM unit budget across an entire `StructuredPanel`.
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
/// Uses a manual linear `O(N)` `Deserialize` implementation over a duplicate-key-rejecting
/// JSON value and an explicit heap stack, eliminating the `O(D * N)` buffering amplification
/// of derived tagged enums while preserving `N-1` forward compatibility (unknown fields are ignored).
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

/// Validation error returned by `StructuredPanel::validate`.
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
    EmptyIdentifier(&'static str),
    UnsafeTextContent(&'static str),
}

impl fmt::Display for PanelValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DepthExceeded { depth, max } => {
                write!(f, "panel depth {depth} exceeds MAX_PANEL_DEPTH ({max})")
            }
            Self::NodesExceeded { nodes, max } => {
                write!(
                    f,
                    "panel node count {nodes} exceeds MAX_PANEL_NODES ({max})"
                )
            }
            Self::TableRowsExceeded { rows, max } => {
                write!(f, "table row count {rows} exceeds MAX_TABLE_ROWS ({max})")
            }
            Self::TableColsExceeded { cols, max } => {
                write!(
                    f,
                    "table column count {cols} exceeds MAX_TABLE_COLS ({max})"
                )
            }
            Self::TableCellsExceeded { cells, max } => {
                write!(
                    f,
                    "table cell count {cells} exceeds MAX_TABLE_CELLS ({max})"
                )
            }
            Self::FormFieldsExceeded { fields, max } => {
                write!(
                    f,
                    "form field count {fields} exceeds MAX_FORM_FIELDS ({max})"
                )
            }
            Self::FieldOptionsExceeded { options, max } => {
                write!(
                    f,
                    "form field option count {options} exceeds MAX_FIELD_OPTIONS ({max})"
                )
            }
            Self::KvItemsExceeded { items, max } => {
                write!(
                    f,
                    "key_value item count {items} exceeds MAX_KV_ITEMS ({max})"
                )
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
            Self::EmptyIdentifier(field) => {
                write!(
                    f,
                    "panel identifier {field} must be non-empty, trimmed, and free of control characters"
                )
            }
            Self::UnsafeTextContent(reason) => {
                write!(
                    f,
                    "panel contains forbidden active HTML/JS or control text: {reason}"
                )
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
    /// Iteratively (`O(1)` call-stack) validates all structural DoS limits, required non-empty
    /// identifiers, and `0 JS/HTML` text safety invariants (`ADR-0004`).
    pub fn validate(&self) -> Result<(), PanelValidationError> {
        let mut total_nodes: usize = 0;
        let mut total_text_bytes: usize = 0;
        let mut total_dom_units: usize = 0;

        check_panel_identifier(&self.panel_id, "panel_id")?;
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
                    let lines = sanitizer::count_markdown_lines(text);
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
                    1usize.saturating_add(cells).saturating_add(rows.len())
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
                    check_panel_identifier(form_id, "form_id")?;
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
                        check_panel_identifier(&field.name, "field.name")?;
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
                    check_panel_identifier(action_id, "action_id")?;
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

fn check_panel_identifier(value: &str, field: &'static str) -> Result<(), PanelValidationError> {
    if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        return Err(PanelValidationError::EmptyIdentifier(field));
    }
    Ok(())
}

fn check_text_field(text: &str, total_text_bytes: &mut usize) -> Result<(), PanelValidationError> {
    *total_text_bytes = total_text_bytes.saturating_add(text.len());
    if *total_text_bytes > MAX_PANEL_TEXT_BYTES {
        return Err(PanelValidationError::TextBytesExceeded {
            bytes: *total_text_bytes,
            max: MAX_PANEL_TEXT_BYTES,
        });
    }
    sanitizer::validate_safe_panel_text(text)
}

/// Callback submitted when the user clicks an `ActionButton` or submits a `Form`.
///
/// The custom `Debug` implementation redacts raw `form_values` so user-submitted form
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

/// Validation error returned by `AgUiEvent::validate` and `AgUiEnvelope::validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgUiValidationError {
    InvalidPanel(PanelValidationError),
    InvalidResourceSnapshot(ResourceSnapshotError),
    InvalidMemoryEntry(MemoryEntryError),
    UnsafeJsInteger(&'static str),
}

impl fmt::Display for AgUiValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPanel(err) => write!(f, "invalid structured panel: {err}"),
            Self::InvalidResourceSnapshot(err) => write!(f, "invalid resource snapshot: {err}"),
            Self::InvalidMemoryEntry(err) => write!(f, "invalid memory entry: {err}"),
            Self::UnsafeJsInteger(field) => write!(
                f,
                "AG-UI envelope field {field} exceeds MAX_SAFE_JS_INT ({MAX_SAFE_JS_INT})"
            ),
        }
    }
}

impl std::error::Error for AgUiValidationError {}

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

impl AgUiEvent {
    /// Validates nested domain invariants for events carrying panels, snapshots, or memory entries.
    pub fn validate(&self) -> Result<(), AgUiValidationError> {
        match self {
            Self::StructuredPanelRendered { panel } => {
                panel.validate().map_err(AgUiValidationError::InvalidPanel)
            }
            Self::ResourceSnapshotUpdated { snapshot } => snapshot
                .validate()
                .map_err(AgUiValidationError::InvalidResourceSnapshot),
            Self::T2ProposalQueued { entry } => entry
                .validate()
                .map_err(AgUiValidationError::InvalidMemoryEntry),
            Self::TaskStatusUpdated { .. }
            | Self::AgentActionLogged { .. }
            | Self::VerifierVerdictEmitted { .. }
            | Self::ApprovalRequested { .. }
            | Self::PeerQuotaUpdated { .. } => Ok(()),
        }
    }
}

/// Sequenced envelope delivered by `agui.poll_events`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct AgUiEnvelope {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub event: AgUiEvent,
}

impl AgUiEnvelope {
    /// Validates JS-safe envelope counters (`seq`, `timestamp_ms`) and the inner `AgUiEvent`.
    pub fn validate(&self) -> Result<(), AgUiValidationError> {
        if !is_js_safe_u64(self.seq) {
            return Err(AgUiValidationError::UnsafeJsInteger("seq"));
        }
        if !is_js_safe_u64(self.timestamp_ms) {
            return Err(AgUiValidationError::UnsafeJsInteger("timestamp_ms"));
        }
        self.event.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory_otel::{MemoryDecayClass, MemoryTier};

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
        let p32 = build_nested_card_panel(MAX_PANEL_DEPTH);
        let json32 = serde_json::to_string(&p32).unwrap();
        let parsed32: StructuredPanel = serde_json::from_str(&json32).unwrap();
        assert_eq!(parsed32, p32);
        assert!(parsed32.validate().is_ok());

        let p33 = build_nested_card_panel(MAX_PANEL_DEPTH + 1);
        let json33 = serde_json::to_string(&p33).unwrap();
        let parsed33: StructuredPanel = serde_json::from_str(&json33).unwrap();
        assert_eq!(
            parsed33.validate(),
            Err(PanelValidationError::DepthExceeded { depth: 33, max: 32 })
        );

        // depth = 60 in debug build: linear O(N) deserialization succeeds without stack overflow or OOM,
        // and iterative validate() rejects depth 33 cleanly.
        let p60 = build_nested_card_panel(60);
        let json60 = serde_json::to_string(&p60).unwrap();
        let parsed60: StructuredPanel = serde_json::from_str(&json60).unwrap();
        assert_eq!(parsed60, p60);
        assert_eq!(
            parsed60.validate(),
            Err(PanelValidationError::DepthExceeded { depth: 33, max: 32 })
        );
    }

    #[test]
    fn structured_panel_enforces_nodes_table_cells_markdown_lines_and_dom_units() {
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

        // Also ensure JSON round-trip of 513 buttons deserializes and is rejected by validate()
        let json_513 = serde_json::to_string(&make_buttons(MAX_PANEL_NODES + 1)).unwrap();
        let parsed_513: StructuredPanel = serde_json::from_str(&json_513).unwrap();
        assert_eq!(
            parsed_513.validate(),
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
                columns: cols,
                rows: vec![row; 100],
            }],
        };
        assert!(matches!(
            table_err.validate(),
            Err(PanelValidationError::TableCellsExceeded { .. })
        ));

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

        let small_row: Vec<String> = (0..15).map(|_| "x".into()).collect();
        let small_cols: Vec<String> = (0..15).map(|i| format!("h{i}")).collect();
        let dom_boom = StructuredPanel {
            panel_id: "dom-boom".into(),
            title: "DOM".into(),
            nodes: (0..3)
                .map(|_| StructuredPanelNode::Table {
                    columns: small_cols.clone(),
                    rows: vec![small_row.clone(); 99],
                })
                .collect(),
        };
        assert!(matches!(
            dom_boom.validate(),
            Err(PanelValidationError::DomUnitsExceeded { .. })
        ));
    }

    #[test]
    fn structured_panel_rejects_empty_or_whitespace_identifiers() {
        let bad_panel = StructuredPanel {
            panel_id: "  ".into(),
            title: "Title".into(),
            nodes: vec![],
        };
        assert_eq!(
            bad_panel.validate(),
            Err(PanelValidationError::EmptyIdentifier("panel_id"))
        );

        let bad_action = StructuredPanel {
            panel_id: "p1".into(),
            title: "Title".into(),
            nodes: vec![StructuredPanelNode::ActionButton {
                action_id: "".into(),
                label: "Go".into(),
                style: ActionButtonStyle::Primary,
            }],
        };
        assert_eq!(
            bad_action.validate(),
            Err(PanelValidationError::EmptyIdentifier("action_id"))
        );

        let bad_form = StructuredPanel {
            panel_id: "p1".into(),
            title: "Title".into(),
            nodes: vec![StructuredPanelNode::Form {
                form_id: " form".into(),
                fields: vec![],
                submit_label: "OK".into(),
            }],
        };
        assert_eq!(
            bad_form.validate(),
            Err(PanelValidationError::EmptyIdentifier("form_id"))
        );

        let bad_field = StructuredPanel {
            panel_id: "p1".into(),
            title: "Title".into(),
            nodes: vec![StructuredPanelNode::Form {
                form_id: "f1".into(),
                fields: vec![FormField {
                    name: "field\n1".into(),
                    label: "Label".into(),
                    field_type: FormFieldType::Text,
                    required: false,
                    placeholder: None,
                    default_value: None,
                    options: vec![],
                }],
                submit_label: "OK".into(),
            }],
        };
        assert_eq!(
            bad_field.validate(),
            Err(PanelValidationError::EmptyIdentifier("field.name"))
        );
    }

    #[test]
    fn structured_panel_zero_js_html_without_false_positives() {
        let benign = StructuredPanel {
            panel_id: "panel-safe".into(),
            title: "Status version=0.9.0".into(),
            nodes: vec![
                StructuredPanelNode::Markdown {
                    text: "Check version=0.9.0, option=1, online=true, config=prod, Vec<String>, Option<Meta>, Box<Base>, Arc<Style>, Result<Form, E>, a < b && c > d, data: foo, blob: bar, and &lt;script&gt; doc prose.".into(),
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

        for payload in [
            "<script>alert(1)</script>",
            "</script>",
            "<iframe src='https://evil.example'></iframe>",
            "<object data='x'></object>",
            "<embed src='x'>",
            "<meta http-equiv=\"refresh\" content=\"0;url=https://evil.example\">",
            "<style>body{display:none}</style>",
            "<base href=\"https://evil.example/\">",
            "<form action=\"https://evil.example\">",
            "<svg onload=alert(1)>",
            "<math>",
            "javascript:alert(1)",
            "java\tscript:alert(1)",
            "vbscript:msgbox(1)",
            "data:text/html,<p>hi</p>",
            "data:image/svg+xml;base64,PHN2Zz4=",
            "data:application/xhtml+xml;base64,abc",
            "data:text/javascript,alert(1)",
            "data:application/javascript,alert(1)",
            "data:application/ecmascript,alert(1)",
            "data:text/ecmascript,alert(1)",
            "data:text/xml,<x/>",
            "data:application/xml,<x/>",
            "data:text/xsl,<x/>",
            "blob:https://evil.example/id",
            "blob:http://evil.example/id",
            "[x](javascript&#58;alert(1))",
            "[x](java&#x73;cript:alert(1))",
            "[x](javascript&colon;alert(1))",
            "[x](&#106;avascript:alert(1))",
            "[x](vbscript&#58;msgbox(1))",
            "[x](data&#58;text/html,<p>hi</p>)",
            "<a href=\"javascript&#0000058alert(1)\">x</a>",
            "[x](java&Tab;script:alert(1))",
            "[x](javascript&NewLine;:alert(1))",
            "[x][1]\n\n[1]: javascript&#58;alert(1)",
            "[x](javascript\\:alert(1))",
            "[x](data\\:image/svg+xml;base64,abc)",
            "onclick=alert(1)",
            "onerror = alert(1)",
            "onload=foo()",
            "onmouseover=bar()",
            "onfocus=baz()",
            "ondragstart=foo()",
            "ondragend=foo()",
            "ondragenter=foo()",
            "ondragleave=foo()",
            "ondragover=foo()",
            "onfocusin=foo()",
            "onfocusout=foo()",
            "onscrollend=foo()",
            "<img src=x oncustom=alert(1)>",
            "<img alt=\">\" oncustom=alert(1)>",
            "<img src=\"x\"oncustom=alert(1)>",
            "<svg><animate values=a' onbegin=alert(1)>",
            "<body title=x' onpageshow=alert(1)>",
            "<details open alt=a'b onbeforetoggle=alert(1)>",
            "<img src=\"x\" alt=a'b onloadeddata=alert(1)>",
            "<img src=x<1 onbegin=alert(1)>",
            "<a x=\"<img oncustom=1>",
            "<a b<img oncustom=1>",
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

        let rendered = AgUiEvent::StructuredPanelRendered { panel };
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
        assert_eq!(
            serde_json::from_str::<PanelActionCallback>(&cb_json).unwrap(),
            cb
        );
        let ack = PanelActionAck {
            accepted: true,
            message: Some("queued".into()),
        };
        assert_eq!(
            serde_json::from_str::<PanelActionAck>(&serde_json::to_string(&ack).unwrap()).unwrap(),
            ack
        );

        // Malformed and duplicate-key StructuredPanelNode inputs MUST fail cleanly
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
            r#"{"node_type":"markdown","text":"<script>alert(1)</script>","text":"safe"}"#,
            r#"{"node_type":"card","node_type":"markdown","text":"ok"}"#,
        ] {
            assert!(
                serde_json::from_str::<StructuredPanelNode>(bad).is_err(),
                "expected deserialization error for malformed node {bad}"
            );
        }

        // Unknown node_type error must not echo raw untrusted payload
        let canary = "NODE_TYPE_CANARY_4111";
        let err =
            serde_json::from_str::<StructuredPanelNode>(&format!(r#"{{"node_type":"{canary}"}}"#))
                .unwrap_err()
                .to_string();
        assert!(!err.contains(canary), "error echoed node_type: {err}");
    }

    #[test]
    fn agui_event_and_envelope_validate_nested_payloads_and_js_safe_ints() {
        let env = AgUiEnvelope {
            seq: 1,
            timestamp_ms: 1_734_437_202_000,
            event: AgUiEvent::TaskStatusUpdated {
                task_id: TaskId::new("task-1").unwrap(),
                state: TaskState::Running,
                fencing_epoch: FencingEpoch::new(2),
            },
        };
        assert!(env.validate().is_ok());
        let val = serde_json::to_value(&env).unwrap();
        assert_eq!(val["event"]["event_type"], "task_status_updated");
        let decoded: AgUiEnvelope = serde_json::from_value(val).unwrap();
        assert_eq!(decoded, env);

        let mut bad_seq = env.clone();
        bad_seq.seq = MAX_SAFE_JS_INT + 1;
        assert_eq!(
            bad_seq.validate(),
            Err(AgUiValidationError::UnsafeJsInteger("seq"))
        );

        let mut bad_ts = env;
        bad_ts.timestamp_ms = MAX_SAFE_JS_INT + 1;
        assert_eq!(
            bad_ts.validate(),
            Err(AgUiValidationError::UnsafeJsInteger("timestamp_ms"))
        );

        let bad_mem_ev = AgUiEvent::T2ProposalQueued {
            entry: MemoryEntry {
                memory_id: "m1".into(),
                tier: MemoryTier::T2Proposed,
                decay_class: MemoryDecayClass::Episodic,
                content: "note".into(),
                source_task_id: None,
                confidence: 2.0,
                created_at_ms: 100,
                confirmed_by: None,
            },
        };
        assert!(matches!(
            bad_mem_ev.validate(),
            Err(AgUiValidationError::InvalidMemoryEntry(_))
        ));

        let bad_snap_ev = AgUiEvent::ResourceSnapshotUpdated {
            snapshot: ResourceSnapshot {
                cpu_percent: f64::NAN,
                ram_used_mb: 1,
                ram_total_mb: 2,
                vram_used_mb: 0,
                vram_limit_mb: 1,
                active_workers: 0,
                governor_paused: false,
                captured_at_ms: 100,
            },
        };
        assert!(matches!(
            bad_snap_ev.validate(),
            Err(AgUiValidationError::InvalidResourceSnapshot(_))
        ));
    }
}
