//! Linear `O(N)` duplicate-key-rejecting deserializer for [`StructuredPanelNode`].

use serde::de;
use serde::{Deserialize, Deserializer};

use super::{ActionButtonStyle, FormField, KeyValueItem, StructuredPanelNode, MAX_PANEL_NODES};
use crate::UniqueJsonValue;

impl<'de> Deserialize<'de> for StructuredPanelNode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let root = UniqueJsonValue::deserialize(deserializer)?.0;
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
                        let capacity = children.len().min(MAX_PANEL_NODES);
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
                            .map_err(|_| "invalid table.columns".to_string())?;
                        let rows: Vec<Vec<String>> = match map.remove("rows") {
                            None => Vec::new(),
                            Some(v) => serde_json::from_value(v)
                                .map_err(|_| "invalid table.rows".to_string())?,
                        };
                        completed = Some(StructuredPanelNode::Table { columns, rows });
                    }
                    "key_value" => {
                        let items: Vec<KeyValueItem> = match map.remove("items") {
                            None => Vec::new(),
                            Some(v) => serde_json::from_value(v)
                                .map_err(|_| "invalid key_value.items".to_string())?,
                        };
                        completed = Some(StructuredPanelNode::KeyValue { items });
                    }
                    "form" => {
                        let form_id = take_required_string(&mut map, "form_id")?;
                        let submit_label = take_required_string(&mut map, "submit_label")?;
                        let fields: Vec<FormField> = match map.remove("fields") {
                            None => Vec::new(),
                            Some(v) => serde_json::from_value(v)
                                .map_err(|_| "invalid form.fields".to_string())?,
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
                                .map_err(|_| "invalid action_button.style".to_string())?,
                        };
                        completed = Some(StructuredPanelNode::ActionButton {
                            action_id,
                            label,
                            style,
                        });
                    }
                    _ => {
                        return Err("unknown StructuredPanelNode node_type".into());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn card_children_preallocation_is_capped_and_rejects_nested_dups() {
        // Large sibling array of empty objects must deserialize cleanly without crashing
        // (capacity is capped at MAX_PANEL_NODES = 512 instead of preallocating 24 MiB).
        let mut s = String::from(r#"{"node_type":"card","title":"t","children":["#);
        for i in 0..600 {
            if i > 0 {
                s.push(',');
            }
            s.push_str(r#"{"node_type":"markdown","text":"x"}"#);
        }
        s.push_str("]}");
        let parsed: StructuredPanelNode = serde_json::from_str(&s).unwrap();
        match parsed {
            StructuredPanelNode::Card { children, .. } => assert_eq!(children.len(), 600),
            other => panic!("expected Card, got {other:?}"),
        }

        // Duplicate key inside nested child array must fail
        let dup_child = r#"{"node_type":"card","title":"t","children":[{"node_type":"markdown","text":"<script>","text":"safe"}]}"#;
        assert!(serde_json::from_str::<StructuredPanelNode>(dup_child).is_err());

        // Duplicate key inside unknown N-1 field must also fail
        let dup_extra = r#"{"node_type":"markdown","text":"ok","future_x":1,"future_x":2}"#;
        assert!(serde_json::from_str::<StructuredPanelNode>(dup_extra).is_err());
    }
}
