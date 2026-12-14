//! Follow the established artifact-inventory cursor without returning an
//! incomplete export. The supplied reader retains store authorization.
use super::StoredExportError;
use serde_json::{Map, Value};

/// Collect the same resident sequence as the Python export. The caller owns
/// request credentials and the existing per-response frame limits.
pub fn collect_stored_inventory_pages(
    mut read_page: impl FnMut(Map<String, Value>) -> Result<Value, StoredExportError>,
) -> Result<Vec<Map<String, Value>>, StoredExportError> {
    let mut result = Vec::new();
    let mut cursor: Option<Map<String, Value>> = None;
    loop {
        let mut args = Map::from_iter([("harness".to_owned(), Value::Null)]);
        if let Some(after) = &cursor {
            args.insert("after".into(), Value::Object(after.clone()));
        }
        let Value::Object(mut page) = read_page(args)? else {
            return Err(StoredExportError::InventoryPageInvalid);
        };
        let Some(Value::Array(rows)) = page.remove("rows") else {
            return Err(StoredExportError::InventoryPageInvalid);
        };
        for row in rows {
            let Value::Object(row) = row else {
                return Err(StoredExportError::InventoryPageInvalid);
            };
            result.push(row);
        }
        cursor = match page.remove("next") {
            None | Some(Value::Null) => return Ok(result),
            Some(Value::Object(after)) if cursor.as_ref() != Some(&after) => Some(after),
            _ => return Err(StoredExportError::InventoryCursorStalled),
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn assemble(
        pages: impl IntoIterator<Item = Result<Value, StoredExportError>>,
    ) -> Result<Vec<Map<String, Value>>, StoredExportError> {
        let mut next = pages.into_iter();
        collect_stored_inventory_pages(|_| next.next().expect("no extra store call"))
    }

    #[test]
    fn preserves_page_order_over_empty_pages_and_terminal_missing_cursor() {
        let inputs = [
            (
                json!({"harness":null}),
                json!({"rows":[{"id":"first"}],"next":{"id":"first"}}),
            ),
            (
                json!({"harness":null,"after":{"id":"first"}}),
                json!({"rows":[],"next":{"id":"empty"}}),
            ),
            (
                json!({"harness":null,"after":{"id":"empty"}}),
                json!({"rows":[{"id":"last"}]}),
            ),
        ];
        let mut remaining = inputs.into_iter();
        let rows = collect_stored_inventory_pages(|args| {
            let (expected, response) = remaining.next().expect("no extra store call");
            assert_eq!(Value::Object(args), expected);
            Ok(response)
        })
        .unwrap();
        assert_eq!(
            rows.iter()
                .map(|row| row["id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["first", "last"]
        );
        assert!(remaining.next().is_none());
    }

    #[test]
    fn invalid_stalled_or_failed_late_page_never_returns_earlier_rows() {
        let first = || Ok(json!({"rows":[{"id":"first"}],"next":{"id":"first"}}));
        for (late, expected) in [
            (
                Ok(json!({"rows":[false]})),
                StoredExportError::InventoryPageInvalid,
            ),
            (Ok(json!([])), StoredExportError::InventoryPageInvalid),
            (
                Ok(json!({"rows":[],"next":"bad"})),
                StoredExportError::InventoryCursorStalled,
            ),
            (
                Ok(json!({"rows":[],"next":{"id":"first"}})),
                StoredExportError::InventoryCursorStalled,
            ),
            (
                Err(StoredExportError::InventoryUnavailable),
                StoredExportError::InventoryUnavailable,
            ),
        ] {
            assert_eq!(assemble([first(), late]), Err(expected));
        }
    }
}
