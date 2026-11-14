//! A bounded owner projection of retained payments requiring attention.

use super::{Result, State, reads};
use crate::{
    authority::{OperationDetail, PaymentState},
    json::Value,
};

pub(crate) const PAGE_SIZE: usize = 40;
pub(crate) const CURSOR_COLLECTION: u8 = 3;

pub(super) fn payments_json(state: &State, cursor: Option<&str>) -> Result<Value> {
    let mut rows: Vec<_> = state
        .authority
        .operations
        .iter()
        .filter_map(|operation| {
            let OperationDetail::Payment(detail) = &operation.detail else {
                return None;
            };
            let pending = detail.state == PaymentState::PendingApproval;
            (pending || detail.liability_held()).then_some((
                !pending,
                operation.operation_id,
                detail.state,
                pending.then_some(detail.preparation_expires_at_utc),
            ))
        })
        .collect();
    rows.sort_unstable_by_key(|(liability, id, ..)| (*liability, *id));
    let start = reads::page_start(state, CURSOR_COLLECTION, rows.len(), cursor)?;
    let end = (start + PAGE_SIZE).min(rows.len());
    let values = rows[start..end]
        .iter()
        .map(|(_, id, payment_state, expiry)| {
            reads::object([
                ("operation_id", reads::hex(id)),
                ("state", reads::string(payment_state.as_str())),
                ("original_expiry_utc", reads::optional_uint(*expiry)),
            ])
        })
        .collect();
    Ok(reads::object([
        ("wallet_id", reads::hex(&state.wallet_id)),
        ("network", reads::network(state.profile)),
        ("payments", Value::Array(values)),
        (
            "next_cursor",
            reads::next_cursor(state, CURSOR_COLLECTION, end, rows.len())?,
        ),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        wallet::Error,
        wallet_state::{approval_conformance::reference_case, fixture_support::field},
    };

    #[test]
    fn payment_attention_pages_every_held_liability_and_refuses_stale_cursors() {
        let (mut state, _) = reference_case("mainnet/R12");
        let payment = state
            .authority
            .operations
            .iter()
            .find(|operation| matches!(operation.detail, OperationDetail::Payment(_)))
            .unwrap()
            .clone();
        state.authority.operations.clear();
        // Stress the projection independently from durable state construction.
        // Multiple historical payments can become liabilities after reorgs.
        for index in (1..=42).rev() {
            let mut row = payment.clone();
            row.operation_id = [index; 16];
            let OperationDetail::Payment(detail) = &mut row.detail else {
                unreachable!();
            };
            detail.state = match index {
                1 => PaymentState::Confirmed,
                42 => PaymentState::PendingApproval,
                _ => PaymentState::Uncertain,
            };
            state.authority.operations.push(row);
        }
        let page = payments_json(&state, None).unwrap();
        let Ok(Value::Array(rows)) = field(&page, "payments") else {
            panic!("missing attention rows");
        };
        assert_eq!(rows.len(), 40);
        assert_eq!(field(&rows[0], "operation_id"), Ok(&reads::hex(&[42; 16])));
        assert_eq!(field(&rows[1], "operation_id"), Ok(&reads::hex(&[2; 16])));
        assert_eq!(field(&rows[39], "operation_id"), Ok(&reads::hex(&[40; 16])));
        let Ok(Value::String(cursor)) = field(&page, "next_cursor") else {
            panic!("missing continuation");
        };
        let second = payments_json(&state, Some(cursor)).unwrap();
        let Ok(Value::Array(rows)) = field(&second, "payments") else {
            panic!("missing attention rows");
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(field(&rows[0], "operation_id"), Ok(&reads::hex(&[41; 16])));
        assert_eq!(field(&rows[0], "state"), Ok(&reads::string("uncertain")));
        assert_eq!(field(&second, "next_cursor"), Ok(&Value::Null));

        state.sequence += 1;
        assert!(matches!(
            payments_json(&state, Some(cursor)),
            Err(Error::StaleCursor)
        ));
    }
}
