//! Closed owner payment-list replies for the guided client.

use super::*;
use crate::{
    authority::PaymentState,
    wallet::payment_attention::{CURSOR_COLLECTION, PAGE_SIZE},
};

pub(crate) struct SetupPaymentList {
    pub(crate) payments: Vec<SetupPaymentRow>,
    pub(crate) next_cursor: Option<String>,
}

pub(crate) struct SetupPaymentRow {
    pub(crate) operation_id: [u8; 16],
    pub(crate) state: PaymentState,
    pub(crate) original_expiry_utc: Option<u64>,
}

impl Reply {
    pub(crate) fn into_setup_payment_list(
        self,
        profile: Profile,
        wallet_id: [u8; 16],
    ) -> Result<SetupPaymentList> {
        let mut fields = Obj::new(self.into_data()?)?;
        if identifier(fields.take("wallet_id")?)? != wallet_id
            || network(fields.take("network")?)? != profile
        {
            return Err(CodecError::InvalidArguments);
        }
        let Value::Array(payments) = fields.take("payments")? else {
            return Err(CodecError::InvalidArguments);
        };
        if payments.len() > PAGE_SIZE {
            return Err(CodecError::InvalidArguments);
        }
        let next_cursor = match fields.take("next_cursor")? {
            Value::Null => None,
            Value::String(cursor) => {
                let bytes =
                    wallet_state::unhex::<45>(&cursor).map_err(|_| CodecError::InvalidArguments)?;
                if bytes[..16] != wallet_id
                    || bytes[32] != CURSOR_COLLECTION
                    || payments.len() != PAGE_SIZE
                {
                    return Err(CodecError::InvalidArguments);
                }
                Some(cursor)
            }
            _ => return Err(CodecError::InvalidArguments),
        };
        fields.finish()?;
        let payments = payments
            .into_iter()
            .map(|payment| {
                let mut fields = Obj::new(payment)?;
                let operation_id = identifier(fields.take("operation_id")?)?;
                let state = PaymentState::try_from(text(fields.take("state")?)?.as_str())
                    .map_err(|_| CodecError::InvalidArguments)?;
                let original_expiry_utc = match (state, fields.take("original_expiry_utc")?) {
                    (PaymentState::PendingApproval, expiry) => Some(positive(expiry)?),
                    (PaymentState::Submitting | PaymentState::Uncertain, Value::Null) => None,
                    _ => return Err(CodecError::InvalidArguments),
                };
                fields.finish()?;
                Ok(SetupPaymentRow {
                    operation_id,
                    state,
                    original_expiry_utc,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(SetupPaymentList {
            payments,
            next_cursor,
        })
    }
}
