//! Typed owner views for the same incoming payment feed used by integrations.

use super::*;

#[derive(PartialEq, Eq)]
pub(crate) struct ReceiptMonitor {
    pub peer: String,
    pub source: Option<String>,
    pub relay_reachable: Option<bool>,
    pub catching_up: bool,
    pub rebuilding: bool,
    pub observation_gap: bool,
    pub last_checked_utc: Option<u64>,
    pub verified_tip: ReceiptPoint,
    pub scan_tip: Option<ReceiptPoint>,
}

#[derive(PartialEq, Eq)]
pub(crate) struct ReceiptPoint {
    pub height: u32,
    pub hash: [u8; 32],
}

#[derive(PartialEq, Eq)]
pub(crate) struct ReceiptRow {
    pub txid: [u8; 32],
    pub output_index: u32,
    pub amount_sat: u64,
    pub revision: u64,
    pub evidence: String,
    pub token_bearing: bool,
    pub block: Option<ReceiptPoint>,
    pub confirmations: u64,
    pub request: Option<[u8; 16]>,
}

pub(crate) struct ReceiptPage {
    pub payments: Vec<ReceiptRow>,
    pub change_position: Option<[u8; 41]>,
    pub next_cursor: Option<[u8; 41]>,
    pub monitor: ReceiptMonitor,
}

#[cfg(target_os = "macos")]
pub(crate) fn receipt_cursor_position(cursor: &[u8; 41]) -> Option<u64> {
    (cursor[0] == 1 && cursor[1..33] != [0; 32]).then(|| {
        u64::from_be_bytes(
            cursor[33..]
                .try_into()
                .expect("eight receipt position bytes"),
        )
    })
}

#[cfg(target_os = "macos")]
pub(crate) fn receipt_cursor_resumes(original: &[u8; 41], current: &[u8; 41]) -> bool {
    original[..33] == current[..33]
        && receipt_cursor_position(original)
            .is_some_and(|old| receipt_cursor_position(current).is_some_and(|new| new >= old))
}

impl Reply {
    pub(crate) fn into_receipts(
        self,
        profile: Profile,
        wallet: [u8; 16],
        account: [u8; 16],
        filter: Option<[u8; 16]>,
    ) -> Result<ReceiptPage> {
        ReceiptPage::from_data(
            self.into_data()?,
            profile,
            wallet,
            account,
            filter,
            AuthRole::Owner,
        )
    }
}

impl ReceiptPage {
    pub(crate) fn from_data(
        data: Value,
        profile: Profile,
        wallet: [u8; 16],
        account: [u8; 16],
        filter: Option<[u8; 16]>,
        role: AuthRole,
    ) -> Result<Self> {
        let mut fields = Obj::new(data)?;
        if network(fields.take("network")?)? != profile
            || identifier(fields.take("wallet_id")?)? != wallet
            || identifier(fields.take("account_id")?)? != account
            || optional(fields.take("receive_operation_id")?, identifier)? != filter
        {
            return Err(CodecError::InvalidArguments);
        }
        let Value::Array(payments) = fields.take("payments")? else {
            return Err(CodecError::InvalidArguments);
        };
        let payments = payments.into_iter().map(row).collect::<Result<Vec<_>>>()?;
        let feed_revision = decimal(fields.take("feed_revision")?)?;
        let subscription_scope = fields.take("subscription_scope")?;
        match role {
            AuthRole::Owner if subscription_scope != Value::Null => {
                return Err(CodecError::InvalidArguments);
            }
            AuthRole::Integration => {
                fixed_hex::<32>(subscription_scope)?;
            }
            AuthRole::Owner => {}
        }
        let change_position = optional(fields.take("change_position")?, fixed_hex)?;
        let next_cursor = optional(fields.take("next_cursor")?, fixed_hex)?;
        let monitor = monitor(fields.take("monitor")?)?;
        fields.finish()?;
        if change_position.is_some() == next_cursor.is_some()
            || payments.iter().any(|row| {
                row.revision > feed_revision || (filter.is_some() && row.request != filter)
            })
        {
            return Err(CodecError::InvalidArguments);
        }
        Ok(Self {
            payments,
            change_position,
            next_cursor,
            monitor,
        })
    }
}

fn row(value: Value) -> Result<ReceiptRow> {
    let mut fields = Obj::new(value)?;
    let evidence = text(fields.take("evidence")?)?;
    let block = optional(fields.take("block")?, point)?;
    let competing = optional(fields.take("competing_txid")?, fixed_hex::<32>)?;
    let confirmations = decimal(fields.take("confirmations")?)?;
    match evidence.as_str() {
        "confirmed" if block.is_some() && competing.is_none() => {}
        "conflicted" if block.is_some() && competing.is_some() && confirmations == 0 => {}
        "unconfirmed" | "confirmationRemoved" | "walletTransfer"
            if block.is_none() && competing.is_none() && confirmations == 0 => {}
        _ => return Err(CodecError::InvalidArguments),
    }
    let row = ReceiptRow {
        txid: fixed_hex(fields.take("txid")?)?,
        output_index: small_uint(fields.take("output_index")?)?,
        amount_sat: decimal(fields.take("amount_sat")?)?,
        revision: positive(fields.take("revision")?)?,
        evidence,
        token_bearing: boolean(fields.take("token_bearing")?)?,
        block,
        confirmations,
        request: optional(fields.take("receive_operation_id")?, identifier)?,
    };
    fields.finish()?;
    Ok(row)
}

fn monitor(value: Value) -> Result<ReceiptMonitor> {
    let mut fields = Obj::new(value)?;
    let peer = text(fields.take("peer")?)?;
    if !matches!(
        peer.as_str(),
        "unconfigured" | "connecting" | "online" | "offline"
    ) {
        return Err(CodecError::InvalidArguments);
    }
    let monitor = ReceiptMonitor {
        peer,
        source: match fields.optional("source") {
            None => None,
            Some(Value::String(source)) if matches!(source.as_str(), "directory" | "https") => {
                Some(source)
            }
            Some(_) => return Err(CodecError::InvalidArguments),
        },
        relay_reachable: fields
            .optional("relay_reachable")
            .map(boolean)
            .transpose()?,
        catching_up: boolean(fields.take("catching_up")?)?,
        rebuilding: boolean(fields.take("rebuilding")?)?,
        observation_gap: boolean(fields.take("observation_gap")?)?,
        last_checked_utc: optional(fields.take("last_checked_utc")?, decimal)?,
        verified_tip: point(fields.take("verified_tip")?)?,
        scan_tip: optional(fields.take("scan_tip")?, point)?,
    };
    fields.finish()?;
    if monitor.relay_reachable.is_some() && monitor.source.as_deref() != Some("https") {
        return Err(CodecError::InvalidArguments);
    }
    Ok(monitor)
}

fn point(value: Value) -> Result<ReceiptPoint> {
    let mut fields = Obj::new(value)?;
    let point = ReceiptPoint {
        height: small_uint(fields.take("height")?)?,
        hash: fixed_hex(fields.take("hash")?)?,
    };
    fields.finish()?;
    Ok(point)
}

fn small_uint(value: Value) -> Result<u32> {
    u32::try_from(decimal(value)?).map_err(|_| CodecError::InvalidArguments)
}

fn boolean(value: Value) -> Result<bool> {
    match value {
        Value::Bool(value) => Ok(value),
        _ => Err(CodecError::InvalidArguments),
    }
}

fn optional<T>(value: Value, parse: impl FnOnce(Value) -> Result<T>) -> Result<Option<T>> {
    match value {
        Value::Null => Ok(None),
        value => parse(value).map(Some),
    }
}
