//! A read-only MCP client for the stock registration's stdio subprocess.

use super::{Result, Scope};
use crate::{
    contextual::Profile,
    json::{self, Limits, Value},
    local_protocol::{AuthRole, ReceiptPage, RefusalCode, mcp, safe_message},
    setup::{
        connection::HostEntry,
        first_run::{object, string},
    },
    wallet_state::hex,
};
use std::{
    io::{BufReader, Write},
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{Receiver, RecvTimeoutError, sync_channel},
    thread,
    time::{Duration, Instant},
};

const BAD_REPLY: &str = "The MCP launcher returned an unexpected response.";
const INPUT: &str = "Could not write to the local MCP launcher.";
const OUTPUT: &str = "The local MCP launcher closed without a complete response.";
const TIMED_OUT: &str = "The local MCP launcher did not respond in time.";
const IDENTITY: &str =
    "The authenticated MCP wallet or account does not match this receipt client.";
const SHUTDOWN: &str = "The local MCP launcher did not exit cleanly.";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(45);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(35);

pub(super) enum Page {
    Stale,
    Receipts(Box<ReceiptPage>),
}

enum ToolReply {
    Data(Value),
    Refused(RefusalCode),
}

pub(super) struct Bridge {
    scope: Scope,
    child: Option<Child>,
    input: Option<ChildStdin>,
    frames: Option<Receiver<Vec<u8>>>,
    id: u64,
}

impl Bridge {
    pub(super) fn open(entry: HostEntry, scope: Scope) -> Result<Self> {
        // Stay in the invoking process group. Terminal interruption must also
        // reach a launcher still waiting for its protected FIFO writer.
        let child = Command::new(entry.command)
            .args(entry.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Could not start the registered local MCP launcher.")?;
        let (send, frames) = sync_channel(1);
        let mut bridge = Self {
            scope,
            child: Some(child),
            input: None,
            frames: Some(frames),
            id: 0,
        };
        let child = bridge.child.as_mut().expect("new MCP child");
        bridge.input = child.stdin.take();
        let stdout = child.stdout.take().ok_or(OUTPUT)?;
        thread::Builder::new()
            .name("olivine-receipt-client".into())
            .spawn(move || {
                let mut stdout = BufReader::new(stdout);
                while let Ok(Some(frame)) = mcp::read_payload(&mut stdout) {
                    if send.send(frame).is_err() {
                        break;
                    }
                }
            })
            .map_err(|_| "Could not read output from the local MCP launcher.")?;
        bridge.initialize()?;
        bridge.check_identity()?;
        Ok(bridge)
    }

    fn initialize(&mut self) -> Result<()> {
        let version = env!("CARGO_PKG_VERSION");
        let result = self.request(
            "initialize",
            object([
                ("protocolVersion", string(mcp::VERSION)),
                ("capabilities", object([])),
                (
                    "clientInfo",
                    object([
                        ("name", string("Olivine receipt client")),
                        ("version", string(version)),
                    ]),
                ),
            ]),
        )?;
        if !is_text(field(&result, "protocolVersion")?, mcp::VERSION) {
            return Err(BAD_REPLY);
        }
        self.send(object([
            ("jsonrpc", string("2.0")),
            ("method", string("notifications/initialized")),
        ]))
    }

    fn check_identity(&mut self) -> Result<()> {
        let ToolReply::Data(wallets) = self.tool("list_wallets", object([]))? else {
            return Err(IDENTITY);
        };
        let wallet = hex(&self.scope.wallet);
        check_identity(
            &wallets,
            "wallets",
            &wallet,
            &Value::Null,
            self.scope.profile,
        )?;
        let ToolReply::Data(accounts) =
            self.tool("list_accounts", object([("wallet_id", string(&wallet))]))?
        else {
            return Err(IDENTITY);
        };
        check_identity(
            &accounts,
            "accounts",
            &wallet,
            &string(hex(&self.scope.account)),
            self.scope.profile,
        )
    }

    pub(super) fn page(&mut self, cursor: Option<[u8; 41]>) -> Result<Page> {
        let mut args = vec![
            ("wallet_id", string(hex(&self.scope.wallet))),
            ("account_id", string(hex(&self.scope.account))),
            ("receive_operation_id", string(hex(&self.scope.receive))),
        ];
        if let Some(cursor) = cursor {
            args.push(("cursor", string(hex(&cursor))));
        }
        match self.tool("list_incoming_payments", object(args))? {
            ToolReply::Data(data) => ReceiptPage::from_data(
                data,
                self.scope.profile,
                self.scope.wallet,
                self.scope.account,
                Some(self.scope.receive),
                AuthRole::Integration,
            )
            .map(|page| Page::Receipts(Box::new(page)))
            .map_err(|_| "Cannot verify incoming payments from the authenticated MCP wallet."),
            ToolReply::Refused(RefusalCode::StaleCursor) if cursor.is_some() => Ok(Page::Stale),
            ToolReply::Refused(code) => Err(safe_message(code)),
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn funding_probe(
        &mut self,
        reserve: crate::wallet::LocalReceive,
        policy: crate::authority::Policy,
        phase: super::FundingProbePhase,
    ) -> Result<Option<super::FundingProbe>> {
        use super::{FundingProbe, FundingProbePhase, FundingProbeResult};
        use crate::{local_protocol::receipt_cursor_resumes, wallet_scan::ChainPoint};

        let wallet = hex(&self.scope.wallet);
        let account = hex(&self.scope.account);
        let ToolReply::Data(accounts) =
            self.tool("list_accounts", object([("wallet_id", string(&wallet))]))?
        else {
            return Err(IDENTITY);
        };
        check_identity(
            &accounts,
            "accounts",
            &wallet,
            &string(&account),
            Profile::Mainnet,
        )?;
        let Value::Array(rows) = field(&accounts, "accounts")? else {
            return Err(IDENTITY);
        };
        let [row] = rows.as_slice() else {
            return Err(IDENTITY);
        };
        if !is_text(field(row, "policy")?, policy.as_str()) {
            return Err(IDENTITY);
        }
        let ToolReply::Data(balance) = self.tool(
            "get_balance",
            object([
                ("wallet_id", string(&wallet)),
                ("account_id", string(&account)),
            ]),
        )?
        else {
            return Ok(None);
        };
        if !is_text(field(&balance, "wallet_id")?, &wallet)
            || !is_text(field(&balance, "account_id")?, &account)
            || field(&balance, "network")? != &Value::Number("1".into())
        {
            return Err(IDENTITY);
        }
        let view = field(&balance, "view")?;
        if field(view, "scan_complete")? != &Value::Bool(true)
            || field(view, "scan_tip")? != field(view, "selected_tip")?
        {
            return Ok(None);
        }
        let saved = match phase {
            FundingProbePhase::Snapshot => None,
            FundingProbePhase::Resume(cursor) | FundingProbePhase::Published(cursor) => {
                Some(cursor)
            }
        };
        let Page::Receipts(page) = self.page(saved)? else {
            return Ok(None);
        };
        if let Some(saved) = saved
            && !page
                .change_position
                .or(page.next_cursor)
                .is_some_and(|position| receipt_cursor_resumes(&saved, &position))
        {
            return Err(BAD_REPLY);
        }
        let receipt = &page.monitor;
        if receipt.peer != "online"
            || receipt.catching_up
            || receipt.rebuilding
            || receipt.scan_tip.as_ref() != Some(&receipt.verified_tip)
            || receipt
                .source
                .as_deref()
                .is_some_and(|source| source != "native")
            || receipt.last_checked_utc.is_none()
        {
            return Ok(None);
        }
        let mut hash = receipt.verified_tip.hash;
        hash.reverse();
        let point = ChainPoint {
            height: receipt.verified_tip.height,
            hash,
        };
        let selected = field(view, "selected_tip")?;
        if !is_text(field(selected, "height")?, &point.height.to_string())
            || !is_text(field(selected, "hash")?, &hex(&point.hash))
        {
            return Ok(None);
        }
        let ToolReply::Data(funding) = self.tool(
            "request_funding_address",
            object([
                ("wallet_id", string(&wallet)),
                ("account_id", string(&account)),
                ("request_key", string(hex(&reserve.request))),
            ]),
        )?
        else {
            return Ok(None);
        };
        let result = if matches!(phase, FundingProbePhase::Published(_)) {
            if ready_funding_address(&funding, reserve, point)?.is_none() {
                return Ok(None);
            }
            FundingProbeResult::Ready
        } else {
            if !funding_matches(&funding, reserve.operation, point)?
                || !is_text(field(&funding, "status")?, "fundingNotReady")
                || !is_text(field(&funding, "reason")?, "firstFundingPending")
                || field(&funding, "address").is_ok()
                || !is_text(field(&funding, "spend_blocker")?, "insufficientFunds")
                || !is_text(field(&balance, "confirmed_sat")?, "0")
                || !is_text(field(&balance, "spendable_sat")?, "0")
                || !is_text(field(&balance, "reserved_sat")?, "0")
                || !page.payments.is_empty()
                || page.next_cursor.is_some()
            {
                return Ok(None);
            }
            let current = page.change_position.ok_or(BAD_REPLY)?;
            if let Some(original) = saved {
                FundingProbeResult::Resumed { original, current }
            } else {
                FundingProbeResult::Empty(current)
            }
        };
        Ok(Some(FundingProbe { point, result }))
    }

    fn tool(&mut self, name: &str, arguments: Value) -> Result<ToolReply> {
        let params = object([("name", string(name)), ("arguments", arguments)]);
        match self.tool_once(params.clone())? {
            ToolReply::Refused(RefusalCode::Busy) => {
                // All of this client's tools are reads. Retry the same call
                // after the bridge's rate window, with a new JSON-RPC ID.
                thread::sleep(Duration::from_secs(1));
                self.tool_once(params)
            }
            reply => Ok(reply),
        }
    }

    fn tool_once(&mut self, params: Value) -> Result<ToolReply> {
        let result = self.request("tools/call", params)?;
        let structured = field(&result, "structuredContent")?;
        let Value::Bool(is_error) = field(&result, "isError")? else {
            return Err(BAD_REPLY);
        };
        if field(structured, "ok")? != &Value::Bool(!is_error) {
            return Err(BAD_REPLY);
        }
        if *is_error {
            let error = field(structured, "error")?;
            let Value::String(code) = field(error, "code")? else {
                return Err(BAD_REPLY);
            };
            let code = RefusalCode::try_from(code.as_str()).map_err(|_| BAD_REPLY)?;
            Ok(ToolReply::Refused(code))
        } else {
            Ok(ToolReply::Data(field(structured, "data")?.clone()))
        }
    }

    fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        self.id = self
            .id
            .checked_add(1)
            .filter(|id| *id < (1 << 53))
            .ok_or(INPUT)?;
        let id = Value::Number(self.id.to_string());
        self.send(object([
            ("jsonrpc", string("2.0")),
            ("id", id.clone()),
            ("method", string(method)),
            ("params", params),
        ]))?;
        let frame = self
            .frames
            .as_ref()
            .ok_or(OUTPUT)?
            .recv_timeout(REQUEST_TIMEOUT)
            .map_err(|error| match error {
                RecvTimeoutError::Timeout => TIMED_OUT,
                RecvTimeoutError::Disconnected => OUTPUT,
            })?;
        let reply = json::parse(&frame, Limits::WIRE).map_err(|_| BAD_REPLY)?;
        if !is_text(field(&reply, "jsonrpc")?, "2.0")
            || field(&reply, "id")? != &id
            || field(&reply, "error").is_ok()
        {
            return Err(BAD_REPLY);
        }
        Ok(field(&reply, "result")?.clone())
    }

    fn send(&mut self, message: Value) -> Result<()> {
        let mut payload = json::encode(&message, Limits::WIRE).map_err(|_| INPUT)?;
        payload.push(b'\n');
        self.input
            .as_mut()
            .ok_or(INPUT)?
            .write_all(&payload)
            .map_err(|_| INPUT)
    }

    pub(super) fn finish(mut self) -> Result<()> {
        self.retire()
    }

    fn retire(&mut self) -> Result<()> {
        drop(self.input.take());
        drop(self.frames.take());
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(status)) if status.success() => return Ok(()),
                Ok(Some(_)) => return Err(SHUTDOWN),
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
                _ => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        Err(SHUTDOWN)
    }
}

#[cfg(target_os = "macos")]
fn funding_matches(
    funding: &Value,
    operation: [u8; 16],
    point: crate::wallet_scan::ChainPoint,
) -> Result<bool> {
    if !is_text(field(funding, "operation_id")?, &hex(&operation))
        || !is_text(field(funding, "network")?, "mainnet")
        || !is_text(field(funding, "payment_route")?, "native")
        || field(funding, "payment_granted")? != &Value::Bool(true)
        || !is_text(field(funding, "peer")?, "online")
        || field(funding, "peer_error")? != &Value::Null
    {
        return Ok(false);
    }
    let tip = field(funding, "selected_tip")?;
    let mut hash = point.hash;
    hash.reverse();
    Ok(is_text(field(tip, "height")?, &point.height.to_string())
        && is_text(field(tip, "hash")?, &hex(&hash)))
}

#[cfg(target_os = "macos")]
pub(in crate::setup) fn ready_funding_address(
    funding: &Value,
    reserve: crate::wallet::LocalReceive,
    point: crate::wallet_scan::ChainPoint,
) -> Result<Option<String>> {
    use crate::cashaddr;

    if !is_text(field(funding, "status")?, "fundingReady")
        || !funding_matches(funding, reserve.operation, point)?
    {
        return Ok(None);
    }
    let Value::String(address) = field(funding, "address")? else {
        return Err(BAD_REPLY);
    };
    if cashaddr::decode(cashaddr::Network::Mainnet, address) != Ok(reserve.hash) {
        return Err(IDENTITY);
    }
    Ok(Some(address.clone()))
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.retire();
    }
}

fn check_identity(
    data: &Value,
    member: &str,
    wallet: &str,
    account: &Value,
    profile: Profile,
) -> Result<()> {
    let Value::Array(rows) = field(data, member)? else {
        return Err(IDENTITY);
    };
    let [row] = rows.as_slice() else {
        return Err(IDENTITY);
    };
    let network = Value::Number(match profile {
        Profile::Mainnet => "1".into(),
        Profile::Chipnet => "2".into(),
    });
    if !is_text(field(row, "wallet_id")?, wallet)
        || field(row, "account_id")? != account
        || field(row, "network")? != &network
    {
        return Err(IDENTITY);
    }
    Ok(())
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value> {
    let Value::Object(fields) = value else {
        return Err(BAD_REPLY);
    };
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
        .ok_or(BAD_REPLY)
}

fn is_text(value: &Value, expected: &str) -> bool {
    matches!(value, Value::String(text) if text == expected)
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn a_live_funding_reply_withholds_the_address_without_the_permit_even_at_the_same_tip() {
    use crate::{
        cashaddr,
        funding::FundingStatus,
        local_protocol::{ReceiptMonitor, ReceiptPoint},
        wallet::LocalReceive,
        wallet_scan::ChainPoint,
    };

    let reserve = LocalReceive {
        request: [8; 32],
        operation: [5; 16],
        hash: [6; 20],
    };
    let mut hash = [7; 32];
    hash[0] = 8;
    let point = ChainPoint { height: 45, hash };
    hash.reverse();
    let reply = FundingStatus {
        grant: Some(true),
        monitor: Some(ReceiptMonitor {
            peer: "online".into(),
            source: None,
            relay_reachable: None,
            catching_up: false,
            rebuilding: false,
            observation_gap: false,
            last_checked_utc: Some(50),
            verified_tip: ReceiptPoint { height: 45, hash },
            scan_tip: Some(ReceiptPoint { height: 45, hash }),
        }),
        sync: None,
    };
    let address = cashaddr::encode(cashaddr::Network::Mainnet, &reserve.hash);
    let read = |release| {
        ready_funding_address(
            &reply.reply(Profile::Mainnet, Some(reserve.operation), release),
            reserve,
            point,
        )
    };
    assert_eq!(read(Ok(address.clone())).unwrap(), Some(address.clone()));
    assert_eq!(read(Err("firstFundingPending")).unwrap(), None);
    assert_eq!(read(Ok(address.clone())).unwrap(), Some(address));
}
