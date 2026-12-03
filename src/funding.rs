//! Shared readiness decision for an authenticated receive operation.

use crate::{
    contextual::Profile,
    json::{Value, object, string},
    local_protocol::{FundingSync, ReceiptMonitor},
    wallet_freshness::Blocker,
    wallet_state::hex,
};

#[derive(Default)]
pub(crate) struct FundingStatus {
    pub(crate) grant: Option<bool>,
    pub(crate) monitor: Option<ReceiptMonitor>,
    pub(crate) sync: Option<FundingSync>,
}

impl FundingStatus {
    fn route(&self) -> Option<&str> {
        self.monitor
            .as_ref()
            .map(|monitor| monitor.source.as_deref().unwrap_or("native"))
    }

    pub(crate) fn check(&self, profile: Profile) -> Result<(), &'static str> {
        let monitor = self.monitor.as_ref().ok_or("paymentRouteUnavailable")?;
        let route_available = match self.route() {
            Some("native") => true,
            Some("https") => profile == Profile::Chipnet || monitor.relay_reachable == Some(true),
            _ => false,
        };
        if !route_available || monitor.peer != "online" {
            return Err("paymentRouteUnavailable");
        }
        if self.grant != Some(true) {
            return Err("paymentGrantUnavailable");
        }
        let sync = self.sync.as_ref().ok_or("walletNotCurrent")?;
        if sync.peer_error.is_some() {
            return Err("paymentRouteUnavailable");
        }
        let (height, mut hash) = sync.selected;
        hash.reverse();
        if !sync.complete
            || sync.scanned != Some(sync.selected)
            || monitor.catching_up
            || monitor.rebuilding
            || monitor.last_checked_utc.is_none()
            || monitor.scan_tip.as_ref() != Some(&monitor.verified_tip)
            || monitor.verified_tip.height != height
            || monitor.verified_tip.hash != hash
            || !(sync.spend_ready || sync.spend_blocker == Some(Blocker::InsufficientFunds))
        {
            return Err("walletNotCurrent");
        }
        Ok(())
    }

    pub(crate) fn reply(
        &self,
        profile: Profile,
        operation: Option<[u8; 16]>,
        address: Result<String, &'static str>,
    ) -> Value {
        let mut fields = vec![
            ("schema_version".into(), Value::Number("1".into())),
            ("network".into(), string(profile.name())),
            (
                "operation_id".into(),
                operation.map_or(Value::Null, |id| string(hex(&id))),
            ),
            (
                "payment_route".into(),
                self.route().map_or(Value::Null, string),
            ),
            (
                "payment_granted".into(),
                self.grant.map_or(Value::Null, Value::Bool),
            ),
            (
                "peer".into(),
                self.monitor
                    .as_ref()
                    .map_or(Value::Null, |monitor| string(&monitor.peer)),
            ),
            (
                "peer_error".into(),
                self.sync
                    .as_ref()
                    .and_then(|sync| sync.peer_error)
                    .map_or(Value::Null, |error| string(error.as_str())),
            ),
            (
                "spend_ready".into(),
                self.sync
                    .as_ref()
                    .map_or(Value::Null, |sync| Value::Bool(sync.spend_ready)),
            ),
            (
                "spend_blocker".into(),
                self.sync
                    .as_ref()
                    .and_then(|sync| sync.spend_blocker)
                    .map_or(Value::Null, |blocker| string(blocker.as_str())),
            ),
            (
                "selected_tip".into(),
                self.monitor.as_ref().map_or(Value::Null, |monitor| {
                    let point = &monitor.verified_tip;
                    object([
                        ("height", string(point.height.to_string())),
                        ("hash", string(hex(&point.hash))),
                    ])
                }),
            ),
        ];
        if let Some(reachable) = self
            .monitor
            .as_ref()
            .and_then(|monitor| monitor.relay_reachable)
        {
            fields.push(("relay_reachable".into(), Value::Bool(reachable)));
        }
        match address {
            Ok(address) => fields.extend([
                ("status".into(), string("fundingReady")),
                ("address".into(), string(address)),
            ]),
            Err(reason) => fields.extend([
                ("status".into(), string("fundingNotReady")),
                ("reason".into(), string(reason)),
            ]),
        }
        Value::Object(fields)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_protocol::ReceiptPoint;

    #[test]
    fn mainnet_https_funding_requires_relay_reachability_and_independent_scan_evidence() {
        let mut status = FundingStatus {
            grant: Some(true),
            monitor: Some(ReceiptMonitor {
                peer: "online".into(),
                source: Some("https".into()),
                relay_reachable: None,
                catching_up: false,
                rebuilding: false,
                observation_gap: true,
                last_checked_utc: Some(100),
                verified_tip: ReceiptPoint {
                    height: 7,
                    hash: [1; 32],
                },
                scan_tip: Some(ReceiptPoint {
                    height: 7,
                    hash: [1; 32],
                }),
            }),
            sync: Some(FundingSync {
                selected: (7, [1; 32]),
                scanned: Some((7, [1; 32])),
                complete: true,
                spend_ready: false,
                spend_blocker: Some(Blocker::InsufficientFunds),
                peer_error: None,
            }),
        };
        assert_eq!(
            status.check(Profile::Mainnet),
            Err("paymentRouteUnavailable")
        );
        assert_eq!(status.check(Profile::Chipnet), Ok(()));
        status.monitor.as_mut().unwrap().relay_reachable = Some(false);
        assert_eq!(
            status.check(Profile::Mainnet),
            Err("paymentRouteUnavailable")
        );

        status.monitor.as_mut().unwrap().relay_reachable = Some(true);
        assert_eq!(status.check(Profile::Mainnet), Ok(()));
        status.sync.as_mut().unwrap().scanned = Some((7, [2; 32]));
        assert_eq!(status.check(Profile::Mainnet), Err("walletNotCurrent"));
        status.sync.as_mut().unwrap().scanned = Some((7, [1; 32]));
        status.sync.as_mut().unwrap().spend_blocker = Some(Blocker::StaleState);
        assert_eq!(status.check(Profile::Mainnet), Err("walletNotCurrent"));
        status.sync.as_mut().unwrap().spend_blocker = Some(Blocker::InsufficientFunds);
        status.grant = Some(false);
        assert_eq!(
            status.check(Profile::Mainnet),
            Err("paymentGrantUnavailable")
        );
    }
}
