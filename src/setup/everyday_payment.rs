//! Ordinary payment preparation and review for a selected local owner wallet.
//!
//! The caller persists each effect's inputs and request key before dispatch and
//! reuses both after an interrupted reply.

use super::{Owner, Result, connection::FundingClient, payment};
use crate::{
    authority::{PaymentLimits, Policy},
    cashaddr,
    local_protocol::{Command, Reply, SetupPayment},
    wallet::{
        EffectKind, OperationRequest, OperationSelector, PrepareRequest, ReadRequest, RefusalCode,
    },
    wallet_state::address_network,
};

pub(super) struct EverydayPayment<'a, 'wallet> {
    owner: &'a Owner<'wallet>,
    account_id: [u8; 16],
    client_name: &'a str,
}

/// The fields the owner saw and accepted for this exact operation.
pub(super) struct ReviewedPayment<'a> {
    pub(super) operation_id: [u8; 16],
    pub(super) digest: [u8; 32],
    pub(super) recipient: &'a str,
    pub(super) amount_sat: u64,
    pub(super) fee_sat: u64,
}

impl<'a, 'wallet> EverydayPayment<'a, 'wallet> {
    pub(super) fn open(
        owner: &'a Owner<'wallet>,
        account_id: [u8; 16],
        client_name: &'a str,
    ) -> Result<Self> {
        if owner.recovery()?.account_id != account_id {
            return Err("The selected account differs from the authenticated wallet.");
        }
        Ok(Self {
            owner,
            account_id,
            client_name,
        })
    }

    pub(super) fn prepare(
        &self,
        recipient: &str,
        amount_sat: u64,
        limits: PaymentLimits,
        request_key: [u8; 32],
    ) -> Result<SetupPayment> {
        let profile = self.owner.layout.profile;
        let network = address_network(profile);
        let hash = cashaddr::decode(network, recipient)
            .map_err(|_| "Enter a full CashAddr for the selected network.")?;
        let reply = self
            .integration()?
            .request(Command::PreparePayment(PrepareRequest {
                wallet_id: self.owner.wallet_id,
                account_id: self.account_id,
                profile,
                request_key,
                recipient_script: cashaddr::p2pkh_script(&hash),
                amount_sat,
                limits,
            }))?;
        let payment = self.decode(reply, None)?;
        if let Some(preview) = &payment.preview
            && (preview.recipient != cashaddr::encode(network, &hash)
                || preview.amount_sat != amount_sat
                || limits.max_fee_sat.is_some_and(|max| preview.fee_sat > max)
                || limits.max_total_debit_sat.is_some_and(|max| {
                    amount_sat
                        .checked_add(preview.fee_sat)
                        .is_none_or(|total| total > max)
                }))
        {
            return Err("The retained preview differs from the requested payment.");
        }
        Ok(payment)
    }

    pub(super) fn submit(
        &self,
        operation_id: [u8; 16],
        request_key: [u8; 32],
    ) -> Result<SetupPayment> {
        let payment = self.retained(operation_id)?;
        let preview = payment
            .preview
            .ok_or("This payment has no completed preview.")?;
        // The authority checks the preview's policy revision again before
        // admitting new intent, including when policy changes after this read.
        if Policy::at_revision(preview.policy_revision) != Some(Policy::ApprovalRequired) {
            return Err("Prepare the payment under Owner Approval before requesting submission.");
        }
        let reply = self
            .integration()?
            .request(Command::SubmitPayment(OperationRequest {
                wallet_id: self.owner.wallet_id,
                operation_id,
                request_key,
            }))?;
        self.decode(reply, Some(operation_id))
    }

    pub(super) fn approve(
        &self,
        review: &ReviewedPayment<'_>,
        request_key: [u8; 32],
    ) -> Result<SetupPayment> {
        let payment = self.retained(review.operation_id)?;
        verify_review(&payment, review)?;
        payment::decide_with(
            self.owner.layout.profile,
            self.owner.context(),
            payment::Decision::Approve,
            review.operation_id,
            review.digest,
            request_key,
            |command| self.owner.call(command),
        )
    }

    pub(super) fn retained(&self, operation_id: [u8; 16]) -> Result<SetupPayment> {
        let reply = self
            .owner
            .call(self.lookup(OperationSelector::ById(operation_id)))?;
        self.decode(reply, Some(operation_id))
    }

    /// Recover a preparation after an interrupted response. An authenticated
    /// unavailable status is inconclusive. It permits replay of the exact
    /// preparation only, using its original request key and fields.
    pub(super) fn retained_preparation(
        &self,
        request_key: [u8; 32],
    ) -> Result<Option<SetupPayment>> {
        let reply = self
            .integration()?
            .request(self.lookup(OperationSelector::ByRequest {
                effect_kind: EffectKind::PreparePayment,
                request_key,
            }))?;
        if reply
            .error()
            .is_some_and(|error| error.code == RefusalCode::Unavailable)
        {
            return Ok(None);
        }
        self.decode(reply, None).map(Some)
    }

    fn integration(&self) -> Result<FundingClient<'wallet>> {
        FundingClient::open(self.owner, self.account_id, self.client_name)
    }

    fn lookup(&self, selector: OperationSelector) -> Command {
        Command::Read(ReadRequest::GetOperation {
            wallet_id: self.owner.wallet_id,
            selector,
        })
    }

    fn decode(&self, reply: Reply, operation_id: Option<[u8; 16]>) -> Result<SetupPayment> {
        if let Some(error) = reply.error() {
            return Err(error.message());
        }
        let payment = reply
            .into_scoped_setup_payment(
                self.owner.layout.profile,
                self.owner.wallet_id,
                Some(self.account_id),
                operation_id,
            )
            .map_err(|_| "Could not verify the payment for the selected account.")?;
        if payment
            .preview
            .as_ref()
            .is_some_and(|preview| preview.recovery_generation != self.owner.recovery_generation)
        {
            return Err("The payment preview belongs to a different recovery generation.");
        }
        Ok(payment)
    }
}

fn verify_review(payment: &SetupPayment, review: &ReviewedPayment<'_>) -> Result<()> {
    let preview = payment
        .preview
        .as_ref()
        .ok_or("This payment has no completed preview.")?;
    if preview.digest != review.digest
        || preview.recipient != review.recipient
        || preview.amount_sat != review.amount_sat
        || preview.fee_sat != review.fee_sat
    {
        return Err("The retained payment differs from the reviewed preview. Review it again.");
    }
    Ok(())
}
