//! Parse authenticated TLS 1.3 post-handshake records, without resumption.

use std::{collections::BTreeSet, fmt};

use super::{
    Result,
    hello::{Cursor, length24},
};

const NEW_SESSION_TICKET: u8 = 4;
const KEY_UPDATE: u8 = 24;
pub(super) const KEY_UPDATE_ACK: [u8; 5] = [KEY_UPDATE, 0, 0, 1, 0];
const MAX_TICKETS: usize = 8;
const POST_HANDSHAKE_BYTES_LIMIT: usize = 256 * 1024;
// RFC 8446 section 4.6.1 maximum with all vectors full and framing included.
const MAX_TICKET_BYTES: usize = 131_341;
const MAX_TICKET_LIFETIME: u32 = 7 * 24 * 60 * 60;

#[derive(Default)]
pub(super) struct PostHandshake {
    pending: Vec<u8>,
    received_bytes: usize,
    tickets: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum KeyUpdate {
    NotRequested,
    Requested,
}

#[derive(Debug)]
pub(super) enum KeyUpdateError {
    RecordBoundary,
    Length,
    Request,
}

impl KeyUpdateError {
    pub(super) fn alert(&self) -> u8 {
        match self {
            Self::RecordBoundary => 10, // unexpected_message
            Self::Length => 50,         // decode_error
            Self::Request => 47,        // illegal_parameter
        }
    }
}

impl fmt::Display for KeyUpdateError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::RecordBoundary => "TLS KeyUpdate must end at a record boundary",
            Self::Length => "invalid TLS KeyUpdate length",
            Self::Request => "invalid TLS KeyUpdate request",
        })
    }
}

impl std::error::Error for KeyUpdateError {}

impl PostHandshake {
    pub(super) fn push(&mut self, bytes: &[u8]) -> Result<Option<KeyUpdate>> {
        if bytes.is_empty() {
            return Err("empty TLS post-handshake fragment".into());
        }
        if self.received_bytes + bytes.len() > POST_HANDSHAKE_BYTES_LIMIT {
            return Err("TLS post-handshake byte limit exceeded".into());
        }
        self.received_bytes += bytes.len();
        self.pending.extend_from_slice(bytes);
        let mut input = self.pending.as_slice();
        let mut update = None;
        while let Some(&kind) = input.first() {
            if !matches!(kind, NEW_SESSION_TICKET | KEY_UPDATE) {
                return Err("unexpected TLS record during HTTPS response".into());
            }
            if kind == NEW_SESSION_TICKET && self.tickets == MAX_TICKETS {
                return Err("TLS session ticket count exceeded".into());
            }
            let Some(&[_, high, middle, low]) = input.first_chunk::<4>() else {
                break;
            };
            let length = 4 + length24([high, middle, low]);
            if kind == KEY_UPDATE && length != KEY_UPDATE_ACK.len() {
                return Err(KeyUpdateError::Length.into());
            }
            if kind == NEW_SESSION_TICKET && length > MAX_TICKET_BYTES {
                return Err("TLS session ticket too large".into());
            }
            if length > POST_HANDSHAKE_BYTES_LIMIT - (self.received_bytes - input.len()) {
                return Err("TLS post-handshake byte limit exceeded".into());
            }
            let Some((message, rest)) = input.split_at_checked(length) else {
                break;
            };
            if kind == KEY_UPDATE {
                if !rest.is_empty() {
                    return Err(KeyUpdateError::RecordBoundary.into());
                }
                update = Some(match message[4] {
                    0 => KeyUpdate::NotRequested,
                    1 => KeyUpdate::Requested,
                    _ => return Err(KeyUpdateError::Request.into()),
                });
            } else {
                validate(&message[4..])?;
                self.tickets += 1;
            }
            input = rest;
        }
        self.pending.drain(..self.pending.len() - input.len());
        Ok(update)
    }

    pub(super) fn expect_boundary(&self) -> Result<()> {
        match self.pending.first() {
            None => Ok(()),
            Some(&KEY_UPDATE) => Err(KeyUpdateError::RecordBoundary.into()),
            Some(_) => Err("interleaved TLS session ticket".into()),
        }
    }
}

fn validate(message: &[u8]) -> Result<()> {
    let mut ticket = Cursor::new(message);
    let lifetime = u32::from_be_bytes(ticket.take(4)?.try_into()?);
    ticket.take(4)?; // ticket_age_add
    ticket.vector8()?; // ticket_nonce
    if lifetime > MAX_TICKET_LIFETIME || ticket.vector16()?.is_empty() {
        return Err("invalid TLS session ticket".into());
    }
    let extensions = ticket.vector16()?;
    ticket.end()?;
    if extensions.len() == usize::from(u16::MAX) {
        return Err("TLS session ticket extensions too large".into());
    }

    let mut seen = BTreeSet::new();
    let mut extensions = Cursor::new(extensions);
    while !extensions.empty() {
        let kind = extensions.u16()?;
        let value = extensions.vector16()?;
        if !seen.insert(kind)
            || kind == 42 && value.len() != 4
            || matches!(kind, 0 | 10 | 13 | 16 | 43 | 50 | 51)
        {
            return Err("invalid TLS session ticket extension".into());
        }
        // A valid early_data indication and unrecognized extensions have no
        // effect because this client never uses a ticket.
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::https::native::{hello::frame, wire::RECORD_PLAINTEXT};

    fn ticket(extensions: &[u8]) -> Vec<u8> {
        let mut body = vec![0; 9]; // lifetime zero, age add and empty nonce
        body.extend([0, 1, 7]); // one byte of opaque ticket data
        body.extend(u16::try_from(extensions.len()).unwrap().to_be_bytes());
        body.extend_from_slice(extensions);
        frame(NEW_SESSION_TICKET, &body).unwrap()
    }

    #[test]
    fn accepts_framed_ignored_extensions_and_refuses_malformed_tickets() {
        let valid = ticket(&[0, 42, 0, 4, 0, 0, 0, 7, 0xfa, 0xfa, 0, 1, 2]);
        let mut reader = PostHandshake::default();
        for byte in valid.chunks(1) {
            reader.push(byte).unwrap();
        }
        reader.expect_boundary().unwrap();

        let mut lifetime = valid.clone();
        lifetime[4..8].copy_from_slice(&604_801_u32.to_be_bytes());
        let empty = frame(4, &[0; 13]).unwrap();
        let trailing = frame(4, &[&valid[4..], &[1]].concat()).unwrap();
        for bad in [
            lifetime,
            empty,
            trailing,
            ticket(&[0, 42, 0, 1, 1]),
            ticket(&[0, 16, 0, 0]),
            ticket(&[0xfa, 0xfa, 0, 1]),
            ticket(&[0xfa, 0xfa, 0, 0, 0xfa, 0xfa, 0, 0]),
        ] {
            assert!(PostHandshake::default().push(&bad).is_err());
        }
    }

    #[test]
    fn bounds_ticket_count_and_total_bytes_while_accepting_a_maximal_ticket() {
        let mut largest = vec![0; 8];
        largest.push(255);
        largest.extend([0; 255]);
        largest.extend([0xff, 0xff]);
        largest.extend([1; 65_535]);
        largest.extend([0xff, 0xfe, 0xfa, 0xfa, 0xff, 0xfa]);
        largest.extend([0; 65_530]);
        let largest = frame(NEW_SESSION_TICKET, &largest).unwrap();
        let mut reader = PostHandshake::default();
        for fragment in largest.chunks(RECORD_PLAINTEXT) {
            reader.push(fragment).unwrap();
        }
        reader.expect_boundary().unwrap();
        assert_eq!(
            reader.push(&largest[..4]).unwrap_err().to_string(),
            "TLS post-handshake byte limit exceeded"
        );

        let small = ticket(b"");
        let mut reader = PostHandshake::default();
        reader.push(&small.repeat(8)).unwrap();
        assert_eq!(
            reader.push(&small).unwrap_err().to_string(),
            "TLS session ticket count exceeded"
        );
    }
}
