//! Experimental one-shot DH replica upload over an authenticated stream.
//! Local policy supplies every pin; received data never establishes trust.
use crate::demo_payload_session::{expect_eof, invalid, SESSION_LIMIT};
use crate::dhdr_format::{HEADER_LEN, MAX_RECORD};
use crate::replica_grant::{Permission, MAX_GRANT};
use crate::replica_operation::MAX_BYTES;
use futures::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libp2p::PeerId;
use std::io;

pub(super) const PROTOCOL: &str = "/decentralhost/demo/dhrp/2.0.0";
const MAGIC: &[u8; 6] = b"DHRP\x00\x02";
pub(super) const READY: &[u8; 6] = b"DHRE\x00\x02";
use crate::replica_receipt::{self, Scope as ReceiptScope, LEN as RECEIPT_LEN};

#[derive(Clone, Copy)]
pub(super) struct Approval {
    pub(super) sender: PeerId,
    pub(super) receiver: PeerId,
    pub(super) permission: Permission,
    pub(super) operation_hash: [u8; 32],
    pub(super) grant_hash: [u8; 32],
    pub(super) record_hash: [u8; 32],
    pub(super) record_len: u32,
    pub(super) sequence: u64,
}

impl Approval {
    pub(super) fn validate(&self) -> io::Result<()> {
        if self.sender == self.receiver
            || self.sequence == 0
            || self.operation_hash == [0; 32]
            || self.grant_hash == [0; 32]
            || self.record_hash == [0; 32]
            || !(HEADER_LEN + 16..=MAX_RECORD).contains(&(self.record_len as usize))
        {
            return Err(invalid("invalid local replica upload approval"));
        }
        Ok(())
    }
    fn check_control(&self, op: &[u8], grant: &[u8]) -> io::Result<()> {
        if !(299..=MAX_BYTES).contains(&op.len())
            || grant.is_empty()
            || grant.len() > MAX_GRANT
            || blake3::hash(op).as_bytes() != &self.operation_hash
            || blake3::hash(grant).as_bytes() != &self.grant_hash
            || op[78..86] != self.sequence.to_be_bytes()
            || op[118] != self.permission as u8
            || op[167..199] != self.record_hash
            || op[199..203] != self.record_len.to_be_bytes()
        {
            return Err(invalid(
                "replica upload control differs from local approval",
            ));
        }
        Ok(())
    }
    pub(super) fn check_record(&self, record: &[u8]) -> io::Result<()> {
        if record.len() != self.record_len as usize
            || blake3::hash(record).as_bytes() != &self.record_hash
        {
            return Err(invalid(
                "replica upload payload differs from local approval",
            ));
        }
        Ok(())
    }
    /// Derive receipt expectations from the exact locally pinned DHOP,
    /// not from any received receipt field. Full authorization remains in
    /// the journal append (or the owner's independent operation checks).
    pub(super) fn receipt_scope(&self, op: &[u8], grant: &[u8]) -> io::Result<ReceiptScope> {
        self.validate()?;
        self.check_control(op, grant)?;
        if !op.starts_with(b"DHOP\x00\x01") || op[135..167] != self.grant_hash {
            return Err(invalid("invalid receipt operation context"));
        }
        Ok(ReceiptScope {
            workload: op[6..38].try_into().unwrap(),
            key_epoch: u32::from_be_bytes(op[38..42].try_into().unwrap()),
            replica_epoch: u32::from_be_bytes(op[42..46].try_into().unwrap()),
            membership: op[46..78].try_into().unwrap(),
            sequence: self.sequence,
            permission: self.permission,
            operation: self.operation_hash,
            grant: self.grant_hash,
            record: self.record_hash,
            record_len: self.record_len,
            replica: self.receiver,
        })
    }
}

async fn write_control<S: AsyncWrite + Unpin>(
    s: &mut S,
    op: &[u8],
    grant: &[u8],
    len: u32,
) -> io::Result<()> {
    if op.len() > MAX_BYTES || grant.len() > MAX_GRANT {
        return Err(invalid("replica control exceeds limit"));
    }
    let mut header = [0; 18];
    header[..6].copy_from_slice(MAGIC);
    header[6..10].copy_from_slice(&(op.len() as u32).to_be_bytes());
    header[10..14].copy_from_slice(&(grant.len() as u32).to_be_bytes());
    header[14..18].copy_from_slice(&len.to_be_bytes());
    s.write_all(&header).await?;
    s.write_all(op).await?;
    s.write_all(grant).await?;
    s.flush().await
}

pub(super) async fn read_control<S: AsyncRead + Unpin>(
    s: &mut S,
    a: &Approval,
) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut header = [0; 18];
    s.read_exact(&mut header).await?;
    let op = u32::from_be_bytes(header[6..10].try_into().unwrap()) as usize;
    let grant = u32::from_be_bytes(header[10..14].try_into().unwrap()) as usize;
    if &header[..6] != MAGIC
        || !(299..=MAX_BYTES).contains(&op)
        || !(1..=MAX_GRANT).contains(&grant)
        || header[14..18] != a.record_len.to_be_bytes()
    {
        return Err(invalid("invalid replica upload frame lengths or version"));
    }
    let mut operation = vec![0; op];
    let mut permission = vec![0; grant];
    s.read_exact(&mut operation).await?;
    s.read_exact(&mut permission).await?;
    a.check_control(&operation, &permission)?;
    Ok((operation, permission))
}

/// Sender uses independently approved operation, grant and exact bytes.
/// The receipt is independently verifiable against the approved node and operation.
pub(super) async fn client<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    a: Approval,
    remote: PeerId,
    local: PeerId,
    op: &[u8],
    grant: &[u8],
    record: &[u8],
) -> io::Result<[u8; RECEIPT_LEN]> {
    tokio::time::timeout(SESSION_LIMIT, async {
        a.validate()?;
        if remote != a.receiver || local != a.sender {
            return Err(invalid("replica upload client peer mismatch"));
        }
        let scope = a.receipt_scope(op, grant)?;
        a.check_record(record)?;
        write_control(s, op, grant, a.record_len).await?;
        let mut ready = [0; 6];
        s.read_exact(&mut ready).await?;
        if &ready != READY {
            return Err(invalid("invalid replica upload ready frame"));
        }
        s.write_all(record).await?;
        s.close().await?;
        let mut receipt = [0; RECEIPT_LEN];
        s.read_exact(&mut receipt).await?;
        replica_receipt::verify(&scope, &receipt).map_err(invalid)?;
        expect_eof(s).await?;
        Ok(receipt)
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "replica upload client timed out"))?
}

#[cfg(test)]
pub(super) async fn raw_upload<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    a: Approval,
    op: &[u8],
    grant: &[u8],
    record: &[u8],
    extra: bool,
) -> io::Result<[u8; RECEIPT_LEN]> {
    write_control(s, op, grant, a.record_len).await?;
    let mut ready = [0; 6];
    s.read_exact(&mut ready).await?;
    s.write_all(record).await?;
    if extra {
        s.write_all(&[1]).await?;
    }
    s.close().await?;
    let mut receipt = [0; RECEIPT_LEN];
    s.read_exact(&mut receipt).await?;
    Ok(receipt)
}
