//! Bitcoin transaction parsing (legacy and SegWit), enough to recover the
//! `txid` and inspect outputs.
//!
//! For Keystone we only need to prove that a transaction with specific outputs
//! is committed in a block. The classic Merkle tree in the header commits to
//! `txid`s, and the `txid` is computed from the *non-witness* serialization, so
//! we parse the witness only to skip it correctly — the witness never affects
//! which outputs exist or their value.

use crate::hash::{sha256d, Hash256};
use crate::reader::{ReadError, Reader};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutPoint {
    pub txid: Hash256,
    pub vout: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxIn {
    pub previous_output: OutPoint,
    pub script_sig: Vec<u8>,
    pub sequence: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxOut {
    /// Value in satoshis.
    pub value: u64,
    pub script_pubkey: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Transaction {
    pub version: i32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub lock_time: u32,
    /// True when the wire form carried the SegWit marker/flag and witnesses.
    pub has_witness: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TxError {
    #[error("transaction parse error: {0}")]
    Read(#[from] ReadError),
    #[error("malformed SegWit transaction: marker present but flag is {0:#x}")]
    BadSegWitFlag(u8),
    #[error("transaction has no inputs")]
    NoInputs,
    #[error("transaction has no outputs")]
    NoOutputs,
}

fn read_script(r: &mut Reader) -> Result<Vec<u8>, TxError> {
    let len = r.var_int()? as usize;
    Ok(r.take(len)?.to_vec())
}

impl Transaction {
    /// Parse a single transaction, consuming the entire buffer.
    pub fn parse(bytes: &[u8]) -> Result<Transaction, TxError> {
        let mut r = Reader::new(bytes);
        let tx = Self::parse_from(&mut r)?;
        r.expect_eof().map_err(TxError::Read)?;
        Ok(tx)
    }

    /// Parse a transaction from a cursor (used by block parsing, which packs
    /// many transactions back to back).
    pub fn parse_from(r: &mut Reader) -> Result<Transaction, TxError> {
        let version = r.i32_le()?;

        // SegWit marker: an input count of 0x00 is not otherwise legal, so it
        // unambiguously signals the marker(0x00)+flag(0x01) prefix.
        let mut has_witness = false;
        let first = r.var_int()?;
        let input_count = if first == 0 {
            let flag = r.u8()?;
            if flag != 0x01 {
                return Err(TxError::BadSegWitFlag(flag));
            }
            has_witness = true;
            r.var_int()?
        } else {
            first
        };
        if input_count == 0 {
            return Err(TxError::NoInputs);
        }

        // Cap reserved capacity to what remains (min input ~41 bytes), so a
        // huge varint count can't trigger a giant allocation before parsing.
        let mut inputs = Vec::with_capacity((input_count as usize).min(r.remaining() / 41 + 1));
        for _ in 0..input_count {
            let txid = Hash256(r.take_array()?);
            let vout = r.u32_le()?;
            let script_sig = read_script(r)?;
            let sequence = r.u32_le()?;
            inputs.push(TxIn {
                previous_output: OutPoint { txid, vout },
                script_sig,
                sequence,
            });
        }

        let output_count = r.var_int()?;
        if output_count == 0 {
            return Err(TxError::NoOutputs);
        }
        // Min output ~9 bytes; same anti-allocation cap as inputs.
        let mut outputs = Vec::with_capacity((output_count as usize).min(r.remaining() / 9 + 1));
        for _ in 0..output_count {
            let value = r.u64_le()?;
            let script_pubkey = read_script(r)?;
            outputs.push(TxOut {
                value,
                script_pubkey,
            });
        }

        // Witness: one stack per input. Parsed only to advance the cursor.
        if has_witness {
            for _ in 0..input_count {
                let items = r.var_int()?;
                for _ in 0..items {
                    let len = r.var_int()? as usize;
                    let _ = r.take(len)?;
                }
            }
        }

        let lock_time = r.u32_le()?;

        Ok(Transaction {
            version,
            inputs,
            outputs,
            lock_time,
            has_witness,
        })
    }

    /// Serialize in the legacy (non-witness) form — the bytes the `txid`
    /// commits to. Identical to the wire form for non-SegWit transactions.
    pub fn serialize_legacy(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.version.to_le_bytes());
        write_var_int(&mut out, self.inputs.len() as u64);
        for input in &self.inputs {
            out.extend_from_slice(&input.previous_output.txid.0);
            out.extend_from_slice(&input.previous_output.vout.to_le_bytes());
            write_var_int(&mut out, input.script_sig.len() as u64);
            out.extend_from_slice(&input.script_sig);
            out.extend_from_slice(&input.sequence.to_le_bytes());
        }
        write_var_int(&mut out, self.outputs.len() as u64);
        for output in &self.outputs {
            out.extend_from_slice(&output.value.to_le_bytes());
            write_var_int(&mut out, output.script_pubkey.len() as u64);
            out.extend_from_slice(&output.script_pubkey);
        }
        out.extend_from_slice(&self.lock_time.to_le_bytes());
        out
    }

    /// The transaction id: `sha256d` of the legacy serialization.
    pub fn txid(&self) -> Hash256 {
        sha256d(&self.serialize_legacy())
    }
}

/// Write a value in Bitcoin's CompactSize varint form (canonical/shortest).
pub fn write_var_int(out: &mut Vec<u8>, v: u64) {
    match v {
        0x0000_0000_0000_0000..=0x0000_0000_0000_00fc => out.push(v as u8),
        0x0000_0000_0000_00fd..=0x0000_0000_0000_ffff => {
            out.push(0xfd);
            out.extend_from_slice(&(v as u16).to_le_bytes());
        }
        0x0000_0000_0001_0000..=0x0000_0000_ffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(v as u32).to_le_bytes());
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&v.to_le_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A real mainnet transaction (block 170): the first ever BTC payment,
    // Satoshi -> Hal Finney. txid f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16.
    fn legacy_tx_hex() -> &'static str {
        "0100000001c997a5e56e104102fa209c6a852dd90660a20b2d9c352423edce25857fcd3704000000\
         004847304402204e45e16932b8af514961a1d3a1a25fdf3f4f7732e9d624c6c61548ab5fb8cd41022\
         0181522ec8eca07de4860a4acdd12909d831cc56cbbac4622082221a8768d1d0901ffffffff0200ca\
         9a3b00000000434104ae1a62fe09c5f51b13905f07f06b99a2f7159b2225f374cd378d71302fa2841\
         4e7aab37397f554a7df5f142c21c1b7303b8a0626f1baded5c72a704f7e6cd84cac00286bee0000000\
         043410411db93e1dcdb8a016b49840f8c53bc1eb68a382e97b1482ecad7b148a6909a5cb2e0eaddfb8\
         4ccf9744464f82e160bfa9b8b64f9d4c03f999b8643f656b412a3ac00000000"
    }

    #[test]
    fn parses_legacy_tx_and_recovers_known_txid() {
        let bytes = hex::decode(legacy_tx_hex().replace(['\n', ' '], "")).unwrap();
        let tx = Transaction::parse(&bytes).unwrap();
        assert!(!tx.has_witness);
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.outputs.len(), 2);
        assert_eq!(tx.outputs[0].value, 1_000_000_000); // 10 BTC
        assert_eq!(
            tx.txid().to_hex(),
            "f4184fc596403b9d638783cf57adfe4c75c605f6356fbc91338530e9831e9e16"
        );
    }

    #[test]
    fn legacy_serialize_roundtrips() {
        let bytes = hex::decode(legacy_tx_hex().replace(['\n', ' '], "")).unwrap();
        let tx = Transaction::parse(&bytes).unwrap();
        assert_eq!(tx.serialize_legacy(), bytes);
    }

    // A real mainnet SegWit transaction (txid d41f5de4...), wire form with
    // marker/flag and a witness. Proves we strip the witness correctly: the
    // txid is sha256d of the *legacy* serialization, not the wire bytes.
    fn segwit_wire_hex() -> &'static str {
        "020000000001016504bf2c6f9736a3af23a9693e81ef69a70e974f91c6ef3d2e38b7bedddb92a9\
         0100000000ffffffff02e42f0200000000002251202d618c1f73d5133fdc97d545bfbf55b4cba2\
         ab2a9d41e4596b1df6b8ea9d93480b7404000000000016001464dbbc84f12f32699ca5010faa61\
         8d6a25559b6f02483045022100f404e977e0a3dee1e9da7708db6ce6f3cbe80e6ffbbb6364bd2c7\
         25af200520a02201faca96001ac7f82fcea71e03b29deeaac6525c3bb8abe3b3c64544af16b6985\
         0121025b1b8e6cd2ebc837fc57928c688b9b4d192f9001d03d1831510a6e511ca3fa5e00000000"
    }

    #[test]
    fn segwit_txid_is_over_legacy_serialization() {
        let wire = hex::decode(segwit_wire_hex().replace(['\n', ' '], "")).unwrap();
        let tx = Transaction::parse(&wire).unwrap();
        assert!(tx.has_witness, "parsed as SegWit");
        assert_eq!(tx.inputs.len(), 1);
        assert_eq!(tx.outputs.len(), 2);

        // The wire bytes hash to the wtxid; the legacy bytes hash to the txid.
        assert_ne!(crate::hash::sha256d(&wire).to_hex(), txid_hex());
        assert_eq!(tx.txid().to_hex(), txid_hex());
        // serialize_legacy is strictly shorter than the wire form (witness gone).
        assert!(tx.serialize_legacy().len() < wire.len());
    }

    fn txid_hex() -> &'static str {
        "d41f5de48325e79070ccd3a23005f7a3b405f3ce1faa4df09f6d71770497e9d5"
    }

    #[test]
    fn rejects_trailing_bytes() {
        let mut bytes = hex::decode(legacy_tx_hex().replace(['\n', ' '], "")).unwrap();
        bytes.push(0x00);
        assert!(Transaction::parse(&bytes).is_err());
    }
}
