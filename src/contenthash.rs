//! ENSIP-7 contenthash values as the URIs they stand for, decoded like ensdomains/content-hash:
//! a multicodec varint naming the protocol, then a CID (IPFS, IPNS, Swarm) or the raw value.

use alloy::primitives::hex;
use data_encoding::{BASE32_NOPAD, BASE64URL_NOPAD};

const LIBP2P_KEY: u64 = 0x72;

/// `ipfs://bafy…`, `ipns://k51…`, `bzz://<hex>`, `ar://…`, or `None` for an unknown protocol or
/// malformed value.
pub fn decode(bytes: &[u8]) -> Option<String> {
    let (code, value) = varint(bytes)?;
    Some(match code {
        0xe3 => format!("ipfs://{}", cid(value, false)?),
        0xe5 => format!("ipns://{}", cid(value, true)?),
        0xe4 => format!("bzz://{}", hex::encode(cid_digest(value)?)),
        0xb29910 => format!("ar://{}", BASE64URL_NOPAD.encode(value)),
        0xb19910 => format!("sia://{}", BASE64URL_NOPAD.encode(value)),
        0x01bc | 0x01bd => format!("{}.onion", std::str::from_utf8(value).ok()?),
        0xb69910 if value.len() == 32 => format!("adnl {}", hex::encode(value)),
        0xb79910 if value.len() == 32 => format!("tonstorage://{}", hex::encode(value)),
        _ => return None,
    })
}

/// An unsigned LEB128 varint and the bytes after it.
fn varint(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().enumerate().take(9) {
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((value, &bytes[i + 1..]));
        }
    }
    None
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// A CID's codec and multihash. CIDv0 is a bare sha2-256 multihash of dag-pb.
fn parse_cid(bytes: &[u8]) -> Option<(u64, &[u8])> {
    if bytes.len() == 34 && bytes[..2] == [0x12, 0x20] {
        return Some((0x70, bytes));
    }
    let (1, rest) = varint(bytes)? else { return None };
    let (codec, multihash) = varint(rest)?;
    Some((codec, multihash))
}

/// A multihash's digest, checked against its declared length.
fn digest(multihash: &[u8]) -> Option<&[u8]> {
    let (_, rest) = varint(multihash)?;
    let (len, digest) = varint(rest)?;
    (digest.len() as u64 == len).then_some(digest)
}

fn cid_digest(bytes: &[u8]) -> Option<&[u8]> {
    digest(parse_cid(bytes)?.1)
}

/// The CIDv1 string: base36 for IPNS names and libp2p keys, base32 otherwise.
fn cid(bytes: &[u8], ipns: bool) -> Option<String> {
    let (codec, multihash) = parse_cid(bytes)?;
    digest(multihash)?;
    let mut v1 = vec![1];
    put_varint(&mut v1, codec);
    v1.extend_from_slice(multihash);
    Some(if ipns || codec == LIBP2P_KEY {
        format!("k{}", base36(&v1))
    } else {
        format!("b{}", BASE32_NOPAD.encode(&v1).to_lowercase())
    })
}

fn base36(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let zeros = bytes.iter().take_while(|b| **b == 0).count();
    // Little-endian base-36 digits.
    let mut digits: Vec<u8> = vec![];
    for &byte in &bytes[zeros..] {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 36) as u8;
            carry /= 36;
        }
        while carry > 0 {
            digits.push((carry % 36) as u8);
            carry /= 36;
        }
    }
    "0".repeat(zeros) + &digits.iter().rev().map(|d| ALPHABET[*d as usize] as char).collect::<String>()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoded(contenthash: &str) -> Option<String> {
        decode(&hex::decode(contenthash).unwrap())
    }

    /// Vectors from ensdomains/content-hash.
    #[test]
    fn decodes_content_hash_vectors() {
        let cases = [
            (
                "e3010170122029f2d17be6139079dc48696d1f582a8530eb9805b561eda517e22a892c7e3f1f",
                "ipfs://bafybeibj6lixxzqtsb45ysdjnupvqkufgdvzqbnvmhw2kf7cfkesy7r7d4",
            ),
            (
                "e5010172122029f2d17be6139079dc48696d1f582a8530eb9805b561eda517e22a892c7e3f1f",
                "ipns://k2k4r8kgnix5x0snul9112xdpqgiwc5xmvi8ja0szfhntep2d7qv8zz3",
            ),
            (
                "e50101720024080112205cbd1cc86ac20d6640795809c2a185bb2504538a2de8076da5a6971b8acb4715",
                "ipns://k51qzi5uqu5dihst24f3rp2ej4co9berxohfkxaenbq1wjty7nrd5e9xp4afx1",
            ),
            (
                "e40101fa011b20d1de9994b4d039f6548d191eb26786769f580809256b4685ef316805265ea162",
                "bzz://d1de9994b4d039f6548d191eb26786769f580809256b4685ef316805265ea162",
            ),
            ("bc037a716b746c776934666563766f367269", "zqktlwi4fecvo6ri.onion"),
            (
                "90b2ca05cacdf63edf2e0bb4eb5711dd38b0723aca5f3c4ab62ceeb7c1110740833d4894",
                "ar://ys32Pt8uC7TrVxHdOLByOspfPEq2LO63wREHQIM9SJQ",
            ),
        ];
        for (contenthash, uri) in cases {
            assert_eq!(decoded(contenthash).as_deref(), Some(uri), "{contenthash}");
        }
    }

    #[test]
    fn decodes_cidv0_and_rejects_garbage() {
        // The same IPFS hash stored as a bare CIDv0 multihash.
        assert_eq!(
            decoded("e3011220 29f2d17be6139079dc48696d1f582a8530eb9805b561eda517e22a892c7e3f1f".replace(' ', "").as_str()),
            Some("ipfs://bafybeibj6lixxzqtsb45ysdjnupvqkufgdvzqbnvmhw2kf7cfkesy7r7d4".into())
        );
        assert_eq!(decoded("e30101701220abcd"), None);
        assert_eq!(decoded("ff"), None);
    }
}
