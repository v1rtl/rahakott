//! Ethereum app 1.24's EIP-712 V2 schema and value trees.
//! https://github.com/LedgerHQ/app-ethereum/blob/1.24.0/doc/tlv_structs.md#eip712_schema

use alloy::dyn_abi::{DynSolType, DynSolValue, Resolver, TypeDef, TypedData, parser::TypeSpecifier};
use anyhow::{Result, bail, ensure};

const VERSION: [u8; 3] = [0, 1, 1];
const DOMAIN: &str = "EIP712Domain";

// Single-byte tags and DER lengths inside the payload. The APDU framing has a separate length.
fn tlv(out: &mut Vec<u8>, tag: u8, value: &[u8]) -> Result<()> {
    let len = u16::try_from(value.len())?;
    out.push(tag);
    match len {
        0..=127 => out.push(len as u8),
        128..=255 => out.extend([0x81, len as u8]),
        _ => {
            out.push(0x82);
            out.extend(len.to_be_bytes());
        }
    }
    out.extend(value);
    Ok(())
}

fn definition(schema: &mut Vec<u8>, def: &TypeDef) -> Result<()> {
    let mut structure = VERSION.to_vec();
    tlv(&mut structure, 1, def.type_name().as_bytes())?;
    for prop in def.props() {
        let mut field = VERSION.to_vec();
        tlv(&mut field, 1, prop.name().as_bytes())?;
        let root = prop.root_type_name();
        let (kind, size) = match root.parse::<DynSolType>() {
            Ok(DynSolType::Int(bits)) => (1, Some(bits / 8)),
            Ok(DynSolType::Uint(bits)) => (2, Some(bits / 8)),
            Ok(DynSolType::Address) => (3, None),
            Ok(DynSolType::Bool) => (4, None),
            Ok(DynSolType::String) => (5, None),
            Ok(DynSolType::FixedBytes(n)) => (6, Some(n)),
            Ok(DynSolType::Bytes) => (7, None),
            Err(_) => (0, None), // a reference to another struct
            _ => bail!("unsupported EIP-712 type {root}"),
        };
        // The device reconstructs encodeType from sizes; aliases would change the type hash.
        ensure!(!matches!(root, "uint" | "int"), "EIP-712 integers need an explicit width");
        tlv(&mut field, 2, &[kind])?;
        if let Some(size) = size {
            tlv(&mut field, 3, &[u8::try_from(size)?])?;
        }
        let spec = TypeSpecifier::parse_eip712(prop.type_name())?;
        ensure!(spec.sizes.len() <= 8, "too many EIP-712 array dimensions");
        for dim in spec.sizes {
            match dim {
                Some(n) => tlv(&mut field, 4, &[u8::try_from(n.get())?])?,
                None => tlv(&mut field, 4, &[])?,
            }
        }
        if kind == 0 {
            tlv(&mut field, 5, root.as_bytes())?;
        }
        tlv(&mut structure, 2, &field)?;
    }
    tlv(schema, 1, &structure)
}

pub(super) fn leaf(value: &DynSolValue) -> Result<Vec<u8>> {
    use DynSolValue::*;
    Ok(match value {
        Bool(b) => vec![u8::from(*b)],
        Address(a) => a.to_vec(),
        FixedBytes(b, n) => b[..*n].to_vec(),
        Bytes(b) => b.clone(),
        String(s) => s.as_bytes().to_vec(),
        Int(i, bits) if i.is_negative() => i.to_be_bytes::<32>()[32 - bits / 8..].to_vec(),
        Int(i, _) => unsigned(i.into_raw()),
        Uint(i, _) => unsigned(*i),
        _ => bail!("expected an EIP-712 scalar"),
    })
}

fn unsigned(value: alloy::primitives::U256) -> Vec<u8> {
    let bytes = value.to_be_bytes::<32>();
    bytes[bytes.iter().position(|&b| b != 0).unwrap_or(31)..].to_vec()
}

fn sequence(values: &[DynSolValue], depth: usize) -> Result<Vec<u8>> {
    ensure!(depth <= 16, "EIP-712 message nested too deeply for Ledger");
    let mut out = vec![];
    for value in values {
        match value {
            DynSolValue::CustomStruct { tuple, .. } | DynSolValue::Array(tuple) | DynSolValue::FixedArray(tuple) => {
                tlv(&mut out, 1, &sequence(tuple, depth + 1)?)?;
            }
            _ => tlv(&mut out, 0, &leaf(value)?)?,
        }
    }
    Ok(out)
}

pub(super) fn encode(data: &TypedData, message: &DynSolValue, path: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    // Alloy hashes the canonical domain, even if the request omits or reorders its definition.
    let mut domain = Resolver::default();
    domain.ingest_string(data.domain.encode_type())?;
    let domain_value = domain.resolve(DOMAIN)?.coerce_json(&serde_json::to_value(&data.domain)?)?;
    let mut schema = VERSION.to_vec();
    for def in domain.linearize(DOMAIN)? {
        definition(&mut schema, def)?;
    }
    for def in data.resolver.linearize(&data.primary_type)? {
        ensure!(def.type_name() != DOMAIN, "EIP712Domain cannot be part of the message");
        definition(&mut schema, def)?;
    }
    let mut values = VERSION.to_vec();
    tlv(&mut values, 1, data.primary_type.as_bytes())?;
    tlv(&mut values, 2, path)?;
    for (tag, root) in [(3, &domain_value), (4, message)] {
        let Some((_, _, fields)) = root.as_custom_struct() else { bail!("expected an EIP-712 struct") };
        tlv(&mut values, tag, &sequence(fields, 1)?)?;
    }
    ensure!(schema.len() + values.len() <= 16 * 1024, "EIP-712 message too large for Ledger's 16 KiB heap");
    Ok((schema, values))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy::primitives::hex;
    use serde_json::json;

    #[test]
    fn matches_ledger_multidimensional_array_vector() {
        // LedgerHQ/device-sdk-ts, eip712-v2-vectors.json, 10-multidimensional_arrays.
        // Omit the optional domain definition to exercise canonical reconstruction.
        let data: TypedData = serde_json::from_value(json!({
            "types": {"Test": [{"type": "uint8[][][][]", "name": "depthy"}]},
            "primaryType": "Test",
            "domain": {"chainId": 1, "name": "Depth Test", "version": "1",
                       "verifyingContract": "0xCcCCccccCCCCcCCCCCCcCcCccCcCCCcCcccccccC"},
            "message": {"depthy": [[[["1", "2"], ["3"]], [["4", "5", "6"]]]]}
        })).unwrap();
        let path = hex!("8000002c8000003c800000000000000000000000");
        let (schema, values) = encode(&data, &data.coerce().unwrap(), &path).unwrap();
        assert_eq!(schema, hex!(
            "000101015f000101010c454950373132446f6d61696e020c00010101046e616d65020105020f000101010776657273696f6e"
            "02010502120001010107636861696e496402010203012002190001010111766572696679696e67436f6e7472616374020103"
            "0124000101010454657374021900010101066465707468790201020301010400040004000400"
        ));
        assert_eq!(values, hex!(
            "00010101045465737402148000002c8000003c8000000000000000000000000328000a44657074682054657374000131000101"
            "0014cccccccccccccccccccccccccccccccccccccccc0420011e011c010d01060001010001020103000103010b0109000104000105000106"
        ));
    }

    #[test]
    fn canonical_leaf_widths_and_declaration_order() {
        let data: TypedData = serde_json::from_value(json!({
            "types": {"Test": [
                {"name":"z","type":"int16[2]"}, {"name":"a","type":"uint256"},
                {"name":"x","type":"bytes3"}, {"name":"b","type":"bool"}, {"name":"c","type":"bytes"}
            ]},
            "primaryType": "Test",
            "message": {"a":"0x0", "b":true, "c":"0x", "x":"0x001200", "z":[-1,255]}
        })).unwrap();
        let (_, values) = encode(&data, &data.coerce().unwrap(), &[0; 4]).unwrap();
        assert!(values.ends_with(&hex!("01070002ffff0001ff 000100 0003001200 000101 0000")));
    }
}
