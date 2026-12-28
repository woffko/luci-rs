//! Wire-format encoder and decoder for OpenWrt `libubox` `blob` / `blobmsg`.

use serde_json::{Map, Number, Value};
use thiserror::Error;

/// `ubus_msg_type` constants (`ubusmsg.h`).
pub const MSG_HELLO: u8 = 0;
pub const MSG_STATUS: u8 = 1;
pub const MSG_DATA: u8 = 2;
pub const MSG_LOOKUP: u8 = 4;
pub const MSG_INVOKE: u8 = 5;

/// `ubus_msg_attr` constants (`ubusmsg.h`).
pub const ATTR_STATUS: u8 = 1;
pub const ATTR_OBJPATH: u8 = 2;
pub const ATTR_OBJID: u8 = 3;
pub const ATTR_METHOD: u8 = 4;
pub const ATTR_DATA: u8 = 7;

/// `blobmsg_type` constants (`blobmsg.h`).
pub const BM_UNSPEC: u8 = 0;
pub const BM_ARRAY: u8 = 1;
pub const BM_TABLE: u8 = 2;
pub const BM_STRING: u8 = 3;
pub const BM_INT64: u8 = 4;
pub const BM_INT32: u8 = 5;
pub const BM_INT16: u8 = 6;
pub const BM_INT8: u8 = 7;
pub const BM_DOUBLE: u8 = 8;

const ATTR_EXTENDED: u32 = 0x8000_0000;
const ATTR_ID_SHIFT: u32 = 24;
const ATTR_ID_MASK: u32 = 0x7f;
pub const ATTR_LEN_MASK: u32 = 0x00ff_ffff;
const ATTR_ALIGN: usize = 4;

/// Matches upstream `ubusd` `UBUS_MAX_MSGLEN` (1 MiB).
pub const MAX_MSG_LEN: usize = 1 << 20;

/// Maximum nesting depth for tables and arrays on both encode and decode.
pub const MAX_DEPTH: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BlobError {
    #[error("short blob attribute")]
    ShortAttribute,
    #[error("blob length {got} out of bounds (available {have})")]
    LengthOutOfBounds { got: usize, have: usize },
    #[error("blob message exceeds maximum size ({0} > {MAX_MSG_LEN})")]
    MessageTooLarge(usize),
    #[error("blobmsg nesting depth exceeds limit ({MAX_DEPTH})")]
    DepthExceeded,
    #[error("blobmsg attribute is not extended")]
    NotExtended,
    #[error("blobmsg name length {0} exceeds u16::MAX")]
    NameTooLong(usize),
    #[error("blobmsg name out of bounds")]
    NameOutOfBounds,
    #[error("blobmsg string or name contains embedded NUL byte")]
    EmbeddedNul,
    #[error("cannot encode JSON value of type {0} into blobmsg")]
    UnsupportedValue(&'static str),
    #[error("integer value out of i64 range")]
    IntegerOutOfRange,
    #[error("non-finite float cannot be encoded in JSON/blobmsg")]
    NonFiniteFloat,
}

#[inline]
pub fn pad4(n: usize) -> Result<usize, BlobError> {
    let padded = n
        .checked_add(ATTR_ALIGN - 1)
        .ok_or(BlobError::MessageTooLarge(n))?
        & !(ATTR_ALIGN - 1);
    if padded > MAX_MSG_LEN {
        return Err(BlobError::MessageTooLarge(padded));
    }
    Ok(padded)
}

fn pack_id(id: u8, extended: bool, raw_len: usize) -> Result<u32, BlobError> {
    if !(4..=MAX_MSG_LEN).contains(&raw_len) || raw_len > ATTR_LEN_MASK as usize {
        return Err(BlobError::MessageTooLarge(raw_len));
    }
    let mut v = (raw_len as u32) & ATTR_LEN_MASK;
    v |= (u32::from(id) & ATTR_ID_MASK) << ATTR_ID_SHIFT;
    if extended {
        v |= ATTR_EXTENDED;
    }
    Ok(v)
}

/// Accumulates top-level blob attributes for a ubus message body.
#[derive(Debug, Default)]
pub struct MsgBuilder {
    children: Vec<u8>,
}

impl MsgBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put_string(&mut self, id: u8, s: &str) -> Result<(), BlobError> {
        if s.as_bytes().contains(&0) {
            return Err(BlobError::EmbeddedNul);
        }
        let mut payload = Vec::with_capacity(s.len() + 1);
        payload.extend_from_slice(s.as_bytes());
        payload.push(0);
        self.put(id, false, &payload)
    }

    pub fn put_u32(&mut self, id: u8, v: u32) -> Result<(), BlobError> {
        self.put(id, false, &v.to_be_bytes())
    }

    pub fn put(&mut self, id: u8, extended: bool, payload: &[u8]) -> Result<(), BlobError> {
        let raw_len = payload
            .len()
            .checked_add(4)
            .ok_or(BlobError::MessageTooLarge(payload.len()))?;
        let hdr = pack_id(id, extended, raw_len)?;
        let padded = pad4(raw_len)?;
        if self.children.len().saturating_add(padded).saturating_add(4) > MAX_MSG_LEN {
            return Err(BlobError::MessageTooLarge(
                self.children.len().saturating_add(padded).saturating_add(4),
            ));
        }
        self.children.extend_from_slice(&hdr.to_be_bytes());
        self.children.extend_from_slice(payload);
        self.children
            .resize(self.children.len() + (padded - raw_len), 0);
        Ok(())
    }

    /// Wraps accumulated child attributes in the top-level blob container (id 0).
    pub fn finish(self) -> Result<Vec<u8>, BlobError> {
        let raw_len = self
            .children
            .len()
            .checked_add(4)
            .ok_or(BlobError::MessageTooLarge(self.children.len()))?;
        let hdr = pack_id(0, false, raw_len)?;
        let mut out = Vec::with_capacity(raw_len);
        out.extend_from_slice(&hdr.to_be_bytes());
        out.extend_from_slice(&self.children);
        Ok(out)
    }
}

/// Encodes a JSON object (`Map<String, Value>`) into a `blobmsg` table body.
pub fn encode_table(args: &Map<String, Value>) -> Result<Vec<u8>, BlobError> {
    let mut dst = Vec::new();
    encode_table_depth(&mut dst, args, 0)?;
    Ok(dst)
}

fn encode_table_depth(
    dst: &mut Vec<u8>,
    args: &Map<String, Value>,
    depth: usize,
) -> Result<(), BlobError> {
    if depth >= MAX_DEPTH {
        return Err(BlobError::DepthExceeded);
    }
    for (name, val) in args {
        append_value(dst, name, val, depth + 1)?;
    }
    Ok(())
}

fn encode_array_depth(dst: &mut Vec<u8>, items: &[Value], depth: usize) -> Result<(), BlobError> {
    if depth >= MAX_DEPTH {
        return Err(BlobError::DepthExceeded);
    }
    for item in items {
        append_value(dst, "", item, depth + 1)?;
    }
    Ok(())
}

fn append_value(dst: &mut Vec<u8>, name: &str, val: &Value, depth: usize) -> Result<(), BlobError> {
    if depth > MAX_DEPTH {
        return Err(BlobError::DepthExceeded);
    }
    match val {
        Value::String(s) => {
            if s.as_bytes().contains(&0) {
                return Err(BlobError::EmbeddedNul);
            }
            let mut payload = Vec::with_capacity(s.len() + 1);
            payload.extend_from_slice(s.as_bytes());
            payload.push(0);
            append_blobmsg_attr(dst, BM_STRING, name, &payload)
        }
        Value::Bool(b) => append_blobmsg_attr(dst, BM_INT8, name, &[u8::from(*b)]),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if let Ok(i32_val) = i32::try_from(i) {
                    append_blobmsg_attr(dst, BM_INT32, name, &i32_val.to_be_bytes())
                } else {
                    append_blobmsg_attr(dst, BM_INT64, name, &i.to_be_bytes())
                }
            } else if let Some(u) = n.as_u64() {
                if let Ok(i32_val) = i32::try_from(u) {
                    append_blobmsg_attr(dst, BM_INT32, name, &i32_val.to_be_bytes())
                } else if let Ok(i64_val) = i64::try_from(u) {
                    append_blobmsg_attr(dst, BM_INT64, name, &i64_val.to_be_bytes())
                } else {
                    Err(BlobError::IntegerOutOfRange)
                }
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(BlobError::NonFiniteFloat);
                }
                append_blobmsg_attr(dst, BM_DOUBLE, name, &f.to_bits().to_be_bytes())
            } else {
                Err(BlobError::IntegerOutOfRange)
            }
        }
        Value::Object(map) => {
            let mut body = Vec::new();
            encode_table_depth(&mut body, map, depth)?;
            append_blobmsg_attr(dst, BM_TABLE, name, &body)
        }
        Value::Array(arr) => {
            let mut body = Vec::new();
            encode_array_depth(&mut body, arr, depth)?;
            append_blobmsg_attr(dst, BM_ARRAY, name, &body)
        }
        // Like libubox `blobmsg_add_json_element()`: an empty attribute of
        // type UNSPEC. A receiver that parses with a typed policy skips it,
        // so a `null` argument counts as "not given". LuCI sends `null` for
        // every optional argument a caller left out (e.g. `env` of
        // `file.exec`).
        Value::Null => append_blobmsg_attr(dst, BM_UNSPEC, name, &[]),
    }
}

fn append_blobmsg_attr(
    dst: &mut Vec<u8>,
    id: u8,
    name: &str,
    value: &[u8],
) -> Result<(), BlobError> {
    if name.as_bytes().contains(&0) {
        return Err(BlobError::EmbeddedNul);
    }
    let name_len = u16::try_from(name.len()).map_err(|_| BlobError::NameTooLong(name.len()))?;
    let hdr_len = pad4(2 + name.len() + 1)?;
    let raw_len = 4usize
        .checked_add(hdr_len)
        .and_then(|n| n.checked_add(value.len()))
        .ok_or(BlobError::MessageTooLarge(value.len()))?;
    let total = pad4(raw_len)?;
    if dst.len().saturating_add(total) > MAX_MSG_LEN {
        return Err(BlobError::MessageTooLarge(dst.len().saturating_add(total)));
    }

    let id_len = pack_id(id, true, raw_len)?;
    let start = dst.len();
    dst.resize(start + total, 0);
    dst[start..start + 4].copy_from_slice(&id_len.to_be_bytes());
    dst[start + 4..start + 6].copy_from_slice(&name_len.to_be_bytes());
    dst[start + 6..start + 6 + name.len()].copy_from_slice(name.as_bytes());
    dst[start + 4 + hdr_len..start + 4 + hdr_len + value.len()].copy_from_slice(value);
    Ok(())
}

/// One decoded raw TLV blob attribute.
#[derive(Debug, Clone, Copy)]
pub struct RawAttr<'a> {
    pub id: u8,
    pub extended: bool,
    pub payload: &'a [u8],
}

/// Parses a top-level blob container (`4-byte header + children`) into its child attributes.
pub fn parse_container(buf: &[u8]) -> Result<Vec<RawAttr<'_>>, BlobError> {
    if buf.len() < 4 {
        return Err(BlobError::ShortAttribute);
    }
    let id_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let raw_len = (id_len & ATTR_LEN_MASK) as usize;
    if raw_len < 4 || raw_len > buf.len() {
        return Err(BlobError::LengthOutOfBounds {
            got: raw_len,
            have: buf.len(),
        });
    }
    split_attrs(&buf[4..raw_len])
}

pub fn split_attrs(mut body: &[u8]) -> Result<Vec<RawAttr<'_>>, BlobError> {
    let mut attrs = Vec::new();
    while body.len() >= ATTR_ALIGN {
        let id_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        let raw_len = (id_len & ATTR_LEN_MASK) as usize;
        if raw_len < 4 || raw_len > body.len() {
            return Err(BlobError::LengthOutOfBounds {
                got: raw_len,
                have: body.len(),
            });
        }
        attrs.push(RawAttr {
            id: ((id_len >> ATTR_ID_SHIFT) & ATTR_ID_MASK) as u8,
            extended: (id_len & ATTR_EXTENDED) != 0,
            payload: &body[4..raw_len],
        });
        let adv = pad4(raw_len)?.min(body.len());
        body = &body[adv..];
    }
    Ok(attrs)
}

/// Decodes a `blobmsg` table body into a `serde_json::Map`.
pub fn decode_table(body: &[u8]) -> Result<Map<String, Value>, BlobError> {
    decode_table_depth(body, 0)
}

fn decode_table_depth(body: &[u8], depth: usize) -> Result<Map<String, Value>, BlobError> {
    if depth >= MAX_DEPTH {
        return Err(BlobError::DepthExceeded);
    }
    let attrs = split_attrs(body)?;
    let mut out = Map::with_capacity(attrs.len());
    for attr in attrs {
        let (name, val) = decode_blobmsg(attr, depth + 1)?;
        out.insert(name, val);
    }
    Ok(out)
}

fn decode_array_depth(body: &[u8], depth: usize) -> Result<Vec<Value>, BlobError> {
    if depth >= MAX_DEPTH {
        return Err(BlobError::DepthExceeded);
    }
    let attrs = split_attrs(body)?;
    let mut out = Vec::with_capacity(attrs.len());
    for attr in attrs {
        let (_, val) = decode_blobmsg(attr, depth + 1)?;
        out.push(val);
    }
    Ok(out)
}

fn decode_blobmsg(attr: RawAttr<'_>, depth: usize) -> Result<(String, Value), BlobError> {
    if depth > MAX_DEPTH {
        return Err(BlobError::DepthExceeded);
    }
    if !attr.extended {
        return Err(BlobError::NotExtended);
    }
    let p = attr.payload;
    if p.len() < 2 {
        return Err(BlobError::ShortAttribute);
    }
    let name_len = usize::from(u16::from_be_bytes([p[0], p[1]]));
    let hdr_len = pad4(2 + name_len + 1)?;
    if 2 + name_len > p.len() || hdr_len > p.len() {
        return Err(BlobError::NameOutOfBounds);
    }
    // blobmsg strings are bytes: an SSID, a file name or a file may hold any.
    // Such a byte costs the one character, not the whole message, as with
    // stock LuCI, where the browser replaces it.
    let name = String::from_utf8_lossy(&p[2..2 + name_len]).into_owned();
    let data = &p[hdr_len..];

    let val = match attr.id {
        BM_TABLE => Value::Object(decode_table_depth(data, depth)?),
        BM_ARRAY => Value::Array(decode_array_depth(data, depth)?),
        BM_STRING => {
            let trimmed = match data.iter().position(|&b| b == 0) {
                Some(i) => &data[..i],
                None => data,
            };
            Value::String(String::from_utf8_lossy(trimmed).into_owned())
        }
        BM_INT64 => {
            if data.len() < 8 {
                return Err(BlobError::ShortAttribute);
            }
            let n = i64::from_be_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ]);
            Value::Number(Number::from(n))
        }
        BM_INT32 => {
            if data.len() < 4 {
                return Err(BlobError::ShortAttribute);
            }
            let n = i32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            Value::Number(Number::from(n))
        }
        BM_INT16 => {
            if data.len() < 2 {
                return Err(BlobError::ShortAttribute);
            }
            let n = i16::from_be_bytes([data[0], data[1]]);
            Value::Number(Number::from(n))
        }
        BM_INT8 => {
            if data.is_empty() {
                return Err(BlobError::ShortAttribute);
            }
            // In OpenWrt ubus/blobmsg, booleans travel as INT8 (0 or 1);
            // preserve as JSON bool when 0/1 to match `ubus call` JSON output.
            match data[0] {
                0 => Value::Bool(false),
                1 => Value::Bool(true),
                other => Value::Number(Number::from(other as i8)),
            }
        }
        BM_DOUBLE => {
            if data.len() < 8 {
                return Err(BlobError::ShortAttribute);
            }
            let bits = u64::from_be_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ]);
            let f = f64::from_bits(bits);
            Number::from_f64(f)
                .map(Value::Number)
                .ok_or(BlobError::NonFiniteFloat)?
        }
        _ => Value::Null,
    };
    Ok((name, val))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn round_trip_nested_blobmsg_table() {
        let input = json!({
            "ubus_rpc_session": "0123456789abcdef0123456789abcdef",
            "config": "firewall",
            "enabled": true,
            "disabled": false,
            "count": 42,
            "negative": -7,
            "big": 9_000_000_000_i64,
            "ratio": 1.25,
            "list": ["wan", "lan", 3],
            "values": {
                "proto": "static",
                "ports": ["eth0", "eth1"]
            }
        });
        let map = input.as_object().cloned().unwrap_or_default();
        let encoded = encode_table(&map).expect("encode");
        let decoded = decode_table(&encoded).expect("decode");
        assert_eq!(Value::Object(decoded), input);
    }

    #[test]
    fn json_null_is_an_empty_unspec_attribute() {
        let input = json!({ "command": "/sbin/ip", "env": null, "params": ["-4", null] });
        let body = encode_table(input.as_object().expect("object")).expect("encode");

        // The `env` attribute: extended, type UNSPEC, name only, no payload.
        let attrs = split_attrs(&body).expect("split");
        let env = attrs
            .iter()
            .find(|a| a.payload.len() >= 5 && &a.payload[2..5] == b"env")
            .expect("env attribute");
        assert!(env.extended);
        assert_eq!(env.id, BM_UNSPEC);
        assert_eq!(
            env.payload.len(),
            8,
            "name header only: 2 + 3 + NUL, padded"
        );

        // Decodes back to null, in tables and in arrays.
        let back = decode_table(&body).expect("decode");
        assert_eq!(Value::Object(back), input);
    }

    /// The name of a neighbour's network, a file or a line in one can hold any
    /// byte. It must not cost the rest of the answer.
    #[test]
    fn a_byte_that_is_no_utf8_costs_one_character_only() {
        let mut input = Map::new();
        input.insert("ssid".into(), Value::String("caf#".into()));
        input.insert("na#me".into(), Value::String("fine".into()));
        let mut raw = encode_table(&input).expect("encode");
        for byte in raw.iter_mut().filter(|b| **b == b'#') {
            *byte = 0xe9;
        }
        let back = decode_table(&raw).expect("decode");
        assert_eq!(back["ssid"], "caf\u{fffd}");
        assert_eq!(back["na\u{fffd}me"], "fine");
    }

    #[test]
    fn rejects_embedded_nul_in_values_and_names() {
        let mut map = Map::new();
        map.insert("pass".into(), Value::String("abc\0def".into()));
        assert_eq!(encode_table(&map), Err(BlobError::EmbeddedNul));

        let mut map2 = Map::new();
        map2.insert("bad\0key".into(), Value::String("ok".into()));
        assert_eq!(encode_table(&map2), Err(BlobError::EmbeddedNul));

        let mut b = MsgBuilder::new();
        assert_eq!(
            b.put_string(ATTR_METHOD, "a\0b"),
            Err(BlobError::EmbeddedNul)
        );
    }

    #[test]
    fn rejects_excessive_nesting_on_encode_and_decode() {
        // Build nested JSON deeper than MAX_DEPTH.
        let mut val = Value::String("leaf".into());
        for _ in 0..=MAX_DEPTH {
            let mut m = Map::new();
            m.insert("x".into(), val);
            val = Value::Object(m);
        }
        let root = val.as_object().cloned().unwrap_or_default();
        assert_eq!(encode_table(&root), Err(BlobError::DepthExceeded));

        // Craft raw nested BM_TABLE bytes deeper than MAX_DEPTH.
        let mut raw = Vec::new();
        for _ in 0..=MAX_DEPTH {
            let mut next = Vec::new();
            append_blobmsg_attr(&mut next, BM_TABLE, "a", &raw).expect("build raw");
            raw = next;
        }
        assert_eq!(decode_table(&raw), Err(BlobError::DepthExceeded));
    }

    #[test]
    fn rejects_non_extended_blobmsg_attr() {
        let mut b = MsgBuilder::new();
        b.put_u32(BM_INT32, 123).expect("put");
        let container = b.finish().expect("finish");
        // Strip outer 4-byte header to pass raw non-extended child into decode_table.
        assert_eq!(decode_table(&container[4..]), Err(BlobError::NotExtended));
    }
}
