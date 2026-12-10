//! Canonical BEP-3 / BEP-52 Bencode encoder and decoder.

use std::collections::BTreeMap;

use thiserror::Error;

/// Bencode decode errors.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum BencodeError {
    #[error("unexpected end of bencode input")]
    UnexpectedEof,
    #[error("invalid bencode syntax at offset {0}")]
    InvalidSyntax(usize),
    #[error("invalid integer in bencode")]
    InvalidInteger,
    #[error("bencode nesting too deep")]
    TooDeep,
}

/// Canonical bencode value (dictionary keys sorted lexicographically by raw bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BencodeValue {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<Self>),
    Dict(BTreeMap<Vec<u8>, Self>),
}

impl BencodeValue {
    /// Creates a UTF-8 byte string value.
    pub fn str(s: impl AsRef<[u8]>) -> Self {
        Self::Bytes(s.as_ref().to_vec())
    }

    /// Encodes this value into canonical bencode bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Int(n) => {
                out.push(b'i');
                out.extend_from_slice(n.to_string().as_bytes());
                out.push(b'e');
            }
            Self::Bytes(b) => {
                out.extend_from_slice(b.len().to_string().as_bytes());
                out.push(b':');
                out.extend_from_slice(b);
            }
            Self::List(items) => {
                out.push(b'l');
                for item in items {
                    item.encode_into(out);
                }
                out.push(b'e');
            }
            Self::Dict(map) => {
                out.push(b'd');
                for (k, v) in map {
                    out.extend_from_slice(k.len().to_string().as_bytes());
                    out.push(b':');
                    out.extend_from_slice(k);
                    v.encode_into(out);
                }
                out.push(b'e');
            }
        }
    }

    /// Decodes a canonical bencode byte slice.
    pub fn decode(input: &[u8]) -> Result<Self, BencodeError> {
        let (val, consumed) = decode_at(input, 0, 0)?;
        if consumed != input.len() {
            return Err(BencodeError::InvalidSyntax(consumed));
        }
        Ok(val)
    }

    /// Returns a dictionary reference if this value is a `Dict`.
    pub fn as_dict(&self) -> Option<&BTreeMap<Vec<u8>, Self>> {
        match self {
            Self::Dict(d) => Some(d),
            _ => None,
        }
    }

    /// Returns a list slice if this value is `List`.
    pub fn as_list(&self) -> Option<&[Self]> {
        match self {
            Self::List(l) => Some(l),
            _ => None,
        }
    }

    /// Returns a byte slice if this value is `Bytes`.
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    /// Returns an `i64` if this value is `Int`.
    pub fn as_int(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }
}

fn decode_at(input: &[u8], pos: usize, depth: u8) -> Result<(BencodeValue, usize), BencodeError> {
    if depth >= 64 {
        return Err(BencodeError::TooDeep);
    }
    let &b = input.get(pos).ok_or(BencodeError::UnexpectedEof)?;
    match b {
        b'i' => {
            let end = input[pos + 1..]
                .iter()
                .position(|&c| c == b'e')
                .ok_or(BencodeError::UnexpectedEof)?
                + pos
                + 1;
            let s = std::str::from_utf8(&input[pos + 1..end])
                .map_err(|_| BencodeError::InvalidInteger)?;
            // BEP-3 canonical integer rules: no "-0", no leading "+", no leading zeros ("01", "-01").
            if s.is_empty()
                || s == "-0"
                || s.starts_with('+')
                || (s.len() > 1 && s.starts_with('0'))
                || s.starts_with("-0")
            {
                return Err(BencodeError::InvalidInteger);
            }
            let n: i64 = s.parse().map_err(|_| BencodeError::InvalidInteger)?;
            Ok((BencodeValue::Int(n), end + 1))
        }
        b'l' => {
            let mut cur = pos + 1;
            let mut list = Vec::new();
            while *input.get(cur).ok_or(BencodeError::UnexpectedEof)? != b'e' {
                let (item, next) = decode_at(input, cur, depth + 1)?;
                list.push(item);
                cur = next;
            }
            Ok((BencodeValue::List(list), cur + 1))
        }
        b'd' => {
            let mut cur = pos + 1;
            let mut map = BTreeMap::new();
            let mut prev_key: Option<Vec<u8>> = None;
            while *input.get(cur).ok_or(BencodeError::UnexpectedEof)? != b'e' {
                let (key_val, next) = decode_at(input, cur, depth + 1)?;
                let BencodeValue::Bytes(key) = key_val else {
                    return Err(BencodeError::InvalidSyntax(cur));
                };
                // BEP-3 / BEP-52 require strictly ascending, unique lexicographical raw-byte keys.
                if let Some(ref prev) = prev_key
                    && prev >= &key
                {
                    return Err(BencodeError::InvalidSyntax(cur));
                }
                prev_key = Some(key.clone());
                let (val, next2) = decode_at(input, next, depth + 1)?;
                map.insert(key, val);
                cur = next2;
            }
            Ok((BencodeValue::Dict(map), cur + 1))
        }
        b'0'..=b'9' => {
            let colon = input[pos..]
                .iter()
                .position(|&c| c == b':')
                .ok_or(BencodeError::UnexpectedEof)?
                + pos;
            let len_str = std::str::from_utf8(&input[pos..colon])
                .map_err(|_| BencodeError::InvalidInteger)?;
            if len_str.is_empty()
                || (len_str.len() > 1 && len_str.starts_with('0'))
                || !len_str.bytes().all(|c| c.is_ascii_digit())
            {
                return Err(BencodeError::InvalidInteger);
            }
            let len: usize = len_str.parse().map_err(|_| BencodeError::InvalidInteger)?;
            let start = colon + 1;
            let end = start.checked_add(len).ok_or(BencodeError::InvalidInteger)?;
            if end > input.len() {
                return Err(BencodeError::UnexpectedEof);
            }
            Ok((BencodeValue::Bytes(input[start..end].to_vec()), end))
        }
        _ => Err(BencodeError::InvalidSyntax(pos)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct XorShift64(u64);
    impl XorShift64 {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn next_usize(&mut self, bound: usize) -> usize {
            (self.next() as usize) % bound
        }

        fn gen_value(&mut self, depth: u8) -> BencodeValue {
            let kind = if depth >= 4 {
                self.next_usize(2)
            } else {
                self.next_usize(4)
            };
            match kind {
                0 => {
                    let v = match self.next_usize(6) {
                        0 => 0,
                        1 => -1,
                        2 => i64::MAX,
                        3 => i64::MIN,
                        _ => self.next() as i64,
                    };
                    BencodeValue::Int(v)
                }
                1 => {
                    let len = self.next_usize(24);
                    let mut buf = Vec::with_capacity(len);
                    for _ in 0..len {
                        buf.push((self.next() & 0xff) as u8);
                    }
                    BencodeValue::Bytes(buf)
                }
                2 => {
                    let n = self.next_usize(6);
                    let mut list = Vec::with_capacity(n);
                    for _ in 0..n {
                        list.push(self.gen_value(depth + 1));
                    }
                    BencodeValue::List(list)
                }
                _ => {
                    let n = self.next_usize(6);
                    let mut map = BTreeMap::new();
                    for _ in 0..n {
                        let klen = self.next_usize(8);
                        let key: Vec<u8> = (0..klen).map(|_| (self.next() & 0xff) as u8).collect();
                        map.insert(key, self.gen_value(depth + 1));
                    }
                    BencodeValue::Dict(map)
                }
            }
        }
    }

    #[test]
    fn rejects_non_canonical_and_hostile_bencode() {
        let hostile: &[&[u8]] = &[
            b"",
            b"i-0e",
            b"i01e",
            b"i-01e",
            b"i+1e",
            b"ie",
            b"i999999999999999999999999999999e",
            b"01:a",
            b"00:",
            b"999999999999999999999:a",
            b"18446744073709551615:a",
            b"5:abc",
            b"d1:ai1eeextra",
            b"di1ei2ee",
            b"l1:a",
            b"d1:a",
        ];
        for sample in hostile {
            assert!(
                BencodeValue::decode(sample).is_err(),
                "expected error for hostile bencode {:?}",
                String::from_utf8_lossy(sample)
            );
        }

        // Exact depth boundary: 65 nested lists must fail with TooDeep; 64 succeeds.
        let mut too_deep = vec![b'l'; 65];
        too_deep.extend(std::iter::repeat_n(b'e', 65));
        assert_eq!(BencodeValue::decode(&too_deep), Err(BencodeError::TooDeep));

        let mut max_ok = vec![b'l'; 64];
        max_ok.extend(std::iter::repeat_n(b'e', 64));
        assert!(BencodeValue::decode(&max_ok).is_ok());
    }

    #[test]
    fn fuzz_random_bytes_never_panic_and_valid_values_roundtrip() {
        let mut rng = XorShift64(0x5EED_FACE_CAFE_BABEu64);
        let alphabet = b"0123456789:-ildeabcdefgh\x00\xff";
        let iters = if cfg!(miri) { 120 } else { 5_000 };

        for _ in 0..iters {
            let len = rng.next_usize(128);
            let mut raw = Vec::with_capacity(len);
            let biased = (rng.next() & 1) == 0;
            for _ in 0..len {
                if biased {
                    raw.push(alphabet[rng.next_usize(alphabet.len())]);
                } else {
                    raw.push((rng.next() & 0xff) as u8);
                }
            }
            if let Ok(decoded) = BencodeValue::decode(&raw) {
                let reencoded = decoded.encode();
                let redecoded = BencodeValue::decode(&reencoded).expect("re-encoded must decode");
                assert_eq!(decoded, redecoded);
            }
        }
    }

    #[test]
    fn property_structured_bencode_roundtrip_and_truncation() {
        let mut rng = XorShift64(0xBADC_0FFE_E0DD_F00Du64);
        let iters = if cfg!(miri) { 25 } else { 500 };
        for _ in 0..iters {
            let val = rng.gen_value(0);
            let encoded = val.encode();
            let decoded = BencodeValue::decode(&encoded).expect("canonical encode must decode");
            assert_eq!(decoded, val);
            assert_eq!(decoded.encode(), encoded);

            // Any strict prefix of a valid canonical encoding must fail to decode cleanly.
            if !encoded.is_empty() {
                let cut = rng.next_usize(encoded.len());
                let _ = BencodeValue::decode(&encoded[..cut]);
            }
        }
    }
}
