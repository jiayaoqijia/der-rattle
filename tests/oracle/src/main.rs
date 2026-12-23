// Copyright 2026 The der-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Writes one line for each case: a type, the input in hexadecimal ("-" for no bytes), and what der 0.8.3 does when
// it reads that input as that type with `from_der`: "=" and the encoding of what it read, or "!" and the name of the
// error's kind.
//
//   D TYPE HEX =HEX     the crate read a value, and this is its encoding
//   D TYPE HEX !KIND    the crate refused the input
//   D TYPE HEX !X690    X.690 refuses the input outright, so the crate isn't asked
//
// Half the inputs are encodings of random values. The others are those encodings damaged: a byte changed, cut off,
// added or removed, a length written long, an INTEGER padded, a tag changed, a SET OF out of order, a BIT STRING with
// its unused bits set, an OID arc that begins with 0x80, a PrivateKeyInfo version that doesn't go with its public key.

use der::asn1::{
    AnyRef, BitStringRef, GeneralizedTime, Ia5StringRef, IntRef, Null, ObjectIdentifier, OctetStringRef,
    PrintableStringRef, SetOfVec, UintRef, UtcTime, Utf8StringRef,
};
use der::{DateTime, Decode, Encode, Tag, TagNumber};
use pkcs8::PrivateKeyInfoRef;
use spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef};
use std::fmt::Write as _;
use std::io::Write as _;

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn bytes(&mut self, count: usize) -> Vec<u8> {
        (0..count).map(|_| self.next() as u8).collect()
    }

    /// A length: mostly short, sometimes long enough for a long-form length
    fn size(&mut self) -> usize {
        match self.below(10) {
            0 => 0,
            1..=6 => self.below(20) as usize,
            7 | 8 => self.below(300) as usize,
            _ => self.below(70000) as usize,
        }
    }

    /// A number of `bits` bits at most, often small
    fn number(&mut self, bits: u32) -> u128 {
        let width = self.below(bits as u64 + 1) as u32;
        let value = (self.next() as u128) << 64 | self.next() as u128;
        if width == 0 { 0 } else if width == 128 { value } else { value & ((1u128 << width) - 1) }
    }
}

fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".to_string();
    }
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{:02x}", byte).unwrap();
    }
    text
}

/// The name of an error's kind: what its Debug form begins with
fn kind(error: der::Error) -> String {
    let text = format!("{:?}", error.kind());
    let end = text.find(|c: char| !c.is_ascii_alphanumeric()).unwrap_or(text.len());
    format!("!{}", &text[..end])
}

fn answer<'a, T: Decode<'a, Error = der::Error> + Encode>(input: &'a [u8]) -> String {
    match T::from_der(input) {
        Ok(value) => format!("={}", hex(&value.to_der().unwrap())),
        Err(error) => kind(error),
    }
}

const TYPES: [&str; 24] = [
    "bool", "u8", "u16", "u32", "u64", "u128", "int", "uint", "bits", "octets", "null", "oid", "utf8", "printable",
    "ia5", "utc", "generalized", "any", "seq", "set", "seqint", "algid", "spki", "pkcs8",
];

fn read(name: &str, input: &[u8]) -> String {
    match name {
        "bool" => answer::<bool>(input),
        "u8" => answer::<u8>(input),
        "u16" => answer::<u16>(input),
        "u32" => answer::<u32>(input),
        "u64" => answer::<u64>(input),
        "u128" => answer::<u128>(input),
        "int" => answer::<IntRef>(input),
        "uint" => answer::<UintRef>(input),
        "bits" => answer::<BitStringRef>(input),
        "octets" => answer::<&OctetStringRef>(input),
        "null" => answer::<Null>(input),
        "oid" => answer::<ObjectIdentifier>(input),
        "utf8" => answer::<Utf8StringRef>(input),
        "printable" => answer::<PrintableStringRef>(input),
        "ia5" => answer::<Ia5StringRef>(input),
        "utc" => answer::<UtcTime>(input),
        "generalized" => answer::<GeneralizedTime>(input),
        "any" => answer::<AnyRef>(input),
        "seq" => answer::<Vec<u8>>(input),
        "set" => answer::<SetOfVec<u8>>(input),
        "seqint" => answer::<Vec<IntRef>>(input),
        "algid" => answer::<AlgorithmIdentifierRef>(input),
        "spki" => answer::<SubjectPublicKeyInfoRef>(input),
        "pkcs8" => answer::<PrivateKeyInfoRef>(input),
        _ => unreachable!(),
    }
}

const PRINTABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?";

fn date(r: &mut Random, low: u16, high: u16) -> DateTime {
    loop {
        let year = low + r.below((high - low + 1) as u64) as u16;
        let month = 1 + r.below(12) as u8;
        let day = 1 + r.below(31) as u8;
        if let Ok(d) = DateTime::new(year, month, day, r.below(24) as u8, r.below(60) as u8, r.below(60) as u8) {
            return d;
        }
    }
}

/// Content bytes of a canonical INTEGER
fn integer_content(r: &mut Random) -> Vec<u8> {
    let count = 1 + r.below(24) as usize;
    let mut bytes = r.bytes(count);
    if bytes.len() > 1 && ((bytes[0] == 0 && bytes[1] < 0x80) || (bytes[0] == 0xff && bytes[1] >= 0x80)) {
        bytes[0] = 0x01;
    }
    bytes
}

/// The encoding of a random value of the type
fn value(r: &mut Random, name: &str) -> Vec<u8> {
    match name {
        "bool" => (r.below(2) == 1).to_der().unwrap(),
        "u8" => (r.number(8) as u8).to_der().unwrap(),
        "u16" => (r.number(16) as u16).to_der().unwrap(),
        "u32" => (r.number(32) as u32).to_der().unwrap(),
        "u64" => (r.number(64) as u64).to_der().unwrap(),
        "u128" => r.number(128).to_der().unwrap(),
        "int" => IntRef::new(&integer_content(r)).unwrap().to_der().unwrap(),
        "uint" => {
            let count = r.below(24) as usize;
            UintRef::new(&r.bytes(count)).unwrap().to_der().unwrap()
        }
        "bits" => {
            let count = r.size();
            let mut bytes = r.bytes(count);
            let unused = if bytes.is_empty() { 0 } else { r.below(8) as u8 };
            if let Some(last) = bytes.last_mut() {
                *last &= 0xffu8 << unused;
            }
            BitStringRef::new(unused, &bytes).unwrap().to_der().unwrap()
        }
        "octets" => {
            let count = r.size();
            OctetStringRef::new(&r.bytes(count)).unwrap().to_der().unwrap()
        }
        "null" => Null.to_der().unwrap(),
        "oid" => loop {
            let first = r.below(3);
            let second = if first == 2 { r.number(32) as u64 % 1000 } else { r.below(40) };
            let mut text = format!("{}.{}", first, second);
            for _ in 0..r.below(8) {
                write!(text, ".{}", r.number(32) as u32).unwrap();
            }
            if let Ok(oid) = ObjectIdentifier::new(&text) {
                break oid.to_der().unwrap();
            }
        },
        "utf8" => {
            let mut text = String::new();
            for _ in 0..r.size().min(200) {
                let c = match r.below(4) {
                    0 => char::from_u32(0x20 + r.below(0x5f) as u32),
                    1 => char::from_u32(0xa0 + r.below(0x700) as u32),
                    2 => char::from_u32(0x3000 + r.below(0x5000) as u32),
                    _ => char::from_u32(0x1f300 + r.below(0x300) as u32),
                };
                text.push(c.unwrap_or('x'));
            }
            Utf8StringRef::new(&text).unwrap().to_der().unwrap()
        }
        "printable" => {
            let count = r.size().min(300);
            let bytes: Vec<u8> = (0..count).map(|_| PRINTABLE[r.below(PRINTABLE.len() as u64) as usize]).collect();
            PrintableStringRef::new(&bytes).unwrap().to_der().unwrap()
        }
        "ia5" => {
            let count = r.size().min(300);
            let bytes: Vec<u8> = (0..count).map(|_| r.below(0x80) as u8).collect();
            Ia5StringRef::new(&bytes).unwrap().to_der().unwrap()
        }
        "utc" => UtcTime::from_date_time(date(r, 1970, 2049)).unwrap().to_der().unwrap(),
        "generalized" => GeneralizedTime::from_date_time(date(r, 1970, 9999)).to_der().unwrap(),
        "any" => {
            let tag = match r.below(6) {
                0 => Tag::OctetString,
                1 => Tag::Sequence,
                2 => Tag::Integer,
                3 => Tag::ContextSpecific { constructed: r.below(2) == 1, number: TagNumber(r.number(32) as u32) },
                4 => Tag::Application { constructed: r.below(2) == 1, number: TagNumber(r.below(100) as u32) },
                _ => Tag::Private { constructed: r.below(2) == 1, number: TagNumber(r.below(40) as u32) },
            };
            let count = r.size();
            AnyRef::new(tag, &r.bytes(count)).unwrap().to_der().unwrap()
        }
        "seq" => {
            let count = r.below(20) as usize;
            r.bytes(count).to_der().unwrap()
        }
        "set" => {
            let count = r.below(20) as usize;
            SetOfVec::try_from(r.bytes(count)).unwrap().to_der().unwrap()
        }
        "seqint" => {
            let count = r.below(8) as usize;
            let contents: Vec<Vec<u8>> = (0..count).map(|_| integer_content(r)).collect();
            let items: Vec<IntRef> = contents.iter().map(|c| IntRef::new(c).unwrap()).collect();
            items.to_der().unwrap()
        }
        "algid" => {
            let mut content = value(r, "oid");
            match r.below(3) {
                0 => {}
                1 => content.extend(value(r, "null")),
                _ => content.extend(value(r, "any")),
            }
            tlv(0x30, &content)
        }
        "spki" => {
            let mut content = value(r, "algid");
            content.extend(value(r, "bits"));
            tlv(0x30, &content)
        }
        "pkcs8" => {
            let public = r.below(2) == 1;
            let mut content = (public as u8).to_der().unwrap();
            content.extend(value(r, "algid"));
            content.extend(value(r, "octets"));
            if public {
                let mut bits = value(r, "bits");
                bits[0] = 0x81;
                content.extend(bits);
            }
            tlv(0x30, &content)
        }
        _ => unreachable!(),
    }
}

/// An identifier of one byte, the length in DER, and the content
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    let size = content.len();
    if size < 0x80 {
        bytes.push(size as u8);
    } else {
        let digits: Vec<u8> = size.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
        bytes.push(0x80 | digits.len() as u8);
        bytes.extend(digits);
    }
    bytes.extend(content);
    bytes
}

/// Where the content begins: after the identifier and the length
fn content_start(bytes: &[u8]) -> usize {
    let mut i = 1;
    if bytes[0] & 0x1f == 0x1f {
        while i < bytes.len() && bytes[i] & 0x80 != 0 {
            i += 1;
        }
        i += 1;
    }
    if i < bytes.len() && bytes[i] & 0x80 != 0 {
        i += (bytes[i] & 0x7f) as usize;
    }
    (i + 1).min(bytes.len())
}

/// The items of a content, if it is a list of values with short lengths
fn items(content: &[u8]) -> Option<Vec<&[u8]>> {
    let mut list = Vec::new();
    let mut i = 0;
    while i < content.len() {
        if i + 2 > content.len() || content[i + 1] >= 0x80 || i + 2 + content[i + 1] as usize > content.len() {
            return None;
        }
        let end = i + 2 + content[i + 1] as usize;
        list.push(&content[i..end]);
        i = end;
    }
    Some(list)
}

/// The first value of the input, with one byte of identifier: its identifier, its content and what follows it
fn split(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if input.len() < 2 {
        return None;
    }
    let (start, size) = if input[1] < 0x80 {
        (2, input[1] as usize)
    } else {
        let digits = (input[1] - 0x80) as usize;
        if digits == 0 || digits > 4 || 2 + digits > input.len() {
            return None;
        }
        (2 + digits, input[2..2 + digits].iter().fold(0usize, |n, b| n * 256 + *b as usize))
    };
    if start + size > input.len() {
        return None;
    }
    Some((input[0], &input[start..start + size], &input[start + size..]))
}

/// An OID arc that begins with 0x80 (X.690 8.19.2)
fn bad_oid(content: &[u8]) -> bool {
    (0..content.len()).any(|i| content[i] == 0x80 && (i == 0 || content[i - 1] < 0x80))
}

/// A BIT STRING whose unused bits aren't 0 (X.690 11.2.1)
fn bad_bits(content: &[u8]) -> bool {
    content.len() > 1 && content[0] > 0 && content[0] < 8 && content[content.len() - 1] & ((1u8 << content[0]) - 1) != 0
}

/// Whether the content of an AlgorithmIdentifier begins with an OID that X.690 refuses
fn bad_algorithm(content: &[u8]) -> bool {
    matches!(split(content), Some((0x06, oid, _)) if bad_oid(oid))
}

/// Whether X.690 refuses the input outright: an OID arc that begins with 0x80 (8.19.2), a BIT STRING whose unused
/// bits aren't 0 (11.2.1), or a SET OF whose encodings aren't in order (11.6), also as a part of a SEQUENCE
fn refused_by_x690(name: &str, input: &[u8]) -> bool {
    let content = match split(input) {
        Some((_, content, rest)) if rest.is_empty() => content,
        _ => return false,
    };
    match name {
        "oid" => bad_oid(content),
        "bits" => bad_bits(content),
        "set" => match items(content) {
            Some(list) => list.windows(2).any(|pair| pair[0] > pair[1]),
            None => false,
        },
        "algid" => bad_algorithm(content),
        "spki" => match split(content) {
            Some((_, algorithm, rest)) => {
                bad_algorithm(algorithm) || matches!(split(rest), Some((0x03, bits, _)) if bad_bits(bits))
            }
            None => false,
        },
        "pkcs8" => {
            let Some((_, _, rest)) = split(content) else { return false };
            let Some((_, algorithm, rest)) = split(rest) else { return false };
            if bad_algorithm(algorithm) {
                return true;
            }
            let Some((_, _, rest)) = split(rest) else { return false };
            matches!(split(rest), Some((0x81, bits, _)) if bad_bits(bits))
        }
        _ => false,
    }
}

/// The encoding, damaged in one of several ways
fn damage(r: &mut Random, name: &str, good: &[u8]) -> Vec<u8> {
    let mut bytes = good.to_vec();
    let at = r.below(bytes.len() as u64) as usize;
    let start = content_start(&bytes);
    match r.below(12) {
        0 => bytes[at] = r.next() as u8,
        1 => bytes.truncate(at),
        2 => bytes.push(r.next() as u8),
        3 => {
            bytes.remove(at);
        }
        4 => {
            // a length in long form where the short one does, or one byte longer than needed
            let i = if bytes[0] & 0x1f == 0x1f { content_start(&bytes[..1]).max(1) } else { 1 };
            if i < bytes.len() && bytes[i] < 0x80 {
                bytes.insert(i, 0x81);
            } else if i < bytes.len() && bytes[i] < 0x84 {
                bytes[i] += 1;
                bytes.insert(i + 1, 0);
            }
        }
        5 => {
            // a 0 or 0xff in front of the content, the length one more
            if bytes.len() > 1 && bytes[1] < 0x7f {
                bytes[1] += 1;
                let pad = if r.below(2) == 0 { 0 } else { 0xff };
                bytes.insert(2, pad);
            }
        }
        6 => bytes[0] = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x0c, 0x13, 0x16, 0x17, 0x18, 0x30, 0x31, 0x1f, 0xa0, 0x00]
            [r.below(16) as usize],
        7 => {
            // the content's first byte changed
            if start < bytes.len() {
                bytes[start] = r.next() as u8;
            }
        }
        8 => {
            // the content's last byte changed: for a BIT STRING, an unused bit set
            let last = bytes.len() - 1;
            if name == "bits" {
                bytes[last] |= 1;
            } else {
                bytes[last] = r.next() as u8;
            }
        }
        9 => {
            // a SET OF or SEQUENCE OF with two items swapped, or the content reversed
            if (name == "set" || name == "seq") && bytes.len() >= start + 6 {
                let content = bytes.split_off(start);
                let mut items: Vec<Vec<u8>> = content.chunks(3).map(|c| c.to_vec()).collect();
                items.reverse();
                bytes.extend(items.concat());
            } else if start < bytes.len() {
                bytes[start..].reverse();
            }
        }
        10 => {
            // an OID arc that begins with 0x80, the length one more
            if name == "oid" && bytes.len() > 3 && bytes[1] < 0x7f {
                bytes[1] += 1;
                bytes.insert(3, 0x80);
            } else if name == "pkcs8" && start + 2 < bytes.len() {
                // the version that doesn't go with the public key
                bytes[start + 2] ^= 1;
            } else {
                bytes.insert(at, r.next() as u8);
            }
        }
        _ => {
            // random bytes after a valid tag
            let count = r.below(8) as usize;
            bytes.truncate(1);
            bytes.extend(r.bytes(count));
        }
    }
    bytes
}

fn main() {
    let path = std::env::args().nth(1).expect("name the file to write");
    let count: usize = std::env::args().nth(2).map(|n| n.parse().unwrap()).unwrap_or(2000);
    if let Some(folder) = std::path::Path::new(&path).parent() {
        if !folder.as_os_str().is_empty() {
            std::fs::create_dir_all(folder).unwrap();
        }
    }
    let mut r = Random(20261223);
    let mut out = String::new();
    for name in TYPES {
        for _ in 0..count {
            let good = value(&mut r, name);
            let bad = damage(&mut r, name, &good);
            for input in [good, bad] {
                let answer = if refused_by_x690(name, &input) { "!X690".to_string() } else { read(name, &input) };
                if answer.starts_with('=') && answer[1..] != hex(&input) {
                    continue;
                }
                writeln!(out, "D {} {} {}", name, hex(&input), answer).unwrap();
            }
        }
    }
    std::fs::File::create(&path).unwrap().write_all(out.as_bytes()).unwrap();
}
