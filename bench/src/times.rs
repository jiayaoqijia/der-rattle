// Copyright 2026 The der-rattle Authors
// SPDX-License-Identifier: GPL-3.0-only

// Times reading and writing values of several types, one after the other. bench/rust/src/main.rs has the same with the
// Rust crate.

use std::hint::black_box;
use std::time::Instant;

use der::{Decode, Encode, IntRef, ObjectIdentifier, OctetStringRef, SetOfVec, UtcTime, Utf8StringRef};
use pkcs8::PrivateKeyInfoRef;
use spki::SubjectPublicKeyInfoRef;

const COUNT: usize = 1000;
const RUNS: usize = 51;

struct Random {
    state: u64,
}

impl Random {
    fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.state ^ self.state >> 32
    }

    fn bytes(&mut self, count: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..count {
            out.push(self.next() as u8);
        }
        out
    }
}

// The least time of all runs, for one call.
fn report<F: FnMut()>(name: &str, mut all: F) {
    let mut best = u64::MAX;
    for _ in 0..RUNS {
        let start = Instant::now();
        all();
        best = best.min(start.elapsed().as_nanos() as u64);
    }
    let nanos = best * 100 / COUNT as u64;
    println!("{:<44} {:>6}.{:02} ns", name, nanos / 100, nanos % 100);
}

/// The content of an INTEGER of `count` bytes, from 0 on
fn integer(random: &mut Random, count: usize) -> Vec<u8> {
    let mut bytes = random.bytes(count);
    bytes[0] = bytes[0] % 0x7f + 1;
    bytes
}

/// A TLV
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.push(0x81);
        out.push(n as u8);
    } else {
        out.push(0x82);
        out.push((n >> 8) as u8);
        out.push(n as u8);
    }
    out.extend_from_slice(content);
    out
}

pub fn all() {
    let mut random = Random { state: 20261223 };

    let numbers: Vec<u64> = (0..COUNT).map(|_| random.next() >> (random.next() % 64)).collect();
    let encoded: Vec<Vec<u8>> = numbers.iter().map(|n| n.to_der().unwrap()).collect();
    report("u64: from_der", || {
        for bytes in encoded.iter() {
            black_box(u64::from_der(black_box(bytes)).unwrap());
        }
    });
    report("u64: to_der", || {
        for n in numbers.iter() {
            black_box(black_box(*n).to_der().unwrap());
        }
    });

    let oids: Vec<Vec<u8>> = (0..COUNT)
        .map(|i| {
            let mut content = vec![0x2a, 0x86, 0x48, 0xce, 0x3d];
            content.push((i % 3 + 1) as u8);
            content.push((random.next() % 100) as u8);
            tlv(0x06, &content)
        })
        .collect();
    report("OBJECT IDENTIFIER of 7 bytes: from_der", || {
        for bytes in oids.iter() {
            black_box(ObjectIdentifier::from_der(black_box(bytes)).unwrap());
        }
    });

    let octets = tlv(0x04, &random.bytes(1000));
    report("OCTET STRING of 1000 bytes: from_der", || {
        for _ in 0..COUNT {
            black_box(<OctetStringRef>::from_der(black_box(&octets)).unwrap());
        }
    });

    let mut items = Vec::new();
    for _ in 0..16 {
        items.extend(tlv(0x02, &integer(&mut random, 32)));
    }
    let sequence = tlv(0x30, &items);
    report("SEQUENCE OF 16 INTEGERs of 32 bytes: from_der", || {
        for _ in 0..COUNT {
            black_box(Vec::<IntRef>::from_der(black_box(&sequence)).unwrap());
        }
    });
    let read = Vec::<IntRef>::from_der(&sequence).unwrap();
    report("SEQUENCE OF 16 INTEGERs of 32 bytes: to_der", || {
        for _ in 0..COUNT {
            black_box(black_box(&read).to_der().unwrap());
        }
    });

    let mut small: Vec<u8> = random.bytes(32).iter().map(|b| b % 0x7f).collect();
    small.sort();
    let mut set_items = Vec::new();
    for b in small.iter() {
        set_items.extend(tlv(0x02, &[*b]));
    }
    let set = tlv(0x31, &set_items);
    report("SET OF 32 INTEGERs, in order: from_der", || {
        for _ in 0..COUNT {
            black_box(SetOfVec::<u8>::from_der(black_box(&set)).unwrap());
        }
    });

    let time = tlv(0x17, b"261223142200Z");
    report("UTCTime: from_der", || {
        for _ in 0..COUNT {
            black_box(UtcTime::from_der(black_box(&time)).unwrap());
        }
    });

    let text = tlv(0x0c, "Grüße aus Zürich, 東京, and more text of some length".as_bytes());
    report("UTF8String of 58 bytes: from_der", || {
        for _ in 0..COUNT {
            black_box(Utf8StringRef::from_der(black_box(&text)).unwrap());
        }
    });

    let mut algorithm = tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
    algorithm.extend(tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]));
    let mut point = vec![0x00, 0x04];
    point.extend(random.bytes(64));
    let mut key = tlv(0x30, &algorithm);
    key.extend(tlv(0x03, &point));
    let public = tlv(0x30, &key);
    report("SubjectPublicKeyInfo, EC P-256: from_der", || {
        for _ in 0..COUNT {
            black_box(SubjectPublicKeyInfoRef::from_der(black_box(&public)).unwrap());
        }
    });
    let read = SubjectPublicKeyInfoRef::from_der(&public).unwrap();
    report("SubjectPublicKeyInfo, EC P-256: to_der", || {
        for _ in 0..COUNT {
            black_box(black_box(&read).to_der().unwrap());
        }
    });

    let mut content = vec![0x02, 0x01, 0x01];
    content.extend(tlv(0x30, &tlv(0x06, &[0x2b, 0x65, 0x70])));
    content.extend(tlv(0x04, &tlv(0x04, &random.bytes(32))));
    let mut bits = vec![0x00];
    bits.extend(random.bytes(32));
    content.extend(tlv(0x81, &bits));
    let private = tlv(0x30, &content);
    report("PKCS #8 Ed25519 key with its public key: from_der", || {
        for _ in 0..COUNT {
            black_box(PrivateKeyInfoRef::from_der(black_box(&private)).unwrap());
        }
    });
    let read = PrivateKeyInfoRef::from_der(&private).unwrap();
    report("PKCS #8 Ed25519 key with its public key: to_der", || {
        for _ in 0..COUNT {
            black_box(black_box(&read).to_der().unwrap());
        }
    });
}
