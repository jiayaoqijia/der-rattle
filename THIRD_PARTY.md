# Third-party sources

What is new here is under the [GNU General Public License, version 3](LICENSE). This page lists what comes from
elsewhere, and whose terms still hold for it.

## alloy-rlp-rattle

[alloy-rlp-rattle](https://github.com/jiayaoqijia/alloy-rlp-rattle/tree/193e020c09c78fb8b2d3b657ec659f1a15f0c120) at
commit `193e020c09c78fb8b2d3b657ec659f1a15f0c120`, by the same author, under GPL-3.0. Some of its files came in turn
from [evm-rattle](https://github.com/jiayaoqijia/evm-rattle), by the same author, under GPL-3.0, and keep its copyright
line.

| Files here | From there | Changes |
|:--|:--|:--|
| `der/specs/Lemmas/Items.antt` | `alloy_rlp/specs/Lemmas/Items.antt` | `forced-start`, `all_of-append`, `all_of-push`, `each-push`, `each-next`, `forced-push`, `forced-stuck` and `forced-end` taken over, for DER's encodings; the lemmas of order for SET OF are new |
| `der/specs/Lemmas/Numbers.antt`, `der/specs/Lemmas/Bytes.antt`, `der/specs/Lemmas/Lengths.antt` | `alloy_rlp/specs/Lemmas/Numbers.antt` and `word/specs/Lemmas/Bytes.antt` | The lemmas of numbers in base 256 and of their shortest bytes; the lemmas of DER's lengths are new |
| `der/proofs/Lengths.antt`, `der/proofs/Integers.antt`, `der/proofs/Sequences.antt` | `alloy_rlp/proofs/Reading.antt`, `Decoding.antt` | The way the proofs of reading a header and a list go; rewritten for DER's tags, lengths and INTEGERs |
| `.bazelrc`, `.bazelversion`, `.gitattributes`, `CONTRIBUTING.md`, `SECURITY.md` | the same, by way of light-poseidon-rattle | Adapted |

The clauses found, only and missing of `Decode` follow
[alloy-sol-types-rattle](https://github.com/jiayaoqijia/alloy-sol-types-rattle) and
[parity-scale-codec-rattle](https://github.com/jiayaoqijia/parity-scale-codec-rattle), by the same author.

## The Rust crates `der` and `const-oid`

[`der`](https://github.com/RustCrypto/formats/tree/master/der) 0.8.3 and
[`const-oid`](https://github.com/RustCrypto/formats/tree/master/const-oid) 0.10.3 are by the RustCrypto Developers,
under the [Apache License 2.0](licenses/der/LICENSE-APACHE) or the [MIT license](licenses/der/LICENSE-MIT), as you
choose; `const-oid`'s copies are in [`licenses/const-oid`](licenses/const-oid). Neither crate has a NOTICE file.

| Files | Follow |
|:--|:--|
| `der/src/encode.rt`, `decode.rt`, `reader.rt`, `header.rt`, `length.rt`, `tag.rt` | The names and signatures of the traits, types and functions of `der` 0.8.3 |
| `der/src/error.rt` | The kinds of error, and the order in which the crate looks for them |
| The types in `der/src` | Their names, and what each holds |
| `der/src/oid.rt` | The interface of `ObjectIdentifier` in `const-oid` 0.10.3, and its limit of 39 bytes |

The code is new. `tests/oracle` and `bench/rust` depend on both crates, and `cargo` downloads them. No copy of them is
in this repository.

## The Rust crates `spki` and `pkcs8`

[`spki`](https://github.com/RustCrypto/formats/tree/master/spki) 0.8.1 and
[`pkcs8`](https://github.com/RustCrypto/formats/tree/master/pkcs8) 0.11.0 are by the RustCrypto Developers, under the
Apache License 2.0 or the MIT license, as you choose. Their copies are in [`licenses/spki`](licenses/spki) and
[`licenses/pkcs8`](licenses/pkcs8). Neither crate has a NOTICE file.

| Files | Follow |
|:--|:--|
| `spki/src/lib.rt` | The names and fields of `AlgorithmIdentifierRef` and `SubjectPublicKeyInfoRef` |
| `pkcs8/src/lib.rt` | The names and fields of `PrivateKeyInfoRef`, and that its version follows from the public key |

The code is new. `tests/oracle` and `bench/rust` depend on both crates, and `cargo` downloads them.

## X.690, RFC 5280 and RFC 5958

The definitions in `der/specs` follow ITU-T Recommendation X.690, "ASN.1 encoding rules: Specification of Basic
Encoding Rules (BER), Canonical Encoding Rules (CER) and Distinguished Encoding Rules (DER)". Those in `spki/specs`
follow the ASN.1 of AlgorithmIdentifier and SubjectPublicKeyInfo in RFC 5280, and those in `pkcs8/specs` that of
OneAsymmetricKey in RFC 5958. Nothing is copied from them.
