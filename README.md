<p align="center">
  <img src="docs/logo.svg" width="112" alt="" />
</p>

<h1 align="center">der-rattle</h1>

<p align="center">
  <strong>Strict DER, reading and writing, with each value proved to have one encoding</strong>
  <br />
  The Rust crates <a href="https://github.com/RustCrypto/formats/tree/master/der"><code>der</code></a>, <a href="https://github.com/RustCrypto/formats/tree/master/spki"><code>spki</code></a> and <a href="https://github.com/RustCrypto/formats/tree/master/pkcs8"><code>pkcs8</code></a>, rewritten in <a href="https://github.com/anthropics/rattle">Rattle</a>
</p>

<p align="center">
  <a href="#formal-verification"><img src="https://img.shields.io/badge/proofs-machine--checked-brightgreen" alt="proofs: machine-checked" /></a>
  <img src="https://img.shields.io/badge/unsafe-none-brightgreen" alt="unsafe: none" />
  <img src="https://img.shields.io/badge/axioms-none-brightgreen" alt="axioms: none" />
  <a href="#tests"><img src="https://img.shields.io/badge/tested%20against%20der%200.8.3-96%2C000%20cases-blue" alt="tested against der 0.8.3: 96,000 cases" /></a>
  <a href="#security"><img src="https://img.shields.io/badge/status-research%2C%20unaudited-orange" alt="status: research, unaudited" /></a>
</p>

<p align="center">
  <a href="https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56"><img src="https://img.shields.io/badge/Rattle-3237c1496-blue?logo=anthropic&amp;logoColor=white" alt="Rattle: 3237c1496" /></a>
  <a href="https://github.com/RustCrypto/formats/tree/master/der"><img src="https://img.shields.io/badge/port%20of-der-dea584?logo=rust&amp;logoColor=white" alt="port of: der" /></a>
  <img src="https://img.shields.io/badge/platform-x86--64%20Linux-555555?logo=linux&amp;logoColor=white" alt="platform: x86-64 Linux" />
  <a href="#use-it-with-an-ai-model"><img src="https://img.shields.io/badge/AI%20skill-included-d97757?logo=claude&amp;logoColor=white" alt="AI skill: included" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-a42e2b?logo=gnu&amp;logoColor=white" alt="license: GPL-3.0" /></a>
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#formal-verification">Formal verification</a> &middot;
  <a href="#what-it-took">What it took</a> &middot;
  <a href="#design">Design</a> &middot;
  <a href="#api">API</a> &middot;
  <a href="#tests">Tests</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#use-it-with-an-ai-model">AI skill</a> &middot;
  <a href="#faq">FAQ</a>
</p>

---

> [!WARNING]
> **This is a research project, and it isn't ready for production.** Rattle is itself a research preview, and nobody
> has audited this code for security.

> [!IMPORTANT]
> **Proved:** that DER is canonical here. For each type, a definition written from X.690 says what bytes a value has.
> `to_der` writes exactly those bytes. `from_der` gives `Ok x` exactly when the input is the encoding of `x`, and an
> error for every other input: a long length where the short form does, an INTEGER with a byte too many in front, a
> BOOLEAN other than 00 or FF, a SET OF out of order, a byte after the end, and all the rest. So each value has one
> encoding, and each input stands for at most one value. This holds for BOOLEAN, INTEGER (`u8` to `u128`, `UintRef`,
> `IntRef`), BIT STRING, OCTET STRING, NULL, OBJECT IDENTIFIER, UTF8String, PrintableString, IA5String, UTCTime,
> GeneralizedTime, `AnyRef`, SEQUENCE, SEQUENCE OF, SET OF, OPTIONAL, and EXPLICIT and IMPLICIT context-specific
> fields; and, as packages on top of them, `AlgorithmIdentifierRef` and `SubjectPublicKeyInfoRef` of `spki` and
> `PrivateKeyInfoRef` of `pkcs8`. Nothing panics, and every loop ends.
> **Only tested:** which kind of error comes back. The proofs say that the input is refused; the kind may differ
> from the crate's, and does in 129 of 39,530 refusals in the tests. Also only tested: that `ObjectIdentifier::new`
> and the times' `from_date_time` give the value that was asked for, where the proofs say only that it is valid; and
> that nothing recurses on the input or allocates more than its length, which holds by how the code is written.
> **Missing:** the derive macros, `SetOf` on the stack, the signed Rust integers `i8` to `i128`, the remaining string
> types, `Real`, PEM (which [pem-rattle](https://github.com/jiayaoqijia/pem-rattle) reads), an encoder that writes into
> a fixed buffer, the traits and owned types of `spki` and `pkcs8`, encrypted PKCS #8 keys, and attributes in a
> `PrivateKeyInfo`. The [whole list](#what-is-missing) is below.
> **Limits:** lengths of 32 bits, as in the crate; object identifiers of at most 39 bytes, as in `const-oid`.
> **Timing:** DER is for public data, and nothing here tries to hide it. That a call takes the same time for every
> input is neither proved nor measured.
> **Speed:** faster than the crates in all thirteen operations measured, by 1.1 to 2.8 times.

DER is the strict form of ASN.1's Basic Encoding Rules. X.509 certificates, PKCS #8 and SEC1 private keys, PKCS #1 RSA
keys, CMS signatures and the OCSP protocol are written in it, and every program that checks a certificate reads it.
The crate `der` of RustCrypto is what `x509-cert`, `pkcs8`, `spki`, `sec1` and `rsa` read and write it with. Here each
type of the crate's main use comes with a proof that what it reads and what it writes are one and the same, byte for
byte, and so do the public keys of `spki` and the private keys of `pkcs8`, built on it.

```rust
use der::{Decode, Encode, Utf8StringRef};

let bytes = 65537u32.to_der().unwrap();                     // 02 03 01 00 01
let number = u32::from_der(&bytes).unwrap();                // 65537
let text = Utf8StringRef::new("héllo".as_bytes()).unwrap();
let text_der = text.to_der().unwrap();
let again = Utf8StringRef::from_der(&text_der).unwrap();

assert!(u32::from_der(&[0x02, 0x02, 0x00, 0x01]).is_err()); // a 0 in front that isn't needed
assert!(bool::from_der(&[0x01, 0x01, 0x01]).is_err());      // TRUE is FF in DER
```

| Claim | Basis |
|:--|:--|
| `to_der` writes the encoding that the definition gives, or an error if it would be 2<sup>32</sup> bytes or more | **Proved** |
| `from_der` gives `Ok x` only if the input is the encoding of `x`, and `x` is the only value with that encoding | **Proved** |
| `from_der` gives an error only if the input is the encoding of no value | **Proved** |
| No two values of a type have the same encoding | **Proved** |
| Nothing panics, every call ends, and nothing reads or writes memory that it shouldn't | **Proved** |
| The kind of each error is the one that the crate gives | **Tested**; it differs in 129 of 39,530 refusals |
| It reads and writes what the Rust crates do, for every DER input | **Tested**, in 96,000 cases |
| It is faster than the Rust crates, by 1.1 to 2.8 times | **Measured**, on one busy machine |

The Rust crates are widely used. On 23 December 2026, crates.io counted 699 million downloads of `der`, 634 million
of `spki` and 597 million of `pkcs8`.

## Features

- **One encoding per value, proved.** Each type has a definition of its encoding in
  [`der/specs`](der/specs), written from X.690 and with no word about readers or buffers. Every reader is proved to
  accept exactly those bytes.
- **The types of certificates and keys:** BOOLEAN, INTEGER as `u8` to `u128` and as `UintRef` and `IntRef` of any
  length, BIT STRING, OCTET STRING, NULL, OBJECT IDENTIFIER, UTF8String, PrintableString, IA5String, UTCTime and
  GeneralizedTime, and `AnyRef` for a value of any tag.
- **SEQUENCE, SEQUENCE OF and SET OF.** `SequenceRef` holds the content of a sequence, so a struct can read its fields
  one after the other. `Vec<T>` is a SEQUENCE OF. `SetOfVec<T>` is a SET OF in DER's order, and reading one refuses
  items that are out of order.
- **Fields:** `Option<T>` for OPTIONAL, `decode_explicit` and `decode_implicit` for context-specific tags, with their
  writers, and `Header::peek` to look at a tag and a length before reading.
- **The crate's interface:** `Decode::from_der`, `Encode::to_der`, `encode`, `encoded_len`, `SliceReader`, `Header`,
  `Tag`, `Length`, `ErrorKind`, and the order in which the crate finds errors, as far as the tests show.
- **Keys.** The package `spki` has `AlgorithmIdentifierRef` and `SubjectPublicKeyInfoRef` of RFC 5280, and `pkcs8`
  has `PrivateKeyInfoRef`, the OneAsymmetricKey of RFC 5958 with an optional public key. Both have the same proved
  promise as every type of `der`.
- **No recursion on the input.** A SEQUENCE OF holds values of one type, so the depth of what is read is that of the
  types in the program, not that of the input.

## Quickstart

You need x86-64 Linux with AVX2, gcc, Python 3, [Bazelisk](https://bazel.build/install/bazelisk) installed as `bazel`,
and [rustup](https://rustup.rs). Rattle has no package manager and no binary release, so the first lines build its
compiler from source. That takes four to six hours, needs 32 GiB of memory, and has to be done once. Rattle's
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md#building-from-source)
says more.

```bash
# Rattle, at the commit that this repository is proved with
git clone https://github.com/anthropics/rattle.git
git -C rattle checkout 3237c1496
(cd rattle/antt && rustup target add x86_64-unknown-linux-musl)
(cd rattle/rattle && ./bootstrap.sh)

# This repository, beside it
git clone https://github.com/jiayaoqijia/der-rattle.git
cd der-rattle

# Check every proof, run the unit tests, and run the example
bazel build //...
bazel test //der:der_test
bazel run //example

# Write what the Rust crates give for 96,000 values and damaged encodings. This needs only Rust.
(cd tests/oracle && cargo run --release -q -- ../../build/vectors/vectors.txt 2000)

# Compare the proved program with it
bazel run //tests/vector_test -- $PWD/build/vectors/vectors.txt
```

The first build also checks the proofs of Rattle's standard library, which took about a quarter of an hour on 8 cores.
This library's own proofs take about ten minutes more.

### In your own project

Add both modules to your `MODULE.bazel`, with the paths of your checkouts:

```starlark
bazel_dep(name = "rattle")
local_path_override(module_name = "rattle", path = "../rattle/rattle")

bazel_dep(name = "der_rattle")
local_path_override(module_name = "der_rattle", path = "../der-rattle")
```

and depend on the library in your `BUILD.bazel`:

```starlark
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "app",
    deps = [
        "@rattle//library/std",
        "@der_rattle//der",
        "@der_rattle//spki",   # if you need SubjectPublicKeyInfo
        "@der_rattle//pkcs8",  # if you need PrivateKeyInfo
    ],
    o3 = True,
)
```

## Formal verification

`bazel build` checks the proof of every contract, and makes no executable if one fails. The contracts rest on the
definition in [`der/specs/Encoding.antt`](der/specs/Encoding.antt) and [`Items.antt`](der/specs/Items.antt), shortened
here:

```
tlv tag content = identifier tag ++ length_bytes (length content) ++ content

length_bytes n  = if n < 0x80 then [ n ] else (0x80 + byte_length n) ∷ shortest n    -- no zeros in front
identifier tag  = class, constructed and number in one byte, or 0x1F and base 128 for 31 and more

boolean b       = if b then [ 0xFF ] else [ 0x00 ]
unsigned n      = shortest n, with a 0 in front if its first byte is 0x80 or more; [ 0 ] for 0
minimal bytes   = some byte, and not 00 before a byte below 80, nor FF before a byte of 80 or more
bit_string_ok u bytes = u ≤ 7, the last u bits are 0, and u = 0 if there are no bytes
oid_ok bytes    = the first byte below 120, every arc in base 128 without 0x80 in front, below 2 ^ 32, at most 39 bytes
utc_ok b        = YYMMDDHHMMSSZ, a valid date of 1970 to 2049     -- generalized_ok: YYYYMMDDHHMMSSZ
sorted items    = each item's encoding ≤ the next, byte by byte, a shorter one first when it begins the other

all_of encoding items = the encodings, one after the other
Vec<T>          = tlv SEQUENCE (all_of encoding items)
SetOfVec<T>     = tlv SET (all_of encoding items), and sorted (map encoding items)
explicit n e x  = tlv [n] constructed (e x)          implicit n x = tlv [n] (content x), as constructed as x's tag

algorithm a     = tlv SEQUENCE (oid a.oid ++ optional any a.parameters)                      -- spki/specs
spki s          = tlv SEQUENCE (algorithm s.algorithm ++ bit_string s.subject_public_key)
private_key k   = tlv SEQUENCE (integer (version k) ++ algorithm k.algorithm ++ octets k.private_key
                                ++ optional (implicit 1 bit_string) k.public_key)            -- pkcs8/specs
version k       = 1 if k has a public key, else 0
```

Each type says which values it has (`fits`) and what bytes each has (`encoding`). The contracts are those of the traits
`Encode` and `Decode`, in [`der/src/encode.rt`](der/src/encode.rt) and [`der/src/decode.rt`](der/src/decode.rt), and
every type's implementation is proved against them:

```rust
pub trait Decode<'a>: Encode + Drop {
    ghost fits: { Self → Type 0 };

    fn decode(reader: &mut SliceReader<'a>) -> Result<Self>
        ensures found { (it : _) → result ≡ Ok it → Reads Self-Encode.encoding fits reader.old it reader.new }
        ensures only { (it : _) → result ≡ Ok it → Only Self-Encode.encoding fits reader.old it reader.new }
        ensures missing {
            (error : _) → result ≡ Err error → (reader.new ≡ reader.old) × None_fits Self-Encode.encoding fits reader.old
        };

    final fn from_der(bytes: &'a [u8]) -> Result<Self>
        ensures found { (it : _) → result ≡ Ok it → Self-Decode.fits it × (bytes.now ≡ Self-Encode.encoding it) }
        ensures only {
            (it : _) → result ≡ Ok it → (other : _) → Self-Decode.fits other → bytes.now ≡ Self-Encode.encoding other → it ≡ other
        }
        ensures missing {
            (error : _) → result ≡ Err error → (it : _) → Self-Decode.fits it → bytes.now ≢ Self-Encode.encoding it
        };
}

pub trait Encode {
    ghost encoding: { Self → List ℕ };

    final fn to_der(&self) -> Result<Vec<u8>>
        ensures ok { (it : _) → result ≡ Ok it → (it ≡ Self-Encode.encoding self.now) × (length it < 2 ^ 32) }
        ensures error { (error : _) → result ≡ Err error → 2 ^ 32 ≤ length (Self-Encode.encoding self.now) };
}
```

`Reads` says that the input begins with the value's encoding and the reader moved past it. `Only` says that no other
value's encoding begins the input. `None_fits` says that no value's encoding does. These three clauses are the pattern
of [alloy-sol-types-rattle](https://github.com/jiayaoqijia/alloy-sol-types-rattle) and
[parity-scale-codec-rattle](https://github.com/jiayaoqijia/parity-scale-codec-rattle): found, only and missing.

```mermaid
flowchart LR
    src["<b>der/src</b><br/>code with contracts"] --> rattle["<b>rattle</b><br/>the compiler"]
    specs["<b>der/specs</b><br/>the encodings, from X.690"] --> rattle
    rattle --> goals["proof goals"]
    goals --> antt{"<b>AnTT</b><br/>the proof checker"}
    proofs["<b>der/proofs</b><br/>answers to the goals"] --> antt
    antt -- "each goal is proved" --> exe["x86-64 executable"]
    antt -- "a goal is open" --> stop["no executable"]
    classDef good fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    classDef bad fill:#ffe3e3,stroke:#c92a2a,color:#1b1b1b
    class exe good
    class stop bad
```

### What is proved

| Function | Promise |
|:--|:--|
| `Encode::to_der`, `encode`, `encoded_len` of every type | The bytes of the definition, appended; the length of them; an error only if they would be 2<sup>32</sup> bytes or more, and then nothing is written |
| `Decode::from_der`, `decode` of every type | Found, only and missing, as above. After an error the reader is where it was |
| `DecodeValue::decode_value` | The value whose content is exactly the bytes, or an error if no value has them; no two values have the same content |
| `Length::write`, the reading of a length | The shortest form, and only that is read; 0x80 (indefinite) and lengths with a 0 in front are refused |
| `Tag::write`, `Tag::read`, `Tag::starts` | The identifier of the definition; the tag that begins the input, or none if no valid tag does |
| `UintRef::new`, `IntRef::new`, `BitStringRef::new`, `Utf8StringRef::new` and the other constructors | `Ok` exactly when the bytes are valid content of that type |
| `ObjectIdentifier::from_bytes` | The bytes if they are the content of an OID, and an error exactly when they aren't |
| `ObjectIdentifier::new` | Valid content of an OID; that it has the text's arcs is only tested |
| `DateTime::new` | `Ok` exactly when the date is valid, from 1970 to 9999 |
| `UtcTime::from_date_time`, `GeneralizedTime::from_date_time` | Valid content of the type; that it is that date is only tested |
| `decode_items`, `encode_items`, `items_len` | The items that the content is the encodings of, one after the other, and no others |
| `decode_set_items`, `SetOfVec::from_sorted`, `bytes_le` | The same, and an error if two encodings are out of DER's order |
| `decode_optional`, `decode_explicit`, `decode_implicit` and their writers | `None` exactly when the next tag isn't the field's; otherwise as above |
| `Header::peek` | The tag and the length that begin the input, when its whole content follows, and they are the only ones |
| `SliceReader` | Its bytes are what is left; `finish` is an error exactly when some are |
| `AlgorithmIdentifierRef`, `SubjectPublicKeyInfoRef` of `spki` | As every type: found, only and missing, for RFC 5280's definition. The parameters are `None` exactly when nothing follows the OID |
| `PrivateKeyInfoRef` of `pkcs8` | The same for RFC 5958's OneAsymmetricKey without attributes. Version 1 is read and written exactly when there is a public key |

Nothing panics, and every call ends. No function here calls itself, and what a reader allocates is at most the
length of its input; that holds by how the code is written, and isn't a claim of the proofs.

### What the proofs rest on

> [!NOTE]
> Formal verification is never absolute. It moves the trust from the code to a smaller set of things.

- **The definition and the contracts.** A proof shows that the code does what they say, not that they say what you
  want. They are the part to review: the definitions in [`der/specs`](der/specs), about 300 lines, those in
  [`spki/specs`](spki/specs/Lib.antt) and [`pkcs8/specs`](pkcs8/specs/Lib.antt), about 80, and the traits in
  [`der/src/encode.rt`](der/src/encode.rt) and [`der/src/decode.rt`](der/src/decode.rt). If a definition said
  something that X.690 doesn't, the proofs would hold and the encoding would be wrong. The oracle's 96,000 cases are
  what speak for them.
- **Rattle.** The proof is as good as AnTT's checker, the front end that reads the source, the contracts of the
  standard library, and the model of the processor and of Linux. Rattle's [threat model](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md)
  lists these, with the holes that are known.
- **The whole program.** Rattle gives its guarantee to an executable, and the contracts of a library hold in one that
  it has verified. [`tests/vector_test`](tests/vector_test) is such a program.

The proofs say nothing about how long a call takes, nor about which kind of error comes back. A program can still end
because it has no stack or heap left.

[SOUNDNESS.md](SOUNDNESS.md) has the whole list.

## What it took

Lines, without comments and blank ones:

| Part | Code | Contracts and specification | Proofs |
|:--|--:|--:|--:|
| `der` | 2,810 | 945 | 2,155 |
| `spki` | 105 | 62 | 260 |
| `pkcs8` | 104 | 69 | 303 |

The hardest part was the promise that each input stands for at most one value. For one value that comes down to the
tag and the length: no valid tag's identifier begins another's, and no length's bytes begin another's. For a SEQUENCE
OF it is the lemma `Forced` from alloy-rlp-rattle: while the items are read, every way to read all of the content
begins with the items read so far. For a SET OF it adds that a list that is sorted stays so when one is pushed, and that
an item out of order means that no sorted list has those encodings. The rest are lemmas about numbers in base 256 and
base 128, and that a number's shortest bytes have no zero in front.

`spki` and `pkcs8` came to little more: a lemma that no two values have the same content, built from those of `der`,
and answers that follow the reader through the fields one after the other. In a PKCS #8 key the version and the public
key are apart, so the proof carries what the version was read as to where the public key is found.

## Design

**A reader is a slice.** `SliceReader` holds the bytes that are left, and its model is that list. Each `decode` reads
a tag, a length, and as many bytes of content as the length says, then hands the content to the type's
`decode_value`:

```mermaid
flowchart LR
    in["bytes"] --> tag["<b>tag</b><br/>one byte, or 0x1F and base 128"]
    tag --> length["<b>length</b><br/>short or long form, the shortest"]
    length --> content["<b>content</b><br/>exactly that many bytes"]
    content --> value["<b>decode_value</b><br/>the value with that content"]
    value --> rest["the reader moves past it"]
    classDef step fill:#d0ebff,stroke:#1971c2,color:#1b1b1b
    classDef done fill:#d3f9d8,stroke:#2b8a3e,color:#1b1b1b
    class tag,length,content,value step
    class rest done
```

**Strict at the edge.** Every check of DER is made where the bytes are read: the length's form, the INTEGER's first
two bytes, the BOOLEAN's byte, the unused bits of a BIT STRING, the arcs of an OID, the characters of a string, the
date of a time, and the order of a SET OF. A value that a reader gives is valid, and its type keeps that as an
invariant, so writing it needs no check.

**A SET OF is checked as it is read.** Each item's encoding is compared with the one before, byte by byte. An item out
of order is an error, `SetOrdering`.

**A struct is its fields, one after the other.** `AlgorithmIdentifierRef`, `SubjectPublicKeyInfoRef` and
`PrivateKeyInfoRef` implement `EncodeValue` and `DecodeValue` like any type: the content is the fields' encodings in
order, and `decode_value` reads them from a `SliceReader` over the content, then calls `finish`. A struct of your own
does the same, and its proof follows the reader from field to field with the clauses found, only and missing of each.

**Values that borrow.** `UintRef`, `OctetStringRef`, `AnyRef`, the strings and `SequenceRef` are slices of the input,
as in the crate. Only `Vec<T>`, `SetOfVec<T>` and `ObjectIdentifier` own their bytes.

## API

| Part | Available |
|:--|:--|
| Traits | `Decode` (`decode`, `from_der`), `Encode` (`encode`, `encoded_len`, `to_der`), `DecodeValue`, `EncodeValue`, `FixedTag` |
| Reading | `SliceReader` (`new`, `remaining`, `remaining_len`, `is_finished`, `finish`), `Header` (`peek`, `encode`), `from_der` |
| Tags and lengths | `Tag` (all universal tags, `ContextSpecific`, `Application`, `Private`; `class`, `number`, `is_constructed`, `read`, `write`, `starts`), `TagNumber`, `Class`, `Length` |
| Numbers | `u8`, `u16`, `u32`, `u64`, `u128`, `UintRef`, `IntRef` |
| Strings | `OctetStringRef`, `BitStringRef`, `Utf8StringRef`, `PrintableStringRef`, `Ia5StringRef` |
| Other values | `bool`, `Null`, `ObjectIdentifier`, `UtcTime`, `GeneralizedTime`, `DateTime`, `AnyRef` |
| Constructed | `SequenceRef`, `Vec<T>`, `SetOfVec<T>`, `Option<T>`, `decode_items`, `encode_items`, `items_len`, `decode_set_items`, `bytes_le` |
| Fields | `decode_optional`, `decode_explicit`, `encode_explicit`, `explicit_len`, `decode_implicit`, `encode_implicit`, `implicit_len`, `context_tag` |
| Errors | `Error`, `ErrorKind` with the crate's kinds, `Result` |
| `spki` | `AlgorithmIdentifierRef` (`oid`, `parameters`), `SubjectPublicKeyInfoRef` (`algorithm`, `subject_public_key`) |
| `pkcs8` | `PrivateKeyInfoRef` (`algorithm`, `private_key`, `public_key`), `version_of` |

### What is missing

- The derive macros `Sequence`, `Choice`, `Enumerated` and `ValueOrd`. A struct is read and written by hand, with
  its proofs, as [`spki/src/lib.rt`](spki/src/lib.rt) does for SubjectPublicKeyInfo.
- The signed Rust integers `i8` to `i128`. `IntRef` reads a signed INTEGER of any length.
- `SetOf` on the stack, `SequenceOf` of a fixed size, and the owned types `Any`, `Uint`, `Int`, `OctetString`,
  `BitString` and the owned strings.
- `TeletexString`, `VideotexString`, `BmpString`, `Real`, and the `time` and `chrono` conversions.
- `PemReader`, `PemWriter` and the `pem` feature; `Reader` and `Writer` as traits; `SliceWriter` into a fixed buffer.
- PEM, the text form of key and certificate files. [pem-rattle](https://github.com/jiayaoqijia/pem-rattle) reads and
  writes it, proved, and the bytes that it gives go into `from_der` here. It takes one block with CRLF line endings
  and lines of 64 characters.
- From `spki`: the owned `SubjectPublicKeyInfoOwned`, the traits `DecodePublicKey` and `EncodePublicKey`,
  fingerprints, and `AlgorithmIdentifier` with parameters of other types than `AnyRef`.
- From `pkcs8`: `EncryptedPrivateKeyInfo` and encryption, the traits `DecodePrivateKey` and `EncodePrivateKey`, the
  owned types, and attributes.

### What is different

- `UintRef::new` takes the content bytes of the INTEGER, with the 0 in front when the first byte is 0x80 or more, and
  refuses others. The crate's `UintRef::new` takes the bytes of the number and strips zeros itself. `as_number_bytes`
  gives the bytes without the 0.
- `ObjectIdentifier` holds at most 39 bytes, as `const-oid`'s default does.
- A struct that is a SEQUENCE is read with `SequenceRef` and its reader, because there is no derive macro.
- `PrivateKeyInfoRef` has no field for attributes, so an input with attributes is the encoding of no value, and is
  refused.
- Every input that isn't DER is refused.

## Use it with an AI model

[`skills/der-rattle`](skills/der-rattle/SKILL.md) is a skill for Claude Code and other tools that read
[Agent Skills](https://agentskills.io). It tells the model how to add the library to a project, what each function
promises, and how to use that in a proof. In Claude Code:

```
/plugin marketplace add jiayaoqijia/der-rattle
/plugin install der-rattle@der-rattle
```

Or copy the folder into your tool's folder of skills:

```bash
mkdir -p ~/.claude/skills
cp -r skills/der-rattle ~/.claude/skills/
```

Then ask for what you need, for example:

> Read a PKCS #1 RSAPublicKey, a SEQUENCE of two INTEGERs, and prove that it gives the modulus and the exponent whose
> encoding the input is.

Rattle's own [two skills](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56/skills)
help with the language and its proofs, so install them too.

## Layout

| Folder | Contents |
|:--|:--|
| [`der/src`](der/src) | The code, with its contracts, and the unit tests in `tests.rt` |
| [`der/specs`](der/specs) | The encodings of the types, and lemmas about them |
| [`der/proofs`](der/proofs) | The proofs |
| [`spki`](spki) | `AlgorithmIdentifierRef` and `SubjectPublicKeyInfoRef`, with their specs and proofs |
| [`pkcs8`](pkcs8) | `PrivateKeyInfoRef`, with its specs and proofs |
| [`example`](example) | Public keys as SubjectPublicKeyInfo, an EC key and an RSA key, and a private key as PKCS #8 |
| [`skills`](skills) | The [skill for AI models](#use-it-with-an-ai-model) |
| [`tests/oracle`](tests/oracle) | A Rust program that writes what the Rust crate gives |
| [`tests/vector_test`](tests/vector_test) | The proved program that compares |
| [`bench`](bench) | The benchmarks, here and in Rust |
| [`licenses`](licenses) | The licenses of `der`, `const-oid`, `spki` and `pkcs8` |

## Tests

The [oracle](tests/oracle/src/main.rs) takes 24 types, and for each it writes 2,000 random values with the Rust crates
`der` 0.8.3, `const-oid` 0.10.3, `spki` 0.8.1 and `pkcs8` 0.11.0, and 2,000 encodings damaged in one of twelve ways: a
byte changed, cut off or added, a length in the long form, a 0 in front of an INTEGER, a tag changed, two items swapped,
and more. An input that X.690 refuses outright, such as a SET OF out of order, is marked so, and the crate isn't asked.
The proved program reads each input and compares: a value has to come back with the same bytes, and a refused input has
to be refused.

96,000 cases: 56,470 values read and written alike, 39,530 inputs refused, 129 of them with another kind of error than
the crate's. None fails.

The unit tests in [`der/src/tests.rt`](der/src/tests.rt) check known encodings, such as 65537, `Test User 1` as a
PrintableString, 1.2.840.113549 as an OID, February 29 of 2000 and of 2100, and fields with context-specific tags.

<details>
<summary><b>Planted bugs</b></summary>

A contract that is too weak can still be proved. So bugs were planted in the proved code, one at a time, and the build
had to refuse each. All 38 were refused. The 25 in the table count: each was refused, with every answer written by
hand left in place, by a goal of a contract or an invariant left open, or by a proof that fails over values. After
each, the originals were restored.

| Planted bug | Refused at |
|---|---|
| BOOLEAN: 01 is read as TRUE | the result of `decode_value` for `bool` |
| BOOLEAN: TRUE is written as 01 | the result of `encode_value` for `bool` |
| a long length: its bytes are written modulo 255 | the invariant of the loop of `write_length` |
| a long length: its bytes are read one place too early | the invariant of the loop of `read` |
| a length of 128 is written in the short form | the result of `write_length` |
| a tag: a first byte above the one expected is taken | the clause found of `Tag::starts` |
| an unsigned INTEGER may have one byte more than the type | the bound of `of_digits`, over a length of 17 |
| INTEGER: FF 80 counts as minimal | the result of `minimal` |
| BIT STRING: 8 unused bits | the result of `check` |
| BIT STRING: the unused bits aren't checked to be 0 | the result of `check` |
| OID: an arc may begin with 0x80 | the invariant of the loop of `arcs_ok` |
| OID: a first byte of 120 | the result of `oid_ok` |
| PrintableString: `*` is taken | the result of `printable` |
| IA5String: the byte 0x80 is taken | the invariant of the loop of `all_ia5` |
| UTCTime: the `Z` isn't checked | the result of `utc_ok` |
| a year divisible by 200 is a leap year | the result of `leap` |
| `from_der`: bytes after the end are taken | the clauses found and only of `from_der` |
| `from_der` always gives an error | the clause missing of `from_der` |
| `tlv_len` counts the tag as one byte | the clause ok of `tlv_len` |
| SEQUENCE OF is read with the tag of SET | the result of `decode` for `Vec<T>` |
| SET OF is read as a SEQUENCE OF, so the order isn't checked | the result of `decode` for `SetOfVec<T>` |
| EXPLICIT is read with a primitive tag | the clauses absent and found of `decode_explicit` |
| IMPLICIT is written as constructed always | the clause ok of `encode_implicit` |
| `Header::peek` gives the length of what follows the content | the bound of a cast, and the clause only of `peek` |
| OPTIONAL: `None` writes a NULL | the result of `encode` for `Option<T>` |

Thirteen more were refused only because an answer written by hand no longer fitted the changed code, so they don't
count: a long length taken for a short one, a long length with a 0 in front, an INTEGER with 00 before 7F, an INTEGER
whose 0 in front is counted, a length of 128 counted as short, `bytes_le` putting a longer encoding before one that
begins it or a larger byte first, and six ways of breaking the order checks of SET OF and `SetOfVec::from_sorted`.

In `spki` and `pkcs8`, 17 more were planted, and all were refused. These 11 count:

| Planted bug | Refused at |
|---|---|
| AlgorithmIdentifier: the OID counted twice in the length | the result of `value_len` |
| AlgorithmIdentifier: every input refused | the clause missing of `decode_value`, over a length |
| SubjectPublicKeyInfo: the key counted twice in the length | the result of `value_len` |
| SubjectPublicKeyInfo: an input of 2<sup>32</sup> − 1 bytes refused | the clause missing of `decode_value` |
| PrivateKeyInfo: the version counted as the algorithm in the length | the result of `value_len` |
| `version_of`: 2 for a key with a public key | the result of `version_of` |
| `public_len`: one byte for no public key | the clause ok of `public_len` |
| `write_public`: an error for no public key | the clause error of `write_public` |
| PrivateKeyInfo: every input refused | the clause missing of `decode_value`, over a length |
| PrivateKeyInfo: version 1 refused | the clause missing of `decode_value` |
| PrivateKeyInfo: the public key looked for under `[0]` | the clauses of `decode_value` where no public key is found |

Six were refused only because an answer written by hand no longer fitted: bytes after the last field allowed, in each
of the three types; the parameters read only when the reader is finished; the version not compared with the public
key; and the public key left out when a key is written.

</details>

## Benchmarks

One call, and the lower the better. `Rust` is `der` 0.8.3, `spki` 0.8.1 and `pkcs8` 0.11.0 compiled by rustc 1.97 with
LTO. Rattle always assumes a processor with AVX2, and the last column lets rustc assume it too.

| Operation | This crate | Rust | Rust with AVX2 |
|:--|--:|--:|--:|
| `u64::from_der` | 24.4 ns | 41.3 ns | 42.8 ns |
| `u64::to_der` | 31.5 ns | 67.3 ns | 66.6 ns |
| `ObjectIdentifier::from_der`, 7 bytes | 36.3 ns | 76.8 ns | 79.4 ns |
| `OctetStringRef::from_der`, 1,000 bytes | 12.6 ns | 29.3 ns | 30.0 ns |
| SEQUENCE OF 16 INTEGERs of 32 bytes, `from_der` | 243 ns | 488 ns | 504 ns |
| SEQUENCE OF 16 INTEGERs of 32 bytes, `to_der` | 135 ns | 326 ns | 345 ns |
| SET OF 32 INTEGERs in order, `from_der` | 678 ns | 1.79 µs | 1.76 µs |
| `UtcTime::from_der` | 41.3 ns | 92.2 ns | 91.5 ns |
| `Utf8StringRef::from_der`, 58 bytes | 38.9 ns | 60.0 ns | 69.3 ns |
| `SubjectPublicKeyInfoRef::from_der`, an EC key on P-256 | 86.3 ns | 199 ns | 204 ns |
| `SubjectPublicKeyInfoRef::to_der`, the same | 82.6 ns | 117 ns | 112 ns |
| `PrivateKeyInfoRef::from_der`, an Ed25519 key with its public key | 103 ns | 288 ns | 292 ns |
| `PrivateKeyInfoRef::to_der`, the same | 112 ns | 131 ns | 128 ns |

Measured on an Intel Xeon at 2.2 GHz with 32 cores, while other programs kept it busy, so the numbers vary from run to
run. Each is the least of 3 runs, all in one session. `to_der` computes the length first and allocates once, as the
crate does.

`cargo run --release --manifest-path bench/rust/Cargo.toml` and `bazel run //bench` time the same operations.

## FAQ

### Is it ready for production?

No. Rattle is a research preview, and this code has had no security audit and has no users yet.

### What does "canonical" buy me?

Two programs that use this library agree on the bytes of every value, and no one can give them two encodings of one
value that they read as the same. Signatures over DER, such as those of certificates, rely on that.

### Is the kind of error proved?

No. The proofs say when there is an error, and that there is no value then. Which kind of error comes back is tested
against the crate, and differs in 129 of 39,530 refusals.

### How do I read a key or certificate file?

Most such files are PEM: base64 between `-----BEGIN` and `-----END` lines.
[pem-rattle](https://github.com/jiayaoqijia/pem-rattle) reads that text form and gives the bytes, and those go into
`from_der` here, such as `SubjectPublicKeyInfoRef::from_der` for `PUBLIC KEY` or `PrivateKeyInfoRef::from_der` for
`PRIVATE KEY`. pem-rattle takes one block with CRLF line endings and lines of 64 characters, so a file with other line
endings has to be converted first. A file that is DER already goes into `from_der` as it is.

### Can I use it from Rust or C?

No. Rattle looks like Rust, but it's a language of its own, and there is no C interface. Use `der` there.

### Do I have to read the proofs?

No. Each build checks them, and refuses a proof with a hole or with an axiom that the build file doesn't list. None
is listed here. Read the contracts in `src` and the definitions in `specs`.

### What happens if I change the code?

The build fails until the proofs fit again. `bazel run //der:der.dev` is faster than a build and lists the goals that
are open, but it gives no verdict.

### Why is there no CI badge?

There is no CI. Checking the proofs needs a large machine, so each version is built and tested on a Linux machine
before it is pushed.

## Security

Nobody has audited this code. If you think that you have found a security bug, please report it
[privately](https://github.com/jiayaoqijia/der-rattle/security/advisories/new), and not in a public issue.
[SECURITY.md](SECURITY.md) says what counts as one. A contract that is proved but says the wrong thing does. RustSec
lists no advisory for the Rust crate.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says what a change needs.

## License and credits

der-rattle is free software under the [GNU General Public License, version 3](LICENSE). You may use, study, change and
share it. If you distribute a program that contains it, that program has to be under a compatible license, with its
source.

The interface follows [`der`](https://github.com/RustCrypto/formats/tree/master/der) and
[`const-oid`](https://github.com/RustCrypto/formats/tree/master/const-oid) by the RustCrypto Developers, which are
under the [Apache License 2.0](licenses/der/LICENSE-APACHE) or the [MIT license](licenses/der/LICENSE-MIT). Their
authors have no part in this port. The encodings are those of ITU-T X.690. [THIRD_PARTY.md](THIRD_PARTY.md) says what
comes from where.

The layout of this page follows [mlkem-native](https://github.com/pq-code-package/mlkem-native) and
[ETH2030](https://github.com/alt-research/eth2030).
