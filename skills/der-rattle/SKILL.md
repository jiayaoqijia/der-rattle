---
name: der-rattle
description: "Use der-rattle, the proved DER reader and writer for Rattle, after the Rust crates `der` 0.8.3, `spki` 0.8.1 and `pkcs8` 0.11.0. Use when Rattle code (.rt files) has to read or write ASN.1 DER (X.509 certificates, SubjectPublicKeyInfo, PKCS #1, PKCS #8 or SEC1 keys, CMS), when porting Rust code that uses the `der` crate, or when a proof has to say which value some DER bytes stand for. For research only: it has had no audit."
license: GPL-3.0-only
---

# der-rattle

Strict DER for Rattle, after the Rust crate `der` 0.8.3, with the keys of `spki` and `pkcs8`. Every type has a proved
promise: `to_der` writes the encoding that a definition from X.690 gives, and `from_der` gives `Ok x` exactly when the
input is the encoding of `x`. Your own proofs can build on that.

## Before you use it

- Nobody has audited the code, and Rattle is a research preview. Say so if the user wants it for production.
- The kind of an error is only tested against the crate, not proved.
- There are no derive macros. A struct that is a SEQUENCE is read and written by hand, as in
  [`spki/src/lib.rt`](../../spki/src/lib.rt).

## Set up

Rattle builds on x86-64 Linux only. On another system, work in a Linux machine that has a built checkout of
[Rattle](https://github.com/anthropics/rattle). This library is proved with Rattle's commit `3237c1496`.

1. Look for a checkout of `der-rattle`. If there is none, clone `https://github.com/jiayaoqijia/der-rattle.git` beside
   the project.
2. Add this to the project's `MODULE.bazel`, with the real paths. Every module has to use the same `rattle`.

   ```starlark
   bazel_dep(name = "rattle")
   local_path_override(module_name = "rattle", path = "../rattle/rattle")

   bazel_dep(name = "der_rattle")
   local_path_override(module_name = "der_rattle", path = "../der-rattle")
   ```

3. Add `"@der_rattle//der"` to the `deps` of the target in `BUILD.bazel`, beside `"@rattle//library/std"`. Add
   `"@der_rattle//spki"` for public keys and `"@der_rattle//pkcs8"` for private keys.

[`example`](../../example) reads and writes a SubjectPublicKeyInfo with an EC key and an RSA key, and a PKCS #8 key.
Copy from it.

## Call it

```rattle
use der::{Decode, Encode, SequenceRef, SliceReader, UintRef, ObjectIdentifier, BitStringRef};

let bytes = 65537u32.to_der()?;                      // 02 03 01 00 01
let n = u32::from_der(&bytes)?;                      // the whole input, or an error

// A SEQUENCE { INTEGER, INTEGER } by hand
let outer = SequenceRef::from_der(input)?;
let mut fields = outer.reader()?;
let modulus = UintRef::decode(&mut fields)?;         // the content bytes, with a 0 in front if needed
let exponent = UintRef::decode(&mut fields)?;
fields.finish()?;                                    // an error if bytes are left
```

- **Reading.** `T::from_der(bytes)` reads the whole input. `T::decode(&mut reader)` reads the value that comes first
  and moves the reader; after an error the reader is where it was.
- **Writing.** `value.encode(&mut out)` appends, `value.to_der()` gives a new `Vec<u8>`, `value.encoded_len()` the
  length. For a SEQUENCE, write the fields into a `Vec<u8>` and wrap it with `SequenceRef::new(&content)?`.
- **Types:** `bool`, `u8` to `u128`, `UintRef`, `IntRef`, `BitStringRef`, `OctetStringRef`, `Null`,
  `ObjectIdentifier`, `Utf8StringRef`, `PrintableStringRef`, `Ia5StringRef`, `UtcTime`, `GeneralizedTime`, `AnyRef`,
  `SequenceRef`, `Vec<T>` (SEQUENCE OF), `SetOfVec<T>` (SET OF, sorted; `from_sorted` refuses others).
- **Fields:** `decode_optional` for OPTIONAL, `decode_explicit(reader, n)` and `decode_implicit(reader, n)` for
  `[n]`, with `encode_explicit` and `encode_implicit`. They give `None` when the next tag isn't the field's.
- **`UintRef::new`** takes the content bytes, with the 0 in front when the first byte is 0x80 or more. This differs
  from the crate, which strips zeros itself. `as_number_bytes` gives the bytes without the 0.
- **Keys.** `spki::AlgorithmIdentifierRef { oid, parameters: Option<AnyRef> }`,
  `spki::SubjectPublicKeyInfoRef { algorithm, subject_public_key: BitStringRef }` and
  `pkcs8::PrivateKeyInfoRef { algorithm, private_key: OctetStringRef, public_key: Option<BitStringRef> }`, with the
  same promise as every type. The version of a PKCS #8 key is 1 exactly when it has a public key. An input with
  attributes is refused.
- **Not there**: derive macros, `i8` to `i128`, owned `Any` and `Uint`, `SetOf` on the stack, PEM (pem-rattle reads it,
  and its bytes go into `from_der`), the traits and owned types of `spki` and `pkcs8`, and encrypted PKCS #8 keys.

## Prove with it

In a contract, `Rattle.der.specs` has the definitions (`Rattle.spki.specs` and `Rattle.pkcs8.specs` those of the keys:
`spki_encoding`, `algorithm_encoding`, `key_encoding`), and each type's `Encode.encoding` and `Decode.fits` say what
its bytes are and which values it has:

| Word | Meaning |
|:--|:--|
| `tlv tag content` | The identifier, the shortest length, the content |
| `fixed_encoding tag content x` | `tlv tag (content x)`: what each type of one tag writes |
| `unsigned n`, `boolean b` | The content of an INTEGER from 0 on, of a BOOLEAN |
| `all_of encoding items` | The encodings of the items, one after the other |
| `sorted encodings` | DER's order of a SET OF |
| `Reads`, `Only`, `None_fits` | What `decode` promises: found, only, missing |

After `let r = T::from_der(bytes)`, the goal's facts say: with `Ok it`, `fits it` and `bytes ≡ encoding it`, and every
other value with that encoding is `it`; with `Err`, no value fitting has that encoding. To prove that your struct's
reader is canonical too, chain these facts over its fields, as
[`spki/proofs/Structs.antt`](../../spki/proofs/Structs.antt) does for AlgorithmIdentifier and SubjectPublicKeyInfo.

Don't unfold `tlv` or `length_bytes` for unknown lengths. Use the lemmas of
[`der/specs/Lemmas`](../../der/specs/Lemmas), such as `tlv_some` and the uniqueness of lengths and tags.

## Check your work

- `bazel run //PACKAGE:NAME.dev` lists open goals in seconds to minutes, but gives no verdict. Only `bazel build` with
  exit status 0 does.
- The first build also checks Rattle's standard library, which takes about a quarter of an hour on 8 cores.
- If a goal stays open, strengthen an invariant or add a lemma. Don't weaken a contract, and don't use `unproved`,
  `proved = False` or an axiom, because then the proof says nothing.
- Rattle's own `rattle` and `antt` skills explain contracts, invariants and tactics.

## License

The library is under GPL-3.0. Tell the user if their project isn't under a compatible license, because a program that
contains the library can then not be distributed.
