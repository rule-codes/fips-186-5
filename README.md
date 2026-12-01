# fips-186-5

Use this package to check an ECDSA signature over the curve P-256 (FIPS 186-5, section 6.4.2), such as a passkey's signature in WebAuthn or an ES256 JSON Web Signature. Make an `NIST.FIPS.`186`.`5`.ECDSA.P256.PublicKey` from the signer's coordinates, an `NIST.FIPS.`186`.`5`.ECDSA.P256.Signature` from `r` and `s`, and call `isValidSignature(_:for:)` with the message, or `isValidSignature(_:digest:)` with its hash.

## Laws

- Verification agrees with every one of the 262 Wycheproof `ecdsa_secp256r1_sha256_p1363` vectors, valid and invalid.
- A public key is refused unless both coordinates are 32 bytes, less than the field prime, and on the curve. P-256 has cofactor 1, so every key that is made is valid.
- A signature with `r` or `s` outside `[1, n - 1]` never verifies. Components may be given shorter than 32 bytes, as DER integers are, and are padded on the left; longer than 32 significant bytes is refused.
- `isValidSignature(_:for:)` hashes with SHA-256 from swift-fips-180-4. With `isValidSignature(_:digest:)`, `e` is the leftmost 256 bits of the digest, or the whole digest when it is shorter.
- There is no signing and no private key. Verification handles only public values, so it is written for clarity and does not run in constant time.
- The curve's domain parameters are those of NIST SP 800-186. Other curves are not supported yet.
