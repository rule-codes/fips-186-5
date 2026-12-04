extension NIST.FIPS.`186`.`5`.ECDSA.P256 {

    /// An ECDSA signature `(r, s)` over P-256, each component 32 big-endian bytes.
    ///
    /// Any two 256-bit integers make a signature; whether they lie in `[1, n - 1]` is part of verification.
    public struct Signature: Sendable, Hashable {

        /// `r`, 32 bytes.
        public let r: [UInt8]

        /// `s`, 32 bytes.
        public let s: [UInt8]

        /// A signature from two big-endian integers, each at most 32 bytes once leading zero bytes are removed.
        ///
        /// Shorter components are padded on the left, so the integers of a DER `Ecdsa-Sig-Value` can be passed
        /// as they are.
        public init(r: [UInt8], s: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P256.Error) {
            self.r = try Self.component(r)
            self.s = try Self.component(s)
        }

        /// A signature from its 64-byte concatenation `r || s` (IEEE P1363).
        public init(rawRepresentation bytes: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P256.Error) {
            guard bytes.count == 64 else { throw .signatureLength(bytes.count) }
            self.r = Array(bytes[0..<32])
            self.s = Array(bytes[32..<64])
        }
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P256.Signature {

    /// `r || s`.
    public var rawRepresentation: [UInt8] { r + s }

    private static func component(_ bytes: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P256.Error) -> [UInt8] {
        let significant = bytes.drop { $0 == 0 }
        guard significant.count <= 32 else { throw .signatureLength(significant.count) }
        return [UInt8](repeating: 0, count: 32 - significant.count) + significant
    }
}
