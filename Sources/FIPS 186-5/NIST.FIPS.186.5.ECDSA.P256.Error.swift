extension NIST.FIPS.`186`.`5`.ECDSA.P256 {

    /// Why bytes are not a P-256 public key or signature.
    public enum Error: Swift.Error, Sendable, Equatable {

        /// A coordinate that is not 32 bytes long.
        case coordinateLength(Int)

        /// An uncompressed point that is not 65 bytes beginning with 0x04 (SEC 1, section 2.3.3).
        case encoding

        /// A coordinate not less than the field prime p.
        case coordinate

        /// A point that does not satisfy the curve equation (section 6.4.2's public key validity).
        case notOnCurve

        /// A signature component longer than 32 bytes once its leading zero bytes are removed, or a raw signature
        /// that is not 64 bytes.
        case signatureLength(Int)
    }
}
