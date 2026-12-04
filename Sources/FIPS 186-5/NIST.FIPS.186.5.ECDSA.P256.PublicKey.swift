internal import Byte
internal import FIPS_180_4

extension NIST.FIPS.`186`.`5`.ECDSA.P256 {

    /// A P-256 public key `Q`: a point on the curve, checked when the key is made.
    ///
    /// The point at infinity cannot be written as coordinates, and P-256 has cofactor 1, so every key that is
    /// made is a valid public key in the sense of section 6.4.2.
    public struct PublicKey: Sendable, Hashable {

        /// `Qx`, 32 big-endian bytes.
        public let x: [UInt8]

        /// `Qy`, 32 big-endian bytes.
        public let y: [UInt8]

        let point: Point

        /// The key with coordinates `x` and `y`, each 32 big-endian bytes.
        ///
        /// Refused when a coordinate has another length, is not less than p, or the point is not on the curve.
        public init(x: [UInt8], y: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P256.Error) {
            guard x.count == 32 else { throw .coordinateLength(x.count) }
            guard y.count == 32 else { throw .coordinateLength(y.count) }
            let field = Modulus.field.m
            let lx = Limbs(bigEndian: x)
            let ly = Limbs(bigEndian: y)
            guard lx.isLess(than: field), ly.isLess(than: field) else { throw .coordinate }
            guard let point = Point(x: lx, y: ly) else { throw .notOnCurve }
            self.x = x
            self.y = y
            self.point = point
        }

        /// The key from its uncompressed SEC 1 encoding: 0x04, then `x`, then `y`.
        public init(uncompressed bytes: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P256.Error) {
            guard bytes.count == 65, bytes[0] == 0x04 else { throw .encoding }
            try self.init(x: Array(bytes[1..<33]), y: Array(bytes[33..<65]))
        }
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P256.PublicKey {

    /// 0x04, then `x`, then `y`.
    public var uncompressed: [UInt8] { [0x04] + x + y }

    /// Whether `signature` signs `message` under this key, with SHA-256 as the hash (section 6.4.2).
    public func isValidSignature(_ signature: NIST.FIPS.`186`.`5`.ECDSA.P256.Signature, for message: [UInt8]) -> Bool {
        let digest = NIST.FIPS.`180`.`4`.SHA256.digest(message.map(Byte.init(_:))).bytes.map(\.underlying)
        return isValidSignature(signature, digest: digest)
    }

    /// Whether `signature` signs the hash value `digest` under this key (section 6.4.2, steps 3 to 10).
    ///
    /// `e` is the leftmost 256 bits of `digest`; a shorter digest is taken whole.
    public func isValidSignature(_ signature: NIST.FIPS.`186`.`5`.ECDSA.P256.Signature, digest: [UInt8]) -> Bool {
        let order = NIST.FIPS.`186`.`5`.ECDSA.P256.Modulus.order

        let r = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(bigEndian: signature.r)
        let s = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(bigEndian: signature.s)
        guard !r.isZero, !s.isZero, r.isLess(than: order.m), s.isLess(than: order.m) else { return false }

        let leftmost = Array(digest.prefix(32))
        var e = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(bigEndian: [UInt8](repeating: 0, count: 32 - leftmost.count) + leftmost)
        if !e.isLess(than: order.m) {
            e = e.subtracting(order.m).difference
        }

        let w = order.invert(order.montgomery(s))
        let u1 = order.multiply(e, w)
        let u2 = order.multiply(r, w)

        let g = NIST.FIPS.`186`.`5`.ECDSA.P256.Point.generator
        let q = point
        let gq = g.adding(q)
        var sum = NIST.FIPS.`186`.`5`.ECDSA.P256.Point.infinity
        for index in stride(from: 255, through: 0, by: -1) {
            sum = sum.doubled()
            switch (u1.bit(index), u2.bit(index)) {
            case (true, true): sum = sum.adding(gq)
            case (true, false): sum = sum.adding(g)
            case (false, true): sum = sum.adding(q)
            case (false, false): break
            }
        }

        guard !sum.isInfinity else { return false }
        var x = sum.affineX
        if !x.isLess(than: order.m) {
            x = x.subtracting(order.m).difference
        }
        return x == r
    }
}
