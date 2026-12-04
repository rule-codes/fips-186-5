extension NIST.FIPS.`186`.`5`.ECDSA.P256 {

    /// A 256-bit unsigned integer in four 64-bit limbs, the least significant first.
    struct Limbs: Sendable, Hashable {
        var l0: UInt64
        var l1: UInt64
        var l2: UInt64
        var l3: UInt64

        init(_ l0: UInt64, _ l1: UInt64, _ l2: UInt64, _ l3: UInt64) {
            self.l0 = l0
            self.l1 = l1
            self.l2 = l2
            self.l3 = l3
        }

        static let zero = Limbs(0, 0, 0, 0)

        /// The integer whose 32 big-endian bytes are `bytes`.
        init(bigEndian bytes: [UInt8]) {
            precondition(bytes.count == 32)
            func word(_ index: Int) -> UInt64 {
                var word: UInt64 = 0
                for byte in bytes[(24 - 8 * index)..<(32 - 8 * index)] {
                    word = word << 8 | UInt64(byte)
                }
                return word
            }
            self.init(word(0), word(1), word(2), word(3))
        }

        subscript(index: Int) -> UInt64 {
            get {
                switch index {
                case 0: l0
                case 1: l1
                case 2: l2
                default: l3
                }
            }
            set {
                switch index {
                case 0: l0 = newValue
                case 1: l1 = newValue
                case 2: l2 = newValue
                default: l3 = newValue
                }
            }
        }

        var isZero: Bool { l0 | l1 | l2 | l3 == 0 }

        /// Bit `index`, counted from the least significant.
        func bit(_ index: Int) -> Bool {
            self[index / 64] >> UInt64(index % 64) & 1 == 1
        }

        /// Whether `self` is less than `other`.
        func isLess(than other: Limbs) -> Bool {
            for index in stride(from: 3, through: 0, by: -1) where self[index] != other[index] {
                return self[index] < other[index]
            }
            return false
        }

        /// `self + other` modulo 2^256, and whether it carried out.
        func adding(_ other: Limbs) -> (sum: Limbs, carry: Bool) {
            var sum = Limbs.zero
            var carry = false
            (0..<4).forEach { index in
                let (partial, first) = self[index].addingReportingOverflow(other[index])
                let (total, second) = partial.addingReportingOverflow(carry ? 1 : 0)
                sum[index] = total
                carry = first || second
            }
            return (sum, carry)
        }

        /// `self - other` modulo 2^256, and whether it borrowed.
        func subtracting(_ other: Limbs) -> (difference: Limbs, borrow: Bool) {
            var difference = Limbs.zero
            var borrow = false
            (0..<4).forEach { index in
                let (partial, first) = self[index].subtractingReportingOverflow(other[index])
                let (total, second) = partial.subtractingReportingOverflow(borrow ? 1 : 0)
                difference[index] = total
                borrow = first || second
            }
            return (difference, borrow)
        }
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {

    /// `a * b + c + d` as two words; it never overflows 128 bits.
    static func multiplyAdd(_ a: UInt64, _ b: UInt64, _ c: UInt64, _ d: UInt64) -> (high: UInt64, low: UInt64) {
        let product = a.multipliedFullWidth(by: b)
        let (low, first) = product.low.addingReportingOverflow(c)
        let (total, second) = low.addingReportingOverflow(d)
        return (product.high &+ (first ? 1 : 0) &+ (second ? 1 : 0), total)
    }
}
