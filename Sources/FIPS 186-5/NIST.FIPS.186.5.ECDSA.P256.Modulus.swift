extension NIST.FIPS.`186`.`5`.ECDSA.P256 {

    /// Arithmetic modulo an odd 256-bit modulus, on residues in Montgomery form `a·R mod m` with `R = 2^256`.
    struct Modulus: Sendable {

        /// The modulus `m`.
        let m: Limbs

        /// `-m^-1 mod 2^64`.
        let inverse: UInt64

        /// `R^2 mod m`, which takes a residue into Montgomery form.
        let r2: Limbs

        /// `R mod m`: one in Montgomery form.
        let one: Limbs

        /// `m - 2`, the exponent that inverts by Fermat's little theorem.
        let exponent: Limbs
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P256.Modulus {

    /// The field prime p of P-256.
    static let field = Self(
        m: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0xffff_ffff_ffff_ffff, 0x0000_0000_ffff_ffff, 0x0000_0000_0000_0000, 0xffff_ffff_0000_0001),
        inverse: 0x1,
        r2: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0x0000_0000_0000_0003, 0xffff_fffb_ffff_ffff, 0xffff_ffff_ffff_fffe, 0x0000_0004_ffff_fffd),
        one: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0x0000_0000_0000_0001, 0xffff_ffff_0000_0000, 0xffff_ffff_ffff_ffff, 0x0000_0000_ffff_fffe),
        exponent: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0xffff_ffff_ffff_fffd, 0x0000_0000_ffff_ffff, 0x0000_0000_0000_0000, 0xffff_ffff_0000_0001)
    )

    /// The order n of P-256's base point.
    static let order = Self(
        m: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0xf3b9_cac2_fc63_2551, 0xbce6_faad_a717_9e84, 0xffff_ffff_ffff_ffff, 0xffff_ffff_0000_0000),
        inverse: 0xccd1_c8aa_ee00_bc4f,
        r2: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0x8324_4c95_be79_eea2, 0x4699_799c_49bd_6fa6, 0x2845_b239_2b6b_ec59, 0x66e1_2d94_f3d9_5620),
        one: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0x0c46_353d_039c_daaf, 0x4319_0552_58e8_617b, 0x0000_0000_0000_0000, 0x0000_0000_ffff_ffff),
        exponent: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0xf3b9_cac2_fc63_254f, 0xbce6_faad_a717_9e84, 0xffff_ffff_ffff_ffff, 0xffff_ffff_0000_0000)
    )

    /// `a·b·R^-1 mod m` (Montgomery multiplication, coarsely integrated operand scanning), for `a·b < m·R`.
    func multiply(_ a: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs, _ b: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        var t0: UInt64 = 0
        var t1: UInt64 = 0
        var t2: UInt64 = 0
        var t3: UInt64 = 0
        var t4: UInt64 = 0
        var t5: UInt64 = 0
        var carry: UInt64 = 0
        var overflow = false
        (0..<4).forEach { index in
            let word = b[index]
            (carry, t0) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(a.l0, word, t0, 0)
            (carry, t1) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(a.l1, word, t1, carry)
            (carry, t2) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(a.l2, word, t2, carry)
            (carry, t3) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(a.l3, word, t3, carry)
            (t4, overflow) = t4.addingReportingOverflow(carry)
            t5 = overflow ? 1 : 0

            let q = t0 &* inverse
            (carry, _) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(q, m.l0, t0, 0)
            (carry, t0) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(q, m.l1, t1, carry)
            (carry, t1) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(q, m.l2, t2, carry)
            (carry, t2) = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs.multiplyAdd(q, m.l3, t3, carry)
            (t3, overflow) = t4.addingReportingOverflow(carry)
            t4 = t5 &+ (overflow ? 1 : 0)
        }
        let result = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(t0, t1, t2, t3)
        if t4 != 0 || !result.isLess(than: m) {
            return result.subtracting(m).difference
        }
        return result
    }

    /// `a + b mod m`, for `a, b < m`.
    func add(_ a: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs, _ b: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        let (sum, carry) = a.adding(b)
        if carry || !sum.isLess(than: m) {
            return sum.subtracting(m).difference
        }
        return sum
    }

    /// `a - b mod m`, for `a, b < m`.
    func subtract(_ a: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs, _ b: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        let (difference, borrow) = a.subtracting(b)
        return borrow ? difference.adding(m).sum : difference
    }

    /// `a` in Montgomery form, for `a < m`.
    func montgomery(_ a: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        multiply(a, r2)
    }

    /// The residue whose Montgomery form is `a`.
    func standard(_ a: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        multiply(a, NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(1, 0, 0, 0))
    }

    /// The inverse of `a`, both in Montgomery form: `a^(m-2)`. Zero gives zero.
    func invert(_ a: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) -> NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        var result = one
        for index in stride(from: 255, through: 0, by: -1) {
            result = multiply(result, result)
            if exponent.bit(index) {
                result = multiply(result, a)
            }
        }
        return result
    }
}
