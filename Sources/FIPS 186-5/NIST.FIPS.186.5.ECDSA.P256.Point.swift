extension NIST.FIPS.`186`.`5`.ECDSA.P256 {

    /// A point of P-256 in Jacobian coordinates `(X, Y, Z)`, standing for `(X/Z^2, Y/Z^3)`, with every coordinate
    /// in Montgomery form modulo p. `Z = 0` is the point at infinity.
    struct Point: Sendable, Hashable {
        var x: Limbs
        var y: Limbs
        var z: Limbs
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P256.Point {

    private static var field: NIST.FIPS.`186`.`5`.ECDSA.P256.Modulus { .field }

    static let infinity = Self(x: field.one, y: field.one, z: .zero)

    /// The base point G (SP 800-186, section 3.2.1.3).
    static let generator = Self(
        x: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0x79e7_30d4_18a9_143c, 0x75ba_95fc_5fed_b601, 0x79fb_732b_7762_2510, 0x1890_5f76_a537_55c6),
        y: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0xddf2_5357_ce95_560a, 0x8b4a_b8e4_ba19_e45c, 0xd2e8_8688_dd21_f325, 0x8571_ff18_2588_5d85),
        z: field.one
    )

    /// The curve coefficient b, in Montgomery form.
    static let b = NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs(0xd89c_df62_29c4_bddf, 0xacf0_05cd_7884_3090, 0xe5a2_20ab_f721_2ed6, 0xdc30_061d_0487_4834)

    var isInfinity: Bool { z.isZero }

    /// The affine point `(x, y)`, given in standard form, when both are less than p and it satisfies
    /// `y^2 = x^3 - 3x + b`.
    init?(x: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs, y: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs) {
        let f = Self.field
        guard x.isLess(than: f.m), y.isLess(than: f.m) else { return nil }
        let mx = f.montgomery(x)
        let my = f.montgomery(y)
        let x3 = f.multiply(f.multiply(mx, mx), mx)
        let threeX = f.add(f.add(mx, mx), mx)
        guard f.multiply(my, my) == f.add(f.subtract(x3, threeX), Self.b) else { return nil }
        self.init(x: mx, y: my, z: f.one)
    }

    /// `2P` (dbl-2001-b, for a = -3).
    func doubled() -> Self {
        guard !isInfinity else { return self }
        let f = Self.field
        let delta = f.multiply(z, z)
        let gamma = f.multiply(y, y)
        let beta = f.multiply(x, gamma)
        let product = f.multiply(f.subtract(x, delta), f.add(x, delta))
        let alpha = f.add(f.add(product, product), product)
        let beta2 = f.add(beta, beta)
        let beta4 = f.add(beta2, beta2)
        let beta8 = f.add(beta4, beta4)
        let x3 = f.subtract(f.multiply(alpha, alpha), beta8)
        let yz = f.add(y, z)
        let z3 = f.subtract(f.subtract(f.multiply(yz, yz), gamma), delta)
        let gammaSquared = f.multiply(gamma, gamma)
        let gammaSquared2 = f.add(gammaSquared, gammaSquared)
        let gammaSquared4 = f.add(gammaSquared2, gammaSquared2)
        let gammaSquared8 = f.add(gammaSquared4, gammaSquared4)
        let y3 = f.subtract(f.multiply(alpha, f.subtract(beta4, x3)), gammaSquared8)
        return Self(x: x3, y: y3, z: z3)
    }

    /// `P + Q` (add-1998-cmo-2), doubling when the points are equal and giving infinity when they are opposite.
    func adding(_ other: Self) -> Self {
        if isInfinity { return other }
        if other.isInfinity { return self }
        let f = Self.field
        let z1z1 = f.multiply(z, z)
        let z2z2 = f.multiply(other.z, other.z)
        let u1 = f.multiply(x, z2z2)
        let u2 = f.multiply(other.x, z1z1)
        let s1 = f.multiply(y, f.multiply(other.z, z2z2))
        let s2 = f.multiply(other.y, f.multiply(z, z1z1))
        let h = f.subtract(u2, u1)
        let r = f.subtract(s2, s1)
        if h.isZero {
            return r.isZero ? doubled() : .infinity
        }
        let hh = f.multiply(h, h)
        let hhh = f.multiply(h, hh)
        let v = f.multiply(u1, hh)
        let x3 = f.subtract(f.subtract(f.multiply(r, r), hhh), f.add(v, v))
        let y3 = f.subtract(f.multiply(r, f.subtract(v, x3)), f.multiply(s1, hhh))
        let z3 = f.multiply(f.multiply(z, other.z), h)
        return Self(x: x3, y: y3, z: z3)
    }

    /// The affine x coordinate in standard form; the point must not be infinity.
    var affineX: NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {
        let f = Self.field
        let inverse = f.invert(z)
        return f.standard(f.multiply(x, f.multiply(inverse, inverse)))
    }
}
