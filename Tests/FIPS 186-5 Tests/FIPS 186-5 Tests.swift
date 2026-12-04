import FIPS_186_5
import Testing

extension NIST.FIPS.`186`.`5`.ECDSA.P256 {
    @Suite
    struct Test {

        @Test(arguments: Wycheproof.tests)
        func `Wycheproof ECDSA P-256 SHA-256 vectors`(_ test: Wycheproof.Test) throws {
            let key = try PublicKey(x: hex(test.x), y: hex(test.y))
            let verified: Bool
            do {
                let signature = try Signature(rawRepresentation: hex(test.signature))
                verified = key.isValidSignature(signature, for: hex(test.message))
            } catch {
                verified = false
            }
            #expect(verified == test.valid)
        }

        static let x = hex("2927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838")
        static let y = hex("c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e")

        @Test
        func `a key is read from its uncompressed encoding and written back`() throws {
            let key = try PublicKey(uncompressed: [0x04] + Self.x + Self.y)
            #expect(key == (try PublicKey(x: Self.x, y: Self.y)))
            #expect(key.uncompressed == [0x04] + Self.x + Self.y)
            #expect(throws: Error.encoding) { try PublicKey(uncompressed: [0x03] + Self.x + Self.y) }
            #expect(throws: Error.encoding) { try PublicKey(uncompressed: [0x04] + Self.x) }
        }

        @Test
        func `a key off the curve, or with a coordinate of p or more, is refused`() {
            var y = Self.y
            y[31] ^= 1
            #expect(throws: Error.notOnCurve) { try PublicKey(x: Self.x, y: y) }
            let p = hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff")
            #expect(throws: Error.coordinate) { try PublicKey(x: p, y: Self.y) }
            #expect(throws: Error.coordinateLength(31)) { try PublicKey(x: Array(Self.x.dropFirst()), y: Self.y) }
        }

        @Test
        func `the base point is a valid key`() throws {
            let gx = hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
            let gy = hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
            #expect(throws: Never.self) { try PublicKey(x: gx, y: gy) }
        }

        @Test
        func `signature components are padded on the left and may not exceed 32 bytes`() throws {
            let signature = try Signature(r: [0x00, 0x01], s: [0x02])
            #expect(signature.r == [UInt8](repeating: 0, count: 31) + [0x01])
            #expect(signature.rawRepresentation.count == 64)
            #expect(throws: Error.signatureLength(33)) {
                try Signature(r: [UInt8](repeating: 1, count: 33), s: [1])
            }
            #expect(throws: Error.signatureLength(63)) {
                try Signature(rawRepresentation: [UInt8](repeating: 1, count: 63))
            }
        }

        @Test
        func `a hash longer than 256 bits is cut to its leftmost 256`() throws {
            // Wycheproof test 1 signs SHA-256("123400"); the same digest with bytes appended verifies the same.
            let key = try PublicKey(x: Self.x, y: Self.y)
            let test = try #require(Wycheproof.tests.first)
            let signature = try Signature(rawRepresentation: hex(test.signature))
            let digest = hex("bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca605023")
            #expect(key.isValidSignature(signature, digest: digest))
            #expect(key.isValidSignature(signature, digest: digest + [0xff, 0xff]))
            #expect(!key.isValidSignature(signature, digest: Array(digest.dropLast())))
        }
    }
}
