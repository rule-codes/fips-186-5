extension NIST.FIPS.`186`.`5`.ECDSA {

    /// ECDSA over the curve P-256, whose domain parameters NIST SP 800-186 (section 3.2.1.3) gives.
    ///
    /// Only verification (section 6.4.2) is here. It handles public values alone, so it is written for
    /// correctness, not to run in constant time.
    public enum P256 {}
}
