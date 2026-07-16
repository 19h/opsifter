/// Small, deterministic pseudo-random generator used to avoid a `rand` dependency.
///
/// `SplitMix64` has a 2^64 period and is suitable for search-space sampling. It is
/// not a cryptographic generator; sandsifter does not require unpredictability.
#[derive(Clone, Copy, Debug)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    #[must_use]
    pub const fn state(self) -> u64 {
        self.state
    }

    #[must_use]
    pub const fn from_state(state: u64) -> Self {
        Self { state }
    }

    #[must_use]
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.state;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }

    #[must_use]
    pub fn next_u128(&mut self) -> u128 {
        (u128::from(self.next_u64()) << 64) | u128::from(self.next_u64())
    }

    /// Uniform sample from `[0, upper)` using rejection to remove modulo bias.
    ///
    /// # Panics
    ///
    /// Panics if `upper` is zero.
    #[must_use]
    pub fn below(&mut self, upper: u128) -> u128 {
        assert!(upper > 0, "random upper bound must be nonzero");
        let threshold = upper.wrapping_neg() % upper;
        loop {
            let value = self.next_u128();
            if value >= threshold {
                return value % upper;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_is_reproducible() {
        let mut first = SplitMix64::new(0x1234);
        let mut second = SplitMix64::new(0x1234);
        for _ in 0..100 {
            assert_eq!(first.next_u64(), second.next_u64());
        }
    }

    #[test]
    fn bounded_values_stay_in_range() {
        let mut rng = SplitMix64::new(7);
        for upper in [1, 2, 3, 255, 256, 257, (1_u128 << 120) - 1] {
            for _ in 0..100 {
                assert!(rng.below(upper) < upper);
            }
        }
    }
}
