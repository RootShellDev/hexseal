//! Password generator using the OS CSPRNG with unbiased rejection sampling.

use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

const LOWER: &str = "abcdefghijkmnopqrstuvwxyz";
const UPPER: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &str = "23456789";
const SYMBOLS: &str = "!#$%&*+-=?@^_~.:;";

#[derive(Debug, Clone, Copy)]
pub struct GenOptions {
    pub length: usize,
    pub upper: bool,
    pub digits: bool,
    pub symbols: bool,
}

fn pick(n: usize) -> usize {
    // Rejection sampling avoids modulo bias.
    let zone = u32::MAX - (u32::MAX % n as u32);
    loop {
        let v = OsRng.next_u32();
        if v < zone {
            return (v % n as u32) as usize;
        }
    }
}

pub fn generate(opts: GenOptions) -> Zeroizing<String> {
    let length = opts.length.clamp(12, 128);
    let mut sets: Vec<&str> = vec![LOWER];
    if opts.upper {
        sets.push(UPPER);
    }
    if opts.digits {
        sets.push(DIGITS);
    }
    if opts.symbols {
        sets.push(SYMBOLS);
    }
    let all: Vec<char> = sets.concat().chars().collect();
    loop {
        let pw: Zeroizing<String> = Zeroizing::new((0..length).map(|_| all[pick(all.len())]).collect());
        // Guarantee at least one character from every selected class.
        if sets.iter().all(|s| pw.chars().any(|c| s.contains(c))) {
            return pw;
        }
    }
}

/// Entropy in bits of a generated password with these options.
pub fn entropy_bits(opts: GenOptions) -> f64 {
    let mut n = LOWER.len();
    if opts.upper {
        n += UPPER.len();
    }
    if opts.digits {
        n += DIGITS.len();
    }
    if opts.symbols {
        n += SYMBOLS.len();
    }
    opts.length.clamp(12, 128) as f64 * (n as f64).log2()
}
