// SPDX-License-Identifier: Apache-2.0
//! A set of CPUs, in the list form of the kernel (`0-3,7`) and in the
//! hexadecimal mask form of `/proc/irq/*` (`00000000,000000ff`).

use std::collections::BTreeSet;
use std::fmt;
use std::io;

/// The most CPUs a list may name (the kernel's `NR_CPUS` maximum).
const MAX_CPUS: u32 = 8192;

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CpuSet(BTreeSet<u32>);

impl CpuSet {
    /// The CPUs of a list (`0-3,7`; empty or blank is none).
    pub fn parse(list: &str) -> io::Result<Self> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{list:?} is not a list of CPUs"),
            )
        };
        let mut set = BTreeSet::new();
        for part in list.trim().split(',').filter(|p| !p.is_empty()) {
            let (a, b) = match part.split_once('-') {
                Some((a, b)) => (a, b),
                None => (part, part),
            };
            let a: u32 = a.parse().map_err(|_| invalid())?;
            let b: u32 = b.parse().map_err(|_| invalid())?;
            if a > b || b >= MAX_CPUS {
                return Err(invalid());
            }
            set.extend(a..=b);
        }
        Ok(Self(set))
    }

    pub fn of(cpus: impl IntoIterator<Item = u32>) -> Self {
        Self(cpus.into_iter().collect())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn first(&self) -> Option<u32> {
        self.0.first().copied()
    }

    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.0.iter().copied()
    }

    pub fn contains(&self, cpu: u32) -> bool {
        self.0.contains(&cpu)
    }

    pub fn union(&self, other: &Self) -> Self {
        Self(self.0.union(&other.0).copied().collect())
    }

    pub fn difference(&self, other: &Self) -> Self {
        Self(self.0.difference(&other.0).copied().collect())
    }

    pub fn intersection(&self, other: &Self) -> Self {
        Self(self.0.intersection(&other.0).copied().collect())
    }

    pub fn is_subset(&self, other: &Self) -> bool {
        self.0.is_subset(&other.0)
    }
}

impl fmt::Display for CpuSet {
    /// The list form, with ranges: `0-3,7`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut it = self.0.iter().copied().peekable();
        let mut first = true;
        while let Some(a) = it.next() {
            let mut b = a;
            while it.peek() == Some(&(b + 1)) {
                b += 1;
                it.next();
            }
            if !first {
                f.write_str(",")?;
            }
            first = false;
            if a == b {
                write!(f, "{a}")?;
            } else {
                write!(f, "{a}-{b}")?;
            }
        }
        Ok(())
    }
}

impl TryFrom<String> for CpuSet {
    type Error = io::Error;
    fn try_from(s: String) -> io::Result<Self> {
        Self::parse(&s)
    }
}

impl From<CpuSet> for String {
    fn from(c: CpuSet) -> String {
        c.to_string()
    }
}

/// A mask of CPUs as `/proc/irq/default_smp_affinity` shows it: bit `n` of
/// byte `n / 8`, written with as many hexadecimal digits as it was read
/// with (the kernel's width, that of its CPUs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mask {
    bytes: Vec<u8>,
    digits: usize,
}

impl Mask {
    /// The mask of the text `ff` or `1,ffffffff` (groups of eight
    /// hexadecimal digits, the highest first).
    pub fn parse(text: &str) -> io::Result<Self> {
        let digits: String = text.trim().chars().filter(|c| *c != ',').collect();
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{text:?} is not a mask of CPUs"),
            )
        };
        if digits.is_empty() || !digits.is_ascii() {
            return Err(invalid());
        }
        let padded = if digits.len() % 2 == 1 {
            format!("0{digits}")
        } else {
            digits.clone()
        };
        let mut bytes = Vec::with_capacity(padded.len() / 2);
        for i in (0..padded.len()).step_by(2) {
            bytes.push(u8::from_str_radix(&padded[i..i + 2], 16).map_err(|_| invalid())?);
        }
        bytes.reverse();
        Ok(Self {
            bytes,
            digits: digits.len(),
        })
    }

    /// Every CPU of the mask is set.
    pub fn all_set(&self) -> bool {
        // (the highest byte may be the CPUs that are there only: 0x0f, 0x3f)
        self.bytes.iter().all(|b| b & b.wrapping_add(1) == 0)
    }

    fn set(&mut self, cpu: u32, on: bool) {
        let byte = cpu as usize / 8;
        if byte >= self.bytes.len() {
            self.bytes.resize(byte + 1, 0);
        }
        self.digits = self.digits.max(cpu as usize / 4 + 1);
        let bit = 1u8 << (cpu % 8);
        if on {
            self.bytes[byte] |= bit;
        } else {
            self.bytes[byte] &= !bit;
        }
    }

    /// The mask with `cpus` set (`on`) or cleared, and its inverse in the
    /// same width (the CPUs irqbalance is to keep the IRQs off), as CRI-O
    /// computes them.
    pub fn with(&self, cpus: &CpuSet, on: bool) -> (Mask, Mask) {
        let mut mask = self.clone();
        for cpu in cpus.iter() {
            mask.set(cpu, on);
        }
        let bits = mask.digits * 4;
        let bytes = mask
            .bytes
            .iter()
            .enumerate()
            .map(|(i, b)| {
                let kept = bits.saturating_sub(i * 8).min(8);
                !b & ((1u16 << kept) - 1) as u8
            })
            .collect();
        let inverse = Mask {
            bytes,
            digits: mask.digits,
        };
        (mask, inverse)
    }
}

impl fmt::Display for Mask {
    /// Its digits, the highest first, in groups of eight separated by
    /// commas.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex: String = self
            .bytes
            .iter()
            .rev()
            .map(|b| format!("{b:02x}"))
            .collect();
        let hex = &hex[hex.len() - self.digits.min(hex.len())..];
        let first = match hex.len() % 8 {
            0 => 8.min(hex.len()),
            n => n,
        };
        f.write_str(&hex[..first])?;
        for group in hex.as_bytes()[first..].chunks(8) {
            f.write_str(",")?;
            f.write_str(std::str::from_utf8(group).map_err(|_| fmt::Error)?)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_of_cpus_is_read_and_written_with_ranges() {
        let s = CpuSet::parse("0-3,7,9-10").unwrap();
        assert_eq!(s.to_string(), "0-3,7,9-10");
        assert_eq!(s.len(), 7);
        assert_eq!(CpuSet::parse("3,1,2").unwrap().to_string(), "1-3");
        assert!(CpuSet::parse("").unwrap().is_empty());
        assert!(CpuSet::parse(" \n").unwrap().is_empty());
        for bad in ["a", "3-1", "1-", "-1", "1,,x", "99999"] {
            assert!(CpuSet::parse(bad).is_err(), "{bad}");
        }
        let a = CpuSet::parse("0-3").unwrap();
        let b = CpuSet::parse("2-5").unwrap();
        assert_eq!(a.union(&b).to_string(), "0-5");
        assert_eq!(a.difference(&b).to_string(), "0-1");
        assert_eq!(a.intersection(&b).to_string(), "2-3");
        assert_eq!(b.first(), Some(2));
    }

    #[test]
    fn a_mask_is_read_and_written_in_words() {
        let m = Mask::parse("ff\n").unwrap();
        assert!(m.all_set());
        assert_eq!(m.to_string(), "ff");
        let (cleared, banned) = m.with(&CpuSet::parse("2-3").unwrap(), false);
        assert_eq!(cleared.to_string(), "f3");
        assert_eq!(banned.to_string(), "0c");
        assert!(!cleared.all_set());
        let (set, banned) = cleared.with(&CpuSet::parse("2-3").unwrap(), true);
        assert_eq!(set.to_string(), "ff");
        assert_eq!(banned.to_string(), "00");
        let wide = Mask::parse("00000001,ffffffff").unwrap();
        assert_eq!(wide.to_string(), "00000001,ffffffff");
        assert!(wide.all_set());
        let (cleared, banned) = wide.with(&CpuSet::parse("32").unwrap(), false);
        assert_eq!(cleared.to_string(), "00000000,ffffffff");
        assert_eq!(banned.to_string(), "ffffffff,00000000");
        let (_, banned) = Mask::parse("1,ffffffff")
            .unwrap()
            .with(&CpuSet::of([0]), false);
        assert_eq!(banned.to_string(), "e,00000001");
        // (the inverse of an odd width stays in it)
        let (_, banned) = Mask::parse("f").unwrap().with(&CpuSet::of([1]), false);
        assert_eq!(banned.to_string(), "2");
        // (a CPU past the text widens the mask)
        let (grown, _) = Mask::parse("f").unwrap().with(&CpuSet::of([40]), true);
        assert_eq!(grown.to_string(), "100,0000000f");
        assert!(Mask::parse("").is_err());
        assert!(Mask::parse("xy").is_err());
        assert!(Mask::parse("0f").unwrap().all_set());
        assert!(!Mask::parse("0d").unwrap().all_set());
    }
}
