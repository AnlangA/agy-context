use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Exact decimal token count. K = 1,000 and M = 1,000,000.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct ContextSize {
    pub tokens: u32,
}

impl ContextSize {
    pub fn label(self) -> String {
        if self.tokens % 1_000_000 == 0 {
            format!("{}M", self.tokens / 1_000_000)
        } else if self.tokens % 1_000 == 0 {
            format!("{}K", self.tokens / 1_000)
        } else {
            self.tokens.to_string()
        }
    }
}

impl fmt::Display for ContextSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.label())
    }
}

impl FromStr for ContextSize {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self> {
        let value = input.trim().replace('_', "").to_ascii_uppercase();
        ensure!(!value.is_empty(), "context must not be empty");
        let (number, multiplier) = if let Some(v) = value.strip_suffix('K') {
            (v, 1_000_u64)
        } else if let Some(v) = value.strip_suffix('M') {
            (v, 1_000_000_u64)
        } else {
            (value.as_str(), 1_u64)
        };
        let parts: Vec<&str> = number.split('.').collect();
        ensure!(
            parts.len() <= 2 && !parts[0].is_empty(),
            "invalid context {input:?}; try 750K or 1000000"
        );
        ensure!(
            parts
                .iter()
                .all(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit())),
            "invalid context {input:?}"
        );
        let whole = parts[0]
            .parse::<u64>()?
            .checked_mul(multiplier)
            .ok_or_else(|| anyhow::anyhow!("context is too large"))?;
        let fractional = if parts.len() == 2 {
            let digits = u32::try_from(parts[1].len())?;
            ensure!(digits <= 6, "at most six fractional digits are supported");
            let divisor = 10_u64.pow(digits);
            let numerator = parts[1]
                .parse::<u64>()?
                .checked_mul(multiplier)
                .ok_or_else(|| anyhow::anyhow!("context is too large"))?;
            ensure!(
                numerator % divisor == 0,
                "context must be an exact whole number of tokens"
            );
            numerator / divisor
        } else {
            0
        };
        let tokens = whole
            .checked_add(fractional)
            .ok_or_else(|| anyhow::anyhow!("context is too large"))?;
        if tokens == 0 || tokens > u32::MAX as u64 {
            bail!("context must be between 1 and {} tokens", u32::MAX);
        }
        Ok(Self {
            tokens: tokens as u32,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_decimal_sizes_and_labels() {
        for (input, tokens, label) in [
            ("750k", 750_000, "750K"),
            ("1.5M", 1_500_000, "1500K"),
            ("1_000_000", 1_000_000, "1M"),
            ("123456", 123456, "123456"),
            ("0.001K", 1, "1"),
        ] {
            let size: ContextSize = input.parse().unwrap();
            assert_eq!(size.tokens, tokens);
            assert_eq!(size.label(), label);
        }
    }

    #[test]
    fn rejects_zero_fractional_tokens_and_overflow() {
        for input in [
            "0",
            "-1K",
            "1KiB",
            "NaN",
            "1.5",
            "1.2.3M",
            ".5M",
            "1.M",
            "4294967296",
            "999999999999999999999M",
            "1.0000001M",
        ] {
            assert!(input.parse::<ContextSize>().is_err(), "{input}");
        }
    }
}
