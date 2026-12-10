use std::collections::BTreeSet;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use crate::Violation;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Baseline {
    pub version: u32,
    pub fingerprints: BTreeSet<String>,
}

impl Baseline {
    pub fn from_violations(violations: &[Violation]) -> Self {
        Self {
            version: 1,
            fingerprints: violations.iter().map(Violation::fingerprint).collect(),
        }
    }

    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self {
                version: 1,
                fingerprints: BTreeSet::new(),
            });
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read baseline at {}", path.display()))?;
        let baseline: Self = serde_json::from_str(&raw)
            .with_context(|| format!("failed to parse baseline JSON at {}", path.display()))?;
        Ok(baseline)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let serialized = serde_json::to_string_pretty(self)?;
        std::fs::write(path, format!("{serialized}\n"))
            .with_context(|| format!("failed to write baseline to {}", path.display()))?;
        Ok(())
    }

    pub fn contains(&self, violation: &Violation) -> bool {
        self.fingerprints.contains(&violation.fingerprint())
    }
}
