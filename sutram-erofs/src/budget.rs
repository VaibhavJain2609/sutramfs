use sutram_fs::{FsError, Result};

pub(crate) struct WalkWork {
    // Another name for the same inode may repeat its provenance mapping work.
    pub(crate) traversal: WalkBudget,
    // Keep optional lenient previews from using up the traversal budget.
    // A compressed cluster costs one unit per 512 input/output bytes, plus
    // index lookups, so this budget permits at most 64 MiB of cluster work.
    pub(crate) compressed_previews: WalkBudget,
}

impl WalkWork {
    pub(crate) fn new(traversal_limit: u64) -> Self {
        Self {
            traversal: WalkBudget::new(traversal_limit),
            compressed_previews: WalkBudget::new(128 * 1024),
        }
    }
}

pub(crate) struct WalkBudget {
    remaining: u64,
    exhausted: bool,
}

impl WalkBudget {
    pub(crate) const LIMIT: u64 = 4_000_000;

    pub(crate) fn new(remaining: u64) -> Self {
        Self {
            remaining,
            exhausted: false,
        }
    }

    pub(crate) fn charge(&mut self, offset: u64) -> Result<()> {
        self.charge_units(offset, 1)
    }

    pub(crate) fn charge_units(&mut self, offset: u64, units: u64) -> Result<()> {
        match self.remaining.checked_sub(units) {
            Some(remaining) => {
                self.remaining = remaining;
                Ok(())
            }
            None => {
                self.exhausted = true;
                Err(FsError::unsupported(format!(
                    "EROFS walk work limit reached at {offset:#x}"
                )))
            }
        }
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.exhausted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_attempt_to_exceed_the_budget_marks_it_exhausted() {
        let mut budget = WalkBudget::new(2);
        assert!(budget.charge(0).is_ok());
        assert!(budget.charge(0).is_ok());
        assert!(!budget.exhausted());
        assert!(matches!(budget.charge(0), Err(FsError::Unsupported { .. })));
        assert!(budget.exhausted());
    }
}
