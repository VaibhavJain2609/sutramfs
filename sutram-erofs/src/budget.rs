use sutram_fs::{FsError, Result};

// Charge directory blocks, dirents, inode decodes and file-map segments to
// one walk. In particular, another name for the same inode is not free:
// producing its own provenance may repeat all of the mapping work.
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
        match self.remaining.checked_sub(1) {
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
