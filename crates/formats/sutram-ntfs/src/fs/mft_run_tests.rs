use std::cell::Cell;

use super::{DataRun, MftRunList};

thread_local! {
    static RUN_COMPARISONS: Cell<usize> = const { Cell::new(0) };
}

pub(super) fn count_run_comparison() {
    RUN_COMPARISONS.with(|count| count.set(count.get() + 1));
}

fn run(vcn: u64, len: u64, lcn: u64) -> DataRun {
    DataRun {
        vcn,
        len,
        lcn: Some(lcn),
    }
}

fn sparse(vcn: u64, len: u64) -> DataRun {
    DataRun {
        vcn,
        len,
        lcn: None,
    }
}

// The pre-optimization lookup, including its first-match and overflow behavior.
fn linear_offset(runs: &[DataRun], rec_no: u64, rec_size: u64, csz: u64) -> Option<u64> {
    let logical = rec_no.checked_mul(rec_size)?;
    let vcn = logical / csz;
    let in_run = logical % csz;
    for r in runs {
        if vcn >= r.vcn && vcn < r.vcn.saturating_add(r.len) {
            return r.lcn.and_then(|l| {
                l.saturating_mul(csz)
                    .checked_add((vcn - r.vcn).saturating_mul(csz))
                    .and_then(|o| o.checked_add(in_run))
            });
        }
    }
    None
}

fn assert_offsets(
    runs: &[DataRun],
    monotone: bool,
    rec_size: u64,
    csz: u64,
    records: impl IntoIterator<Item = u64>,
) {
    let mft = MftRunList::new(runs.to_vec());
    assert_eq!(mft.monotone, monotone, "runs: {runs:?}");
    for rec_no in records {
        assert_eq!(
            mft.record_offset(rec_no, rec_size, csz),
            linear_offset(runs, rec_no, rec_size, csz),
            "record {rec_no}, record size {rec_size}, cluster size {csz}, runs: {runs:?}"
        );
    }
}

#[test]
fn fragmented_sorted_mft_matches_linear() {
    let runs = [
        run(2, 2, 300),
        run(4, 3, 20),
        sparse(7, 2),
        run(11, 1, 44),
        run(14, 2, 1),
    ];
    // Sweep before, at and after every run boundary, including intra-cluster
    // record offsets, holes at the front and middle, and a sparse run.
    for rec_size in [1024, 4096, 8192] {
        assert_offsets(&runs, true, rec_size, 4096, 0..=72);
    }
    assert_offsets(&[], true, 1024, 4096, [0, 1, u64::MAX]);
}

#[test]
fn malformed_mft_matches_linear_in_original_order() {
    let cases: &[&[DataRun]] = &[
        &[run(10, 3, 50), run(2, 5, 20)],      // disjoint but out of order
        &[run(2, 7, 20), run(4, 2, 200)],      // nested overlap
        &[run(4, 4, 200), run(2, 5, 20)],      // out-of-order overlap
        &[sparse(2, 5), run(2, 9, 24)],        // duplicate start: sparse wins
        &[run(2, 5, u64::MAX), run(2, 9, 24)], // arithmetic failure must not fall through
        &[run(2, 5, 20), run(4, 0, 50), run(7, 1, 8)], // empty run cannot shadow coverage
        &[run(2, 0, 50), run(2, 3, 20), run(5, 0, 1)], // empty runs at boundaries
    ];
    for runs in cases {
        assert_offsets(runs, false, 1024, 4096, 0..=56);
    }
}

#[test]
fn mft_overflow_matches_linear() {
    let max = u64::MAX;
    // The exclusive VCN endpoint may equal MAX, but a saturated overflow
    // must also exclude MAX, preserving the legacy coverage rule.
    assert_offsets(&[run(max - 4, 4, 13)], true, 1, 1, max - 5..=max);
    assert_offsets(&[run(max - 4, 8, 13)], false, 1, 1, max - 5..=max);
    // Record-number multiplication may overflow before VCN lookup.
    assert_offsets(
        &[run(max - 4, 4, 13)],
        true,
        2,
        1,
        max / 2 - 2..=max / 2 + 2,
    );
    // Preserve both saturation of the LCN product and checked additions
    // of the cluster delta and intra-cluster offset.
    for lcn in [max / 4, max / 4 + 1, max] {
        assert_offsets(&[run(0, 2, lcn)], true, 1, 4, 0..=8);
    }
}

#[test]
fn sorted_mft_lookup_uses_logarithmic_run_comparisons() {
    for n in [16u64, 256, 4096] {
        let runs = (0..n).map(|i| run(2 * i, 1, i)).collect();
        let mft = MftRunList::new(runs);
        assert_eq!(RUN_COMPARISONS.with(|count| count.replace(0)), n as usize);
        // The last hit and the following gap both require n visits with
        // the original linear lookup. Allow one check for candidate coverage.
        for (vcn, expected) in [(2 * n - 2, Some(n - 1)), (2 * n - 1, None)] {
            assert_eq!(mft.record_offset(vcn, 1, 1), expected);
            let comparisons = RUN_COMPARISONS.with(|count| count.replace(0));
            assert!(
                (1..=n.ilog2() as usize + 2).contains(&comparisons),
                "{n} runs: {comparisons} comparisons"
            );
        }
    }
}
