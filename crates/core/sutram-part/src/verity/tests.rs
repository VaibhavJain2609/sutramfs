use std::sync::{mpsc, Mutex};
use std::thread::ThreadId;
use std::time::Duration;

use super::*;

const BLOCK: usize = 512;
const SLOTS: usize = BLOCK / DIGEST_SIZE;
const BLOCKS: usize = SLOTS + 2;
const DATA_BYTES: usize = BLOCKS * BLOCK;

struct RecordingSource {
    bytes: Vec<u8>,
    faults: Option<(mpsc::Sender<()>, Mutex<mpsc::Receiver<()>>)>,
    reads: Mutex<Vec<(u64, ThreadId)>>,
}

impl ByteSource for RecordingSource {
    fn len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if let Some((_, later)) = &self.faults {
            if offset == 0 {
                // Let the later subtree reach its error first. A timeout makes
                // a regression to serial dispatch fail instead of hanging CI.
                later
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .map_err(io::Error::other)?;
            }
        }
        self.reads
            .lock()
            .unwrap()
            .push((offset, thread::current().id()));
        if let Some((signal, _)) = &self.faults {
            if offset == (SLOTS * BLOCK) as u64 {
                signal.send(()).map_err(io::Error::other)?;
            }
            if offset < DATA_BYTES as u64 {
                return Err(io::Error::other(format!("failed at {offset}")));
            }
        }
        self.bytes.read_at(offset, buf)
    }
}

fn fixture() -> (RecordingSource, VbmetaDescriptor) {
    let digest = hash(&Sha256::new(), &[0; BLOCK]);
    let mut leaves = [[0; BLOCK]; 2];
    for slot in leaves[0].chunks_exact_mut(DIGEST_SIZE) {
        slot.copy_from_slice(&digest);
    }
    leaves[1][..DIGEST_SIZE].copy_from_slice(&digest);
    leaves[1][DIGEST_SIZE..2 * DIGEST_SIZE].copy_from_slice(&digest);
    let mut root = [0; BLOCK];
    for (slot, leaf) in root.chunks_exact_mut(DIGEST_SIZE).zip(&leaves) {
        slot.copy_from_slice(&hash(&Sha256::new(), leaf));
    }
    let mut bytes = vec![0; DATA_BYTES];
    bytes[BLOCK] = 1;
    bytes[SLOTS * BLOCK] = 1;
    bytes.extend_from_slice(&root);
    bytes.extend(leaves.into_iter().flatten());
    let source = RecordingSource {
        bytes,
        faults: None,
        reads: Mutex::default(),
    };
    let descriptor = VbmetaDescriptor::Hashtree {
        partition_name: "system".into(),
        dm_verity_version: 1,
        image_size: DATA_BYTES as u64,
        tree_offset: DATA_BYTES as u64,
        tree_size: (3 * BLOCK) as u64,
        data_block_size: BLOCK as u32,
        hash_block_size: BLOCK as u32,
        fec_num_roots: 0,
        fec_offset: 0,
        fec_size: 0,
        hash_algorithm: "sha256".into(),
        salt_len: 0,
        salt: Vec::new(),
        root_digest_len: DIGEST_SIZE as u32,
        root_digest: hash(&Sha256::new(), &root).to_vec(),
        flags: 0,
    };
    (source, descriptor)
}

fn assert_two_workers(src: &RecordingSource) {
    let reads = src.reads.lock().unwrap();
    let caller = thread::current().id();
    assert_eq!(reads.first(), Some(&(DATA_BYTES as u64, caller)));
    assert_eq!(
        reads
            .iter()
            .filter(|(offset, _)| *offset == DATA_BYTES as u64)
            .count(),
        1
    );
    let id_at = |offset| reads.iter().find(|(off, _)| *off == offset).unwrap().1;
    let first = id_at(0);
    let second = id_at((SLOTS * BLOCK) as u64);
    assert_ne!(first, caller);
    assert_ne!(second, caller);
    assert_ne!(first, second);
}

#[test]
fn verity_forced_workers_match_serial_report() {
    let (src, descriptor) = fixture();
    let parallel = verify_verity_with_workers(&src, &descriptor, |_| 2).unwrap();
    assert_two_workers(&src);
    let serial = verify_verity_with_workers(&src, &descriptor, |_| 1).unwrap();
    assert_eq!(parallel, serial);
    assert_eq!(parallel.status, VerityStatus::Mismatch);
    assert_eq!(parallel.first_data_mismatch, Some(1));
    assert_eq!(parallel.data_mismatch_count, 2);
    assert_eq!(parallel.data_blocks_checked, BLOCKS as u64);
}

#[test]
fn verity_forced_workers_return_first_subtree_error_after_both_reads() {
    let (mut src, descriptor) = fixture();
    let (signal, later) = mpsc::channel();
    src.faults = Some((signal, Mutex::new(later)));
    let Err(FsError::Io(error)) = verify_verity_with_workers(&src, &descriptor, |_| 2) else {
        panic!("expected an I/O error from a worker");
    };
    assert_eq!(error.to_string(), "failed at 0");
    assert_two_workers(&src);
    let reads = src.reads.into_inner().unwrap();
    let data_offsets: Vec<_> = reads
        .into_iter()
        .filter_map(|(offset, _)| (offset < DATA_BYTES as u64).then_some(offset))
        .collect();
    assert_eq!(data_offsets, [(SLOTS * BLOCK) as u64, 0]);
}
