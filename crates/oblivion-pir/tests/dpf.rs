//! Two-server DPF PIR: exhaustive small-domain checks, boundary checks at large sizes,
//! typed rejection of bad input, and exact message lengths. The non-collusion and
//! computational assumptions are stated in `docs/SECURITY_ASSUMPTIONS.md`.

use oblivion_pir::dpf::{DpfQueryPair, answer, query_len, selector_mask};
use oblivion_pir::{Database, Error, MAX_RECORDS, QueryPair, recover};

fn records(count: usize, bytes: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|i| {
            (0..bytes)
                .map(|j| (i.wrapping_mul(31) ^ j.wrapping_mul(7) ^ 0x5a) as u8)
                .collect()
        })
        .collect()
}

/// The XOR of the two expanded masks must be exactly the unit vector for `target`,
/// including the zero padding bits after the last record.
fn assert_unit_vector(count: usize, target: usize, first: &[u8], second: &[u8]) {
    let m0 = selector_mask(first, count, 0).unwrap();
    let m1 = selector_mask(second, count, 1).unwrap();
    assert_eq!(m0.len(), count.div_ceil(8));
    let combined: Vec<u8> = m0.iter().zip(&m1).map(|(a, b)| a ^ b).collect();
    let mut expected = vec![0u8; count.div_ceil(8)];
    expected[target / 8] |= 1 << (target % 8);
    assert_eq!(combined, expected, "count {count} target {target}");
}

#[test]
fn every_target_expands_to_the_unit_vector_on_small_domains() {
    for count in [1, 2, 5, 127, 128, 129, 255, 256, 257, 512, 513, 1024] {
        for target in 0..count {
            let pair = DpfQueryPair::generate(count, target).unwrap();
            assert_unit_vector(count, target, &pair.first, &pair.second);
        }
    }
}

#[test]
fn answers_recover_the_stored_record_and_match_the_xor_scheme() {
    for count in [1, 5, 129, 513, 1024] {
        let rows = records(count, 3);
        let database = Database::new(rows.clone()).unwrap();
        for (target, row) in rows.iter().enumerate() {
            let pair = DpfQueryPair::generate(count, target).unwrap();
            let a0 = answer(&database, &pair.first, 0).unwrap();
            let a1 = answer(&database, &pair.second, 1).unwrap();
            let recovered = recover(&a0, &a1).unwrap();
            assert_eq!(&recovered, row, "count {count} target {target}");

            let xor = QueryPair::generate(count, target).unwrap();
            let x0 = database.answer(&xor.first).unwrap();
            let x1 = database.answer(&xor.second).unwrap();
            assert_eq!(recovered, recover(&x0, &x1).unwrap());
        }
    }
}

#[test]
fn large_domains_recover_first_last_and_block_boundary_records() {
    for (count, bytes) in [(10_000usize, 8usize), (1_000_000, 1)] {
        let rows = records(count, bytes);
        let database = Database::new(rows.clone()).unwrap();
        let mut targets = vec![0, 1, 127, 128, 129, count / 2, count - 1];
        targets.sort_unstable();
        targets.dedup();
        for target in targets {
            let pair = DpfQueryPair::generate(count, target).unwrap();
            assert_unit_vector(count, target, &pair.first, &pair.second);
            let a0 = answer(&database, &pair.first, 0).unwrap();
            let a1 = answer(&database, &pair.second, 1).unwrap();
            assert_eq!(recover(&a0, &a1).unwrap(), rows[target]);
        }
    }
}

#[test]
fn rejects_invalid_geometry_index_and_party_with_typed_errors() {
    assert!(matches!(DpfQueryPair::generate(0, 0), Err(Error::Database)));
    assert!(matches!(
        DpfQueryPair::generate(MAX_RECORDS + 1, 0),
        Err(Error::Database)
    ));
    assert!(matches!(DpfQueryPair::generate(10, 10), Err(Error::Index)));
    assert!(matches!(query_len(0), Err(Error::Database)));
    assert!(matches!(query_len(MAX_RECORDS + 1), Err(Error::Database)));
    assert!(matches!(selector_mask(&[], 0, 0), Err(Error::Database)));

    let pair = DpfQueryPair::generate(10, 3).unwrap();
    assert!(matches!(
        selector_mask(&pair.first, 10, 2),
        Err(Error::Shape)
    ));
}

#[test]
fn message_lengths_match_the_planned_table() {
    let table = [
        (5usize, 65usize),
        (64, 65),
        (1_024, 97),
        (10_000, 162),
        (100_000, 211),
        (1_000_000, 260),
    ];
    for (count, bytes) in table {
        assert_eq!(query_len(count).unwrap(), bytes, "count {count}");
    }
    for count in [5usize, 1_024, 10_000] {
        let pair = DpfQueryPair::generate(count, count - 1).unwrap();
        assert_eq!(pair.first.len(), query_len(count).unwrap());
        assert_eq!(pair.second.len(), query_len(count).unwrap());
    }
}

#[test]
fn dpf_query_is_smaller_than_basic_xor_from_777_records() {
    assert!(query_len(777).unwrap() < 777usize.div_ceil(8));
    assert!(query_len(776).unwrap() >= 776usize.div_ceil(8));
}

#[test]
fn both_keys_share_nonce_and_public_share_but_not_seed() {
    let a = DpfQueryPair::generate(1_024, 500).unwrap();
    let b = DpfQueryPair::generate(1_024, 500).unwrap();
    assert_eq!(a.first[..16], a.second[..16]);
    assert_eq!(a.first[32..], a.second[32..]);
    assert_ne!(a.first[..16], b.first[..16], "nonce must be fresh");
    assert_ne!(a.first[16..32], a.second[16..32], "seeds must differ");
}

#[test]
fn malformed_messages_are_rejected_without_panicking() {
    let pair = DpfQueryPair::generate(1_024, 300).unwrap();
    let len = pair.first.len();

    assert!(matches!(selector_mask(&[], 1_024, 0), Err(Error::Shape)));
    assert!(matches!(
        selector_mask(&pair.first[..len - 1], 1_024, 0),
        Err(Error::Shape)
    ));
    let mut extended = pair.first.clone();
    extended.push(0);
    assert!(matches!(
        selector_mask(&extended, 1_024, 0),
        Err(Error::Shape)
    ));

    // A key for another geometry has the wrong length and is rejected before parsing.
    let other = DpfQueryPair::generate(5, 1).unwrap();
    assert!(matches!(
        selector_mask(&other.first, 1_024, 0),
        Err(Error::Shape)
    ));

    // Nonzero unused control bits (bits 6 and 7 of the first control byte, for 3 levels).
    let mut dirty = pair.first.clone();
    dirty[32] |= 0b0100_0000;
    assert!(matches!(selector_mask(&dirty, 1_024, 0), Err(Error::Shape)));
}

#[test]
fn swapped_parties_do_not_expand_to_the_unit_vector() {
    // Pins the mapping: `first` belongs to party 0 and `second` to party 1. With the
    // keys swapped, the XOR is not the unit vector for any target.
    let count = 1_024;
    for target in 0..count {
        let pair = DpfQueryPair::generate(count, target).unwrap();
        let m0 = selector_mask(&pair.second, count, 0).unwrap();
        let m1 = selector_mask(&pair.first, count, 1).unwrap();
        let combined: Vec<u8> = m0.iter().zip(&m1).map(|(a, b)| a ^ b).collect();
        let mut unit = vec![0u8; count.div_ceil(8)];
        unit[target / 8] |= 1 << (target % 8);
        assert_ne!(combined, unit, "target {target}");
    }
}

#[test]
fn every_single_bit_flip_either_expands_or_is_rejected_without_panicking() {
    // One server cannot recognise a flipped bit of the right length. The test checks only
    // that evaluation never panics. Detection comes from authenticated transport and
    // pins on recovered records, not from this function.
    let count = 1_024;
    let pair = DpfQueryPair::generate(count, 300).unwrap();
    for (message, party) in [(&pair.first, 0usize), (&pair.second, 1usize)] {
        for position in 0..message.len() {
            for bit in 0..8 {
                let mut corrupted = message.clone();
                corrupted[position] ^= 1 << bit;
                match selector_mask(&corrupted, count, party) {
                    Ok(mask) => assert_eq!(mask.len(), count.div_ceil(8)),
                    Err(error) => assert!(matches!(error, Error::Shape | Error::Dpf)),
                }
            }
        }
    }
}
