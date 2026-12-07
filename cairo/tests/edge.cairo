use pq_verifiers_cairo::wots_poseidon::{LEN, digits, valid_pub_seed, verify};
use crate::vectors::{PUB_SEED, ROOT_E0, TX_HASH, sig_e0_leaf3_tx};

#[test]
fn digits_of_zero_and_checksum() {
    let d = digits(0).span();
    assert_eq!(d.len(), LEN);
    // csum = 63 * 15 = 945 = 0x3b1
    assert_eq!(*d.at(63), 3);
    assert_eq!(*d.at(64), 0xb);
    assert_eq!(*d.at(65), 1);
}

#[test]
fn false_for_bad_lengths_and_ranges() {
    let s = sig_e0_leaf3_tx().span();
    let sig = s.slice(1, LEN);
    let path = s.slice(1 + LEN, 4);
    assert!(verify(sig, TX_HASH, 3, path, ROOT_E0, PUB_SEED, 0));
    assert!(!verify(s.slice(1, LEN - 1), TX_HASH, 3, path, ROOT_E0, PUB_SEED, 0));
    assert!(!verify(sig, TX_HASH, 3, s.slice(1 + LEN, 3), ROOT_E0, PUB_SEED, 0));
    assert!(!verify(sig, TX_HASH, 16, path, ROOT_E0, PUB_SEED, 0));
    assert!(!verify(sig, TX_HASH, 2, path, ROOT_E0, PUB_SEED, 0));
    assert!(!verify(sig, TX_HASH, 3, path, ROOT_E0, PUB_SEED, 1));
    assert!(!verify(sig, TX_HASH, 3, path, ROOT_E0 + 1, PUB_SEED, 0));
    let two_176: u256 = core::num::traits::Pow::pow(2_u256, 176);
    let big: felt252 = two_176.try_into().unwrap();
    assert!(valid_pub_seed(big - 1));
    assert!(!valid_pub_seed(big));
    assert!(!verify(sig, TX_HASH, 3, path, ROOT_E0, big, 0));
}

#[test]
fn false_for_each_tampered_value() {
    let s = sig_e0_leaf3_tx().span();
    for pos in 1..s.len() {
        let mut bad: Array<felt252> = array![];
        for i in 0..s.len() {
            bad.append(if i == pos {
                *s.at(i) + 1
            } else {
                *s.at(i)
            });
        }
        let b = bad.span();
        assert!(!verify(b.slice(1, LEN), TX_HASH, 3, b.slice(1 + LEN, 4), ROOT_E0, PUB_SEED, 0));
    }
}
