//! Step 2 of the DPF plan: the published IDPF vector `IdpfBBCGGI21_0.json`, from
//! prio 0.18.1 (MPL-2.0; copied as test data, SHA-256
//! `ba94344f7b32d479d0c0c29c12305ab75759279bf65abfb85a848339517c4087`, the same as
//! `test_vec/IdpfBBCGGI21_0.json` in cfrg/draft-irtf-cfrg-vdaf at e1d1e1c38).
//!
//! The vector uses prime-field values, so it is decoded with prio's own field types.
//! This checks the vendored evaluation against the published output on every prefix of
//! every level. Key generation is not checked here because prio's seeded generator is
//! private. Rerun this test after any change of the prio version.

use prio::codec::{Decode, ParameterizedDecode};
use prio::field::{Field64, Field255, FieldElement};
use prio::idpf::{Idpf, IdpfInput, IdpfOutputShare, IdpfPublicShare, NoCache};
use prio::vdaf::poplar1::Poplar1IdpfValue;
use prio::vdaf::xof::Seed;

type Inner = Poplar1IdpfValue<Field64>;
type Leaf = Poplar1IdpfValue<Field255>;

fn unhex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn decimal_field255(text: &str) -> Field255 {
    text.bytes().fold(Field255::zero(), |acc, digit| {
        acc * Field255::from(10u64) + Field255::from(u64::from(digit - b'0'))
    })
}

#[test]
fn published_vector_matches_on_every_prefix_of_every_level() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("data/idpf_bbcggi21_0.json")).unwrap();
    let bits = vector["bits"].as_u64().unwrap() as usize;
    let alpha: Vec<bool> = vector["alpha"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b.as_bool().unwrap())
        .collect();
    assert_eq!(alpha.len(), bits);

    let inner_values: Vec<Inner> = vector["beta_inner"]
        .as_array()
        .unwrap()
        .iter()
        .map(|pair| {
            Inner::new([
                Field64::from(pair[0].as_str().unwrap().parse::<u64>().unwrap()),
                Field64::from(pair[1].as_str().unwrap().parse::<u64>().unwrap()),
            ])
        })
        .collect();
    assert_eq!(inner_values.len(), bits - 1);

    let leaf_pair = vector["beta_leaf"].as_array().unwrap();
    let leaf_value = Leaf::new([
        decimal_field255(leaf_pair[0].as_str().unwrap()),
        decimal_field255(leaf_pair[1].as_str().unwrap()),
    ]);

    let keys = vector["keys"].as_array().unwrap();
    let seeds = [
        Seed::<16>::get_decoded(&unhex(keys[0].as_str().unwrap())).unwrap(),
        Seed::<16>::get_decoded(&unhex(keys[1].as_str().unwrap())).unwrap(),
    ];
    let public_bytes = unhex(vector["public_share"].as_str().unwrap());
    let ctx = unhex(vector["ctx"].as_str().unwrap());
    let nonce = unhex(vector["nonce"].as_str().unwrap());

    let public = IdpfPublicShare::<Inner, Leaf>::get_decoded_with_param(&bits, &public_bytes)
        .expect("published public share decodes");
    let idpf = Idpf::<Inner, Leaf>::new((), ());

    for level in 1..=bits {
        for prefix_value in 0..(1u64 << level) {
            let prefix_bits: Vec<bool> = (0..level)
                .map(|k| (prefix_value >> (level - 1 - k)) & 1 == 1)
                .collect();
            let prefix = IdpfInput::from_bools(&prefix_bits);
            let share0 = idpf
                .eval(
                    0,
                    &public,
                    &seeds[0],
                    &prefix,
                    &ctx,
                    &nonce,
                    &mut NoCache::new(),
                )
                .unwrap();
            let share1 = idpf
                .eval(
                    1,
                    &public,
                    &seeds[1],
                    &prefix,
                    &ctx,
                    &nonce,
                    &mut NoCache::new(),
                )
                .unwrap();
            let merged = share0.merge(share1).unwrap();

            let on_path = prefix_bits == alpha[..level];
            let expected = match (on_path, level == bits) {
                (true, false) => IdpfOutputShare::Inner(inner_values[level - 1]),
                (true, true) => IdpfOutputShare::Leaf(leaf_value),
                (false, false) => IdpfOutputShare::Inner(Inner::new([Field64::zero(); 2])),
                (false, true) => IdpfOutputShare::Leaf(Leaf::new([Field255::zero(); 2])),
            };
            assert!(
                merged == expected,
                "vector mismatch at level {level}, prefix {prefix_value}, on_path {on_path}"
            );
        }
    }
}
