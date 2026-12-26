//! Collects released-count observations for the DP cover evaluation.
//!
//! Usage: dp_cover_measure OUTPUT_DIR REPLICATES DRAWS
//!
//! Writes observer files holding only `{id, released}` rows and separate private files
//! holding `{id, hypothesis}`. The output directory must not exist. The manifest holds the
//! mode parameters and exact weights so that the analyzer can check them independently.

use oblivion_batcher::DpCoverSampler;
use rand::rngs::OsRng;
use rand::seq::SliceRandom;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;

const POPULATION: u64 = 1024;

/// (name, kind, epsilon numerator, epsilon denominator, shift); kind is exact, constant or dp.
const MODES: &[(&str, &str, u32, u32, u32)] = &[
    ("unpadded", "exact", 0, 0, 0),
    ("fixed_rate", "constant", 0, 0, 0),
    ("dp_eps1", "dp", 1, 1, 15),
    ("dp_eps005", "dp", 1, 20, 337),
    ("dp_eps001", "dp", 1, 100, 1843),
];

const PAIRS: &[(u64, u64)] = &[(0, 1), (8, 9), (32, 33), (128, 129), (0, 64), (0, 1024)];

fn create_new(path: &Path) -> Result<fs::File, Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    Ok(OpenOptions::new().write(true).create_new(true).open(path)?)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        return Err("usage: dp_cover_measure OUTPUT_DIR REPLICATES DRAWS".into());
    }
    let out = Path::new(&args[1]);
    if out.exists() {
        return Err("output directory already exists".into());
    }
    let replicates: u32 = args[2].parse()?;
    let draws: u32 = args[3].parse()?;
    fs::create_dir_all(out)?;

    let mut manifest = String::from("{\n  \"modes\": [\n");
    for (index, &(name, kind, num, den, shift)) in MODES.iter().enumerate() {
        let weights = if kind == "dp" {
            let sampler = DpCoverSampler::new(num, den, shift)?;
            let list: Vec<String> = sampler.weights().iter().map(u64::to_string).collect();
            format!("[{}]", list.join(", "))
        } else {
            "null".to_string()
        };
        let comma = if index + 1 == MODES.len() { "" } else { "," };
        writeln!(
            manifest,
            "    {{\"name\": \"{name}\", \"kind\": \"{kind}\", \"epsilon_num\": {num}, \
             \"epsilon_den\": {den}, \"shift\": {shift}, \"weights\": {weights}}}{comma}"
        )?;
    }
    manifest.push_str("  ],\n  \"pairs\": [\n");
    for (index, &(low, high)) in PAIRS.iter().enumerate() {
        let comma = if index + 1 == PAIRS.len() { "" } else { "," };
        writeln!(manifest, "    [{low}, {high}]{comma}")?;
    }
    writeln!(
        manifest,
        "  ],\n  \"population\": {POPULATION},\n  \"replicates\": {replicates},\n  \"draws_per_hypothesis\": {draws}\n}}"
    )?;
    let mut manifest_file = create_new(&out.join("manifest.json"))?;
    manifest_file.write_all(manifest.as_bytes())?;

    for &(name, kind, num, den, shift) in MODES {
        let sampler = if kind == "dp" {
            Some(DpCoverSampler::new(num, den, shift)?)
        } else {
            None
        };
        for &(low, high) in PAIRS {
            let pair_dir = format!("{low}-{high}");
            for replicate in 0..replicates {
                let mut rows: Vec<(u64, u64)> = Vec::with_capacity(2 * draws as usize);
                for hypothesis in [low, high] {
                    for _ in 0..draws {
                        let released = match kind {
                            "exact" => hypothesis,
                            "constant" => POPULATION,
                            _ => {
                                let cover = sampler.as_ref().ok_or("missing sampler")?.sample()?;
                                hypothesis + u64::from(cover)
                            }
                        };
                        rows.push((released, hypothesis));
                    }
                }
                rows.shuffle(&mut OsRng);
                let stem = format!("replicate-{replicate:02}.jsonl");
                let mut observer =
                    create_new(&out.join("observer").join(name).join(&pair_dir).join(&stem))?;
                let mut private =
                    create_new(&out.join("private").join(name).join(&pair_dir).join(&stem))?;
                for (id, (released, hypothesis)) in rows.iter().enumerate() {
                    writeln!(observer, "{{\"id\": {id}, \"released\": {released}}}")?;
                    writeln!(private, "{{\"id\": {id}, \"hypothesis\": {hypothesis}}}")?;
                }
            }
        }
    }
    Ok(())
}
