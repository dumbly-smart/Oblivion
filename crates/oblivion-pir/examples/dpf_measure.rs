//! DPF PIR timing under docs/DPF_TIMING_PROTOCOL_20261227.md.
//! In-process, single query at a time, one host. This is not a throughput, network or
//! privacy result. Correctness is checked outside the timed sections. A mismatch
//! invalidates the run.
use oblivion_pir::dpf::{DpfQueryPair, selector_mask};
use oblivion_pir::{Database, QueryPair, recover};
use rand::{Rng, RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    path::Path,
    process::Command,
    time::Instant,
};

const MAX_LOAD_BEFORE_START: f64 = 4.0;

struct Geometry {
    name: String,
    count: usize,
    record_bytes: usize,
}

struct Config {
    seed: u64,
    trials: usize,
    queries_per_trial: usize,
    geometries: Vec<Geometry>,
}

fn exact_keys(value: &serde_json::Value, keys: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    let object = value.as_object().ok_or("expected a JSON object")?;
    if object.len() != keys.len() || object.keys().any(|k| !keys.contains(&k.as_str())) {
        return Err("unexpected or missing configuration field".into());
    }
    Ok(())
}

fn integer(value: &serde_json::Value, key: &str) -> Result<u64, Box<dyn std::error::Error>> {
    Ok(value[key]
        .as_u64()
        .ok_or("configuration fields must be nonnegative integers")?)
}

fn parse_config(bytes: &[u8]) -> Result<Config, Box<dyn std::error::Error>> {
    let value: serde_json::Value = serde_json::from_slice(bytes)?;
    exact_keys(
        &value,
        &[
            "version",
            "seed",
            "trials",
            "queries_per_trial",
            "geometries",
        ],
    )?;
    if integer(&value, "version")? != 1 {
        return Err("unsupported configuration version".into());
    }
    let geometries = value["geometries"]
        .as_array()
        .ok_or("geometries must be an array")?
        .iter()
        .map(|g| {
            exact_keys(g, &["name", "count", "record_bytes"])?;
            Ok(Geometry {
                name: g["name"]
                    .as_str()
                    .ok_or("geometry name must be a string")?
                    .to_string(),
                count: usize::try_from(integer(g, "count")?)?,
                record_bytes: usize::try_from(integer(g, "record_bytes")?)?,
            })
        })
        .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
    if geometries.is_empty() {
        return Err("at least one geometry is required".into());
    }
    Ok(Config {
        seed: integer(&value, "seed")?,
        trials: usize::try_from(integer(&value, "trials")?)?,
        queries_per_trial: usize::try_from(integer(&value, "queries_per_trial")?)?,
        geometries,
    })
}

fn load_average() -> Result<f64, Box<dyn std::error::Error>> {
    let text = fs::read_to_string("/proc/loadavg")?;
    Ok(text
        .split_whitespace()
        .next()
        .ok_or("empty /proc/loadavg")?
        .parse()?)
}

fn sha256_file(path: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let bytes = fs::read(path)?;
    Ok(format!("{:x}", Sha256::digest(&bytes)))
}

fn command_text(program: &str, args: &[&str]) -> String {
    Command::new(program)
        .args(args)
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "unavailable".to_string())
}

fn allowed_cpus() -> String {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                line.strip_prefix("Cpus_allowed_list:")
                    .map(|v| v.trim().to_string())
            })
        })
        .unwrap_or_else(|| "unavailable".to_string())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let config_path = args
        .next()
        .ok_or("usage: dpf-measure <config.json> <new-output-dir>")?;
    let out_dir = args
        .next()
        .ok_or("usage: dpf-measure <config.json> <new-output-dir>")?;
    if args.next().is_some() {
        return Err("too many arguments".into());
    }

    let load_before = load_average()?;
    if load_before >= MAX_LOAD_BEFORE_START {
        return Err(format!(
            "1-minute load {load_before:.2} is not below {MAX_LOAD_BEFORE_START}; not collecting"
        )
        .into());
    }
    let config_bytes = fs::read(&config_path)?;
    let config = parse_config(&config_bytes)?;

    // fs::create_dir fails if the directory exists, so prior evidence is never overwritten.
    fs::create_dir(&out_dir)?;
    let out_path = Path::new(&out_dir);
    let mut samples = BufWriter::new(File::create(out_path.join("samples.jsonl"))?);

    let mut queries_done = 0usize;
    for (index, geometry) in config.geometries.iter().enumerate() {
        let count = geometry.count;
        let mut data_rng = ChaCha20Rng::seed_from_u64(config.seed.wrapping_add(index as u64));
        let rows: Vec<Vec<u8>> = (0..count)
            .map(|_| {
                let mut row = vec![0u8; geometry.record_bytes];
                data_rng.fill_bytes(&mut row);
                row
            })
            .collect();
        let database = Database::new(rows.clone())?;
        let mut target_rng =
            ChaCha20Rng::seed_from_u64(config.seed.wrapping_add(1_000 + index as u64));

        for trial in 0..config.trials {
            for query in 0..config.queries_per_trial {
                let target = target_rng.gen_range(0..count);

                let t = Instant::now();
                let pair = DpfQueryPair::generate(count, target)?;
                let dpf_keygen = t.elapsed().as_nanos();

                let t = Instant::now();
                let m0 = selector_mask(&pair.first, count, 0)?;
                let dpf_expand_0 = t.elapsed().as_nanos();
                let t = Instant::now();
                let m1 = selector_mask(&pair.second, count, 1)?;
                let dpf_expand_1 = t.elapsed().as_nanos();

                let t = Instant::now();
                let a0 = database.answer(&m0)?;
                let dpf_scan_0 = t.elapsed().as_nanos();
                let t = Instant::now();
                let a1 = database.answer(&m1)?;
                let dpf_scan_1 = t.elapsed().as_nanos();

                let t = Instant::now();
                let xor = QueryPair::generate(count, target)?;
                let xor_keygen = t.elapsed().as_nanos();

                let t = Instant::now();
                let x0 = database.answer(&xor.first)?;
                let xor_scan_0 = t.elapsed().as_nanos();
                let t = Instant::now();
                let x1 = database.answer(&xor.second)?;
                let xor_scan_1 = t.elapsed().as_nanos();

                // Correctness, outside the timed sections.
                if recover(&a0, &a1)? != rows[target] || recover(&x0, &x1)? != rows[target] {
                    return Err(format!(
                        "correctness mismatch in {} trial {trial} query {query}; run invalid",
                        geometry.name
                    )
                    .into());
                }

                for (phase, ns) in [
                    ("dpf_keygen", dpf_keygen),
                    ("dpf_expand_0", dpf_expand_0),
                    ("dpf_expand_1", dpf_expand_1),
                    ("dpf_scan_0", dpf_scan_0),
                    ("dpf_scan_1", dpf_scan_1),
                    ("xor_keygen", xor_keygen),
                    ("xor_scan_0", xor_scan_0),
                    ("xor_scan_1", xor_scan_1),
                ] {
                    writeln!(
                        samples,
                        "{{\"geometry\":\"{}\",\"trial\":{trial},\"query\":{query},\"phase\":\"{phase}\",\"ns\":{ns}}}",
                        geometry.name
                    )?;
                }
                queries_done += 1;
            }
        }
    }
    samples.flush()?;

    let load_after = load_average()?;
    let binary = std::env::current_exe()?;
    let metadata = serde_json::json!({
        "protocol": "docs/DPF_TIMING_PROTOCOL_20261227.md",
        "config_sha256": format!("{:x}", Sha256::digest(&config_bytes)),
        "binary_sha256": sha256_file(&binary)?,
        "git_head": command_text("git", &["rev-parse", "HEAD"]),
        "git_status_short_lines": command_text("git", &["status", "--short"]).lines().count(),
        "rustc": command_text("rustc", &["--version"]),
        "host_cpus": command_text("nproc", &["--all"]),
        "allowed_cpus": allowed_cpus(),
        "load_1min_before": load_before,
        "load_1min_after": load_after,
        "queries_collected": queries_done,
    });
    fs::write(
        out_path.join("metadata.json"),
        serde_json::to_string_pretty(&metadata)?,
    )?;
    println!("collected {queries_done} queries into {out_dir}");
    Ok(())
}
