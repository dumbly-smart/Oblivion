//! Measures PathOram against the recursive position-map library at three sizes.
//!
//! Usage: `cargo run --locked --release -p oblivion-store --example recursive_measure -- OUTPUT.json OPS`
//!
//! Output is a new JSON file (refused if it exists). Trusted bytes are computed from
//! each controller's own accounting, not measured from process memory. Bytes per access
//! come from the untrusted backend's trace. Latency comes from a second pass with the
//! trace disabled, on an in-process backend, so it is not a network or disk measurement.

use oblivion_store::{Config, MemoryBackend, PathOram, RecursiveOram};
use std::fs::OpenOptions;
use std::io::Write;
use std::time::Instant;

const BLOCK_BYTES: usize = 64;
const STASH_LIMIT: usize = 128;
const SIZES: [usize; 3] = [1 << 10, 1 << 14, 1 << 18];

#[derive(serde::Serialize)]
struct Row {
    blocks: usize,
    block_bytes: usize,
    stash_limit: usize,
    ops: usize,
    path_trusted_bytes: usize,
    path_trusted_components: String,
    recursive_trusted_bytes: usize,
    recursive_trusted_components: String,
    path_bytes_per_access: f64,
    recursive_bytes_per_access: f64,
    bandwidth_ratio: f64,
    path_mean_us: f64,
    recursive_mean_us: f64,
    path_p50_us: f64,
    recursive_p50_us: f64,
    recursive_levels: usize,
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Fixed sequence of (address, optional payload) so both controllers see the same
/// logical workload.
fn workload(blocks: usize, ops: usize, seed: u64) -> Vec<(usize, Option<[u8; BLOCK_BYTES]>)> {
    let mut rng = Rng(seed);
    (0..ops)
        .map(|step| {
            let address = (rng.next() % blocks as u64) as usize;
            let payload = if step % 2 == 1 {
                let mut value = [0u8; BLOCK_BYTES];
                for (i, byte) in value.iter_mut().enumerate() {
                    *byte = (rng.next() as u8) ^ (i as u8);
                }
                Some(value)
            } else {
                None
            };
            (address, payload)
        })
        .collect()
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    let index = ((sorted.len() as f64 - 1.0) * q).round() as usize;
    sorted[index]
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        return Err("usage: recursive_measure OUTPUT.json OPS".into());
    }
    let ops: usize = args[2].parse()?;
    if ops == 0 || ops > 1_000_000 {
        return Err("OPS must be between 1 and 1000000".into());
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[1])?;

    let mut rows = Vec::new();
    for &blocks in &SIZES {
        let work = workload(blocks, ops, 0x5eed_0000 ^ blocks as u64);

        // Path ORAM trusted bytes, counted with the same rule as the recursive store:
        // 8 B position entry per block, 8 B version per bucket, the configured stash
        // maximum min(S, N) x (8 + B) including headers, and a 32-byte key plus 8-byte
        // counter. PrivateStats omits the stash headers, so it is not used here.
        let config = Config::new(blocks, BLOCK_BYTES)?;
        let buckets = config.bucket_count();
        let path_trusted =
            blocks * 8 + buckets * 8 + blocks.min(STASH_LIMIT) * (8 + BLOCK_BYTES) + 40;
        let mut path = PathOram::new(config, MemoryBackend::default())?;
        path.backend_mut().take_trace();
        for (address, payload) in &work {
            match payload {
                Some(value) => path.write(*address, value)?,
                None => {
                    path.read(*address)?;
                }
            }
        }
        let path_bytes: usize = path
            .backend_mut()
            .take_trace()
            .iter()
            .map(|e| e.bytes)
            .sum();

        // Recursive: trusted = top map + per-level key, counter, version and stash bound.
        let mut recursive =
            RecursiveOram::new(blocks, BLOCK_BYTES, STASH_LIMIT, MemoryBackend::default())?;
        recursive.backend_mut().take_trace();
        let recursive_stats = recursive.stats();
        for (address, payload) in &work {
            match payload {
                Some(value) => recursive.write(*address, value)?,
                None => {
                    recursive.read(*address)?;
                }
            }
        }
        let recursive_bytes: usize = recursive
            .backend_mut()
            .take_trace()
            .iter()
            .map(|e| e.bytes)
            .sum();

        // Latency pass: trace off, same workload, fresh controllers.
        let (path_mean, path_p50) = time_path(blocks, &work)?;
        let (recursive_mean, recursive_p50) = time_recursive(blocks, &work)?;

        let path_per = path_bytes as f64 / ops as f64;
        let recursive_per = recursive_bytes as f64 / ops as f64;
        rows.push(Row {
            blocks,
            block_bytes: BLOCK_BYTES,
            stash_limit: STASH_LIMIT,
            ops,
            path_trusted_bytes: path_trusted,
            path_trusted_components: format!(
                "position map {} B + bucket versions {} B + stash maximum {} B + key/counter 40 B",
                blocks * 8,
                buckets * 8,
                blocks.min(STASH_LIMIT) * (8 + BLOCK_BYTES),
            ),
            recursive_trusted_bytes: recursive_stats.trusted_bytes,
            recursive_trusted_components: format!(
                "top map {} entries x 4 B, {} levels of key/counter/stash bound",
                recursive_stats.top_entries, recursive_stats.levels
            ),
            path_bytes_per_access: path_per,
            recursive_bytes_per_access: recursive_per,
            bandwidth_ratio: recursive_per / path_per,
            path_mean_us: path_mean,
            recursive_mean_us: recursive_mean,
            path_p50_us: path_p50,
            recursive_p50_us: recursive_p50,
            recursive_levels: recursive_stats.levels,
        });
        eprintln!("N=2^{}: done", blocks.trailing_zeros());
    }
    let json = serde_json::to_string_pretty(&rows)?;
    file.write_all(json.as_bytes())?;
    file.write_all(b"\n")?;
    println!("{json}");
    Ok(())
}

fn time_path(
    blocks: usize,
    work: &[(usize, Option<[u8; BLOCK_BYTES]>)],
) -> Result<(f64, f64), Box<dyn std::error::Error>> {
    let mut store = PathOram::new(Config::new(blocks, BLOCK_BYTES)?, MemoryBackend::default())?;
    store.backend_mut().set_tracing(false);
    let mut samples = Vec::with_capacity(work.len());
    for (address, payload) in work {
        let start = Instant::now();
        match payload {
            Some(value) => store.write(*address, value)?,
            None => {
                store.read(*address)?;
            }
        }
        samples.push(start.elapsed().as_secs_f64() * 1e6);
    }
    summarize(samples)
}

fn time_recursive(
    blocks: usize,
    work: &[(usize, Option<[u8; BLOCK_BYTES]>)],
) -> Result<(f64, f64), Box<dyn std::error::Error>> {
    let mut store = RecursiveOram::new(blocks, BLOCK_BYTES, STASH_LIMIT, MemoryBackend::default())?;
    store.backend_mut().set_tracing(false);
    let mut samples = Vec::with_capacity(work.len());
    for (address, payload) in work {
        let start = Instant::now();
        match payload {
            Some(value) => store.write(*address, value)?,
            None => {
                store.read(*address)?;
            }
        }
        samples.push(start.elapsed().as_secs_f64() * 1e6);
    }
    summarize(samples)
}

fn summarize(mut samples: Vec<f64>) -> Result<(f64, f64), Box<dyn std::error::Error>> {
    samples.sort_by(|a, b| a.total_cmp(b));
    let mean = samples.iter().sum::<f64>() / samples.len() as f64;
    Ok((mean, percentile(&samples, 0.5)))
}
