//! Measures the opt-in ready-instance pool against per-call instantiation.
//!
//! Usage: `cargo run --locked --release -p oblivion-exec --example ready_measure -- OUTPUT.json RUNS_PER_MODULE`
//!
//! Reports, for each pool size K: guest-window time (`work_ns`), padding excess (how far
//! the published time passes the fixed deadline, which is where a refill overrun would
//! show), pool-fill cost per instance, and resident-memory change. Output is a new file.
//! Timings are wall-clock on this machine under whatever other load is present; the
//! output records the load average at start so the numbers can be read in context.

use oblivion_exec::{Class, Executor, Status};
use oblivion_store::{Config, MemoryBackend, PathOram};
use serde_json::json;
use std::fs::OpenOptions;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Instant;

const SIZES: [usize; 4] = [0, 1, 4, 16];
const MODULES: [(u32, &str, &[u8]); 3] = [
    (
        0,
        "echo",
        include_bytes!("../../../examples/wasm-functions/echo.wat"),
    ),
    (
        1,
        "sum",
        include_bytes!("../../../examples/wasm-functions/sum.wat"),
    ),
    (
        2,
        "fibonacci",
        include_bytes!("../../../examples/wasm-functions/fibonacci.wat"),
    ),
];

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|v| v.parse().ok())
        })
        .unwrap_or(0)
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let index = ((sorted.len() as f64 - 1.0) * q).round() as usize;
    sorted[index]
}

fn summary(mut values: Vec<f64>) -> serde_json::Value {
    values.sort_by(|a, b| a.total_cmp(b));
    json!({
        "n": values.len(),
        "p50": percentile(&values, 0.5),
        "p99": percentile(&values, 0.99),
        "max": values.last().copied().unwrap_or(0.0),
    })
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        return Err("usage: ready_measure OUTPUT.json RUNS_PER_MODULE".into());
    }
    let runs: usize = args[2].parse()?;
    if runs == 0 || runs > 10_000 {
        return Err("RUNS_PER_MODULE must be between 1 and 10000".into());
    }
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&args[1])?;

    let mut results = Vec::new();
    for &k in &SIZES {
        let class = Class::small();
        let deadline_ns = class.deadline_ms * 1_000_000;
        let mut executor = Executor::new(class)?;
        for (id, _, source) in MODULES {
            executor.register(id, source)?;
        }
        let rss_before = rss_kib();
        let setup_start = Instant::now();
        executor.set_ready_instances(k)?;
        let setup_ms = setup_start.elapsed().as_secs_f64() * 1e3;
        let rss_after = rss_kib();
        let instances = MODULES.len() * k;

        let state = Arc::new(Mutex::new(PathOram::new(
            Config::new(8, 64)?,
            MemoryBackend::default(),
        )?));
        let mut input = [0u8; 64];
        input[0] = 10;
        let mut work = Vec::new();
        let mut excess = Vec::new();
        let mut statuses = std::collections::BTreeMap::new();
        for _ in 0..runs {
            for (id, _, _) in MODULES {
                let result = executor.execute(id, &input, state.clone());
                *statuses
                    .entry(format!("{:?}", result.status))
                    .or_insert(0usize) += 1;
                if result.status == Status::Success {
                    work.push(result.work_ns as f64 / 1e6);
                }
                excess.push((result.total_ns as f64 - deadline_ns as f64) / 1e6);
            }
        }
        let ready_after: Vec<usize> = MODULES
            .iter()
            .map(|(id, _, _)| executor.ready_instances(*id))
            .collect();
        results.push(json!({
            "ready_per_module": k,
            "calls": runs * MODULES.len(),
            "statuses": statuses,
            "setup_ms": setup_ms,
            "setup_ms_per_instance": if instances > 0 { setup_ms / instances as f64 } else { 0.0 },
            "rss_before_kib": rss_before,
            "rss_after_setup_kib": rss_after,
            "rss_delta_kib": rss_after as i64 - rss_before as i64,
            "ready_after_calls": ready_after,
            "work_ms": summary(work),
            "padding_excess_ms": summary(excess),
        }));
        eprintln!("K={k}: done");
    }
    let report = json!({
        "deadline_ms": Class::small().deadline_ms,
        "modules": MODULES.iter().map(|(id, name, _)| json!({"id": id, "name": name})).collect::<Vec<_>>(),
        "runs_per_module": runs,
        "loadavg_at_start": load.trim(),
        "results": results,
    });
    let text = serde_json::to_string_pretty(&report)?;
    file.write_all(text.as_bytes())?;
    file.write_all(b"\n")?;
    println!("{text}");
    Ok(())
}
