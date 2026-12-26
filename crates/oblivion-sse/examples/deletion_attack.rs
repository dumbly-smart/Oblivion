//! Collector for the SSE deletion-inference study (see
//! docs/SSE_DELETION_ATTACK_PREREG_20261226.md).
//!
//! Usage:
//!   deletion_attack MODE SCHEDULE.json OBSERVER.jsonl PRIVATE.jsonl
//!
//! MODE is `leaky_control`, `protected_independent` or `protected_fixed_lag`.
//! The schedule is private input. The observer file contains only what the
//! server would see: updates (address, ciphertext, version, and in
//! `leaky_control` only the operation bit) and searches (tag and matching
//! addresses in counter order). Truth goes only to PRIVATE.jsonl. Both output
//! files are created exclusively and the program refuses to overwrite them.

use std::{
    collections::BTreeSet,
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    process::ExitCode,
};

use oblivion_sse::{DeletableClient, Limits, Server};
use serde_json::{Value, json};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn create_new(path: &str) -> Result<BufWriter<File>, String> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| format!("cannot create {path} exclusively: {error}"))?;
    Ok(BufWriter::new(file))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        return Err(
            "usage: deletion_attack MODE SCHEDULE.json OBSERVER.jsonl PRIVATE.jsonl".into(),
        );
    }
    let mode = args[1].as_str();
    let leaky = match mode {
        "leaky_control" => true,
        "protected_independent" | "protected_fixed_lag" => false,
        _ => return Err(format!("unknown mode {mode}")),
    };
    let schedule: Value = serde_json::from_slice(
        &std::fs::read(&args[2]).map_err(|error| format!("cannot read schedule: {error}"))?,
    )
    .map_err(|error| format!("invalid schedule JSON: {error}"))?;
    let updates = schedule["updates"]
        .as_array()
        .ok_or("schedule has no updates array")?;
    let baseline_ms = schedule["baseline_search_ms"]
        .as_u64()
        .ok_or("missing baseline_search_ms")?;
    let final_ms = schedule["final_search_ms"]
        .as_u64()
        .ok_or("missing final_search_ms")?;

    let mut observer = create_new(&args[3])?;
    let mut private = create_new(&args[4])?;

    let mut client = DeletableClient::new(Limits::default()).map_err(|e| e.to_string())?;
    let mut server =
        Server::new(client.index_id(), Limits::default()).map_err(|e| e.to_string())?;
    let mut live: BTreeSet<u64> = BTreeSet::new();

    // Build the event list: updates plus the two searches on target.
    enum Event<'a> {
        Update(&'a Value),
        Search(u64),
    }
    let mut events: Vec<(u64, Event)> = updates
        .iter()
        .map(|row| (row["t_ms"].as_u64().unwrap_or(u64::MAX), Event::Update(row)))
        .collect();
    events.push((baseline_ms, Event::Search(baseline_ms)));
    events.push((final_ms, Event::Search(final_ms)));
    events.sort_by_key(|(t, _)| *t);
    if events.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err("two events share a time".into());
    }

    for (seq, (_, event)) in (0_u64..).zip(events) {
        match event {
            Event::Update(row) => {
                let t_ms = row["t_ms"].as_u64().ok_or("bad t_ms")?;
                let keyword = row["keyword"].as_str().ok_or("bad keyword")?;
                let operation = row["operation"].as_str().ok_or("bad operation")?;
                let identifier = row["identifier"].as_u64().ok_or("bad identifier")?;
                let is_delete = operation == "delete";
                let request = if is_delete {
                    client.prepare_delete(keyword.as_bytes(), identifier)
                } else {
                    client.prepare_add(keyword.as_bytes(), identifier)
                }
                .map_err(|e| format!("prepare failed at seq {seq}: {e}"))?;
                let address = request.address;
                let ciphertext = hex(&request.ciphertext);
                let version = request.version;
                let ack = server
                    .insert(request)
                    .map_err(|e| format!("server rejected update at seq {seq}: {e}"))?;
                client
                    .finish_update(ack)
                    .map_err(|e| format!("finish failed at seq {seq}: {e}"))?;
                if keyword == "target" {
                    if is_delete {
                        live.remove(&identifier);
                    } else {
                        live.insert(identifier);
                    }
                }
                let mut observed = json!({
                    "event": "update",
                    "seq": seq,
                    "t_ms": t_ms,
                    "address": hex(&address),
                    "ciphertext": ciphertext,
                    "version": version,
                });
                if leaky {
                    observed["operation"] = json!(if is_delete { 1 } else { 0 });
                }
                writeln!(observer, "{observed}").map_err(|e| e.to_string())?;
                let truth = json!({
                    "seq": seq,
                    "t_ms": t_ms,
                    "keyword": keyword,
                    "operation": operation,
                    "identifier": identifier,
                    "address": hex(&address),
                });
                writeln!(private, "{truth}").map_err(|e| e.to_string())?;
            }
            Event::Search(t_ms) => {
                let (snapshot, request) = client
                    .prepare_search(b"target")
                    .map_err(|e| format!("search prepare failed: {e}"))?;
                let tag = hex(&request.tag);
                let response = server
                    .search(&request)
                    .map_err(|e| format!("search failed: {e}"))?;
                let addresses: Vec<String> = response
                    .entries
                    .iter()
                    .map(|entry| hex(&entry.address))
                    .collect();
                let got = client
                    .finish_search(&snapshot, response)
                    .map_err(|e| format!("search result rejected: {e}"))?;
                let expected: Vec<u64> = live.iter().copied().collect();
                if got != expected {
                    return Err(format!(
                        "search at {t_ms} returned {} identifiers, expected {}",
                        got.len(),
                        expected.len()
                    ));
                }
                let observed = json!({
                    "event": "search",
                    "seq": seq,
                    "t_ms": t_ms,
                    "tag": tag,
                    "addresses": addresses,
                });
                writeln!(observer, "{observed}").map_err(|e| e.to_string())?;
                let truth = json!({
                    "seq": seq,
                    "t_ms": t_ms,
                    "event": "search",
                    "live_identifiers": expected,
                });
                writeln!(private, "{truth}").map_err(|e| e.to_string())?;
            }
        }
    }
    observer.flush().map_err(|e| e.to_string())?;
    private.flush().map_err(|e| e.to_string())?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("deletion_attack: {message}");
            ExitCode::from(2)
        }
    }
}
