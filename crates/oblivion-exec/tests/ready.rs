//! Opt-in single-use ready instances. Default 0 must match per-call behaviour.

use oblivion_exec::{Class, Executor, MAX_READY_INSTANCES, Status};
use oblivion_store::{Config, MemoryBackend, PathOram};
use std::sync::{Arc, Mutex};

const TRAP: &[u8] = br#"(module (memory (export "memory") 1)
  (func (export "invoke") (param i32 i32 i32 i32) (result i32) unreachable))"#;

/// Reads byte 1000, returns it, then writes 171 there. A carried-over write would make
/// the next call return 171.
const PROBE: &[u8] = br#"(module (memory (export "memory") 1)
  (func (export "invoke") (param i32 i32 i32 i32) (result i32)
    (i32.store8 (i32.const 32768) (i32.load8_u (i32.const 1000)))
    (i32.store8 (i32.const 1000) (i32.const 171))
    (i32.const 1)))"#;

fn storage() -> Arc<Mutex<PathOram<MemoryBackend>>> {
    Arc::new(Mutex::new(
        PathOram::new(Config::new(8, 64).unwrap(), MemoryBackend::default()).unwrap(),
    ))
}

fn class() -> Class {
    let mut class = Class::small();
    // A generous budget keeps these functional tests independent of host load.
    class.deadline_ms = 500;
    class
}

fn executor_with(modules: &[(u32, &[u8])]) -> Executor {
    let mut executor = Executor::new(class()).unwrap();
    for (id, source) in modules {
        executor.register(*id, source).unwrap();
    }
    executor
}

fn input() -> [u8; 64] {
    let mut input = [0u8; 64];
    input[0] = 10;
    input
}

#[test]
fn default_is_zero_and_keeps_per_call_results() {
    let echo = include_bytes!("../../../examples/wasm-functions/echo.wat").as_slice();
    let mut executor = executor_with(&[(0, echo)]);
    assert_eq!(executor.ready_instances(0), 0);
    let result = executor.execute(0, &input(), storage());
    assert_eq!(result.status, Status::Success);
    assert_eq!(result.body, input());
    assert_eq!(executor.ready_instances(0), 0);
}

#[test]
fn count_above_the_limit_is_rejected_and_keeps_the_previous_setting() {
    let echo = include_bytes!("../../../examples/wasm-functions/echo.wat").as_slice();
    let mut executor = executor_with(&[(0, echo)]);
    executor.set_ready_instances(2).unwrap();
    assert!(
        executor
            .set_ready_instances(MAX_READY_INSTANCES + 1)
            .is_err()
    );
    assert_eq!(executor.ready_instances(0), 2);
}

#[test]
fn every_module_keeps_the_configured_count_at_rest() {
    let echo = include_bytes!("../../../examples/wasm-functions/echo.wat").as_slice();
    let sum = include_bytes!("../../../examples/wasm-functions/sum.wat").as_slice();
    let mut executor = executor_with(&[(0, echo), (1, sum), (2, TRAP)]);
    executor.set_ready_instances(3).unwrap();
    for id in 0..3 {
        assert_eq!(executor.ready_instances(id), 3, "module {id} before calls");
    }
    let state = storage();
    executor.execute(0, &input(), state.clone());
    executor.execute(1, &input(), state.clone());
    for id in 0..3 {
        assert_eq!(executor.ready_instances(id), 3, "module {id} after calls");
    }
}

#[test]
fn registering_after_setting_fills_the_new_module_pool() {
    let echo = include_bytes!("../../../examples/wasm-functions/echo.wat").as_slice();
    let mut executor = executor_with(&[]);
    executor.set_ready_instances(2).unwrap();
    executor.register(7, echo).unwrap();
    assert_eq!(executor.ready_instances(7), 2);
}

#[test]
fn no_memory_carries_over_between_calls() {
    let mut executor = executor_with(&[(0, PROBE)]);
    executor.set_ready_instances(2).unwrap();
    let state = storage();
    for call in 0..4 {
        let result = executor.execute(0, &input(), state.clone());
        assert_eq!(result.status, Status::Success, "call {call}");
        assert_eq!(result.body[0], 0, "call {call} saw a previous call's write");
    }
    assert_eq!(executor.ready_instances(0), 2);
}

#[test]
fn a_trap_does_not_poison_the_next_instance() {
    let echo = include_bytes!("../../../examples/wasm-functions/echo.wat").as_slice();
    let mut executor = executor_with(&[(0, TRAP), (1, echo)]);
    executor.set_ready_instances(2).unwrap();
    let state = storage();
    let first = executor.execute(0, &input(), state.clone());
    assert_eq!(first.status, Status::Trap);
    let good = executor.execute(1, &input(), state.clone());
    assert_eq!(good.status, Status::Success);
    assert_eq!(good.body, input());
    let again = executor.execute(0, &input(), state.clone());
    assert_eq!(again.status, Status::Trap);
    assert_eq!(executor.ready_instances(0), 2);
    assert_eq!(executor.ready_instances(1), 2);
}

#[test]
fn pooled_and_per_call_results_match() {
    let echo = include_bytes!("../../../examples/wasm-functions/echo.wat").as_slice();
    let sum = include_bytes!("../../../examples/wasm-functions/sum.wat").as_slice();
    let fib = include_bytes!("../../../examples/wasm-functions/fibonacci.wat").as_slice();
    let modules: [(u32, &[u8]); 3] = [(0, echo), (1, sum), (2, fib)];
    let mut per_call = executor_with(&modules);
    let mut pooled = executor_with(&modules);
    pooled.set_ready_instances(2).unwrap();
    for id in 0..3 {
        let a = per_call.execute(id, &input(), storage());
        let b = pooled.execute(id, &input(), storage());
        assert_eq!(a.status, b.status, "module {id}");
        assert_eq!(a.body, b.body, "module {id}");
    }
}

#[test]
fn a_module_that_fails_to_instantiate_is_rejected_when_pooling() {
    // An unknown import cannot be linked, so the pool cannot be filled. Registration fails
    // rather than leaving this module with a smaller pool than the others.
    let bad_import = br#"(module (import "env" "missing" (func)) (memory (export "memory") 1)
      (func (export "invoke") (param i32 i32 i32 i32) (result i32) i32.const 0))"#;
    let mut executor = executor_with(&[]);
    executor.set_ready_instances(1).unwrap();
    assert!(executor.register(9, bad_import).is_err());
}
