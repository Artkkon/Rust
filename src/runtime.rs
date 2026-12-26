use wasmtime::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

struct SandboxState {
    limits: StoreLimits,
}

// The demo ABI uses one exported memory and one exported handler.  Keep all
// StoreLimits dimensions bounded: `memory_size` and `table_elements` apply per
// object, and Wasmtime otherwise leaves table elements unlimited. A tiny
// module can declare a huge table without executing any instructions, so fuel
// alone cannot prevent a host allocation during instantiation.
const SANDBOX_MAX_INSTANCES: usize = 1;
const SANDBOX_MAX_MEMORIES: usize = 1;
pub(crate) const SANDBOX_MAX_TABLES: usize = 1;
pub(crate) const SANDBOX_MAX_TABLE_ELEMENTS: usize = 65_536;

pub fn build_demo_wasm_app() -> Vec<u8> {
    const PREFIX: &str = "DecentralHost Wasm Microservice (Sandbox OK) | Route: ";
    let wat = format!(
        r#"
    (module
      (memory (export "memory") 1)
      (data (i32.const 1024) "{PREFIX}")

      (func (export "handle_http") (param $path_len i32) (result i64)
        (local $i i32)
        (local $prefix_len i32)
        (local $max_len i32)
        (local.set $prefix_len (i32.const {prefix_len}))
        (local.set $max_len (local.get $path_len))
        (if (i32.gt_u (local.get $max_len) (i32.const 512))
          (then (local.set $max_len (i32.const 512)))
        )

        (local.set $i (i32.const 0))
        (block $done
          (loop $copy
            (br_if $done (i32.ge_u (local.get $i) (local.get $max_len)))
            (i32.store8
              (i32.add (i32.add (i32.const 1024) (local.get $prefix_len)) (local.get $i))
              (i32.load8_u (local.get $i))
            )
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $copy)
          )
        )

        (i64.or
          (i64.shl (i64.const 1024) (i64.const 32))
          (i64.extend_i32_u (i32.add (local.get $prefix_len) (local.get $max_len)))
        )
      )
    )
    "#,
        prefix_len = PREFIX.len(),
    );

    wat::parse_str(&wat).unwrap_or_else(|_| b"\0asm\x01\0\0\0".to_vec())
}

pub(crate) fn sandbox_engine() -> Result<Engine, String> {
    let mut config = Config::new();
    config.consume_fuel(true);
    Engine::new(&config).map_err(|e| format!("Wasm engine init error: {}", e))
}

pub fn execute_workload_in_sandbox(
    wasm_bytes: &[u8],
    http_path: &str,
    memory_limit_mb: u32,
) -> Result<Vec<u8>, String> {
    execute_with_engine(sandbox_engine()?, wasm_bytes, http_path, memory_limit_mb)
}

fn execute_with_engine(
    engine: Engine,
    wasm_bytes: &[u8],
    http_path: &str,
    memory_limit_mb: u32,
) -> Result<Vec<u8>, String> {
    let module = Module::new(&engine, wasm_bytes)
        .map_err(|e| format!("Invalid Wasm module bytecode: {}", e))?;

    let max_bytes = usize::try_from(memory_limit_mb)
        .ok()
        .and_then(|mb| mb.checked_mul(1024 * 1024))
        .filter(|bytes| *bytes > 0)
        .ok_or_else(|| "Invalid WASM memory quota".to_string())?;
    let limits = StoreLimitsBuilder::new()
        .memory_size(max_bytes)
        .instances(SANDBOX_MAX_INSTANCES)
        .memories(SANDBOX_MAX_MEMORIES)
        .tables(SANDBOX_MAX_TABLES)
        .table_elements(SANDBOX_MAX_TABLE_ELEMENTS)
        .build();

    let mut store = Store::new(&engine, SandboxState { limits });
    store.limiter(|state| &mut state.limits);
    store
        .set_fuel(5_000_000)
        .map_err(|e| format!("Fuel setup error: {}", e))?;

    let linker = Linker::new(&engine);
    let instance = linker
        .instantiate(&mut store, &module)
        .map_err(|e| format!("Wasm instantiation error: {}", e))?;

    let memory = instance
        .get_memory(&mut store, "memory")
        .ok_or_else(|| "Wasm module does not export 'memory'".to_string())?;

    let path_bytes = http_path.as_bytes();
    let write_len = path_bytes.len().min(512);
    memory
        .write(&mut store, 0, &path_bytes[..write_len])
        .map_err(|e| format!("Wasm memory write error: {}", e))?;

    let handler = instance
        .get_typed_func::<i32, i64>(&mut store, "handle_http")
        .map_err(|e| format!("Missing 'handle_http(i32) -> i64' export: {}", e))?;

    let packed = handler
        .call(&mut store, write_len as i32)
        .map_err(|e| format!("Wasm execution trapped (or fuel exhausted): {}", e))?;

    let out_offset = ((packed >> 32) & 0xFFFF_FFFF) as usize;
    let out_len = (packed & 0xFFFF_FFFF) as usize;

    if out_len > max_bytes {
        return Err("Wasm output exceeds memory quota".to_string());
    }

    if out_offset
        .checked_add(out_len)
        .is_none_or(|end| end > memory.data_size(&store))
    {
        return Err("Wasm output outside guest memory".to_string());
    }

    let mut output = vec![0u8; out_len];
    memory
        .read(&mut store, out_offset, &mut output)
        .map_err(|e| format!("Wasm memory read error: {}", e))?;

    Ok(output)
}

#[cfg(all(test, any(windows, target_os = "linux")))]
mod worker_lab;

#[cfg(test)]
mod execution_permission_lab;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_http_module_executes_locally_and_returns_the_requested_route() {
        let response = execute_workload_in_sandbox(&build_demo_wasm_app(), "/m2-check", 32)
            .expect("demo HTTP module must run in the local sandbox");
        assert_eq!(
            response,
            b"DecentralHost Wasm Microservice (Sandbox OK) | Route: /m2-check"
        );
    }
    #[test]
    fn sandbox_rejects_zero_and_excess_initial_memory() {
        let demo = build_demo_wasm_app();
        assert!(execute_workload_in_sandbox(&demo, "/", 0).is_err());
        let wasm = wat::parse_str(
            r#"(module
            (memory (export "memory") 17)
            (func (export "handle_http") (param i32) (result i64) i64.const 0))"#,
        )
        .unwrap();
        assert!(execute_workload_in_sandbox(&wasm, "/", 1).is_err());
        assert!(execute_workload_in_sandbox(&wasm, "/", 2).is_ok());
    }

    #[test]
    fn sandbox_rejects_output_outside_guest_memory() {
        let wasm = wat::parse_str(
            r#"(module
            (memory (export "memory") 1)
            (func (export "handle_http") (param i32) (result i64)
                i64.const 281470681743362))"#,
        )
        .unwrap();
        let error = execute_workload_in_sandbox(&wasm, "/", 1).unwrap_err();
        assert!(error.contains("outside guest memory"), "{error}");
    }

    #[test]
    fn sandbox_rejects_oversized_declared_table_before_execution() {
        let wasm = wat::parse_str(&format!(
            r#"(module
            (memory (export "memory") 1)
            (table {} funcref)
            (func (export "handle_http") (param i32) (result i64) i64.const 0))"#,
            SANDBOX_MAX_TABLE_ELEMENTS + 1
        ))
        .unwrap();
        let error = execute_workload_in_sandbox(&wasm, "/", 1).unwrap_err();
        assert!(
            error.contains("resource") || error.contains("table"),
            "{error}"
        );
    }

    #[test]
    fn sandbox_rejects_more_than_one_table() {
        let wasm = wat::parse_str(
            r#"(module
            (memory (export "memory") 1)
            (table 1 funcref)
            (table 1 funcref)
            (func (export "handle_http") (param i32) (result i64) i64.const 0))"#,
        )
        .unwrap();
        let error = execute_workload_in_sandbox(&wasm, "/", 1).unwrap_err();
        assert!(
            error.contains("resource") || error.contains("table"),
            "{error}"
        );
    }

    #[test]
    fn sandbox_rejects_a_second_memory_even_if_each_fits() {
        let wasm = wat::parse_str(
            r#"(module
            (memory (export "memory") 1)
            (memory 1)
            (func (export "handle_http") (param i32) (result i64) i64.const 0))"#,
        )
        .unwrap();
        let error = execute_workload_in_sandbox(&wasm, "/", 1).unwrap_err();
        assert!(error.contains("instantiation"), "{error}");
    }

    #[test]
    fn sandbox_allows_the_boundary_but_refuses_growth_past_it() {
        // Wasm returns -1 on failed growth. Trap if growth succeeded instead.
        let wasm = wat::parse_str(&format!(
            r#"(module
            (memory (export "memory") 16)
            (table {} funcref)
            (func (export "handle_http") (param i32) (result i64)
                (if (i32.ne (table.grow (ref.null func) (i32.const 1)) (i32.const -1))
                    (then unreachable))
                (if (i32.ne (memory.grow (i32.const 1)) (i32.const -1))
                    (then unreachable))
                i64.const 0))"#,
            SANDBOX_MAX_TABLE_ELEMENTS
        ))
        .unwrap();
        assert!(execute_workload_in_sandbox(&wasm, "/", 1)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn sandbox_exhausts_fuel_on_infinite_loop() {
        let wasm = wat::parse_str(
            r#"(module
            (memory (export "memory") 1)
            (func (export "handle_http") (param i32) (result i64)
                (loop $again (br $again)) i64.const 0))"#,
        )
        .unwrap();
        let error = execute_workload_in_sandbox(&wasm, "/", 1).unwrap_err();
        assert!(error.contains("execution trapped"), "{error}");
    }
}
