use wasmtime::{Config, Engine, Module, Store, StoreLimits, StoreLimitsBuilder};

struct SandboxState {
    limits: StoreLimits,
}

/// Проверяет, является ли бандл WebAssembly-модулем (бинарный \0asm или текстовый (module)
pub fn is_wasm_bundle(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\0asm") || bytes.trim_ascii_start().starts_with(b"(module")
}

/// Выполняет расшифрованный бандл в изолированной WebAssembly-песочнице
/// с жёсткими ограничениями по памяти (RAM) и числу инструкций (Fuel).
pub fn execute_workload_in_sandbox(
    bundle_bytes: &[u8],
    request_path: &str,
    memory_limit_mb: u32,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    // Обратная совместимость: если внутри контейнера обычный статический HTML — отдаём как есть
    if !is_wasm_bundle(bundle_bytes) {
        return Ok(bundle_bytes.to_vec());
    }

    let mut config = Config::new();
    config.consume_fuel(true);

    let engine = Engine::new(&config)?;
    // Module::new при включённой фиче "wat" сам принимает и бинарный .wasm, и текстовый WAT
    let module = Module::new(&engine, bundle_bytes)?;

    let max_bytes = (memory_limit_mb as usize) * 1024 * 1024;
    let limits = StoreLimitsBuilder::new()
        .memory_size(max_bytes)
        .instances(1)
        .build();

    let mut store = Store::new(&engine, SandboxState { limits });
    store.limiter(|state| &mut state.limits);
    store.set_fuel(500_000)?;

    let instance = wasmtime::Instance::new(&mut store, &module, &[])?;

    let memory = instance
        .get_memory(&mut store, "memory")
        .ok_or("Wasm-модуль не экспортирует линейную память 'memory'")?;

    let handle_fn = instance
        .get_typed_func::<(i32, i32), i32>(&mut store, "handle_request")
        .map_err(|_| "Wasm-модуль не экспортирует функцию 'handle_request(ptr, len) -> len'")?;

    let req_bytes = request_path.as_bytes();
    memory.write(&mut store, 0, req_bytes)?;

    let response_len = handle_fn.call(&mut store, (0, req_bytes.len() as i32))? as usize;

    let mut response_buf = vec![0u8; response_len];
    memory.read(&mut store, 1024, &mut response_buf)?;

    Ok(response_buf)
}

/// Возвращает демо-приложение для запуска в изолированной песочнице Wasmtime.
pub fn build_demo_wasm_app() -> Vec<u8> {
    let wat = r#"
        (module
            (memory (export "memory") 1)
            (data (i32.const 1024) "<h1>Dynamic Wasm App</h1><p>Request path: ")
            (data (i32.const 2048) "</p><p>Sandbox: OK</p>")

            (func (export "handle_request") (param $req_ptr i32) (param $req_len i32) (result i32)
                (memory.copy
                    (i32.const 1067)
                    (local.get $req_ptr)
                    (local.get $req_len)
                )
                (memory.copy
                    (i32.add (i32.const 1067) (local.get $req_len))
                    (i32.const 2048)
                    (i32.const 22)
                )
                (i32.add (i32.const 65) (local.get $req_len))
            )
        )
    "#;

    wat.as_bytes().to_vec()
}