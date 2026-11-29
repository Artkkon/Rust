use wasmtime::{Config, Engine, Module, Store, StoreLimits, StoreLimitsBuilder};

struct SandboxState {
    limits: StoreLimits,
}

/// Проверяет, является ли бандл скомпилированным WebAssembly-модулем (магический заголовок \0asm)
pub fn is_wasm_binary(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\0asm")
}

/// Выполняет расшифрованный бандл в изолированной WebAssembly-песочнице
/// с жёсткими ограничениями по памяти (RAM) и числу инструкций (Fuel).
pub fn execute_workload_in_sandbox(
    bundle_bytes: &[u8],
    request_path: &str,
    memory_limit_mb: u32,
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    // Обратная совместимость: если внутри контейнера обычный статический HTML — отдаём как есть
    if !is_wasm_binary(bundle_bytes) {
        return Ok(bundle_bytes.to_vec());
    }

    let mut config = Config::new();
    // Включаем учёт "топлива" (инструкций CPU), чтобы бесконечный цикл не подвесил узел
    config.consume_fuel(true);

    let engine = Engine::new(&config)?;
    let module = Module::new(&engine, bundle_bytes)?;

    let max_bytes = (memory_limit_mb as usize) * 1024 * 1024;
    let limits = StoreLimitsBuilder::new()
        .memory_size(max_bytes)
        .instances(1)
        .build();

    let mut store = Store::new(&engine, SandboxState { limits });
    store.limiter(|state| &mut state.limits);
    // Выделяем квоту: максимум 500 000 Wasm-инструкций на один HTTP-запрос
    store.set_fuel(500_000)?;

    // Создаём инстанс без единого импорта (0 доступа к файлам, сети и ОС)
    let instance = wasmtime::Instance::new(&mut store, &module, &[])?;

    let memory = instance
        .get_memory(&mut store, "memory")
        .ok_or("Wasm-модуль не экспортирует линейную память 'memory'")?;

    let handle_fn = instance
        .get_typed_func::<(i32, i32), i32>(&mut store, "handle_request")
        .map_err(|_| "Wasm-модуль не экспортирует функцию 'handle_request(ptr, len) -> len'")?;

    // Записываем путь HTTP-запроса по смещению 0 в память песочницы
    let req_bytes = request_path.as_bytes();
    memory.write(&mut store, 0, req_bytes)?;

    // Выполняем код приложения в песочнице; функция возвращает длину сформированного ответа
    let response_len = handle_fn.call(&mut store, (0, req_bytes.len() as i32))? as usize;

    // Читаем сформированный динамический ответ из памяти песочницы по смещению 1024
    let mut response_buf = vec![0u8; response_len];
    memory.read(&mut store, 1024, &mut response_buf)?;

    Ok(response_buf)
}

/// Генерирует компактный валидный Wasm-модуль (.wasm) для проверки динамического бэкенда.
/// Модуль принимает путь HTTP-запроса по смещению 0 и динамически собирает HTML-ответ
/// со строкой запроса по смещению 1024 внутри изолированной памяти Wasmtime.
pub fn build_demo_wasm_app() -> Vec<u8> {
    // WAT (WebAssembly Text Format) парсится встроенным парсером wasmtime в чистый бинарный .wasm
    let wat = r#"
        (module
            (memory (export "memory") 1)
            ;; Статический префикс HTML по смещению 1024 (43 байта)
            (data (i32.const 1024) "<h1>Dynamic Wasm App</h1><p>Request path: ")
            ;; Статический суффикс HTML по смещению 2048 (18 байт)
            (data (i32.const 2048) "</p><p>Sandbox: OK</p>")

            ;; handle_request(req_ptr: i32, req_len: i32) -> total_response_len: i32
            (func (export "handle_request") (param $req_ptr i32) (param $req_len i32) (result i32)
                ;; 1. Копируем путь запроса сразу после префикса (смещение 1024 + 43 = 1067)
                (memory.copy
                    (i32.const 1067)
                    (local.get $req_ptr)
                    (local.get $req_len)
                )
                ;; 2. Дописываем закрывающие теги после пути запроса (1067 + req_len)
                (memory.copy
                    (i32.add (i32.const 1067) (local.get $req_len))
                    (i32.const 2048)
                    (i32.const 22)
                )
                ;; 3. Возвращаем общую длину ответа: 43 + req_len + 22
                (i32.add (i32.const 65) (local.get $req_len))
            )
        )
    "#;

    wasmtime::wat::parse_str(wat).expect("Ошибка сборки тестового WAT-модуля")
}