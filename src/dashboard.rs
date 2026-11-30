use crate::economy::EconomicPolicy;
use crate::telemetry::{NodeResources, ServiceReceipt};
use std::fs;
use std::sync::{Arc, Mutex};

pub fn summarize_ledger() -> (usize, u64, u64, u64) {
    let Ok(content) = fs::read_to_string("receipts.jsonl") else {
        return (0, 0, 0, 0);
    };
    let mut count = 0usize;
    let mut total = 0u64;
    let mut host = 0u64;
    let mut owner = 0u64;

    for line in content.lines() {
        if let Ok(r) = serde_json::from_str::<ServiceReceipt>(line) {
            count += 1;
            total += r.billing.total_cost;
            host += r.billing.host_payout;
            owner += r.billing.protocol_fee;
        }
    }
    (count, total, host, owner)
}

pub fn count_vault_slots() -> usize {
    fs::read_dir("vault_slots")
        .map(|entries| entries.flatten().count())
        .unwrap_or(0)
}

/// Применяет новые тарифы из формы кабинета Владельца (?fee_bps=...&storage=...&bw=...&ram=...&vram=...&gpu_sec=...)
pub fn apply_policy_query(query: &str, policy_state: &Arc<Mutex<EconomicPolicy>>) {
    let mut fee_bps = None;
    let mut storage = None;
    let mut bw = None;
    let mut ram = None;
    let mut vram = None;
    let mut gpu_sec = None;

    for pair in query.split('&') {
        let mut it = pair.splitn(2, '=');
        let k = it.next().unwrap_or("");
        let v = it.next().unwrap_or("");
        match k {
            "fee_bps" => fee_bps = v.parse().ok(),
            "storage" => storage = v.parse().ok(),
            "bw" => bw = v.parse().ok(),
            "ram" => ram = v.parse().ok(),
            "vram" => vram = v.parse().ok(),
            "gpu_sec" => gpu_sec = v.parse().ok(),
            _ => {}
        }
    }

    if let Ok(mut pol) = policy_state.lock() {
        let cur_storage = storage.unwrap_or(pol.price_per_mb_storage);
        let cur_bw = bw.unwrap_or(pol.price_per_mb_bandwidth);
        let cur_ram = ram.unwrap_or(pol.price_per_mb_ram);
        let cur_vram = vram.unwrap_or(pol.price_per_mb_vram);
        let cur_gpu = gpu_sec.unwrap_or(pol.price_per_gpu_second);
        let cur_fee = fee_bps.unwrap_or(pol.protocol_fee_bps);
        let _ = pol.update_rates(cur_storage, cur_bw, cur_ram, cur_vram, cur_gpu, cur_fee);
    }
}

pub fn render_dashboard_html(policy_state: &Arc<Mutex<EconomicPolicy>>) -> String {
    let hw = NodeResources::collect();
    let (receipts_count, total_vol, host_earned, owner_earned) = summarize_ledger();
    let slots_count = count_vault_slots();
    let policy = policy_state.lock().unwrap().clone();

    let gpu_text = match &hw.gpu {
        Some(g) => format!(
            "{} ({} / {} МБ VRAM свободно)",
            g.model, g.available_vram_mb, g.total_vram_mb
        ),
        None => "Не обнаружена (доступен CPU/Wasm режим)".to_string(),
    };

    format!(
        r#"<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>DecentralHost — Личные кабинеты</title>
<style>
  body {{ font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
  .tabs {{ display: flex; gap: 12px; margin-bottom: 24px; }}
  .tab {{ padding: 10px 18px; border-radius: 8px; border: 1px solid #334155; background: #1e293b; color: #94a3b8; cursor: pointer; font-weight: 600; }}
  .tab.active {{ background: #2563eb; color: #fff; border-color: #3b82f6; }}
  .panel {{ display: none; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; max-width: 900px; }}
  .panel.active {{ display: block; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-bottom: 20px; }}
  .card {{ background: #0f172a; padding: 16px; border-radius: 8px; border: 1px solid #334155; }}
  .val {{ font-size: 22px; font-weight: 700; color: #38bdf8; margin-top: 6px; }}
  label {{ display: block; margin-top: 12px; font-size: 14px; color: #cbd5e1; }}
  input, select {{ width: 100%; padding: 8px; margin-top: 4px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #fff; box-sizing: border-box; }}
  button.action {{ margin-top: 16px; padding: 10px 20px; background: #10b981; color: #064e3b; font-weight: 700; border: none; border-radius: 8px; cursor: pointer; }}
  .badge {{ display: inline-block; padding: 3px 8px; border-radius: 4px; background: #334155; font-size: 12px; }}
</style>
</head>
<body>
  <h2>DecentralHost — Децентрализованная платформа вычислений и хостинга</h2>
  <div class="tabs">
    <button class="tab active" onclick="showTab('owner', this)">👑 Кабинет Владельца</button>
    <button class="tab" onclick="showTab('host', this)">🖥️ Кабинет Арендодателя</button>
    <button class="tab" onclick="showTab('tenant', this)">🚀 Кабинет Арендатора</button>
  </div>

  <div id="owner" class="panel active">
    <h3>Управление экономикой и казной проекта (Policy v{ver})</h3>
    <div class="grid">
      <div class="card"><div>Оборот сети (квитанций: {rc})</div><div class="val">{tot} ед.</div></div>
      <div class="card"><div>Прибыль владельца ({fee_pct:.2}%)</div><div class="val">{own} ед.</div></div>
      <div class="card"><div>Адрес казны</div><div class="val" style="font-size:14px">{treasury}</div></div>
    </div>
    <form method="GET" action="/api/update-policy">
      <label>Комиссия владельца платформы (в базисных пунктах, 1000 = 10%, макс 5000 = 50%):</label>
      <input type="number" name="fee_bps" value="{fee_bps}" min="0" max="5000">
      <label>Цена за 1 МБ хранения (Storage):</label>
      <input type="number" name="storage" value="{p_stor}">
      <label>Цена за 1 МБ трафика (Bandwidth):</label>
      <input type="number" name="bw" value="{p_bw}">
      <label>Цена за 1 МБ RAM:</label>
      <input type="number" name="ram" value="{p_ram}">
      <label>Цена за 1 МБ GPU VRAM (Нейросети):</label>
      <input type="number" name="vram" value="{p_vram}">
      <label>Цена за 1 сек. GPU-вычислений:</label>
      <input type="number" name="gpu_sec" value="{p_gpu}">
      <button class="action" type="submit">Подписать и применить новые тарифы</button>
    </form>
  </div>

  <div id="host" class="panel">
    <h3>Мониторинг железа и доходность узла</h3>
    <div class="grid">
      <div class="card"><div>CPU / RAM свободно</div><div class="val">{cores} ядер | {ram_free}/{ram_tot} МБ</div></div>
      <div class="card"><div>Диск свободно</div><div class="val">{disk} МБ</div></div>
      <div class="card"><div>Видеокарта (AI / GPU)</div><div class="val" style="font-size:15px">{gpu}</div></div>
      <div class="card"><div>Заработано хостом (чистыми)</div><div class="val">{host_earn} ед.</div></div>
    </div>
    <p>Активных зашифрованных слотов на диске: <span class="badge">{slots} шт.</span> (содержимое недоступно хосту — End-to-End Encrypted).</p>
  </div>

  <div id="tenant" class="panel">
    <h3>Конструктор деплоя приложений и нейросетей</h3>
    <p>Все данные шифруются локально ключом арендатора перед отправкой в P2P-рой.</p>
    <div class="grid">
      <div class="card"><div>Режим запуска</div><div class="val" style="font-size:15px">HTTP / Worker 24/7 / Cron / AI</div></div>
      <div class="card"><div>Репликация БД</div><div class="val" style="font-size:15px">Encrypted State Sync (N≥2)</div></div>
    </div>
    <label>Профиль продукта:</label>
    <select>
      <option>Web-приложение / REST API (On-Demand HTTP)</option>
      <option>Telegram-бот / Парсер 24/7 (Always-On Worker + Outbound Net)</option>
      <option>Сервис с реплицируемой БД (Stateful + Encrypted WAL)</option>
      <option>Нейросеть / LLM / ComfyUI (GPU VRAM + wasi-nn)</option>
    </select>
    <label>Требуемый лимит RAM (МБ):</label>
    <input type="number" value="256">
    <label>Требуемый объём видеопамяти GPU VRAM (МБ, 0 если не нужна):</label>
    <input type="number" value="0">
    <label>Фактор репликации (количество независимых хостов):</label>
    <input type="number" value="2" min="1" max="10">
    <p style="margin-top:16px; color:#94a3b8;">Команды деплоя: <code>deploy</code>, <code>deploy-bot</code>, <code>deploy-ai</code></p>
  </div>

<script>
function showTab(id, btn) {{
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  btn.classList.add('active');
}}
</script>
</body>
</html>"#,
        ver = policy.policy_version,
        rc = receipts_count,
        tot = total_vol,
        fee_pct = (policy.protocol_fee_bps as f64) / 100.0,
        own = owner_earned,
        treasury = policy.treasury_address,
        fee_bps = policy.protocol_fee_bps,
        p_stor = policy.price_per_mb_storage,
        p_bw = policy.price_per_mb_bandwidth,
        p_ram = policy.price_per_mb_ram,
        p_vram = policy.price_per_mb_vram,
        p_gpu = policy.price_per_gpu_second,
        cores = hw.cpu_cores,
        ram_free = hw.available_ram_mb,
        ram_tot = hw.total_ram_mb,
        disk = hw.available_disk_mb,
        gpu = gpu_text,
        host_earn = host_earned,
        slots = slots_count,
    )
}