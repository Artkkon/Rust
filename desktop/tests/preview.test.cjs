const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

function openConsole(preview, browser = false, storage, language = 'en-US', hardware = {}, clock = Date) {
  const read = name => fs.readFileSync(path.join(__dirname, "../ui", name), "utf8");
  const elements = new Map();
  for (const [tag, id] of read("index.html").matchAll(/<[^>]+\bid="([^"]+)"[^>]*>/g)) {
    elements.set(id, {
      disabled: tag.includes("disabled"), dataset: {}, value: id === "share" ? "0" : "9001",
      setAttribute(name, value) { this[name] = value; },
      classList: { add() {}, remove() {} },
      addEventListener(event, callback) { this[event] = callback; },
    });
  }
  const get = id => elements.get(id);
  const calls = [];
  const timers = [];
  const invoke = async command => {
    calls.push(command);
    if (command === "get_control_events") return [];
    if (command === "get_host_snapshot") return {
      preview, platform: "windows", cpu_cores: 12, total_ram_mb: 8192,
      available_ram_mb: 4096, available_disk_mb: 20480, node_running: false, ...hardware,
    };
  };
  const source = ["messages.js", "preview.js", "monitor.js", "app.js"].map(read).join("\n");
  const documentElement = { classList: { toggle() {} } };
  vm.runInNewContext(source, {
    Date: clock,
    window: { navigator: { language }, localStorage: storage, __TAURI__: browser ? undefined : { core: { invoke } } },
    document: {
      documentElement,
      getElementById: get,
      querySelector: () => ({ classList: { replace() {} }, addEventListener() {} }),
      querySelectorAll: selector => selector === "#view-settings input"
        ? [get("port"), get("policy-storage")] : [],
    },
    setInterval: callback => timers.push(callback),
    setTimeout() {}, clearTimeout() {},
  });
  return { calls, timers, get, documentElement };
}

for (const [name, flag, browser] of [
  ["preview", true, false], ["missing mode", undefined, false], ["browser", undefined, true],
]) {
  test(name + " blocks node actions even with direct callbacks", async () => {
    const { get, calls, timers } = openConsole(flag, browser);
    await new Promise(setImmediate);
    for (const tick of timers) await tick();
    for (const id of ["node-toggle", "save-policy", "reload-logs", "port", "policy-storage"]) {
      assert.equal(get(id).disabled, true, id);
      if (get(id).click) await get(id).click();
    }
    assert.deepEqual(calls, browser ? [] : ["get_host_snapshot", "get_host_snapshot"]);
    if (!browser) assert.equal(get("ram-value").textContent, "4.0 GiB");
    assert.equal(get("access-note").hidden, false);
  });
}

test("ordinary app enables controls only after the snapshot", async () => {
  const { get, calls } = openConsole(false);
  assert.equal(get("node-toggle").disabled, true);
  await new Promise(setImmediate);
  assert.equal(get("access-note").hidden, true);
  assert.equal(get("node-toggle").disabled, false);
  assert.equal(get("port").disabled, false);
  await get("node-toggle").click();
  assert.deepEqual(calls, ["get_host_snapshot", "start_node", "get_host_snapshot"]);
});

test("preview switches roles and locales without host commands", async () => {
  const values = new Map();
  const storage = { getItem: key => values.get(key), setItem: (key, value) => values.set(key, value) };
  const { get, calls, timers } = openConsole(true, false, storage, "ru-RU");
  await new Promise(setImmediate);
  assert.equal(get("ram-value").textContent, "4,0 ГиБ");
  assert.equal(get("disk-value").textContent, "21,5 ГБ");
  get("workspace").value = "tenant";
  get("workspace").change();
  assert.equal(get("planner").hidden, false);
  const submit = () => get("estimate-form").submit({ preventDefault() {} });
  for (const invalid of ["", "-1", "1.5", "1000001"]) {
    get("copy-size").value = invalid;
    submit();
    assert.match(get("estimate-result").textContent, /Введите/);
  }
  get("copy-size").value = "20";
  submit();
  assert.match(get("estimate-result").textContent, /100 ГБ/);
  get("locale").value = "en";
  get("locale").change();
  for (const tick of timers) await tick();
  assert.equal(get("page-title").textContent, "Deployment plan");
  assert.match(get("estimate-result").textContent, /100 GB/);
  get("workspace").value = "host";
  get("workspace").change();
  assert.equal(get("planner").hidden, true);
  await get("refresh").click();
  assert.equal(get("toast").textContent, "Readings refreshed");
  assert.equal(get("node-toggle").disabled, true);
  assert.deepEqual(calls, Array(3).fill("get_host_snapshot"));
  const reopened = openConsole(true, false, storage, "ru-RU");
  await new Promise(setImmediate);
  assert.equal(reopened.documentElement.lang, "en");
});

test("preview catalogue covers markup with matching parameters", () => {
  const read = file => fs.readFileSync(path.join(__dirname, "../ui", file), "utf8");
  const catalog = vm.runInNewContext(read("messages.js") + "\nmessages");
  for (const [, key] of read("index.html").matchAll(/data-(?:msg|view)="([^"]+)"/g)) assert.ok(catalog[key], key);
  for (const [key, [ru, en]] of Object.entries(catalog)) {
    assert.ok(ru && en, key);
    const args = text => (text.match(/\{\w+\}/g) || []).sort();
    assert.deepEqual(args(ru), args(en), key);
  }
});

test("host and preview agree on binary RAM and decimal disk readings", async () => {
  for (const [mode, language, ram, disk] of [
    [false, "en", "8,0 ГиБ", "21,5 ГБ"],
    [true, "ru", "8,0 ГиБ", "21,5 ГБ"],
    [true, "en", "8.0 GiB", "21.5 GB"],
  ]) {
    const { get } = openConsole(mode, false, undefined, language);
    await new Promise(setImmediate);
    assert.equal(get("resource-total-ram").textContent, ram);
    assert.ok(get("ram-foot").textContent.includes(ram));
    assert.equal(get("resource-disk").textContent, disk);
    assert.equal(get("disk-value").textContent, disk);
  }
});

test("CPU and VRAM readings update together and clear missing values", async () => {
  const hardware = {
    cpu_model: "Example CPU", cpu_usage: 12.5,
    gpu: { model: "Example GPU", total_mib: 12288, free_mib: 0 },
  };
  const { get, timers } = openConsole(true, false, undefined, "en", hardware);
  await new Promise(setImmediate);
  assert.equal(get("resource-model").textContent, "Example CPU");
  assert.equal(get("resource-usage").textContent, "12.5%");
  assert.equal(get("gpu-value").textContent, "Example GPU");
  assert.equal(get("vram-free").textContent, "0.0 GiB");
  assert.equal(get("vram-total").textContent, "12.0 GiB");
  get("locale").value = "ru";
  get("locale").change();
  assert.match(get("gpu-foot").textContent, /12,0 ГиБ/);
  hardware.gpu.free_mib = 13000;
  hardware.cpu_usage = null;
  await timers[0]();
  assert.equal(get("vram-free").textContent, "—");
  assert.equal(get("resource-usage").textContent, "—");
  hardware.gpu = null;
  await timers[0]();
  assert.equal(get("vram-total").textContent, "—");
  assert.equal(get("gpu-value").textContent, "Нет данных NVIDIA");
});

test("overview labels survive locale and workspace changes", async () => {
  const { get } = openConsole(true, false, undefined, "ru-RU");
  await new Promise(setImmediate);
  assert.equal(get("page-title").textContent, "Обзор узла");
  assert.equal(get("process-status").textContent, "Нет данных");
  assert.match(get("node-note").textContent, /предпросмотр/);
  get("workspace").value = "tenant";
  get("workspace").change();
  get("locale").value = "en";
  get("locale").change();
  get("workspace").value = "host";
  get("workspace").change();
  assert.equal(get("page-title").textContent, "Node overview");
  assert.equal(get("process-status").textContent, "No data");
  assert.equal(get("gpu-status").textContent, "No data");
  assert.match(get("node-note").textContent, /preview/);
  assert.equal(get("node-toggle").disabled, true);
});

test("browser preview explains missing memory telemetry", async () => {
  const { get } = openConsole(true, true);
  await new Promise(setImmediate);
  assert.equal(get("ram-foot").textContent, "Memory readings unavailable");
  get("locale").value = "ru";
  get("locale").change();
  assert.equal(get("ram-foot").textContent, "Данные об ОЗУ недоступны");
});

test("live GPU fields, separate volumes and local capacity planning", async () => {
  const hardware = {
    volumes: [{ drive: "D:", free_mib: 20480, total_mib: 40960 }, { drive: null, free_mib: 1, total_mib: 2 }],
    gpu: { model: "GPU", total_mib: 12288, free_mib: 10240, usage: 0, temperature_c: 37, power_w: 23.45 },
  };
  const { get, timers, calls } = openConsole(true, false, undefined, "en", hardware);
  await new Promise(setImmediate);
  assert.equal(get("loadGPU").textContent, "0%");
  assert.equal(get("tempGPU").textContent, "37 °C");
  assert.equal(get("powerGPU").textContent, "23.5 W");
  assert.match(get("volume-list").textContent, /D: .*21.5 GB.*\nVolume 2/);
  get("share").value = "50";
  get("share").oninput();
  assert.deepEqual([0,1,2,3].map(i => get("budget-" + i).textContent), ["6","2 GiB","10.7 GB","5 GiB"]);
  assert.deepEqual(calls, ["get_host_snapshot"]);
  hardware.volumes = [];
  hardware.gpu = null;
  await timers[0]();
  for (const id of ["loadGPU","tempGPU","powerGPU","disk-value","budget-2","budget-3"]) {
    assert.equal(get(id).textContent, "—", id);
  }
});

test("trend skips gaps, ignores translation changes and expires old readings", async () => {
  let now = 0;
  class Clock extends Date { static now() { return now; } }
  const hw = { cpu_usage: 10 };
  const { get, timers } = openConsole(true, false, undefined, "en", hw, Clock);
  await new Promise(setImmediate);
  const first = get("curve-0").d;
  now = 5000;
  get("locale").value = "ru";
  get("locale").change();
  assert.equal(get("curve-0").d, first);
  await timers[0]();
  assert.match(get("curve-0").d, /L/);
  now += 5000;
  hw.cpu_usage = null;
  await timers[0]();
  now += 5000;
  hw.cpu_usage = 50;
  await timers[0]();
  assert.equal(get("curve-0").d.split("M").length, 3);
  now += 61000;
  await timers[0]();
  assert.match(get("curve-0").d, /^M[^ML]+$/);
});

test("fractional GPU temperature follows the locale and clears independently", async () => {
  const hardware = { gpu: { model: "GPU", temperature_c: 37.5, usage: 0, power_w: 28.9 } };
  const { get, timers } = openConsole(true, false, undefined, "en", hardware);
  await new Promise(setImmediate);
  assert.equal(get("tempGPU").textContent, "37.5 °C");
  get("locale").value = "ru";
  get("locale").change();
  assert.equal(get("tempGPU").textContent, "37,5 °C");
  hardware.gpu.temperature_c = null;
  await timers[0]();
  assert.equal(get("tempGPU").textContent, "—");
  assert.equal(get("powerGPU").textContent, "28,9 Вт");
});
