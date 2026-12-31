const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

function openConsole(preview, browser = false, storage, language = 'en-US', hardware = {}, clock = Date, validate, actions = {}) {
  const read = name => fs.readFileSync(path.join(__dirname, "../ui", name), "utf8");
  const elements = new Map();
  for (const [tag, id] of read("index.html").matchAll(/<[^>]+\bid="([^"]+)"[^>]*>/g)) {
    elements.set(id, {
      disabled: tag.includes("disabled"), dataset: {}, value: id === "share" ? "0" : "9001",
      setAttribute(name, value) { this[name] = value; },
      removeAttribute(name) { delete this[name]; },
      classList: { add() {}, remove() {} },
      addEventListener(event, callback) { this[event] = callback; },
    });
  }
  const get = id => elements.get(id);
  const calls = [];
  const timers = [];
  const invoke = async (command, args) => {
    calls.push(command);
    if (actions[command]) return actions[command](args);
    if (command === "check_draft_limits") return validate(args);
    if (command === "get_control_events") return [];
    if (command === "get_host_snapshot") return {
      preview, platform: "windows", cpu_cores: 12, total_ram_mb: 8192,
      available_ram_mb: 4096, available_disk_mb: 20480, node_running: false, ...hardware,
    };
  };
  const source = ["messages.js", "manifest.js", "preview.js", "monitor.js", "app.js"].map(read).join("\n");
  const events = {};
  const documentElement = { classList: { toggle() {} } };
  vm.runInNewContext(source, {
    Date: clock, TextDecoder,
    window: { addEventListener(name, callback) { const prev = events[name]; events[name] = () => { prev?.(); callback(); }; }, navigator: { language }, localStorage: storage, __TAURI__: browser ? undefined : { core: { invoke } } },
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
  return { calls, timers, get, documentElement, events };
}

for (const [name, flag, browser] of [
  ["preview", true, false], ["missing mode", undefined, false], ["browser", undefined, true],
]) {
  test(name + " blocks node actions even with direct callbacks", async () => {
    const { get, calls, timers } = openConsole(flag, browser);
    await new Promise(setImmediate);
    for (const tick of timers) await tick();
    for (const id of ["node-toggle", "save-policy", "reload-logs", "port", "policy-storage",
      "wan-suspend", "wan-confirm", "wan-cancel"]) {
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

test("host requires valid P2P and WS ports before starting a profile", async () => {
  const { get, calls } = openConsole(false);
  await new Promise(setImmediate);
  assert.match(get("node-note").textContent, /10001.*профиль/);
  for (const bad of ["", "0", "9001.1", "1e3", "64536", "65535"]) {
    get("port").value = bad;
    get("port").input();
    await get("node-toggle").click();
    assert.match(get("toast").textContent, /64535/);
    assert.equal(get("node-port").textContent, "—");
  }
  assert.deepEqual(calls, ["get_host_snapshot"]);
  get("port").value = "64535";
  get("port").input();
  assert.match(get("node-note").textContent, /65535/);
  await get("node-toggle").click();
  assert.ok(calls.includes("start_node"));
});

test("show active port and retain only known child exit reasons", async () => {
  const data = { node_running: true, node_port: 9002 };
  const { get, timers } = openConsole(false, false, undefined, "ru", data);
  await new Promise(setImmediate);
  assert.equal(get("port").disabled, true);
  assert.equal(String(get("node-port").textContent), "9002");
  assert.match(get("node-note").textContent, /10002/);
  data.node_running = false;
  for (const [reason, expected] of [["offers", /хранилище/], ["ws", /WebSocket 10002/],
    ["tcp", /P2P 9002/], ["offers private-data", /журнале/]]) {
    data.node_issue = reason;
    await timers[0]();
    assert.equal(get("port").disabled, false);
    assert.match(get("node-note").textContent, expected);
    assert.doesNotMatch(get("node-note").textContent, /private-data/);
  }
  data.node_issue = null;
  await timers[0]();
  assert.doesNotMatch(get("node-note").textContent, /завершил/);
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
  assert.equal(get("page-title").textContent, "Tenant workspace");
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

function showReplicaReport(get, data) {
  get("replica-input").value = typeof data === "string" ? data : JSON.stringify(data);
  get("replica-input").input();
  get("replica-form").submit({ preventDefault() {} });
  assert.equal(get("replica-input").value, "");
  return get("replica-summary").dataset.state;
}

const ready = { version: 1, status: "ready", verified: 4, total: 5, required: 4, missing: 0 };

test("tenant displays local CLI reports, clears stale counts and never sends input", async () => {
  const saved = new Map();
  const storage = { getItem: key => saved.get(key), setItem: (key, value) => saved.set(key, value) };
  const { get, calls } = openConsole(true, false, storage);
  await new Promise(setImmediate);
  assert.equal(showReplicaReport(get, ready), "replicaEmpty");
  get("workspace").value = "tenant";
  get("workspace").change();
  assert.equal(showReplicaReport(get, ready), "replicaReady");
  assert.equal(get("replica-progress").max, 5);
  assert.equal(get("replica-progress").value, 4);
  assert.equal(get("replica-state").textContent, "Threshold met");
  get("locale").value = "ru";
  get("locale").change();
  assert.equal(get("replica-state").textContent, "Порог достигнут");
  assert.equal(get("replica-required").textContent, 4);
  assert.equal(get("replica-missing").textContent, 0);
  get("replica-input").value = "new";
  get("replica-input").input();
  assert.equal(get("replica-summary").dataset.state, "replicaPending");
  assert.equal(get("replica-verified").textContent, "—");
  assert.equal(showReplicaReport(get, { ...ready, status: "insufficient", verified: 3, missing: 1 }), "replicaShort");
  assert.equal(get("replica-missing").textContent, 1);
  assert.equal(showReplicaReport(get, { version: 1, status: "error" }), "replicaError");
  for (const id of ["verified", "required", "missing"]) assert.equal(get("replica-" + id).textContent, "—");
  assert.equal(get("replica-total").textContent, "");
  assert.equal(get("replica-progress").value, 0);
  showReplicaReport(get, ready);
  get("replica-clear").click();
  assert.equal(get("replica-summary").dataset.state, "replicaEmpty");
  showReplicaReport(get, ready);
  get("replica-input").value = "discard";
  get("workspace").value = "host";
  get("workspace").change();
  assert.equal(get("replica-input").value, "");
  assert.equal(get("replica-summary").dataset.state, "replicaEmpty");
  assert.deepEqual(calls, ["get_host_snapshot"]);
  assert.deepEqual([...saved], [["decentralhost.preview.locale", "ru"]]);
});

test("readiness rejects inconsistent, oversized or ambiguous CLI reports", async () => {
  const { get } = openConsole(true, true);
  await new Promise(setImmediate);
  get("workspace").value = "tenant";
  get("workspace").change();
  for (const data of [
    { ...ready, total: 1024, verified: 0, required: 513, missing: 513, status: "insufficient" },
    { ...ready, total: 1, verified: 1, required: 1 },
    { ...ready, verified: 5 },
  ]) assert.equal(showReplicaReport(get, data), data.missing ? "replicaShort" : "replicaReady");
  for (const invalid of [
    "", "null", [ready], " ".repeat(1025), '{ "version":2, "version":1, "status":"error" }',
    JSON.stringify(ready).replace('"verified":4', '"verified":4.0000000000000001'),
    { ...ready, version: 2 }, { ...ready, total: 0 }, { ...ready, total: 1025, verified: 900, required: 800 },
    { ...ready, total: 8 }, { ...ready, required: 6 }, { ...ready, verified: 6 },
    { ...ready, verified: "4" }, { ...ready, verified: 3, missing: 1 }, { ...ready, missing: 1 },
    { ...ready, status: "insufficient" }, { ...ready, status: "error" }, { ...ready, extra: "untrusted" },
  ]) {
    showReplicaReport(get, ready);
    assert.equal(showReplicaReport(get, invalid), "replicaInvalid");
    assert.equal(get("replica-verified").textContent, "—");
  }
});

async function importPanel() {
  const writes = [];
  const ui = openConsole(true, false, { getItem() {}, setItem(k) { writes.push(k); } });
  await new Promise(setImmediate);
  const { get } = ui;
  const picker = get("replica-file");
  const workspace = value => {
    get("workspace").value = value;
    get("workspace").change();
  };
  workspace("tenant");
  const choose = (...files) => {
    picker.files = files;
    picker.value = "not-for-display";
    const pending = picker.change();
    assert.equal(picker.value, "");
    return pending;
  };
  return { ...ui, writes, workspace, choose, state: () => get("replica-summary").dataset.state };
}

const report = JSON.stringify(ready);
const fileOf = (...parts) => new File(parts, "private.json", { lastModified: Date.now() + 86400000 });

test("one explicit file, bounded bytes and strict UTF-8 before parsing", async () => {
  const { choose, get, state, calls, writes, workspace } = await importPanel();
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  for (const [file, expected] of [
    [fileOf(bom, report.padEnd(1021)), "replicaReady"],
    [fileOf(bom, report.padEnd(1022)), "replicaLarge"],
    [fileOf(report + "\r\n"), "replicaReady"],
    [fileOf(bom, bom, report), "replicaInvalid"],
    [fileOf(report.padEnd(1022), Buffer.from([0xe2, 0x82])), "replicaEncoding"],
    [fileOf(Buffer.from([0xc3, 0x28])), "replicaEncoding"],
    [fileOf(""), "replicaInvalid"], [fileOf("   "), "replicaInvalid"],
    [fileOf(report, "\0"), "replicaInvalid"],
    [fileOf('{"version":1,"status":"error"}'), "replicaError"],
    [fileOf('{"version":1,"version":1,"status":"error"}'), "replicaInvalid"],
    [fileOf(JSON.stringify({ ...ready, missing: 1 })), "replicaInvalid"],
    [fileOf(JSON.stringify({ ...ready, extra: true })), "replicaInvalid"],
    [fileOf(JSON.stringify({ ...ready, verified: 4.5 })), "replicaInvalid"],
  ]) {
    await choose(file);
    assert.equal(state(), expected);
    if (expected !== "replicaReady") assert.equal(get("replica-verified").textContent, "—");
  }
  let reads = 0;
  const large = { size: 10 * 1024 * 1024, slice() { reads++; } };
  await choose(large);
  assert.equal(state(), "replicaLarge");
  const small = { size: 1, slice(start, end) {
    reads++;
    assert.deepEqual([start, end], [0, 1025]);
    return fileOf(report.padEnd(1025));
  }};
  await choose(small, small);
  await choose();
  assert.equal(reads, 0);
  await choose(small);
  assert.equal(state(), "replicaLarge");
  workspace("host");
  await choose(small);
  assert.equal(reads, 1);
  assert.deepEqual(calls, ["get_host_snapshot"]);
  assert.deepEqual(writes, []);
});

function deferredFile() {
  const { promise, resolve, reject } = Promise.withResolvers();
  return { file: { size: 100, slice: () => ({ arrayBuffer: () => promise }) },
    finish: () => resolve(new TextEncoder().encode(report).buffer), reject };
}

test("late file success and failure cannot replace a newer selection", async () => {
  const { choose, state, get } = await importPanel();
  let reads = 0;
  const same = { size: 100, slice() {
    reads++;
    return fileOf(JSON.stringify({ ...ready, status: "insufficient", verified: 3, missing: 1 }));
  }};
  for (const fail of [false, true]) {
    const a = deferredFile();
    const pending = choose(a.file);
    assert.equal(state(), "replicaReading");
    await choose(same);
    if (fail) a.reject(new Error("private path")); else a.finish();
    await pending;
    assert.equal(state(), "replicaShort");
    assert.equal(get("replica-missing").textContent, 1);
  }
  assert.equal(reads, 2);
  const bad = deferredFile();
  const pending = choose(bad.file);
  bad.reject(new Error("private path"));
  await pending;
  assert.equal(state(), "replicaReadError");
  assert.doesNotMatch(get("replica-state").textContent, /private/);
});

test("cancel pending reads on clear, new picker, role switch, pagehide and manual edits", async () => {
  const { choose, state, get, workspace, events } = await importPanel();
  let opens = 0;
  get("replica-file").click = () => { opens++; };
  for (const invalidate of [
    () => get("replica-clear").click(),
    () => get("replica-open").click(),
    () => { workspace("host"); workspace("tenant"); },
    () => events.pagehide(),
    () => { get("replica-input").value = "draft"; get("replica-input").input(); },
    () => { get("replica-input").value = "{}"; get("replica-form").submit({ preventDefault() {} }); },
  ]) {
    const a = deferredFile();
    const pending = choose(a.file);
    invalidate();
    const current = state();
    assert.notEqual(current, "replicaReading");
    a.finish();
    await pending;
    assert.equal(state(), current);
    assert.equal(get("replica-verified").textContent, "—");
  }
  assert.equal(opens, 1);
  const a = deferredFile();
  const pending = choose(a.file);
  get("locale").value = "ru";
  get("locale").change();
  a.finish();
  await pending;
  assert.equal(get("replica-state").textContent, "Порог достигнут");
  get("locale").value = "en";
  get("locale").change();
  assert.equal(get("replica-state").textContent, "Threshold met");
});

test("tenant exports only the current WASM declaration without invoking a host", async () => {
  const { get, calls, events } = openConsole(true);
  await new Promise(setImmediate);
  const submit = () => get("manifest-form").submit({ preventDefault() {} });
  get("draft-id").value = "web-demo";
  get("draft-privacy").value = "standard";
  submit();
  assert.equal(get("draft-output").hidden, true);
  get("workspace").value = "tenant";
  get("workspace").change();
  get("draft-id").value = "web-demo";
  submit();
  assert.equal(get("draft-save").href, undefined);
  for (const profile of ["standard", "preferred", "confidential"]) {
    get("draft-privacy").value = profile;
    submit();
    const text = get("draft-output").value;
    const example = JSON.parse(fs.readFileSync(path.join(__dirname, "../../examples/manifests/web.json"), "utf8"));
    example.privacy = profile;
    example.network.outbound = "disabled";
    assert.deepEqual(JSON.parse(text), example);
    assert.equal(decodeURIComponent(get("draft-save").href.split(",")[1]), text);
    assert.equal(get("draft-save").hidden, false);
  }
  get("locale").value = "ru";
  get("locale").change();
  assert.match(get("draft-message").textContent, /Черновик готов/);
  assert.equal(JSON.parse(get("draft-output").value).privacy, "confidential");
  get("draft-cpu").value = "750";
  get("manifest-form").input();
  assert.equal(get("draft-save").href, undefined);
  assert.equal(get("draft-output").value, "");
  submit();
  assert.equal(JSON.parse(get("draft-output").value).resources.cpu_millis, 750);
  events.pagehide();
  assert.equal(get("draft-id").value, "");
  assert.equal(get("draft-save").href, undefined);
  assert.deepEqual(calls, ["get_host_snapshot"]);
});

test("manifest fields enforce v1 boundaries and discard stale output", async () => {
  const { get } = openConsole(true, true);
  await new Promise(setImmediate);
  get("workspace").value = "tenant";
  get("workspace").change();
  const submit = () => get("manifest-form").submit({ preventDefault() {} });
  get("draft-id").value = "a".repeat(64);
  get("draft-privacy").value = "preferred";
  get("draft-port").value = "65535";
  get("draft-disk").value = "4294967295";
  for (const [field, values] of Object.entries({
    id: ["", "a".repeat(65), "A/B", "a.b", "a b"], privacy: ["", "other"],
    cpu: ["0", "1.5", "-1", "1e2"], ram: ["", " 12", "4294967296"],
    disk: ["0", "4294967296"], port: ["0", "65536", "80.1"],
  })) {
    const input = get("draft-" + field);
    const valid = input.value;
    for (const invalid of values) {
      submit();
      assert.equal(get("draft-output").hidden, false);
      input.value = invalid;
      submit();
      assert.equal(get("draft-output").value, "");
      assert.equal(get("draft-save").href, undefined);
      assert.ok(get("draft-message").textContent);
      input.value = valid;
    }
  }
  submit();
  get("workspace").value = "host";
  get("workspace").change();
  assert.equal(get("draft-output").value, "");
  assert.equal(get("draft-privacy").value, "");
});

async function limitsPanel(validate, browser = false) {
  const ui = openConsole(true, browser, undefined, "en", {}, Date, validate);
  await new Promise(setImmediate);
  const { get } = ui;
  get("workspace").value = "tenant";
  get("workspace").change();
  get("draft-id").value = "web-demo";
  get("draft-privacy").value = "confidential";
  const submit = () => get("manifest-form").submit({ preventDefault() {} });
  submit();
  const select = (...files) => {
    const picker = get("limits-file");
    picker.files = files;
    return picker.change();
  };
  return { ...ui, submit, select, result: get("limits-result") };
}

test("limits pass only the current JSON strings to Rust and localize the first shortfall", async () => {
  const limits = fs.readFileSync(path.join(__dirname, "../../examples/manifests/host-limits.json"), "utf8");
  const requests = [];
  let reply = { status: "exceeded", resource: "memory", requested: 256, limit: 255 };
  const { get, result, select, calls } = await limitsPanel(args => {
    requests.push(args);
    return reply;
  });
  assert.equal(get("limits-open").hidden, false);
  await select(fileOf("\uFEFF", limits));
  assert.deepEqual(Object.keys(requests[0]).sort(), ["draft", "limits"]);
  assert.equal(requests[0].limits, limits);
  assert.equal(requests[0].draft, get("draft-output").value);
  assert.equal(JSON.parse(requests[0].draft).privacy, "confidential");
  assert.match(result.textContent, /Memory.*256.*255/);
  get("locale").value = "ru";
  get("locale").change();
  assert.match(result.textContent, /память.*256.*255/);
  reply = { status: "fits" };
  await select(fileOf(limits.padEnd(65536)));
  assert.equal(result.dataset.check, "limitsFit");
  await select(fileOf(limits.padEnd(65537)));
  assert.equal(result.dataset.check, "limitsLarge");
  await select(fileOf(Buffer.from([0xc3, 0x28])));
  assert.equal(result.dataset.check, "limitsInvalid");
  await select(fileOf(limits), fileOf(limits));
  assert.equal(result.hidden, true);
  assert.deepEqual(calls, ["get_host_snapshot", "check_draft_limits", "check_draft_limits"]);
});

test("limits checks ignore stale reads, stale Rust replies and errors without leaking diagnostics", async () => {
  let response = Promise.withResolvers();
  const { get, result, select, submit, calls, events } = await limitsPanel(() => response.promise);
  const slow = deferredFile();
  const pending = select(slow.file);
  get("manifest-form").input();
  slow.finish();
  await pending;
  assert.deepEqual(calls, ["get_host_snapshot"]);
  assert.equal(result.hidden, true);
  submit();
  const first = response;
  const older = select(fileOf("{}"));
  await new Promise(setImmediate);
  response = Promise.withResolvers();
  response.resolve({ status: "invalid_limits" });
  await select(fileOf("{}"));
  first.resolve({ status: "fits" });
  await older;
  assert.equal(result.dataset.check, "limitsInvalid");
  response = Promise.withResolvers();
  const closing = select(fileOf("{}"));
  await new Promise(setImmediate);
  events.pagehide();
  response.reject(new Error("private-path"));
  await closing;
  assert.equal(result.textContent, "");
  get("draft-id").value = "app";
  get("draft-privacy").value = "standard";
  submit();
  await select(fileOf("{}"));
  assert.equal(result.dataset.check, "limitsFailed");
  assert.doesNotMatch(result.textContent, /private-path/);
  const offline = await limitsPanel(null, true);
  assert.equal(offline.get("limits-open").hidden, true);
  await offline.select(fileOf("{}"));
  assert.equal(offline.result.hidden, true);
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

test("WAN status requires a running node and suppresses arbitrary text", async () => {
  const data = { node_running: true, wan_status: "verified" };
  const { get, timers } = openConsole(false, false, undefined, "ru", data);
  await new Promise(setImmediate);
  assert.equal(get("wan-row").hidden, false);
  assert.equal(get("wan-status").textContent, "Связь подтверждена");
  for (const [status, label] of [
    ["meeting", "Запрашиваем контакт"],
    ["standby", "Подключаемся к резервному посреднику"],
    ["awaiting", "Посредник на связи, ждём партнёра"],
    ["paired", "Партнёр ответил через посредника"],
    ["paired_wait", "Ответ через посредника. Ждём повтора"],
    ["paired_limit", "Ответ через посредника. Лимит повторов исчерпан"],
    ["revoked", "Разрешение отозвано"],
    ["revoked extra", "Нет данных"],
    ["direct_retry", "Повторяем прямое подключение"],
    ["direct_retry extra", "Нет данных"],
    ["mapping", "Уточняем внешний адрес через STUN"],
    ["wan_setup_retry", "Подготовка WAN не удалась. Повторяем"],
    ["port_check", "Проверяем новый UDP-порт"],
    ["verified_new_port", "Связь подтверждена на новом порту"],
    ["verified_original", "Связь сохранена на прежнем порту"],
    ["verified_fixed", "Связь подтверждена без смены порта"],
    ["verified_new_port extra", "Нет данных"],
    ["verified_lan", "Связь подтверждена по локальной сети"],
    ["verified_wan", "Связь подтверждена через интернет"],
    ["verified_wan extra", "Нет данных"],
    ["relaying", "Подключаемся через Relay"],
    ["relayed", "Связь через Relay подтверждена"],
    ["reconnecting", "Восстанавливаем связь"],
    ["stale", "Нет свежего ответа"],
    ["unexpected contact", "Нет данных"]
  ]) {
    data.wan_status = status;
    for (const tick of timers) await tick();
    assert.equal(get("wan-status").textContent, label);
  }
  data.wan_status = "verified";
  data.node_running = false;
  for (const tick of timers) await tick();
  assert.equal(get("wan-row").hidden, true);
  assert.equal(get("wan-status").textContent, "—");
});

test("suspension waits for the current node and leaves hosting controls available", async () => {
  const data = { node_running: true, wan_status: "verified_lan", wan_control_session: "one" };
  const sent = [];
  const { get, timers } = openConsole(false, false, undefined, "ru", data, Date, undefined, {
    suspend_neighbor: args => sent.push({ ...args })
  });
  await new Promise(setImmediate);
  assert.equal(get("wan-controls").hidden, false);
  await get("wan-confirm").click();
  get("wan-suspend").click();
  get("wan-cancel").click();
  await get("wan-confirm").click();
  assert.deepEqual(sent, []);
  get("wan-suspend").click();
  assert.match(get("wan-notice").textContent, /перезапуска/);
  await Promise.all([get("wan-confirm").click(), get("wan-confirm").click()]);
  assert.deepEqual(sent, [{ session: "one" }]);
  assert.match(get("wan-notice").textContent, /Ждём/);
  assert.match(get("wan-status").textContent, /локальной/);
  data.wan_status = "suspended";
  data.wan_control_session = null;
  await timers[0]();
  assert.match(get("wan-status").textContent, /Отключено до перезапуска/);
  assert.equal(get("wan-controls").hidden, true);
  assert.equal(get("node-toggle").dataset.action, "stop");
  assert.equal(get("save-policy").disabled, false);
});

test("an older node, a replacement child and an expired request never confirm a suspension", async () => {
  const data = { node_running: true, wan_status: "verified" };
  let now = 0;
  class Clock extends Date { static now() { return now; } }
  const { get, timers, calls } = openConsole(false, false, undefined, "ru", data, Clock);
  await new Promise(setImmediate);
  assert.equal(get("wan-controls").hidden, true);
  data.wan_control_session = "first";
  await timers[0]();
  get("wan-suspend").click();
  data.wan_control_session = "second";
  await timers[0]();
  await get("wan-confirm").click();
  assert.equal(calls.includes("suspend_neighbor"), false);
  get("wan-suspend").click();
  await get("wan-confirm").click();
  now += 15000;
  await timers[0]();
  assert.match(get("toast").textContent, /не подтвердил/);
  assert.equal(get("wan-suspend").disabled, false);
  assert.equal(get("wan-status").textContent, "Связь подтверждена");
  data.node_running = false;
  await timers[0]();
  assert.equal(get("wan-controls").hidden, true);
});

test("a closed control pipe never shows a successful disconnection", async () => {
  const data = { node_running: true, wan_status: "connecting", wan_control_session: "child" };
  const { get } = openConsole(false, false, undefined, "ru", data, Date, undefined, {
    suspend_neighbor: () => { throw Error("private diagnostic"); }
  });
  await new Promise(setImmediate);
  get("wan-suspend").click();
  await get("wan-confirm").click();
  assert.match(get("toast").textContent, /не подтвердил/);
  assert.doesNotMatch(get("toast").textContent, /private/);
  assert.equal(get("wan-status").textContent, "Подключаемся");
  assert.equal(get("wan-suspend").disabled, false);
});

test("a late snapshot cannot bring back a suspended control", async () => {
  const active = { preview: false, platform: "windows", node_running: true,
    wan_control_session: "one", wan_status: "verified" };
  let release, count = 0;
  const { get, timers } = openConsole(false, false, undefined, "ru", {}, Date, undefined, {
    get_host_snapshot: () => {
      count++;
      if (count === 1) return active;
      if (count === 2) return new Promise(resolve => { release = resolve; });
      return { ...active, wan_status: "suspended", wan_control_session: null };
    }
  });
  await new Promise(setImmediate);
  const older = timers[0]();
  await timers[0]();
  release(active);
  await older;
  assert.equal(get("wan-controls").hidden, true);
  assert.match(get("wan-status").textContent, /Отключено до перезапуска/);
});
