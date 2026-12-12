const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

function openConsole(preview, browser = false) {
  const read = name => fs.readFileSync(path.join(__dirname, "../ui", name), "utf8");
  const elements = new Map();
  for (const [tag, id] of read("index.html").matchAll(/<[^>]+\bid="([^"]+)"[^>]*>/g)) {
    elements.set(id, {
      disabled: tag.includes("disabled"), dataset: {}, value: "9001",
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
      available_ram_mb: 4096, available_disk_mb: 20480, node_running: false,
    };
  };
  vm.runInNewContext(read("app.js"), {
    window: browser ? {} : { __TAURI__: { core: { invoke } } },
    document: {
      getElementById: get,
      querySelector: () => ({ addEventListener() {} }),
      querySelectorAll: selector => selector === "#view-settings input"
        ? [get("port"), get("policy-storage")] : [],
    },
    setInterval: callback => timers.push(callback),
    setTimeout() {}, clearTimeout() {},
  });
  return { calls, timers, get };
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
    if (!browser) assert.equal(get("ram-value").textContent, "4.0 GB");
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
