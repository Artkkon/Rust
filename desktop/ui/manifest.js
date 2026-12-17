// Tenant preview only. The Rust validator remains authoritative for placement inputs.
const manifestDraft = (() => {
  const defaults = { id: "", privacy: "", port: "8080", cpu: "500", ram: "256", disk: "128" };
  let message = "";

  function paint(t) {
    setText("draft-message", message ? t(message) : "");
    $("draft-message").className = message === "draftDone" ? "" : "warning-text";
  }

  function discard() {
    message = "";
    setText("draft-message", "");
    $("draft-output").value = "";
    $("draft-output").hidden = true;
    $("draft-save").hidden = true;
    $("draft-save").removeAttribute("href");
  }

  function clear() {
    discard();
    for (const [field, value] of Object.entries(defaults)) $("draft-" + field).value = value;
  }

  function number(field, max = 4294967295) {
    const raw = $("draft-" + field).value;
    if (!/^[0-9]{1,10}$/.test(raw)) return null;
    const value = Number(raw);
    return value > 0 && value <= max ? value : null;
  }

  function build() {
    const workload_id = $("draft-id").value;
    const privacy = $("draft-privacy").value;
    const port = number("port", 65535);
    const resources = {
      cpu_millis: number("cpu"), memory_mb: number("ram"), disk_mb: number("disk"),
    };
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(workload_id)) return "draftBadId";
    if (!["standard", "preferred", "confidential"].includes(privacy)) return "draftSelect";
    if (!port) return "draftBadPort";
    if (Object.values(resources).includes(null)) return "draftBadResource";

    const json = JSON.stringify({
      schema_version: 1, workload_id, runtime: "wasm", resources,
      network: { inbound: [{ protocol: "tcp", port }], outbound: "disabled" },
      storage: { persistent: false }, privacy,
    }, null, 2);
    $("draft-output").value = json;
    $("draft-output").hidden = false;
    $("draft-save").href = "data:application/json;charset=utf-8," + encodeURIComponent(json);
    $("draft-save").hidden = false;
    return "draftDone";
  }

  function bind(isTenant, t) {
    clear();
    window.addEventListener("pagehide", clear);
    $("draft-clear").addEventListener("click", clear);
    $("manifest-form").addEventListener("input", discard);
    $("manifest-form").addEventListener("submit", event => {
      event.preventDefault();
      if (!isTenant()) return clear();
      discard();
      message = build();
      paint(t);
    });
  }

  return { bind, clear, paint };
})();
