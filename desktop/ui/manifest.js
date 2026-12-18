// Tenant preview only. The Rust validator remains authoritative for placement inputs.
const manifestDraft = (() => {
  const defaults = { id: "", privacy: "", port: "8080", cpu: "500", ram: "256", disk: "128" };
  let message = "";
  let generation = 0;
  let check = null;
  const maxBytes = 64 * 1024;
  const resources = new Map([
    ["cpu", "draftCpu"], ["memory", "draftRam"], ["disk", "draftDisk"],
    ["ports", "limitsPorts"], ["vram", "limitsVram"],
  ]);

  function renderCheck(t) {
    const result = $("limits-result");
    result.hidden = !check;
    result.dataset.check = check?.key ?? "";
    setText("limits-result", check ? t(check.key, {
      resource: check.resource ? t(resources.get(check.resource)) : "",
      requested: check.requested, limit: check.limit,
    }) : "");
  }

  function describe(reply) {
    if (reply?.status === "fits") return { key: "limitsFit" };
    if (reply?.status === "invalid_limits") return { key: "limitsInvalid" };
    if (reply?.status === "exceeded" && resources.has(reply.resource) &&
        Number.isSafeInteger(reply.requested) && Number.isSafeInteger(reply.limit) &&
        reply.requested > reply.limit && reply.limit >= 0) {
      return { key: "limitsExceeded", resource: reply.resource, requested: reply.requested, limit: reply.limit };
    }
    return { key: "limitsFailed" };
  }

  async function compare(file, draft, current) {
    if (file.size > maxBytes) return { key: "limitsLarge" };
    const bytes = await file.slice(0, maxBytes + 1).arrayBuffer();
    if (bytes.byteLength > maxBytes) return { key: "limitsLarge" };
    let limits;
    try {
      limits = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      return { key: "limitsInvalid" };
    }
    if (!current()) return null;
    return describe(await invoke("check_draft_limits", { draft, limits }));
  }

  function paint(t) {
    const canCheck = message === "draftDone" && !!invoke;
    $("limits-open").hidden = !canCheck;
    setText("draft-message", canCheck ? t("limitsHint") : message ? t(message) : "");
    renderCheck(t);
    $("draft-message").className = message === "draftDone" ? "" : "warning-text";
  }

  function discard() {
    generation++;
    check = null;
    $("limits-file").value = "";
    $("limits-open").hidden = true;
    renderCheck();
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
    const picker = $("limits-file");
    $("limits-open").addEventListener("click", () => {
      if (!invoke || !isTenant() || message !== "draftDone") return;
      generation++;
      check = null;
      renderCheck(t);
      picker.click();
    });
    picker.addEventListener("change", async () => {
      const file = picker.files?.length === 1 ? picker.files[0] : null;
      picker.value = "";
      const token = ++generation;
      const draft = $("draft-output").value;
      const current = () => token === generation && isTenant() && message === "draftDone";
      check = null;
      renderCheck(t);
      if (!file || !invoke || !current()) return;
      check = { key: "limitsChecking" };
      renderCheck(t);
      let result;
      try {
        result = await compare(file, draft, current);
      } catch {
        result = { key: "limitsFailed" };
      }
      if (!current()) return;
      check = result;
      renderCheck(t);
    });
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
