// This selector changes the visible workspace only. It never grants permissions.
const preview = (() => {
  const storageKey = "decentralhost.preview.locale";
  const languages = ["ru", "en"];
  let locale = (window.navigator?.language || "ru").split("-")[0].toLowerCase();
  try { locale = window.localStorage.getItem(storageKey) || locale; } catch {}
  if (!languages.includes(locale)) locale = "ru";
  let active = false;
  let tenant = false;
  let view = "overview";
  let snapshot;
  let timestamp;
  let estimate = null;
  let failed = false;
  let summary = { state: "replicaEmpty" };
  let fileGeneration = 0;
  const maxFileBytes = 1024;

  // Only accept the flat ASCII form emitted by dh-owner. Count keys before
  // JSON.parse can silently discard a duplicate. Never echo imported text.
  function parseSummary(raw) {
    const invalid = { state: "replicaInvalid" };
    if (raw.length > 1024 || /[^0-9{},:\s]/.test(raw.replace(/"[a-z]+"/g, ""))) return invalid;
    let data;
    try { data = JSON.parse(raw); } catch { return invalid; }
    if (!data || data.version !== 1) return invalid;
    const keys = Object.keys(data);
    if ((raw.match(/:/g) || []).length !== keys.length) return invalid;
    if (data.status === "error" && keys.length === 2) return { state: "replicaError" };
    const { verified, total, required, missing, status } = data;
    if (keys.length !== 6 || ![verified, total, required, missing].every(Number.isSafeInteger) ||
        total < 1 || total > 1024 || required <= total / 2 || required > total ||
        verified < 0 || verified > total || missing !== Math.max(required - verified, 0) ||
        status !== (missing ? "insufficient" : "ready")) return invalid;
    return { state: missing ? "replicaShort" : "replicaReady", verified, total, required, missing };
  }

  function showSummary() {
    const { state, verified, total, required, missing } = summary;
    $("replica-summary").dataset.state = state;
    setText("replica-state", t(state));
    setText("replica-verified", verified ?? "—");
    setText("replica-total", total ? "/ " + total : "");
    setText("replica-required", required ?? "—");
    setText("replica-missing", missing ?? "—");
    $("replica-progress").max = total ?? 1;
    $("replica-progress").value = verified ?? 0;
  }

  async function readSummaryFile(file) {
    if (file.size > maxFileBytes) return { state: "replicaLarge" };
    let bytes;
    try {
      // Bound the read itself even if the reported size is stale.
      bytes = await file.slice(0, maxFileBytes + 1).arrayBuffer();
    } catch {
      return { state: "replicaReadError" };
    }
    if (bytes.byteLength > maxFileBytes) return { state: "replicaLarge" };
    let raw;
    try {
      // TextDecoder consumes one leading UTF-8 BOM. A second fails JSON.parse.
      raw = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      return { state: "replicaEncoding" };
    }
    return parseSummary(raw);
  }

  function clearSummary() {
    fileGeneration++;
    $("replica-file").value = "";
    $("replica-input").value = "";
    summary = { state: "replicaEmpty" };
    showSummary();
  }

  function t(key, args = {}, language = locale) {
    const entry = messages[key];
    const template = entry?.[languages.indexOf(language)] || entry?.[0] || "—";
    return template.replace(/\{(\w+)\}/g, (_, name) => args[name] ?? "—");
  }

  function result() {
    const number = new Intl.NumberFormat(locale);
    setText("estimate-result", estimate === null ? "" : estimate === 0 ? t("invalid") :
      t("result", { size: number.format(estimate), total: number.format(estimate * 5) }));
  }

  function readings() {
    const data = snapshot;
    if (!data) {
      setText("platform", "—");
      setText("last-updated", t("offline"));
      return;
    }
    showHardware(data, locale, t);
    setText("platform", data.platform.toUpperCase());
    setText("security-os", data.platform);
    setText("cpu-value", data.cpu_cores);
    setText("resource-cpu", data.cpu_cores);
    setText("last-updated", t("updated", { time: timestamp.toLocaleTimeString(locale) }));
  }

  function paint() {
    document.documentElement.lang = locale;
    document.documentElement.classList.toggle("tenant", tenant);
    for (const el of document.querySelectorAll("[data-msg]")) el.textContent = t(el.dataset.msg);
    for (const input of document.querySelectorAll(".policy-fields input")) input.placeholder = t("unchanged");
    $("planner").hidden = !tenant;
    $("replica-input").placeholder = t("replicaPlaceholder");
    showSummary();
    manifestDraft.paint(t);
    $("refresh").disabled = !invoke;
    $("refresh").title = t("refresh");
    $("reload-logs").title = t("journalOff");
    setText("page-title", t(tenant ? "tenantView" : view));
    setText("access-note", t(tenant ? "localOnly" : failed ? "offline" : invoke ? "preview" : "browser"));
    setText("node-state", t("readOnly"));
    $("node-state").className = "state readonly";
    setText("node-note", t("nodeHint"));
    setText("node-port", "—");
    setText("process-status", t("noData"));
    setText("policy-status", t("publishOff"));
    setText("node-logs", t("journalOff"));
    setText("gpu-value", t("disconnected"));
    setText("resource-gpu", t("disconnected"));
    setText("ram-foot", t("memory"));
    if (!snapshot) {
      setText("security-os", "—");
      const telemetry = document.querySelector('[data-msg="active"]');
      telemetry.textContent = t("offline");
      document.querySelector(".component-dot.ok")?.classList.replace("ok", "pending");
    }
    document.querySelector(".eyebrow").textContent = t(tenant ? "tenantLabel" : "hostLabel");
    readings();
    result();
  }

  function open(data, error = false) {
    if (data) {
      snapshot = data;
      timestamp = new Date();
    }
    if (active && failed === error) return readings();
    failed = error;
    if (!active) {
      active = true;
      configureAccess(false, "");
      $("workspace-picker").hidden = $("locale-picker").hidden = false;
      $("workspace").value = "host";
      $("locale").value = locale;
      $("locale").addEventListener("change", () => {
        if (!languages.includes($("locale").value)) return;
        locale = $("locale").value;
        try { window.localStorage.setItem(storageKey, locale); } catch {}
        paint();
      });
      manifestDraft.bind(() => tenant, t);
      $("workspace").addEventListener("change", () => {
        manifestDraft.clear();
        tenant = $("workspace").value === "tenant";
        clearSummary();
        paint();
      });
      const input = $("replica-input");
      clearSummary();
      $("replica-clear").addEventListener("click", clearSummary);
      window.addEventListener("pagehide", clearSummary);
      const picker = $("replica-file");
      $("replica-open").addEventListener("click", () => {
        if (!tenant) return;
        // A cancelled picker keeps a settled report or a manual draft.
        if (summary.state === "replicaReading") clearSummary();
        picker.click();
      });
      picker.addEventListener("change", async () => {
        const file = picker.files?.length === 1 ? picker.files[0] : null;
        clearSummary(); // Release the selection immediately so the same file can be picked again.
        if (!tenant || !file) return;
        const generation = fileGeneration;
        summary = { state: "replicaReading" };
        showSummary();
        const result = await readSummaryFile(file);
        if (!tenant || generation !== fileGeneration) return;
        summary = result;
        showSummary();
      });
      input.addEventListener("input", () => {
        fileGeneration++;
        if (!tenant || input.value.length > 1024) {
          clearSummary();
          if (!tenant) return;
          summary = { state: "replicaInvalid" };
        } else {
          summary = { state: input.value ? "replicaPending" : "replicaEmpty" };
        }
        showSummary();
      });
      $("replica-form").addEventListener("submit", event => {
        event.preventDefault();
        if (!tenant) return clearSummary();
        fileGeneration++;
        summary = parseSummary(input.value);
        input.value = "";
        showSummary();
      });
      $("copy-size").addEventListener("input", () => { estimate = null; result(); });
      $("estimate-form").addEventListener("submit", event => {
        event.preventDefault();
        const value = Number($("copy-size").value);
        estimate = Number.isInteger(value) && value >= 1 && value <= 1000000 ? value : 0;
        result();
      });
    }
    paint();
  }

  return {
    open, t,
    isOpen: () => active,
    title(name) { view = name; return active ? t(view) : null; },
  };
})();
