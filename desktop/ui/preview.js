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

  function t(key, args = {}) {
    const entry = messages[key];
    const template = entry?.[languages.indexOf(locale)] || entry?.[0] || "—";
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
    const format = new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
    const capacity = mb => t("capacity", { n: format.format(mb / 1024) });
    const free = capacity(data.available_ram_mb);
    const total = capacity(data.total_ram_mb);
    const disk = capacity(data.available_disk_mb);
    setText("platform", data.platform.toUpperCase());
    setText("security-os", data.platform);
    setText("cpu-value", data.cpu_cores);
    setText("resource-cpu", data.cpu_cores);
    setText("ram-value", free);
    setText("ram-foot", t("memoryInfo", { free, total }));
    setText("disk-value", disk);
    setText("resource-free-ram", free);
    setText("resource-total-ram", total);
    setText("resource-disk", disk);
    setText("last-updated", t("updated", { time: timestamp.toLocaleTimeString(locale) }));
  }

  function paint() {
    document.documentElement.lang = locale;
    document.documentElement.classList.toggle("tenant", tenant);
    for (const el of document.querySelectorAll("[data-msg]")) el.textContent = t(el.dataset.msg);
    for (const input of document.querySelectorAll(".policy-fields input")) input.placeholder = t("unchanged");
    $("planner").hidden = !tenant;
    $("refresh").disabled = !invoke;
    $("refresh").title = t("refresh");
    $("reload-logs").title = t("journalOff");
    setText("page-title", t(tenant ? "plan" : view));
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
      $("workspace").addEventListener("change", () => {
        tenant = $("workspace").value === "tenant";
        paint();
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
