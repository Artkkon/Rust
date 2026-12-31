const invoke = window.__TAURI__?.core?.invoke;
const $ = (id) => document.getElementById(id);
let controlsEnabled = false;

function configureAccess(enabled, message) {
  controlsEnabled = enabled;
  $("access-note").hidden = enabled;
  setText("access-note", message);
  for (const input of document.querySelectorAll("#view-settings input")) input.disabled = !enabled;
  $("node-toggle").disabled = !enabled;
  $("save-policy").disabled = !enabled;
  $("reload-logs").disabled = !enabled;
  if (!enabled) {
    setText("node-state", "● Нет управления");
    setText("process-status", "Нет данных");
    renderWan({});
    setText("node-port", "—");
    setText("node-note", "В этом режиме узел не запускается.");
    setText("policy-status", "Публикация отключена.");
    setText("node-logs", "Чтение рабочего журнала отключено.");
  } else {
    setText("policy-status", "Подтверждения узла пока нет.");
  }
}
let toastTimer;
let activeCommandId = null;
const pendingControlCommands = new Map();
const seenControlEventIds = new Set();

function showToast(message) {
  const toast = $("toast");
  toast.textContent = message;
  toast.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("show"), 4200);
}
// HostSnapshot's legacy *_mb fields contain whole MiB (2^20 bytes).
// Keep conversion at the display boundary, before locale-specific rounding.
function showHardware(data, locale, translate) {
  const format = new Intl.NumberFormat(locale, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
  const memory = mib => translate("memoryCapacity", { n: format.format(mib / 1024) });
  const free = memory(data.available_ram_mb);
  const total = memory(data.total_ram_mb);
  const disk = data.volumes?.length === 0 ? "—" : translate("diskCapacity", {
    n: format.format(data.available_disk_mb * 1_048_576 / 1_000_000_000),
  });
  monitor.render(data, locale, translate);
  setText("ram-value", free);
  setText("ram-foot", translate("memoryInfo", { free, total }));
  setText("disk-value", disk);
  setText("resource-free-ram", free);
  setText("resource-total-ram", total);
  setText("resource-disk", disk);

  const usage = Number.isFinite(data.cpu_usage) && data.cpu_usage >= 0 && data.cpu_usage <= 100
    ? new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 1 }).format(data.cpu_usage / 100)
    : "—";
  setText("cpu-foot", translate("loadReading", { value: usage }));
  setText("resource-usage", usage);
  setText("resource-model", data.cpu_model || "—");

  const gpu = data.gpu;
  const totalKnown = Number.isSafeInteger(gpu?.total_mib) && gpu.total_mib > 0;
  const freeKnown = totalKnown && Number.isSafeInteger(gpu.free_mib)
    && gpu.free_mib >= 0 && gpu.free_mib <= gpu.total_mib;
  const vram = totalKnown ? memory(gpu.total_mib) : "—";
  const available = freeKnown ? memory(gpu.free_mib) : "—";
  setText("gpu-value", gpu?.model || translate("gpuMissing"));
  setText("resource-gpu", gpu?.model || "—");
  setText("vram-total", vram);
  setText("vram-free", available);
  setText("gpu-foot", freeKnown ? translate("memoryInfo", { free: available, total: vram })
    : totalKnown ? "VRAM · " + vram : gpu ? translate("gpuPartial") : "NVIDIA · nvidia-smi");
  setText("gpu-status", translate(gpu ? "gpuActive" : "noData"));
  $("gpu-dot").className = "component-dot " + (gpu ? "ok" : "pending");
}
function setText(id, value) { const el = $(id); if (el) el.textContent = value; }

// Keep confirmation and pending state tied to one managed child. The tag is
// local to Desktop and is never a contact or a node credential.
const wanText = key => preview.t(key, {}, "ru");
let wanSession = null;
let wanConfirming = false;
let wanPending = null;

function renderWanControls() {
  const ready = controlsEnabled && wanSession !== null;
  $("wan-controls").hidden = !ready;
  const buttons = [
    ["wan-suspend", "wanSuspend", !wanConfirming],
    ["wan-confirm", "wanConfirm", wanConfirming],
    ["wan-cancel", "wanCancel", wanConfirming]
  ];
  for (const [id, label, show] of buttons) {
    const enabled = ready && !wanPending && show;
    $(id).disabled = !enabled;
    $(id).hidden = !enabled;
    setText(id, wanText(label));
  }
  setText("wan-notice", ready ? wanText(wanPending ? "wanSuspending" :
    wanConfirming ? "wanConfirmHint" : "wanSuspendHint") : "");
}

async function suspendNeighbor() {
  if (!controlsEnabled || !wanSession || !wanConfirming || wanPending) return;
  const pending = { session: wanSession, sentAt: Date.now() };
  wanPending = pending;
  wanConfirming = false;
  renderWanControls();
  try {
    await invoke("suspend_neighbor", { session: pending.session });
    if (wanPending === pending) await refresh();
  } catch {
    if (wanPending !== pending) return;
    wanPending = null;
    renderWanControls();
    showToast(wanText("wanUnconfirmed"));
    await refresh();
  }
}

function renderWan(data) {
  const links = new Map([
    ["waiting", "Ждём адрес"], ["connecting", "Подключаемся"],
    ["mapping", wanText("wanMapping")], ["wan_setup_retry", wanText("wanSetupRetry")],
    ["port_check", wanText("wanPortCheck")],
    ["verified_new_port", wanText("wanNewPort")],
    ["verified_original", wanText("wanOriginalPort")],
    ["verified_fixed", wanText("wanFixedPort")],
    ["revoked", "Разрешение отозвано"], ["suspended", wanText("wanSuspended")],
    ["direct_retry", "Повторяем прямое подключение"],
    ["meeting", "Запрашиваем контакт"], ["standby", "Подключаемся к резервному посреднику"],
    ["awaiting", "Посредник на связи, ждём партнёра"],
    ["paired", "Партнёр ответил через посредника"],
    ["paired_wait", "Ответ через посредника. Ждём повтора"],
    ["paired_limit", "Ответ через посредника. Лимит повторов исчерпан"],
    ["relaying", "Подключаемся через Relay"], ["relayed", "Связь через Relay подтверждена"],
    ["verified_lan", "Связь подтверждена по локальной сети"],
    ["verified_wan", "Связь подтверждена через интернет"],
    ["verified", "Связь подтверждена"], ["reconnecting", "Восстанавливаем связь"],
    ["rejected", "Контакт отклонён"], ["stale", "Нет свежего ответа"]
  ]);
  const session = controlsEnabled && data.node_running === true && data.wan_status !== "suspended"
    && typeof data.wan_control_session === "string" && data.wan_control_session.length > 0
    ? data.wan_control_session : null;
  if (session !== wanSession) {
    wanSession = session;
    wanConfirming = false;
    wanPending = null;
  } else if (wanPending && Date.now() - wanPending.sentAt >= 15000) {
    wanPending = null;
    showToast(wanText("wanUnconfirmed"));
  }
  const active = data.node_running === true && (session !== null || typeof data.wan_status === "string");
  $("wan-row").hidden = !active;
  setText("wan-status", active ? links.get(data.wan_status) ?? "Нет данных" : "—");
  renderWanControls();
}

function selectedPort() {
  const value = $("port").value;
  const port = Number(value);
  return /^\d+$/.test(value) && port > 0 && port <= 64535 ? port : null;
}

function renderNodePorts(data) {
  const running = data.node_running === true;
  $("port").disabled = running;
  const last = Number.isInteger(data.node_port) && data.node_port >= 1 && data.node_port <= 64535
    ? data.node_port : null;
  const port = running ? last : selectedPort();
  setText("node-port", port ?? "—");
  const hint = "Смена порта выберет другой профиль с отдельными ключами и данными.";
  if (!running && data.node_issue && last) {
    const reasons = new Map([
      ["offers", "Не удалось открыть хранилище предложений хоста. Проверьте права доступа и журнал. Сохраните файлы профиля."],
      ["tcp", "Порт P2P " + last + " недоступен. Проверьте, свободен ли он."],
      ["ws", "Порт WebSocket " + (last + 1000) + " недоступен. Проверьте, свободен ли он."]
    ]);
    const reason = reasons.get(data.node_issue) ?? "Подробности в журнале узла.";
    setText("node-note", "Узел на порту " + last + " завершил работу. " + reason + " " + hint);
    return;
  }
  const note = port ? "Порт WebSocket " + (port + 1000) + "." :
    (running ? "Порт узла неизвестен." : "Укажите порт P2P от 1 до 64535.");
  setText("node-note", running ? note : note + " " + hint);
}

function render(data) {
  if (data.preview !== false || preview.isOpen()) return preview.open(data);
  if (!controlsEnabled) configureAccess(true, "");
  setText("platform", data.platform.toUpperCase());
  setText("security-os", data.platform);
  setText("cpu-value", data.cpu_cores);
  showHardware(data, "ru", (key, args) => preview.t(key, args, "ru"));
  setText("resource-cpu", data.cpu_cores + " логических потоков");
  setText("last-updated", "Обновлено: " + new Date().toLocaleTimeString());
  if (!controlsEnabled) return;
  setText("process-status", data.node_running ? "Работает" : "Остановлен");
  setText("process-pid", data.node_pid ?? "—");
  renderNodePorts(data);
  renderWan(data);
  const state = $("node-state");
  state.textContent = data.node_running ? "● Работает" : "● Остановлен";
  state.className = "state " + (data.node_running ? "running" : "stopped");
  $("node-toggle").textContent = data.node_running ? "Остановить узел" : "Запустить узел";
  $("node-toggle").dataset.action = data.node_running ? "stop" : "start";
}

let snapshotSequence = 0;
let lastSnapshot = 0;
async function refresh(manual = false) {
  if (!invoke) return preview.open();
  const sequence = ++snapshotSequence;
  try {
    const snapshot = await invoke("get_host_snapshot");
    if (sequence < lastSnapshot) return;
    lastSnapshot = sequence;
    render(snapshot);
    if (manual && preview.isOpen()) showToast(preview.t("refreshed"));
  } catch (error) {
    if (sequence < lastSnapshot) return;
    lastSnapshot = sequence;
    renderWan({});
    if (preview.isOpen()) return preview.open(null, true);
    if (!controlsEnabled) setText("access-note", "Телеметрия недоступна. Управление отключено. Повторяем подключение…");
    showToast("Ошибка получения состояния: " + error);
  }
}

async function updateHostOffer() {
  if (!controlsEnabled) return;
  if (pendingControlCommands.size > 0) return showToast("Дождитесь завершения предыдущего обновления политики.");
  const fields = [
    ["storage", "policy-storage", Number.MAX_SAFE_INTEGER],
    ["bw", "policy-bandwidth", Number.MAX_SAFE_INTEGER],
    ["ram", "policy-ram", Number.MAX_SAFE_INTEGER],
    ["vram", "policy-vram", Number.MAX_SAFE_INTEGER],
    ["gpu_sec", "policy-gpu", Number.MAX_SAFE_INTEGER],
  ];
  const pairs = [];
  for (const [key, id, max] of fields) {
    const raw = $(id).value.trim();
    if (!raw) continue;
    if (!/^\d+$/.test(raw) || !Number.isSafeInteger(Number(raw)) || Number(raw) > max) {
      return showToast("Проверьте числовое значение поля: " + id);
    }
    pairs.push(key + "=" + raw);
  }
  if (pairs.length === 0) return showToast("Укажите хотя бы один параметр предложения хоста.");
  const button = $("save-policy");
  button.disabled = true;
  try {
    activeCommandId = await invoke("update_node_host_offer", { query: pairs.join("&") });
    pendingControlCommands.set(activeCommandId, { sentAt: Date.now(), peersTargeted: null, outcomes: new Map() });
    setText("policy-status", "Команда отправлена узлу (ID: " + activeCommandId + "). Ожидается подтверждение локального применения.");
    showToast("Команда отправлена. Ожидаем подтверждение узла.");
  } catch (error) {
    showToast("Не удалось передать предложение хоста: " + error);
  } finally {
    button.disabled = false;
  }
}

function renderPolicyPeerProgress(pending, timedOut = false) {
  const target = pending.peersTargeted;
  if (target === null) return;
  const counts = { pending: 0, accepted: 0, rejected: 0, timeout: 0, disconnected: 0, transport_failed: 0 };
  for (const status of pending.outcomes.values()) {
    if (Object.prototype.hasOwnProperty.call(counts, status)) counts[status]++;
  }
  const received = Array.from(pending.outcomes.values()).filter((status) => status !== "pending").length;
  const untracked = Math.max(0, target - pending.outcomes.size);
  const parts = [];
  if (counts.pending) parts.push("ожидают ответа: " + counts.pending);
  if (counts.accepted) parts.push("приняли: " + counts.accepted);
  if (counts.rejected) parts.push("отклонили: " + counts.rejected);
  if (counts.timeout) parts.push("тайм-аут: " + counts.timeout);
  if (counts.disconnected) parts.push("отключились: " + counts.disconnected);
  if (counts.transport_failed) parts.push("ошибка связи: " + counts.transport_failed);
  if (untracked) parts.push((timedOut ? "без результата: " : "не получен список: ") + untracked);
  const statusLabels = {
    pending: "ожидает ответа",
    accepted: "принял",
    rejected: "отклонил",
    timeout: "тайм-аут",
    disconnected: "отключился",
    transport_failed: "ошибка связи"
  };
  const peerDetails = Array.from(pending.outcomes.entries())
    .map(([peerId, status]) => peerId + ": " + (statusLabels[status] || status))
    .join("\n");
  setText("policy-peer-status", target === 0
    ? "Нет подключённых пиров для распространения политики."
    : "Ответы пиров (" + received + "/" + target + "): " + (parts.join("; ") || "ожидание") +
      (peerDetails ? "\n" + peerDetails : ""));
}

async function pollControlEvents() {
  if (!controlsEnabled) return;
  try {
    const events = await invoke("get_control_events");
    for (const event of events) {
      const eventKey = [event.command_id, event.status, event.peer_id || "", event.peer_status || "", event.error_code || ""].join(":");
      if (seenControlEventIds.has(eventKey)) continue;
      if (!pendingControlCommands.has(event.command_id)) continue;
      seenControlEventIds.add(eventKey);
      if (seenControlEventIds.size > 1024) {
        seenControlEventIds.delete(seenControlEventIds.values().next().value);
      }
      const pending = pendingControlCommands.get(event.command_id);
      if (event.status === "applied_locally") {
        pending.peersTargeted = Number(event.peers_targeted || 0);
        setText("policy-status", "Узел подтвердил локальное применение предложения v" + event.offer_version + ".");
        renderPolicyPeerProgress(pending);
        if (pending.peersTargeted === 0) pendingControlCommands.delete(event.command_id);
      } else if (event.status === "peer_outcome" && event.peer_id) {
        pending.outcomes.set(event.peer_id, event.peer_status || "unknown");
        renderPolicyPeerProgress(pending);
        const completedPeers = Array.from(pending.outcomes.values()).filter((status) => status !== "pending").length;
        if (pending.peersTargeted !== null && completedPeers >= pending.peersTargeted) {
          pendingControlCommands.delete(event.command_id);
        }
      } else {
        pendingControlCommands.delete(event.command_id);
        const errors = {
          invalid_command_id: "Некорректный ID команды",
          command_id_reused: "ID команды повторно использован с другим содержимым",
          unsupported_protocol_version: "Версия протокола не поддерживается",
          unknown_command: "Неизвестная команда",
          invalid_host_offer: "Предложение хоста отклонено проверкой узла",
          policy_application_failed: "Узел не смог применить предложение хоста"
        };
        setText("policy-status", "Узел отклонил команду: " +
          (errors[event.error_code] || event.error_code || "неизвестная ошибка") + ".");
      }
    }
    for (const [commandId, pending] of pendingControlCommands) {
      const age = Date.now() - pending.sentAt;
      const limit = pending.peersTargeted === null ? 15000 : 30000;
      if (age > limit) {
        pendingControlCommands.delete(commandId);
        if (commandId === activeCommandId) {
          if (pending.peersTargeted === null) {
            setText("policy-status", "Время ожидания подтверждения локального узла истекло. Это не доказывает, что команда не была применена; проверьте журнал.");
          } else {
            setText("policy-status", "Локальное применение подтверждено, но часть ответов пиров не получена. Отсутствие ответа не считается принятием предложения хоста.");
            renderPolicyPeerProgress(pending, true);
          }
        }
      }
    }
  } catch (error) {
    setText("policy-status", "Не удалось получить подтверждение узла: " + error);
  }
}
async function toggleNode() {
  if (!controlsEnabled) return;
  const button = $("node-toggle");
  button.disabled = true;
  try {
    if (button.dataset.action === "stop") {
      await invoke("stop_node");
      showToast("Команда остановки узла выполнена.");
    } else {
      const port = selectedPort();
      if (!port) return showToast("Укажите порт P2P от 1 до 64535.");
      const pid = await invoke("start_node", { port });
      showToast("Запущен процесс узла с PID " + pid + ".");
    }
    await refresh();
  } catch (error) { showToast("Не удалось выполнить действие: " + error); }
  finally { button.disabled = false; }
}

document.querySelectorAll(".nav-item[data-view]").forEach((button) => {
  button.addEventListener("click", () => {
    document.querySelectorAll(".nav-item").forEach((item) => {
      item.classList.remove("active");
      item.removeAttribute("aria-current");
    });
    button.classList.add("active");
    button.setAttribute("aria-current", "page");
    document.querySelectorAll(".view").forEach((view) => view.classList.remove("active"));
    $("view-" + button.dataset.view).classList.add("active");
    const labels = { overview:"Обзор узла",resources:"Ресурсы оборудования",workloads:"Размещённые приложения",earnings:"Доходы и начисления",security:"Безопасность и доверие",network:"Сеть и пиры",logs:"Журнал и диагностика",settings:"Настройки узла" };
    setText("page-title", preview.title(button.dataset.view) || labels[button.dataset.view]);
  });
});
async function loadLogs() {
  if (!controlsEnabled) return;
  try { setText("node-logs", await invoke("get_node_logs")); }
  catch (error) { setText("node-logs", "Ошибка чтения журнала: " + error); }
}

$("port").addEventListener("input", () => {
  if (controlsEnabled && !$("port").disabled) renderNodePorts({});
});
$("node-toggle").addEventListener("click", toggleNode);
$("wan-suspend").addEventListener("click", () => {
  if (!controlsEnabled || !wanSession || wanPending) return;
  wanConfirming = true;
  renderWanControls();
  $("wan-cancel").focus?.();
});
$("wan-cancel").addEventListener("click", () => {
  wanConfirming = false;
  renderWanControls();
  $("wan-suspend").focus?.();
});
$("wan-confirm").addEventListener("click", suspendNeighbor);
$("save-policy").addEventListener("click", updateHostOffer);
$("refresh").addEventListener("click", () => refresh(true));
$("reload-logs").addEventListener("click", loadLogs);
document.querySelector('[data-view="logs"]').addEventListener("click", loadLogs);
refresh();
if (invoke) {
  setInterval(refresh, 5000);
  setInterval(pollControlEvents, 700);
}
