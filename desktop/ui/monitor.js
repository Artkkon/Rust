// Keep samples in this window only. Changing language or role just repaints.
const monitor = (() => {
  const history = [];
  let lastSnapshot;
  const percent = n => Number.isFinite(n) && n >= 0 && n <= 100 ? n : null;
  const used = (free, total) => Number.isFinite(free) && Number.isFinite(total)
    && total > 0 && free >= 0 && free <= total ? 100 * (1 - free / total) : null;

  function record(data, now) {
    if (data === lastSnapshot) return;
    lastSnapshot = data;
    const gpu = data.gpu;
    const values = [percent(data.cpu_usage), used(data.available_ram_mb, data.total_ram_mb),
      percent(gpu?.usage), used(gpu?.free_mib, gpu?.total_mib)];
    const previous = history.at(-1);
    if (previous && now < previous.time) history.length = 0;
    while (history.length && history[0].time < now - 60000) history.shift();
    if (history.length && now - previous.time < 1000) history.pop();
    history.push({ time: now, values });
  }

  function curve(index, now) {
    let path = "";
    let previous;
    for (const { time, values } of history) {
      const value = values[index];
      if (value === null) {
        previous = undefined;
        continue;
      }
      const x = 239 - (now - time) * 238 / 60000;
      const y = 62 - 0.6 * value;
      const start = previous === undefined || time - previous > 8000;
      path += (start ? "M" : "L") + x.toFixed(1) + " " + y.toFixed(1) + (start ? "h0.1" : "");
      previous = time;
    }
    return path;
  }

  function render(data, locale, t) {
    record(data, Date.now());
    const latest = history.at(-1);
    const number = new Intl.NumberFormat(locale, { maximumFractionDigits: 1 });
    const ratio = new Intl.NumberFormat(locale, { style: "percent", maximumFractionDigits: 1 });
    const pct = n => n === null ? "—" : ratio.format(n / 100);
    const disk = mib => t("diskCapacity", { n: number.format(mib * 1048576 / 1e9) });
    latest.values.forEach((value, i) => {
      $("curve-" + i).setAttribute("d", curve(i, latest.time));
      setText("pct-" + i, pct(value));
    });
    const gpu = data.gpu;
    setText("loadGPU", pct(latest.values[2]));
    setText("tempGPU", Number.isFinite(gpu?.temperature_c) ? number.format(gpu.temperature_c) + " °C" : "—");
    setText("powerGPU", Number.isFinite(gpu?.power_w) ? t("watts", { n: number.format(gpu.power_w) }) : "—");
    const rows = (data.volumes || []).map((volume, i) => {
      const name = volume.drive || t("unnamed", { n: i + 1 });
      return name + " · " + t("memoryInfo", { free: disk(volume.free_mib), total: disk(volume.total_mib) });
    });
    setText("volume-list", rows.join("\n") || "—");

    // This local estimate never changes the offer, scheduler or sandbox.
    $("capacity-plan").hidden = data.preview !== true;
    if (data.preview !== true) return;
    const slider = $("share");
    slider.oninput = () => {
      const share = percent(Number(slider.value)) ?? 0;
      const part = value => Math.floor(value * share / 100);
      const memory = value => t("memoryCapacity", { n: number.format(Math.floor(part(value) * 10 / 1024) / 10) });
      setText("share-value", pct(share));
      setText("budget-0", number.format(part(data.cpu_cores)));
      setText("budget-1", latest.values[1] === null ? "—" : memory(data.available_ram_mb));
      setText("budget-2", rows.length ? t("diskCapacity", {
        n: number.format(Math.floor(part(data.available_disk_mb) * 1048576 / 1e8) / 10),
      }) : "—");
      setText("budget-3", latest.values[3] === null ? "—" : memory(gpu.free_mib));
    };
    slider.oninput();
  }
  return { render };
})();
