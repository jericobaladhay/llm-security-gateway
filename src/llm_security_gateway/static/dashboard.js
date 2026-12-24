// All data is written with textContent, never innerHTML, so values from the
// audit log can never be run as HTML or script.
const $ = (id) => document.getElementById(id);
const STORAGE_KEY = "gateway-api-key";
let timer = null;

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function hourLabel(iso) {
  return new Date(iso).toLocaleTimeString([], { hour: "numeric" });
}

function showNotice(message, isError) {
  $("notice").textContent = message;
  $("notice").className = isError ? "notice error" : "notice";
  $("notice").classList.remove("hidden");
  $("content").classList.add("hidden");
}

async function getJson(path, key) {
  const resp = await fetch(path, { headers: { "X-API-Key": key } });
  if (resp.status === 401) throw new Error("Invalid API key.");
  if (!resp.ok) throw new Error(`Request failed with status ${resp.status}.`);
  return resp.json();
}

function renderTiles(stats) {
  $("t-total").textContent = stats.total_requests.toLocaleString();
  $("t-blocked").textContent = stats.blocked.toLocaleString();
  $("t-limited").textContent = stats.rate_limited.toLocaleString();
  $("t-pii").textContent = stats.pii_redacted.toLocaleString();
  $("t-p95").textContent = `${Math.round(stats.p95_latency_ms).toLocaleString()} ms`;
}

function renderChart(hourly) {
  const plot = $("plot");
  const tooltip = $("tooltip");
  plot.replaceChildren();
  const peak = Math.max(1, ...hourly.map((h) => h.allowed + h.blocked));
  const yMax = Math.ceil(peak / 2) * 2;
  $("y-max").textContent = yMax;
  $("y-mid").textContent = yMax / 2;

  for (const h of hourly) {
    const bar = el("div", undefined, "bar");
    for (const [count, color] of [
      [h.blocked, "var(--series-blocked)"],
      [h.allowed, "var(--series-allowed)"],
    ]) {
      if (count === 0) continue;
      const seg = el("div", undefined, "seg");
      seg.style.height = `${(count / yMax) * 100}%`;
      seg.style.background = color;
      bar.append(seg);
    }
    bar.addEventListener("mousemove", (event) => {
      tooltip.replaceChildren(
        el("div", hourLabel(h.hour), "t-title"),
        el("div", `Allowed: ${h.allowed}`),
        el("div", `Blocked or rate limited: ${h.blocked}`),
      );
      const box = plot.parentElement.getBoundingClientRect();
      tooltip.style.left = `${Math.min(event.clientX - box.left + 12, box.width - 200)}px`;
      tooltip.style.top = `${event.clientY - box.top - 70}px`;
      tooltip.style.display = "block";
    });
    bar.addEventListener("mouseleave", () => (tooltip.style.display = "none"));
    plot.append(bar);
  }

  const axis = $("x-axis");
  axis.replaceChildren();
  for (const i of [0, 6, 12, 18, hourly.length - 1]) {
    axis.append(el("span", hourLabel(hourly[i].hour)));
  }
}

function renderEvents(events) {
  const body = $("events");
  body.replaceChildren();
  if (events.length === 0) {
    const row = el("tr");
    const cell = el("td", "No requests yet.");
    cell.colSpan = 7;
    row.append(cell);
    body.append(row);
    return;
  }
  for (const e of events) {
    const row = el("tr");
    const badgeCell = el("td");
    badgeCell.append(el("span", e.action.replace("_", " "), `badge ${e.action}`));
    row.append(
      el("td", new Date(e.timestamp).toLocaleString()),
      badgeCell,
      el("td", e.model),
      el("td", e.injection_score.toFixed(2)),
      el("td", String(e.pii_redacted)),
      el("td", String(e.status_code)),
      el("td", `${Math.round(e.latency_ms)} ms`),
    );
    body.append(row);
  }
}

async function refresh() {
  const key = sessionStorage.getItem(STORAGE_KEY);
  if (!key) return;
  try {
    const [stats, events] = await Promise.all([
      getJson("/v1/audit/stats", key),
      getJson("/v1/audit/recent?limit=20", key),
    ]);
    renderTiles(stats);
    renderChart(stats.hourly);
    renderEvents(events);
    $("notice").classList.add("hidden");
    $("content").classList.remove("hidden");
  } catch (err) {
    showNotice(err.message, true);
    sessionStorage.removeItem(STORAGE_KEY);
    clearInterval(timer);
  }
}

$("key-form").addEventListener("submit", (event) => {
  event.preventDefault();
  const key = $("key-input").value.trim();
  if (!key) return;
  // sessionStorage clears when the tab closes, so the key is not kept around.
  sessionStorage.setItem(STORAGE_KEY, key);
  $("key-input").value = "";
  clearInterval(timer);
  refresh();
  timer = setInterval(refresh, 10000);
});

if (sessionStorage.getItem(STORAGE_KEY)) {
  refresh();
  timer = setInterval(refresh, 10000);
}