const state = { csrf: "", conversation: null, lastReply: "" };

const $ = (id) => document.getElementById(id);

async function api(path, options = {}) {
  const headers = Object.assign({}, options.headers || {});
  if (state.csrf && options.method && options.method !== "GET") {
    headers["X-CSRF-Token"] = state.csrf;
  }
  const response = await fetch(path, Object.assign({}, options, { headers }));
  const text = await response.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = { detail: text }; }
  if (!response.ok) {
    const error = new Error((body && body.detail) || response.statusText);
    error.status = response.status;
    throw error;
  }
  return body;
}

function showError(error) {
  $("gate-error").textContent = error.message || "Request failed";
}

async function boot() {
  const status = await api("/api/setup/status");
  if (!status.enrolled) {
    $("enroll-form").hidden = false;
    $("gate-lede").textContent = "First run. Create the only owner of this install.";
  } else {
    $("login-form").hidden = false;
  }
}

$("enroll-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.target));
  data.enable_totp = event.target.enable_totp.checked;
  try {
    const result = await api("/api/setup/enroll", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });
    state.csrf = result.csrf_token;
    if (result.totp_secret) {
      const note = $("totp-once");
      note.hidden = false;
      note.textContent = "TOTP secret, shown once: " + result.totp_secret;
    }
    enter(result.display_name || data.display_name);
  } catch (error) { showError(error); }
});

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const data = Object.fromEntries(new FormData(event.target));
  try {
    const result = await api("/api/auth/login", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });
    state.csrf = result.csrf_token;
    enter((result.owner && result.owner.display_name) || "Owner");
  } catch (error) { showError(error); }
});

function enter(name) {
  $("gate").hidden = true;
  $("shell").hidden = false;
  $("who").textContent = name;
  loadChat();
}

$("logout").addEventListener("click", async () => {
  await api("/api/auth/logout", { method: "POST" });
  location.reload();
});

$("theme").addEventListener("click", () => {
  document.body.classList.toggle("light");
});

document.querySelectorAll("aside nav button").forEach((button) => {
  button.addEventListener("click", () => {
    document.querySelectorAll("aside nav button").forEach((item) => item.classList.remove("active"));
    button.classList.add("active");
    document.querySelectorAll(".panel").forEach((panel) => { panel.hidden = panel.id !== button.dataset.panel; });
    const loaders = { approvals: loadApprovals, tasks: loadTasks, routines: loadRoutines, memory: loadMemory, skills: loadSkills, vault: loadVault, connectors: loadConnectors, models: loadModels, security: loadSecurity, team: loadTeam };
    const loader = loaders[button.dataset.panel];
    if (loader) loader();
  });
});

function addBubble(role, text) {
  const div = document.createElement("div");
  div.className = "bubble " + role;
  div.textContent = text;
  $("transcript").appendChild(div);
  $("transcript").scrollTop = $("transcript").scrollHeight;
  return div;
}

async function loadChat() {
  const data = await api("/api/conversations");
  if (data.conversations.length) {
    state.conversation = data.conversations[0].id;
    const messages = await api("/api/conversations/" + state.conversation + "/messages");
    $("transcript").textContent = "";
    messages.messages.forEach((message) => {
      if (message.role === "user" || message.role === "assistant") addBubble(message.role, message.content);
    });
  }
}

$("composer").addEventListener("submit", async (event) => {
  event.preventDefault();
  const message = new FormData(event.target).get("message").toString();
  addBubble("user", message);
  const reply = addBubble("assistant", "");
  event.target.reset();
  const response = await fetch("/api/chat/stream", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-CSRF-Token": state.csrf },
    body: JSON.stringify({ message, conversation_id: state.conversation }),
  });
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  while (true) {
    const chunk = await reader.read();
    if (chunk.done) break;
    buffer += decoder.decode(chunk.value, { stream: true });
    const parts = buffer.split("\n\n");
    buffer = parts.pop();
    parts.forEach((part) => {
      const line = part.split("\n").find((item) => item.startsWith("data:"));
      if (!line) return;
      const payload = JSON.parse(line.slice(5).trim());
      if (payload.conversation_id) state.conversation = payload.conversation_id;
      if (payload.type === "token") {
        reply.textContent += payload.text || "";
        state.lastReply = reply.textContent;
      }
      if (payload.type === "approval") showInlineApproval(payload);
      if (payload.type === "done" && !reply.textContent) reply.textContent = payload.message || "";
    });
  }
});

function showInlineApproval(payload) {
  const card = $("approval-card");
  card.hidden = false;
  card.innerHTML = "";
  const title = document.createElement("strong");
  title.textContent = "Approve " + payload.tool + "?";
  const warning = document.createElement("p");
  warning.textContent = payload.warning || "This action is gated.";
  const args = document.createElement("pre");
  args.textContent = JSON.stringify(payload.arguments, null, 2);
  card.append(title, warning, args);
  ["allow", "deny"].forEach((decision) => {
    const button = document.createElement("button");
    button.textContent = decision;
    button.className = decision === "deny" ? "ghost" : "";
    button.addEventListener("click", () => decide(payload.id, decision, card));
    card.append(button);
  });
}

async function decide(id, decision, card) {
  await api("/api/approvals/" + id, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ decision }) });
  if (card) card.hidden = true;
  loadApprovals();
}

$("attach").addEventListener("change", async (event) => {
  const file = event.target.files[0];
  if (!file) return;
  const body = new FormData();
  body.append("file", file);
  const result = await api("/api/chat/attachments", { method: "POST", body });
  $("attach-note").textContent = file.name + " inspected: " + result.inspection.verdict;
});

$("mic").addEventListener("click", async () => {
  const input = document.createElement("input");
  input.type = "file";
  input.accept = "audio/*";
  input.onchange = async () => {
    const body = new FormData();
    body.append("file", input.files[0]);
    try {
      await api("/api/voice/transcribe", { method: "POST", body });
    } catch (error) {
      $("attach-note").textContent = error.message;
    }
  };
  input.click();
});

$("speak").addEventListener("click", async () => {
  try {
    await api("/api/voice/speak", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text: state.lastReply || "Hello" }) });
  } catch (error) {
    $("attach-note").textContent = error.message;
  }
});

async function loadApprovals() {
  const data = await api("/api/approvals");
  const root = $("approval-list");
  root.innerHTML = "";
  data.approvals.filter((item) => item.status === "pending").forEach((item) => {
    const card = document.createElement("article");
    card.className = "item";
    card.textContent = item.tool_name + (item.untrusted ? " (untrusted context)" : "");
    ["allow", "deny"].forEach((decision) => {
      const button = document.createElement("button");
      button.textContent = decision;
      button.addEventListener("click", () => decide(item.id, decision));
      card.append(button);
    });
    root.append(card);
  });
  if (!root.children.length) root.textContent = "No pending approvals.";
}

async function loadTasks() {
  const data = await api("/api/tasks");
  $("task-list").textContent = data.tasks.map((task) => task.status + " " + task.title).join("\n") || "No tasks.";
}

async function loadRoutines() {
  const data = await api("/api/routines");
  $("routine-list").textContent = data.routines.map((item) => item.name + " " + item.cron).join("\n") || "No routines.";
}

$("routine-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const body = Object.fromEntries(new FormData(event.target));
  await api("/api/routines", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  event.target.reset();
  loadRoutines();
});

async function loadMemory() {
  const data = await api("/api/memory/profile");
  $("memory-results").textContent = JSON.stringify(data.profile, null, 2);
}

$("memory-search").addEventListener("submit", async (event) => {
  event.preventDefault();
  const q = new FormData(event.target).get("q");
  const data = await api("/api/memory/search?q=" + encodeURIComponent(q));
  $("memory-results").textContent = JSON.stringify(data.results, null, 2);
});

async function loadSkills() {
  const data = await api("/api/skills");
  const root = $("skill-list");
  root.innerHTML = "";
  data.skills.forEach((skill) => {
    const button = document.createElement("button");
    button.className = "ghost";
    button.textContent = skill.name;
    button.addEventListener("click", async () => {
      const full = await api("/api/skills/" + skill.name);
      $("skill-body").textContent = full.body;
    });
    root.append(button);
  });
}

async function loadVault() {
  const status = await api("/api/vault/status");
  $("vault-state").textContent = status.locked ? "Vault locked" : "Vault unlocked";
  const root = $("vault-items");
  root.innerHTML = "";
  if (status.locked) return;
  const data = await api("/api/vault/items");
  data.items.forEach((item) => {
    const row = document.createElement("article");
    row.className = "item";
    row.textContent = item.label + " · " + (item.username || "no username") + " · " + (item.has_password ? "password ••••" : "no password");
    root.append(row);
  });
}

$("vault-unlock").addEventListener("submit", async (event) => {
  event.preventDefault();
  const passphrase = new FormData(event.target).get("passphrase");
  await api("/api/vault/unlock", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ passphrase }) });
  loadVault();
});

$("vault-lock").addEventListener("click", async () => {
  await api("/api/vault/lock", { method: "POST" });
  loadVault();
});

$("vault-add").addEventListener("submit", async (event) => {
  event.preventDefault();
  const body = Object.fromEntries(new FormData(event.target));
  delete body.confirm;
  await api("/api/vault/items", { method: "POST", headers: { "Content-Type": "application/json", "X-Owner-Confirm": "yes" }, body: JSON.stringify(body) });
  event.target.reset();
  loadVault();
});

$("gen-pass").addEventListener("click", async () => {
  const result = await api("/api/vault/generate", { method: "POST" });
  const note = $("generated");
  note.hidden = false;
  note.textContent = result.password;
});

async function loadConnectors() {
  const data = await api("/api/connectors");
  const root = $("connector-list");
  root.innerHTML = "";
  data.connectors.forEach((item) => {
    const row = document.createElement("article");
    row.className = "item";
    const title = document.createElement("strong");
    title.textContent = item.name + " · " + item.status;
    const meta = document.createElement("p");
    meta.textContent = (item.account || "no account") + " · " + (item.scopes || []).join(", ") + (item.last_used ? " · last used " + item.last_used : "");
    row.append(title, meta);
    if (item.auth !== "none") {
      const secret = document.createElement("input");
      secret.type = "password";
      secret.placeholder = "Token or password";
      const user = document.createElement("input");
      user.placeholder = "Account label";
      const connect = document.createElement("button");
      connect.textContent = item.status === "connected" ? "Reconnect" : "Connect";
      connect.addEventListener("click", async () => {
        await api("/api/connectors/" + item.id + "/connect", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Owner-Confirm": "yes" },
          body: JSON.stringify({ username: user.value, secret: secret.value, api_key: secret.value }),
        });
        secret.value = "";
        loadConnectors();
      });
      const disconnect = document.createElement("button");
      disconnect.className = "ghost";
      disconnect.textContent = "Disconnect";
      disconnect.addEventListener("click", async () => {
        await api("/api/connectors/" + item.id + "/disconnect", { method: "POST", headers: { "X-Owner-Confirm": "yes" } });
        loadConnectors();
      });
      row.append(user, secret, connect, disconnect);
    }
    const write = document.createElement("label");
    write.className = "check";
    write.textContent = "Allow write";
    const writeBox = document.createElement("input");
    writeBox.type = "checkbox";
    writeBox.checked = !!item.allow_write;
    write.prepend(writeBox);
    const spend = document.createElement("label");
    spend.className = "check";
    spend.textContent = "Allow spend";
    const spendBox = document.createElement("input");
    spendBox.type = "checkbox";
    spendBox.checked = !!item.allow_spend;
    spend.prepend(spendBox);
    const limit = document.createElement("input");
    limit.type = "number";
    limit.value = item.spend_limit_cents || 0;
    limit.placeholder = "Spend limit (cents)";
    const save = document.createElement("button");
    save.className = "ghost";
    save.textContent = "Save permissions";
    save.addEventListener("click", async () => {
      await api("/api/connectors/" + item.id + "/permissions", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Owner-Confirm": "yes" },
        body: JSON.stringify({
          allow_write: writeBox.checked,
          allow_spend: spendBox.checked,
          spend_limit_cents: Number(limit.value || 0),
        }),
      });
      loadConnectors();
    });
    row.append(write, spend, limit, save);
    root.append(row);
  });
}

let fleetSelected = "";

async function loadTeam() {
  const data = await api("/api/fleet");
  const root = $("fleet-list");
  root.innerHTML = "";
  data.instances.forEach((item) => {
    const row = document.createElement("article");
    row.className = "item";
    const title = document.createElement("strong");
    title.textContent = item.name + " · " + item.status;
    const task = document.createElement("p");
    task.textContent = item.current_task ? "Task: " + item.current_task : (item.role || "");
    row.append(title, task);
    if (item.id !== "root") {
      const open = document.createElement("button");
      open.className = "ghost";
      open.textContent = "Chat";
      open.addEventListener("click", () => openFleetChat(item));
      const stop = document.createElement("button");
      stop.className = "ghost";
      stop.textContent = "Stop";
      stop.addEventListener("click", async () => {
        await api("/api/fleet/" + item.id + "/stop", { method: "POST" });
        loadTeam();
      });
      const remove = document.createElement("button");
      remove.className = "ghost";
      remove.textContent = "Delete";
      remove.addEventListener("click", async () => {
        await api("/api/fleet/" + item.id, { method: "DELETE", headers: { "X-Owner-Confirm": "yes" } });
        loadTeam();
      });
      row.append(open, stop, remove);
    }
    root.append(row);
  });
}

async function openFleetChat(item) {
  fleetSelected = item.id;
  $("fleet-chat").hidden = false;
  $("fleet-chat-title").textContent = item.name;
  const data = await api("/api/fleet/" + item.id + "/messages");
  $("fleet-chat-log").textContent = data.messages.map((row) => row.direction + ": " + row.text).join("\n") || "(no messages)";
}

$("fleet-spawn").addEventListener("submit", async (event) => {
  event.preventDefault();
  const body = Object.fromEntries(new FormData(event.target));
  delete body.confirm;
  await api("/api/fleet/spawn", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Owner-Confirm": "yes" },
    body: JSON.stringify(body),
  });
  event.target.reset();
  loadTeam();
});

$("fleet-send").addEventListener("submit", async (event) => {
  event.preventDefault();
  const text = new FormData(event.target).get("text");
  await api("/api/fleet/" + fleetSelected + "/message", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text }),
  });
  event.target.reset();
  openFleetChat({ id: fleetSelected, name: $("fleet-chat-title").textContent });
});

async function loadSecurityVault() {
  const root = $("security-vault");
  if (!root) return;
  root.innerHTML = "";
  let data;
  try {
    data = await api("/api/vault/items");
  } catch (error) {
    root.textContent = "Unlock the vault on the Vault panel to manage secrets here.";
    return;
  }
  data.items.forEach((item) => {
    const row = document.createElement("article");
    row.className = "item";
    row.textContent = item.label + " · " + (item.username || "no username") + " · " + (item.has_password ? "password set" : "no password");
    const reveal = document.createElement("button");
    reveal.className = "ghost";
    reveal.textContent = "Reveal";
    reveal.addEventListener("click", async () => {
      const passphrase = window.prompt("Re-enter passphrase");
      if (!passphrase) return;
      const secret = await api("/api/vault/items/" + item.id + "/reveal", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ passphrase }),
      });
      const shown = document.createElement("p");
      shown.textContent = secret.password || secret.api_key || "(empty)";
      row.append(shown);
      setTimeout(() => { shown.remove(); }, (secret.expires_in || 30) * 1000);
    });
    row.append(reveal);
    root.append(row);
  });
}

$("security-vault-add").addEventListener("submit", async (event) => {
  event.preventDefault();
  const body = Object.fromEntries(new FormData(event.target));
  delete body.confirm;
  await api("/api/vault/unlock", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ passphrase: body.password }) }).catch(() => {});
  await api("/api/vault/items", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Owner-Confirm": "yes" },
    body: JSON.stringify({ label: body.label, username: body.username, password: body.password }),
  });
  event.target.reset();
  loadSecurityVault();
});

async function loadModels() {
  const settings = await api("/api/settings");
  const form = $("model-form");
  form.model.value = settings.settings.model;
  form.base_url.value = settings.settings.base_url;
  form.permission_mode.value = settings.settings.permission_mode;
  const presets = await api("/api/models/presets");
  const root = $("preset-list");
  root.innerHTML = "";
  presets.presets.forEach((preset) => {
    const button = document.createElement("button");
    button.className = "ghost";
    button.textContent = preset.id + " · " + preset.quant + " · ~" + preset.vram_gb + " GB";
    button.addEventListener("click", async () => {
      await api("/api/models/presets/" + preset.id, { method: "POST" });
      loadModels();
    });
    root.append(button);
  });
}

$("model-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const body = Object.fromEntries(new FormData(event.target));
  await api("/api/settings", { method: "PUT", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
});

function drawBars(canvas, rows, color) {
  const ctx = canvas.getContext("2d");
  const width = canvas.width;
  const height = canvas.height;
  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#d9d3c5";
  ctx.font = "12px sans-serif";
  if (!rows.length) {
    ctx.fillText("No events yet", 16, 28);
    return;
  }
  const max = Math.max(...rows.map((row) => row.count), 1);
  const gap = width / rows.length;
  rows.forEach((row, index) => {
    const bar = (row.count / max) * (height - 36);
    ctx.fillStyle = color;
    ctx.fillRect(index * gap + 8, height - 20 - bar, Math.max(gap - 16, 4), bar);
    ctx.fillStyle = "#d9d3c5";
    ctx.fillText(String(row.label).slice(0, 8), index * gap + 8, height - 6);
  });
}

function drawDonut(canvas, rows) {
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  const colors = { high: "#e07a62", medium: "#e0b15a", low: "#8fbf7f", info: "#8fbf7f" };
  const total = rows.reduce((sum, row) => sum + row.count, 0);
  if (!total) {
    ctx.fillStyle = "#d9d3c5";
    ctx.fillText("No severity data", 16, 28);
    return;
  }
  let angle = -Math.PI / 2;
  rows.forEach((row) => {
    const slice = (row.count / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.moveTo(110, 110);
    ctx.arc(110, 110, 80, angle, angle + slice);
    ctx.fillStyle = colors[row.label] || "#e0a45a";
    ctx.fill();
    angle += slice;
  });
}

function drawMap(canvas, points) {
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#1a2420";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.strokeStyle = "#3d4a40";
  ctx.strokeRect(8, 8, canvas.width - 16, canvas.height - 16);
  ctx.fillStyle = "#d9d3c5";
  ctx.font = "13px sans-serif";
  ctx.fillText("Blocked and flagged sources", 16, 28);
  points.forEach((point) => {
    const x = ((point.lon + 180) / 360) * (canvas.width - 24) + 12;
    const y = ((90 - point.lat) / 180) * (canvas.height - 40) + 28;
    ctx.beginPath();
    ctx.arc(x, y, 4 + Math.min(point.count, 8), 0, Math.PI * 2);
    ctx.fillStyle = "#e07a62";
    ctx.fill();
    ctx.fillStyle = "#f3f1e8";
    ctx.fillText(point.country + " " + point.count, x + 8, y);
  });
  if (!points.length) ctx.fillText("No located sources yet", 16, 52);
}

async function loadSecurity() {
  const data = await api("/api/security/dashboard");
  const posture = $("posture");
  posture.innerHTML = "";
  data.posture.forEach((check) => {
    const card = document.createElement("article");
    card.className = "posture " + (check.ok ? "ok" : "bad");
    card.innerHTML = "<strong></strong><p></p>";
    card.querySelector("strong").textContent = check.label;
    card.querySelector("p").textContent = check.detail;
    posture.append(card);
  });
  drawBars($("chart-time"), data.timeline.map((row) => ({ label: row.day.slice(5), count: row.count })), "#e0a45a");
  drawBars($("chart-type"), Object.entries(data.counts_by_type).map(([label, count]) => ({ label, count })), "#8fbf7f");
  drawDonut($("chart-sev"), Object.entries(data.counts_by_severity).map(([label, count]) => ({ label, count })));
  drawMap($("world"), data.map_points);
  const feed = $("event-feed");
  feed.innerHTML = "";
  data.events.forEach((event) => {
    const row = document.createElement("button");
    row.className = "event ghost sev-" + event.severity;
    row.textContent = event.ts + " · " + event.event_type + " · " + event.summary;
    row.addEventListener("click", async () => {
      const detail = await api("/api/security/events/" + event.id);
      const box = $("event-detail");
      box.hidden = false;
      box.textContent = JSON.stringify(detail, null, 2);
    });
    feed.append(row);
  });
  if (!data.events.length) feed.textContent = "No security events yet.";
  const inspections = $("inspection-feed");
  inspections.innerHTML = "";
  data.inspections.forEach((item) => {
    const row = document.createElement("article");
    row.className = "item verdict-" + item.verdict;
    row.textContent = item.verdict + " · " + item.filename + " · " + item.sha256.slice(0, 12);
    inspections.append(row);
  });
  await loadSecurityVault();
}

async function showInspection(report) {
  const root = $("inspect-result");
  root.innerHTML = "";
  const title = document.createElement("h3");
  title.className = "verdict-" + report.verdict;
  title.textContent = report.verdict + " · " + report.filename;
  const hash = document.createElement("p");
  hash.textContent = report.sha256;
  root.append(title, hash);
  (report.findings || []).forEach((finding) => {
    const row = document.createElement("p");
    row.textContent = finding.severity + ": " + finding.message;
    root.append(row);
  });
}

async function uploadForInspection(file) {
  const body = new FormData();
  body.append("file", file);
  const report = await api("/api/inspector/scan", { method: "POST", body });
  showInspection(report);
}

$("inspect-file").addEventListener("change", (event) => {
  if (event.target.files[0]) uploadForInspection(event.target.files[0]);
});

const drop = $("drop");
drop.addEventListener("dragover", (event) => { event.preventDefault(); });
drop.addEventListener("drop", (event) => {
  event.preventDefault();
  if (event.dataTransfer.files[0]) uploadForInspection(event.dataTransfer.files[0]);
});
drop.addEventListener("click", () => $("inspect-file").click());

$("inspect-path").addEventListener("submit", async (event) => {
  event.preventDefault();
  const body = Object.fromEntries(new FormData(event.target));
  const report = await api("/api/inspector/scan-path", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  showInspection(report);
});

boot().catch(showError);
