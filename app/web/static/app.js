/* Sightline console interactions. Small, dependency-free, CSP-safe. */
(() => {
  "use strict";

  const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const toastEl = document.getElementById("toast");
  let toastTimer = 0;

  /* ------------------------------------------------------------ navigation */
  const navDrawer = document.getElementById("nav-drawer");
  const navScrim = document.getElementById("nav-scrim");

  function openNav() {
    if (!navDrawer) return;
    navDrawer.classList.remove("hidden");
    navScrim?.classList.remove("hidden");
    document.body.style.overflow = "hidden";
    navDrawer.querySelector("a, button")?.focus();
  }

  function closeNav() {
    if (!navDrawer) return;
    navDrawer.classList.add("hidden");
    navScrim?.classList.add("hidden");
    document.body.style.overflow = "";
  }

  document.addEventListener("click", (event) => {
    if (event.target.closest("[data-nav-toggle]")) { event.preventDefault(); openNav(); return; }
    if (event.target.closest("[data-nav-close]")) { event.preventDefault(); closeNav(); return; }
    if (event.target.closest("#nav-drawer a")) closeNav();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeNav();
  });

  const esc = (value) =>
    String(value ?? "").replace(/[&<>"']/g, (char) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    })[char]);

  function toast(message, tone = "") {
    if (!toastEl) return;
    toastEl.textContent = message;
    toastEl.className = `toast on ${tone}`;
    clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => { toastEl.className = "toast"; }, 4200);
  }

  async function api(path, options = {}) {
    const headers = { Accept: "application/json", ...(options.headers || {}) };
    if (options.body && typeof options.body !== "string") {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(options.body);
    }
    if (options.method && options.method !== "GET") headers["X-CSRF-Token"] = csrf;
    const response = await fetch(path, { ...options, headers });
    let data = null;
    const type = response.headers.get("content-type") || "";
    if (type.includes("application/json")) {
      data = await response.json().catch(() => null);
    } else {
      data = await response.text().catch(() => "");
    }
    if (!response.ok) {
      const detail = data && typeof data === "object" ? data.detail : data;
      throw new Error(detail || `Request failed (${response.status})`);
    }
    return data;
  }

  /* ------------------------------------------------------------ run / seed */
  document.addEventListener("click", async (event) => {
    const run = event.target.closest("[data-run]");
    if (run) {
      event.preventDefault();
      const select = document.getElementById("run-backend");
      const backend = select ? select.value : "";
      const status = document.getElementById("run-status");
      run.disabled = true;
      if (status) {
        status.classList.remove("hidden");
        status.textContent = "Running detection, correlation and triage…";
      }
      try {
        const summary = await api(`/api/run${backend ? `?backend=${encodeURIComponent(backend)}` : ""}`, { method: "POST" });
        const incidents = summary?.incidents ?? summary?.incident_count ?? "?";
        if (status) status.textContent = `Run complete · ${incidents} incident(s) produced. Refreshing…`;
        toast("Detection run complete.", "ok");
        window.setTimeout(() => window.location.reload(), 700);
      } catch (error) {
        run.disabled = false;
        if (status) status.textContent = error.message;
        toast(error.message, "error");
      }
      return;
    }

    const seed = event.target.closest("[data-seed]");
    if (seed) {
      event.preventDefault();
      seed.disabled = true;
      try {
        const result = await api("/api/seed", { method: "POST" });
        toast(`Loaded ${result.loaded} events and ${result.devices} devices.`, "ok");
        window.setTimeout(() => window.location.reload(), 500);
      } catch (error) {
        seed.disabled = false;
        toast(error.message, "error");
      }
    }
  });

  /* ------------------------------------------------------------ modal */
  const modal = document.getElementById("modal");
  const modalBody = document.getElementById("modal-body");

  function openModal(html) {
    if (!modal || !modalBody) return;
    modalBody.innerHTML = html;
    modal.classList.remove("hidden");
    document.body.style.overflow = "hidden";
    modalBody.querySelector("input, select, textarea, button")?.focus();
  }

  function closeModal() {
    if (!modal) return;
    modal.classList.add("hidden");
    if (modalBody) modalBody.innerHTML = "";
    document.body.style.overflow = "";
  }

  document.addEventListener("click", (event) => {
    if (event.target.closest("[data-close]")) { closeModal(); return; }
    if (event.target === modal) closeModal();
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") { closeModal(); closeCommand(); }
  });

  /* ------------------------------------------------------------ device forms */
  function deviceForm(source, heading, subtitle) {
    const template = document.getElementById("device-form");
    if (!template) return;
    const fragment = template.content.cloneNode(true);
    const wrapper = document.createElement("div");
    wrapper.appendChild(fragment);
    const form = wrapper.querySelector("form");
    if (source) {
      for (const [key, value] of Object.entries(source)) {
        const field = form.elements.namedItem(key);
        if (!field) continue;
        if (key === "tags" && Array.isArray(value)) field.value = value.join(", ");
        else if (typeof value === "string" || typeof value === "number") field.value = value;
      }
    }
    const html = `<h2>${esc(heading)}</h2><p>${esc(subtitle)}</p>${wrapper.innerHTML}`;
    openModal(html);
  }

  document.addEventListener("click", (event) => {
    const create = event.target.closest("[data-device-new]");
    if (create) {
      event.preventDefault();
      deviceForm(null, "Enrol a device", "MAC is the stable identity. Remote and VPN devices use the same form.");
      return;
    }
    const edit = event.target.closest("[data-device-edit]");
    if (edit) {
      event.preventDefault();
      let payload = {};
      try { payload = JSON.parse(edit.dataset.deviceEdit || "{}"); } catch { payload = {}; }
      deviceForm(payload, `Edit ${payload.hostname || "device"}`, "Changes are recorded in the agent trace.");
      return;
    }
    const remove = event.target.closest("[data-device-delete]");
    if (remove) {
      event.preventDefault();
      const name = remove.dataset.deviceName || "this device";
      if (!window.confirm(`Remove ${name}? Linked incidents keep their evidence but lose the device link.`)) return;
      api(`/api/devices/${encodeURIComponent(remove.dataset.deviceDelete)}`, { method: "DELETE" })
        .then(() => { toast("Device removed.", "ok"); window.setTimeout(() => window.location.assign("/devices"), 500); })
        .catch((error) => toast(error.message, "error"));
    }
  });

  document.addEventListener("submit", async (event) => {
    const form = event.target.closest("[data-device-form]");
    if (!form) return;
    event.preventDefault();
    const payload = Object.fromEntries(new FormData(form).entries());
    const id = form.dataset.deviceId;
    const button = form.querySelector('button[type="submit"]');
    if (button) button.disabled = true;
    try {
      if (id) await api(`/api/devices/${encodeURIComponent(id)}`, { method: "PATCH", body: payload });
      else await api("/api/devices", { method: "POST", body: payload });
      toast(id ? "Device updated." : "Device enrolled.", "ok");
      closeModal();
      window.setTimeout(() => window.location.reload(), 450);
    } catch (error) {
      if (button) button.disabled = false;
      toast(error.message, "error");
    }
  });

  /* ------------------------------------------------------------ isolation */
  document.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-isolate]");
    if (!button) return;
    event.preventDefault();
    const isolated = button.dataset.isolated === "true";
    if (!window.confirm(isolated ? "Release this host from isolation?" : "Isolate this host? Endpoint control is simulated in this build.")) return;
    button.disabled = true;
    try {
      await api(`/api/devices/${encodeURIComponent(button.dataset.isolate)}/isolate`, {
        method: "POST", body: { isolated: !isolated },
      });
      toast(isolated ? "Host released." : "Host isolated.", "ok");
      window.setTimeout(() => window.location.reload(), 500);
    } catch (error) {
      button.disabled = false;
      toast(error.message, "error");
    }
  });

  /* ------------------------------------------------------------ response actions */
  document.addEventListener("submit", async (event) => {
    const form = event.target.closest("[data-response-form]");
    if (!form) return;
    event.preventDefault();
    const action = form.dataset.action;
    let incident = form.dataset.incident;
    if (action === "run_playbook") {
      const picker = form.querySelector("[data-playbook-incident]");
      if (picker) incident = picker.value;
    }
    const values = Object.fromEntries(new FormData(form).entries());
    const button = form.querySelector('button[type="submit"]');
    if (button) button.disabled = true;
    try {
      await api(`/api/incidents/${encodeURIComponent(incident)}/actions`, {
        method: "POST",
        body: { action, target: values.target || "", note: values.note || "" },
      });
      toast("Response action recorded.", "ok");
      window.setTimeout(() => window.location.reload(), 500);
    } catch (error) {
      if (button) button.disabled = false;
      toast(error.message, "error");
    }
  });

  /* ------------------------------------------------------------ blocklist */
  document.addEventListener("click", async (event) => {
    const block = event.target.closest("[data-block]");
    if (block) {
      event.preventDefault();
      try {
        await api("/api/blocklist", {
          method: "POST",
          body: { indicator: block.dataset.block, kind: "ip", reason: `Blocked from ${block.dataset.incident || "incident"}`, incident_id: block.dataset.incident || null },
        });
        toast("Indicator blocked at the edge.", "ok");
      } catch (error) { toast(error.message, "error"); }
      return;
    }
    const unblock = event.target.closest("[data-unblock]");
    if (unblock) {
      event.preventDefault();
      try {
        await api(`/api/blocklist/${encodeURIComponent(unblock.dataset.unblock)}`, { method: "DELETE" });
        toast("Block removed.", "ok");
        window.setTimeout(() => window.location.reload(), 450);
      } catch (error) { toast(error.message, "error"); }
    }
  });

  document.addEventListener("submit", async (event) => {
    const form = event.target.closest("[data-block-form]");
    if (!form) return;
    event.preventDefault();
    const values = Object.fromEntries(new FormData(form).entries());
    try {
      await api("/api/blocklist", { method: "POST", body: { indicator: values.indicator, kind: values.kind, reason: "Manual block" } });
      toast("Indicator blocked.", "ok");
      window.setTimeout(() => window.location.reload(), 450);
    } catch (error) { toast(error.message, "error"); }
  });

  /* ------------------------------------------------------------ copy */
  document.addEventListener("click", async (event) => {
    const copy = event.target.closest("[data-copy]");
    if (!copy) return;
    event.preventDefault();
    try {
      await navigator.clipboard.writeText(copy.dataset.copy);
      toast("Copied to clipboard.", "ok");
    } catch {
      toast("Copy failed — select the value manually.", "error");
    }
  });

  /* ------------------------------------------------------------ tabs */
  document.addEventListener("click", (event) => {
    const tab = event.target.closest("[data-tab]");
    if (!tab) return;
    const tabs = tab.closest("[data-tabs]");
    if (!tabs) return;
    const root = tabs.parentElement;
    tabs.querySelectorAll("[data-tab]").forEach((item) => item.classList.toggle("on", item === tab));
    root.querySelectorAll(":scope > [data-panel]").forEach((panel) => panel.classList.toggle("on", panel.dataset.panel === tab.dataset.tab));
    if (history.replaceState) history.replaceState(null, "", `#${tab.dataset.tab}`);
  });
  const initialTab = location.hash.slice(1);
  if (initialTab) {
    const tab = document.querySelector(`[data-tab="${CSS.escape(initialTab)}"]`);
    if (tab) tab.click();
  }

  /* ------------------------------------------------------------ command palette */
  const command = document.getElementById("command");
  const commandInput = document.getElementById("command-q");
  const commandResults = document.getElementById("command-results");
  let searchTimer = 0;

  function openCommand() {
    if (!command) return;
    command.classList.remove("hidden");
    document.body.style.overflow = "hidden";
    if (commandInput) { commandInput.value = ""; commandInput.focus(); }
    if (commandResults) commandResults.innerHTML = '<div class="command-hint">Type to search the workspace</div>';
  }
  function closeCommand() {
    if (!command) return;
    command.classList.add("hidden");
    document.body.style.overflow = "";
  }

  document.addEventListener("click", (event) => {
    if (event.target.closest("[data-command]")) { event.preventDefault(); openCommand(); }
    if (event.target === command) closeCommand();
  });
  document.addEventListener("keydown", (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
      event.preventDefault();
      command?.classList.contains("hidden") ? openCommand() : closeCommand();
    }
  });

  function commandItem(href, icon, title, sub) {
    return `<a class="command-item" href="${esc(href)}"><svg class="icon"><use href="#i-${esc(icon)}"></use></svg><span>${esc(title)}</span><small>${esc(sub)}</small></a>`;
  }

  async function runSearch(query) {
    if (!commandResults) return;
    if (!query.trim()) {
      commandResults.innerHTML = '<div class="command-hint">Type to search incidents, devices and help</div>';
      return;
    }
    try {
      const data = await api(`/api/search?q=${encodeURIComponent(query)}`);
      const parts = [];
      if (data.incidents?.length) {
        parts.push('<div class="command-group">Incidents</div>');
        data.incidents.forEach((item) => parts.push(commandItem(`/incident/${item.id}`, "alert", item.title, `${item.id} · ${item.severity}`)));
      }
      if (data.devices?.length) {
        parts.push('<div class="command-group">Devices</div>');
        data.devices.forEach((item) => parts.push(commandItem(`/devices/${item.id}`, "devices", item.hostname, item.mac)));
      }
      if (data.help?.length) {
        parts.push('<div class="command-group">Help</div>');
        data.help.forEach((item) => parts.push(commandItem(`/help/${item.slug}`, "file", item.title, item.summary)));
      }
      commandResults.innerHTML = parts.length ? parts.join("") : '<div class="command-hint">No matches in this workspace.</div>';
    } catch {
      commandResults.innerHTML = '<div class="command-hint">Search is unavailable right now.</div>';
    }
  }

  if (commandInput) {
    commandInput.addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = window.setTimeout(() => runSearch(commandInput.value), 180);
    });
    commandInput.addEventListener("keydown", (event) => {
      if (event.key !== "Enter") return;
      const first = commandResults?.querySelector("a.command-item");
      if (first) { event.preventDefault(); window.location.assign(first.href); }
    });
  }

  /* ------------------------------------------------------------ assistant */
  const chatForm = document.querySelector("[data-assistant-form]");
  const chatLog = document.getElementById("chat-log");
  const chatInput = document.getElementById("chat-input");

  function scrollChat() {
    if (chatLog) chatLog.scrollTop = chatLog.scrollHeight;
  }

  function appendUser(text) {
    if (!chatLog) return;
    const row = document.createElement("div");
    row.className = "msg user";
    row.innerHTML = `<span class="msg-avatar"><svg class="icon"><use href="#i-user"></use></svg></span>
      <div class="msg-body"><div class="msg-meta"><b>You</b><time>just now</time></div><div class="msg-text"></div></div>`;
    row.querySelector(".msg-text").textContent = text;
    chatLog.querySelector(".chat-welcome")?.remove();
    chatLog.appendChild(row);
    scrollChat();
  }

  function appendAssistant(payload) {
    if (!chatLog) return;
    const row = document.createElement("div");
    row.className = "msg assistant";
    row.innerHTML = `<span class="msg-avatar"><svg class="icon"><use href="#i-spark"></use></svg></span>
      <div class="msg-body"><div class="msg-meta"><b>Copilot</b><time>just now</time><span class="chip subtle"></span></div><div class="msg-text"></div></div>`;
    row.querySelector(".chip").textContent = payload.backend || (payload.tools || []).join(", ") || "workspace";
    row.querySelector(".msg-text").innerHTML = payload.html || `<p>${esc(payload.reply || "")}</p>`;
    chatLog.appendChild(row);
    scrollChat();
  }

  async function sendChat(text) {
    const message = String(text || "").trim();
    if (!message) return;
    appendUser(message);
    if (chatInput) chatInput.value = "";
    const form = chatForm;
    const button = form?.querySelector('button[type="submit"]');
    if (button) button.disabled = true;
    try {
      const payload = await api("/api/assistant", { method: "POST", body: { message } });
      appendAssistant(payload);
    } catch (error) {
      appendAssistant({ html: `<p>${esc(error.message)}</p>`, backend: "error" });
    } finally {
      if (button) button.disabled = false;
    }
  }

  if (chatForm) {
    chatForm.addEventListener("submit", (event) => {
      event.preventDefault();
      sendChat(chatInput?.value || "");
    });
    if (chatInput) {
      chatInput.addEventListener("keydown", (event) => {
        if (event.key === "Enter" && !event.shiftKey) { event.preventDefault(); sendChat(chatInput.value); }
      });
    }
  }

  document.addEventListener("click", (event) => {
    const suggestion = event.target.closest("[data-suggest]");
    if (suggestion) {
      event.preventDefault();
      if (chatInput) { chatInput.value = suggestion.dataset.suggest; chatInput.focus(); }
      if (chatForm) sendChat(suggestion.dataset.suggest);
      return;
    }
    const clear = event.target.closest("[data-assistant-clear]");
    if (clear) {
      event.preventDefault();
      if (!window.confirm("Clear this conversation?")) return;
      api("/api/assistant/history", { method: "DELETE" })
        .then(() => { toast("Conversation cleared.", "ok"); window.setTimeout(() => window.location.reload(), 400); })
        .catch((error) => toast(error.message, "error"));
    }
  });

  scrollChat();

  /* ------------------------------------------------------------ audit */
  document.addEventListener("click", async (event) => {
    const run = event.target.closest("[data-audit-run]");
    if (!run) return;
    event.preventDefault();
    run.disabled = true;
    const original = run.innerHTML;
    run.textContent = "Running six agents…";
    try {
      const report = await api("/api/security/audit", { method: "POST" });
      toast(`Audit complete · score ${report.score}/100 (${report.grade}).`, "ok");
      window.setTimeout(() => window.location.reload(), 600);
    } catch (error) {
      run.disabled = false;
      run.innerHTML = original;
      toast(error.message, "error");
    }
  });

  /* ------------------------------------------------------------ providers */
  const providerForm = document.querySelector("[data-provider-form]");
  const providerResult = document.getElementById("provider-result");

  document.addEventListener("click", (event) => {
    const pick = event.target.closest("[data-provider-pick]");
    if (pick && providerForm) {
      event.preventDefault();
      const name = pick.dataset.providerPick;
      const select = providerForm.querySelector('[name="provider"]');
      if (select) select.value = name;
      const base = providerForm.querySelector('[name="base"]');
      const model = providerForm.querySelector('[name="model"]');
      if (base) base.value = pick.dataset.base || "";
      if (model) model.value = pick.dataset.model || "";
      providerForm.scrollIntoView({ behavior: "smooth", block: "center" });
      providerForm.querySelector('[name="api_key"]')?.focus();
      return;
    }
    const refresh = event.target.closest("[data-provider-refresh]");
    if (refresh) {
      event.preventDefault();
      api("/api/providers").then(() => window.location.reload()).catch((error) => toast(error.message, "error"));
    }
  });

  if (providerForm) {
    providerForm.addEventListener("submit", async (event) => {
      event.preventDefault();
      const values = Object.fromEntries(new FormData(providerForm).entries());
      const button = providerForm.querySelector('button[type="submit"]');
      if (button) button.disabled = true;
      try {
        const result = await api("/api/providers/select", { method: "POST", body: values });
        toast(`Routing saved · ${result.health?.provider || values.provider}.`, "ok");
        window.setTimeout(() => window.location.reload(), 600);
      } catch (error) {
        if (button) button.disabled = false;
        if (providerResult) { providerResult.classList.remove("hidden"); providerResult.textContent = error.message; }
        toast(error.message, "error");
      }
    });

    document.querySelector("[data-provider-test]")?.addEventListener("click", async (event) => {
      event.preventDefault();
      const values = Object.fromEntries(new FormData(providerForm).entries());
      if (!providerResult) return;
      providerResult.classList.remove("hidden");
      providerResult.textContent = `Testing ${values.provider}…`;
      try {
        const result = await api("/api/providers/test", { method: "POST", body: { provider: values.provider } });
        providerResult.textContent = result.ok
          ? `Connected · ${result.provider || values.provider} · ${result.model || ""} · ${result.latency_ms ?? "?"} ms`
          : `Not reachable · ${result.error || result.detail || "check the key and base URL"}`;
      } catch (error) {
        providerResult.textContent = error.message;
      }
    });
  }

  /* ------------------------------------------------------------ trace stream */
  const traceLog = document.getElementById("trace-log");
  const traceState = document.getElementById("stream-state");
  let paused = false;
  let source = null;

  function traceRow(item) {
    const row = document.createElement("div");
    row.className = "trace-row";
    const actor = document.createElement("span");
    actor.className = `trace-actor actor-${item.actor || "system"}`;
    actor.textContent = item.actor || "system";
    const action = document.createElement("span");
    action.className = "trace-action";
    const strong = document.createElement("b");
    strong.textContent = item.action || "";
    action.appendChild(strong);
    if (item.target) {
      const small = document.createElement("small");
      small.className = "mono";
      small.textContent = item.target;
      action.appendChild(small);
    }
    const phase = document.createElement("span");
    phase.className = "chip subtle";
    phase.textContent = item.phase || "";
    const result = document.createElement("span");
    result.className = `trace-result result-${item.result || "ok"}`;
    result.textContent = item.result || "ok";
    row.innerHTML = `<span class="trace-n mono">#${esc(item.n)}</span><span class="trace-time mono">${esc(String(item.ts || "").slice(11, 19))}</span>`;
    row.append(actor, action, phase, result);
    return row;
  }

  function startStream() {
    if (!traceLog || typeof EventSource === "undefined") return;
    const since = Number(traceLog.dataset.since || 0);
    source = new EventSource(`/api/trace/stream?since=${since}`);
    source.onmessage = (event) => {
      if (paused) return;
      try {
        const item = JSON.parse(event.data);
        traceLog.appendChild(traceRow(item));
        traceLog.dataset.since = item.n;
        const counter = document.getElementById("trace-count");
        if (counter) counter.textContent = `${traceLog.querySelectorAll(".trace-row").length} loaded`;
        if (traceLog.scrollHeight - traceLog.scrollTop - traceLog.clientHeight < 120) traceLog.scrollTop = traceLog.scrollHeight;
      } catch { /* keepalive */ }
    };
    source.onerror = () => {
      if (traceState) { traceState.className = "pill warn"; traceState.innerHTML = "<i></i> reconnecting"; }
    };
    source.onopen = () => {
      if (traceState) { traceState.className = "pill ok"; traceState.innerHTML = "<i></i> streaming"; }
    };
  }

  document.querySelector("[data-trace-pause]")?.addEventListener("click", (event) => {
    paused = !paused;
    event.currentTarget.textContent = paused ? "Resume" : "Pause";
    if (paused && source) { source.close(); source = null; }
    if (!paused) startStream();
  });
  startStream();

  /* ------------------------------------------------------------ auto submit selects */
  document.querySelectorAll("[data-auto-submit]").forEach((select) => {
    select.addEventListener("change", () => select.form?.requestSubmit());
  });
})();
