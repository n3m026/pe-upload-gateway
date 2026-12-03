"use strict";
// Analyst dashboard. Every value shown comes from the keyed /api routes (SQLite).
// Untrusted strings are only ever assigned via textContent / title (never parsed as HTML).
(() => {
  const KEY = "pegate.apiKey";
  const VERDICTS = new Set(["ALLOW", "MANUAL_REVIEW", "QUARANTINE", "REJECTED"]);
  const REFRESH_MS = 10000;
  const $ = (id) => document.getElementById(id);
  const state = { before: null, next: null, selected: null, timer: null, maxBytes: null };

  function el(tag, opts = {}, ...children) {
    const node = document.createElement(tag);
    if (opts.cls) node.className = opts.cls;
    if (opts.text !== undefined && opts.text !== null) node.textContent = String(opts.text);
    if (opts.title) node.title = String(opts.title);
    for (const c of children) if (c) node.append(c);
    return node;
  }
  const fmtP = (p) => (typeof p === "number" ? p.toFixed(4) : "—");
  const fmtTs = (ts) => (ts ? String(ts).slice(0, 19).replace("T", " ") : "—");
  const fmtMs = (ms) => (typeof ms === "number" ? ms.toFixed(0) + " ms" : "—");
  const fmtSig = (sig) => (!sig ? "—" : sig.status + (sig.signer ? " · " + sig.signer : "") +
    (sig.trusted_signer ? " (trusted signer)" : "") + (sig.detail ? " · " + sig.detail : ""));
  const verdictBadge = (v) => el("span", { cls: "verdict v-" + (VERDICTS.has(v) ? v : "unknown"), text: v });

  async function api(path, init = {}) {
    const res = await fetch(path, {
      ...init,
      cache: "no-store",
      headers: { ...(init.headers || {}), "X-API-Key": sessionStorage.getItem(KEY) || "" },
    });
    if (res.status === 401) {
      lock("Key rejected.");
      throw new Error("unauthorized");
    }
    if (res.status === 429) throw new Error("rate limited, retry in " + res.headers.get("Retry-After") + " s");
    return res;
  }

  function lock(message) {
    sessionStorage.removeItem(KEY);
    clearInterval(state.timer);
    $("app").hidden = true;
    $("logout").hidden = true;
    $("login").hidden = false;
    $("login-error").textContent = message || "";
    $("key").value = "";
    $("key").focus();
  }

  function unlock() {
    $("login").hidden = true;
    $("app").hidden = false;
    $("logout").hidden = false;
    refresh();
    clearInterval(state.timer);
    state.timer = setInterval(() => refresh(true), REFRESH_MS);
  }

  function renderStats(s) {
    $("t-total").textContent = s.total;
    for (const v of VERDICTS) $("t-" + v).textContent = s.by_verdict[v] || 0;
    $("t-drift").textContent = s.drift_detected;
    $("t-latency").textContent = fmtMs(s.latency_ms.p50) + " / " + fmtMs(s.latency_ms.p95);
    $("model").textContent = s.model.name + " " + s.model.sha256.slice(0, 12);
    $("model").title = "model sha256 " + s.model.sha256 + "\ndrift stats sha256 " + s.model.drift_stats_sha256;
    $("policy").textContent =
      "Policy: QUARANTINE at p >= " + s.policy.quarantine_threshold +
      ", MANUAL_REVIEW at p >= " + s.policy.review_threshold +
      " or any drift flag, otherwise ALLOW. Drift never downgrades a verdict.";
    const recent = [...VERDICTS].map((v) => v + " " + (s.by_verdict_since[v] || 0)).join(" · ");
    $("last24").textContent = "Last 24 h: " + recent;
    const reasons = Object.entries(s.parse_error_reasons).map(([r, n]) => r + " " + n).join(" · ");
    $("reasons").textContent = "Parser rejections: " + (reasons || "none");
    state.maxBytes = s.max_upload_bytes;
  }

  function renderRows(page) {
    const body = $("rows");
    body.replaceChildren();
    for (const s of page.items) {
      const tr = el("tr", {},
        el("td", { text: s.id }),
        el("td", { text: fmtTs(s.ts) }),
        el("td", { text: s.filename || "—", title: s.filename || "" }),
        el("td", { text: s.sha256.slice(0, 12), title: s.sha256 }),
        el("td", {}, verdictBadge(s.verdict)),
        el("td", { cls: "num-cell", text: fmtP(s.malware_probability) }),
        el("td", { text: s.drift_detected ? "yes" : "" }),
        el("td", { text: s.reason || "" }),
      );
      tr.tabIndex = 0;
      if (s.id === state.selected) tr.classList.add("selected");
      tr.addEventListener("click", () => showDetail(s.id));
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") showDetail(s.id); });
      body.append(tr);
    }
    $("empty").hidden = page.items.length > 0;
    state.next = page.next_before;
    $("older").disabled = page.next_before === null;
    $("newest").disabled = state.before === null;
  }

  async function refresh(background = false) {
    try {
      const [stats, page] = await Promise.all([
        api("/api/stats").then((r) => r.json()),
        // Background ticks only reload the first page, so paging back isn't yanked away.
        background && state.before !== null ? null
          : api("/api/scans?limit=25" + (state.before ? "&before=" + state.before : "")).then((r) => r.json()),
      ]);
      renderStats(stats);
      if (page) renderRows(page);
      $("updated").textContent = "Updated " + new Date().toLocaleTimeString();
    } catch (err) {
      if (err.message !== "unauthorized") $("updated").textContent = "Refresh failed: " + err.message;
    }
  }

  function dl(pairs) {
    const list = el("dl");
    for (const [k, v] of pairs) list.append(el("dt", { text: k }), el("dd", { text: v }));
    return list;
  }

  function shapChart(attributions) {
    const box = el("div", { cls: "shap" });
    const max = Math.max(...attributions.map((a) => Math.abs(a.shap)), 1e-9);
    for (const a of attributions) {
      const width = (100 * Math.abs(a.shap) / max).toFixed(1) + "%";
      const left = el("div", { cls: "shap-left" });
      const right = el("div", { cls: "shap-right" });
      const bar = el("div", { cls: a.shap > 0 ? "bar-malware" : "bar-benign" });
      bar.style.width = width; // CSSOM assignment: allowed under style-src 'self'
      (a.shap > 0 ? right : left).append(bar);
      const label = el("div", { cls: "shap-name" },
        el("span", { text: a.feature + " = " + a.value }),
        el("span", { cls: "dim", text: (a.shap > 0 ? "+" : "") + a.shap.toFixed(3) + " → " + a.direction }));
      box.append(el("div", { cls: "shap-row" }, label, left, right));
    }
    return box;
  }

  function flagList(flags) {
    const ul = el("ul", { cls: "flags" });
    for (const f of flags) {
      const extra = f.flag === "rare_value"
        ? "seen in " + f.train_rows_with_value + " training rows"
        : "training range [" + f.train_min + ", " + f.train_max + "]";
      ul.append(el("li", { text: f.feature + " = " + f.value + ": " + f.flag + " (" + extra + ")" }));
    }
    return ul;
  }

  async function showDetail(id) {
    state.selected = id;
    for (const tr of $("rows").children) tr.classList.toggle("selected", tr.firstChild.textContent === String(id));
    const pane = $("detail");
    try {
      const s = await (await api("/api/scans/" + encodeURIComponent(id))).json();
      const parts = [
        el("h2", { text: "Scan #" + s.id }),
        el("p", {}, verdictBadge(s.verdict)),
        dl([
          ["File", s.filename || "—"],
          ["SHA-256", s.sha256],
          ["Size", s.size_bytes + " bytes"],
          ["P(malware)", fmtP(s.malware_probability)],
          ["Authenticode", fmtSig(s.signature)],
          ["Thresholds", "review " + s.review_threshold + " · quarantine " + s.quarantine_threshold],
          ["Held for analyst", s.stored ? "yes (quarantine store)" : "no"],
          ["Parser reason", s.reason || "—"],
          ["Model", s.model_sha256 ? s.model_sha256.slice(0, 16) : "—"],
          ["Client", s.client || "—"],
          ["Time (UTC)", fmtTs(s.ts)],
          ["Gateway time", fmtMs(s.total_ms)],
        ]),
      ];
      if (s.attributions && s.attributions.length) {
        parts.push(el("h3", { text: "Top SHAP reasons (log-odds of malware)" }), shapChart(s.attributions));
      }
      parts.push(el("h3", { text: "Drift flags" }));
      parts.push(s.drift_flags && s.drift_flags.length ? flagList(s.drift_flags)
        : el("p", { cls: "dim", text: s.reason ? "not analysed (parser rejected the file)" : "none" }));
      pane.replaceChildren(...parts);
    } catch (err) {
      if (err.message !== "unauthorized") pane.replaceChildren(el("p", { cls: "error", text: "Load failed: " + err.message }));
    }
  }

  async function upload(file) {
    const status = $("upload-status");
    if (state.maxBytes && file.size > state.maxBytes) {
      status.textContent = file.name + " exceeds the " + state.maxBytes + " byte limit.";
      return;
    }
    status.textContent = "Scanning " + file.name + "…";
    try {
      const res = await api("/scan?filename=" + encodeURIComponent(file.name), {
        method: "POST",
        headers: { "Content-Type": "application/octet-stream" },
        body: file,
      });
      const body = await res.json();
      if (res.status !== 200 && res.status !== 415) throw new Error(body.detail || "HTTP " + res.status);
      status.textContent = file.name + ": " + body.verdict + (body.reason ? " (" + body.reason + ")" : "") +
        (typeof body.malware_probability === "number" ? ", p = " + fmtP(body.malware_probability) : "");
      state.before = null;
      await refresh();
      showDetail(body.id);
    } catch (err) {
      if (err.message !== "unauthorized") status.textContent = "Upload failed: " + err.message;
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    $("login-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      sessionStorage.setItem(KEY, $("key").value.trim());
      try {
        (await api("/api/stats")).ok ? unlock() : lock("Unexpected response.");
      } catch (err) {
        if (err.message !== "unauthorized") lock(err.message);
      }
    });
    $("logout").addEventListener("click", () => lock(""));
    $("older").addEventListener("click", () => {
      state.before = state.next;
      refresh();
    });
    $("newest").addEventListener("click", () => {
      state.before = null;
      refresh();
    });
    $("file").addEventListener("change", (e) => {
      const file = e.target.files[0];
      if (file) upload(file).finally(() => { e.target.value = ""; });
    });
    sessionStorage.getItem(KEY) ? unlock() : lock("");
  });
})();
