"use strict";
// All strings that originate from the network are inserted with textContent
// only (never innerHTML): device names are chosen by strangers on the LAN.

const I18N = {
  en: { devices: "Devices nearby", searching: "Searching for devices…", files: "Files", dropHere: "Drop files or folders here",
    addFiles: "Add files", addFolder: "Add folder", send: "Send", decline: "Decline", accept: "Accept", change: "Change…", saveTo: "Save to",
    sasLabel: "Security code – must match the sender's screen",
    wantsToSend: (n, f) => `${n} wants to send you ${f} ${f === 1 ? "file" : "files"}`,
    size: "Total size", unverified: "Not seen on the network – name is unverified", verified: "Device",
    hintNoPeer: "Select a device", hintNoFiles: "Add files or a folder", hintReady: (n, s) => `${n} → ${s}`,
    items: (f, s) => `${f} ${f === 1 ? "file" : "files"} · ${s}`,
    sendingTo: (p) => `Sending to ${p}`, receiving: "Receiving", waiting: "Waiting for the receiver to accept – compare code ",
    st: { done: "Completed", declined: "Declined", cancelled: "Cancelled", failed: "Failed" }, cancel: "Cancel", close: "Close", you: "This device",
    ks: { quit: "Quit", retry: "Retry", continueUnprotected: "Store key unprotected", newIdentity: "Create new identity",
      needsConsentTitle: "Secure key storage not found",
      needsConsentText: "Klick normally protects your device key with the system keychain (Windows Credential Manager, or Secret Service such as GNOME Keyring / KWallet on Linux), but none is available. You can quit and set one up, or continue and store the key as a plain file that anyone with access to your user files can read. Your file transfers stay encrypted either way. If a keychain appears later, the key is protected automatically.",
      unavailableTitle: "Keychain not reachable", unavailableText: "Your device key is protected by the system keychain, but it can't be reached right now. Unlock it or start it, then retry.",
      lostTitle: "Device key missing from keychain", lostText: "The keychain no longer holds the key that protects this device's identity, so it can't be recovered. You can create a new identity; other devices will see this one as a new device.",
      errorTitle: "Klick could not start", warnUnprotected: "Your device key is stored unprotected because no system keychain was found. It will be protected automatically once one is available." } },
  de: { devices: "Geräte in der Nähe", searching: "Suche nach Geräten…", files: "Dateien", dropHere: "Dateien oder Ordner hierher ziehen",
    addFiles: "Dateien hinzufügen", addFolder: "Ordner hinzufügen", send: "Senden", decline: "Ablehnen", accept: "Annehmen", change: "Ändern…", saveTo: "Speichern in",
    sasLabel: "Sicherheitscode – muss mit dem Bildschirm des Senders übereinstimmen",
    wantsToSend: (n, f) => `${n} will Ihnen ${f} ${f === 1 ? "Datei" : "Dateien"} schicken`,
    size: "Datenmenge", unverified: "Nicht im Netzwerk gesehen – Name ungeprüft", verified: "Gerät",
    hintNoPeer: "Gerät auswählen", hintNoFiles: "Dateien oder Ordner hinzufügen", hintReady: (n, s) => `${n} → ${s}`,
    items: (f, s) => `${f} ${f === 1 ? "Datei" : "Dateien"} · ${s}`,
    sendingTo: (p) => `Sende an ${p}`, receiving: "Empfange", waiting: "Warte auf Annahme – Code vergleichen: ",
    st: { done: "Abgeschlossen", declined: "Abgelehnt", cancelled: "Abgebrochen", failed: "Fehlgeschlagen" }, cancel: "Abbrechen", close: "Schließen", you: "Dieses Gerät",
    ks: { quit: "Beenden", retry: "Erneut versuchen", continueUnprotected: "Schlüssel ungeschützt speichern", newIdentity: "Neue Identität erstellen",
      needsConsentTitle: "Sicherer Schlüsselspeicher nicht gefunden",
      needsConsentText: "Klick schützt Ihren Geräteschlüssel normalerweise mit dem System-Schlüsselbund (Windows-Anmeldeinformationsverwaltung bzw. Secret Service wie GNOME Keyring / KWallet unter Linux). Es ist aber keiner verfügbar. Sie können beenden und einen einrichten oder fortfahren und den Schlüssel als normale Datei speichern, die jeder mit Zugriff auf Ihre Benutzerdateien lesen kann. Ihre Dateiübertragungen bleiben in beiden Fällen verschlüsselt. Sobald später ein Schlüsselbund verfügbar ist, wird der Schlüssel automatisch geschützt.",
      unavailableTitle: "Schlüsselbund nicht erreichbar", unavailableText: "Ihr Geräteschlüssel ist durch den System-Schlüsselbund geschützt, der gerade nicht erreichbar ist. Entsperren oder starten Sie ihn und versuchen Sie es erneut.",
      lostTitle: "Geräteschlüssel fehlt im Schlüsselbund", lostText: "Der Schlüsselbund enthält den Schlüssel dieser Geräteidentität nicht mehr, sie ist nicht wiederherstellbar. Sie können eine neue Identität erstellen; andere Geräte sehen dieses dann als neues Gerät.",
      errorTitle: "Klick konnte nicht starten", warnUnprotected: "Ihr Geräteschlüssel ist ungeschützt gespeichert, da kein System-Schlüsselbund gefunden wurde. Er wird automatisch geschützt, sobald einer verfügbar ist." } },
};
const T = I18N[(navigator.language || "en").toLowerCase().startsWith("de") ? "de" : "en"];
document.documentElement.lang = T === I18N.de ? "de" : "en";
document.querySelectorAll("[data-i18n]").forEach((el) => { if (typeof T[el.dataset.i18n] === "string") el.textContent = T[el.dataset.i18n]; });

const $ = (id) => document.getElementById(id);
const go = () => window.go.main.App;
const state = { peers: [], selected: null, items: [], incoming: null, transfers: new Map(), names: new Map() };

function fmtSize(n) {
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(n < 10 ? 2 : 1)) + " " + u[i];
}

// ---- devices ---------------------------------------------------------------
function renderPeers() {
  const ul = $("peers");
  ul.replaceChildren();
  $("peers-empty").hidden = state.peers.length > 0;
  if (!state.peers.some((p) => p.id === state.selected)) state.selected = null;
  for (const p of state.peers) {
    const li = document.createElement("li");
    li.className = "peer"; li.setAttribute("role", "option"); li.tabIndex = 0;
    li.setAttribute("aria-selected", String(p.id === state.selected));
    const av = document.createElement("div"); av.className = "avatar"; av.textContent = [...p.name][0]?.toUpperCase() || "?";
    const box = document.createElement("div");
    const nm = document.createElement("div"); nm.className = "peer-name"; nm.textContent = p.name;
    const meta = document.createElement("div"); meta.className = "peer-meta"; meta.textContent = `${p.os} · ${p.addr} · ${p.short}`;
    box.append(nm, meta); li.append(av, box);
    const pick = () => { state.selected = p.id; renderPeers(); updateSend(); };
    li.addEventListener("click", pick);
    li.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
    ul.append(li);
  }
  updateSend();
}

// ---- files -----------------------------------------------------------------
function addItems(infos) {
  for (const i of infos || []) if (!state.items.some((x) => x.path === i.path)) state.items.push(i);
  renderItems();
}
function renderItems() {
  const ul = $("items"); ul.replaceChildren();
  state.items.forEach((it, idx) => {
    const li = document.createElement("li"); li.className = "item";
    const ico = document.createElement("span"); ico.className = "ico"; ico.textContent = it.isDir ? "📁" : "📄";
    const nm = document.createElement("span"); nm.className = "nm"; nm.textContent = it.name; nm.title = it.path;
    const sz = document.createElement("span"); sz.className = "sz"; sz.textContent = it.isDir ? `${it.files} · ${fmtSize(it.size)}` : fmtSize(it.size);
    const rm = document.createElement("button"); rm.textContent = "✕"; rm.setAttribute("aria-label", "Remove");
    rm.addEventListener("click", () => { state.items.splice(idx, 1); renderItems(); });
    li.append(ico, nm, sz, rm); ul.append(li);
  });
  const files = state.items.reduce((a, i) => a + i.files, 0), size = state.items.reduce((a, i) => a + i.size, 0);
  $("summary").textContent = files ? T.items(files, fmtSize(size)) : "";
  updateSend();
}
function updateSend() {
  const peer = state.peers.find((p) => p.id === state.selected);
  $("btn-send").disabled = !(peer && state.items.length);
  $("hint").textContent = !peer ? T.hintNoPeer : !state.items.length ? T.hintNoFiles : T.hintReady(state.items.length, peer.name);
}

$("btn-files").addEventListener("click", async () => addItems(await go().PickFiles()));
$("btn-folder").addEventListener("click", async () => addItems(await go().PickFolder()));
$("btn-send").addEventListener("click", async () => {
  const paths = state.items.map((i) => i.path), peer = state.selected;
  try { await go().Send(peer, paths); state.items = []; renderItems(); }
  catch (e) { showFatal(String(e)); }
});
if (window.runtime && window.runtime.OnFileDrop) {
  window.runtime.OnFileDrop(async (_x, _y, paths) => { $("drop").classList.remove("over"); addItems(await go().DescribePaths(paths)); }, true);
}
["dragenter", "dragover"].forEach((ev) => document.addEventListener(ev, () => $("drop").classList.add("over")));
["dragleave", "drop"].forEach((ev) => document.addEventListener(ev, () => $("drop").classList.remove("over")));

// ---- incoming dialog -------------------------------------------------------
function showIncoming(r) {
  state.incoming = { ...r, dir: r.defaultDir };
  state.names.set(r.id, r.senderName);
  $("dlg-title").textContent = T.wantsToSend(r.senderName, r.fileCount);
  $("dlg-size").textContent = `${T.size}: ${fmtSize(r.totalSize)}`;
  $("dlg-sas").textContent = r.sas;
  $("dlg-who").textContent = `${r.known ? T.verified : T.unverified} · ${r.senderOS} · ${r.short}`;
  $("dlg-dir").textContent = r.defaultDir; $("dlg-dir").title = r.defaultDir;
  $("modal").hidden = false; $("dlg-accept").focus();
}
function closeIncoming() { $("modal").hidden = true; state.incoming = null; }
$("dlg-accept").addEventListener("click", () => { const r = state.incoming; if (r) { go().Respond(r.id, true, r.dir); closeIncoming(); } });
$("dlg-decline").addEventListener("click", () => { const r = state.incoming; if (r) { go().Respond(r.id, false, ""); closeIncoming(); } });
$("dlg-change").addEventListener("click", async () => {
  const r = state.incoming; if (!r) return;
  r.dir = await go().ChooseDirectory(r.dir); $("dlg-dir").textContent = r.dir; $("dlg-dir").title = r.dir;
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && state.incoming) $("dlg-decline").click(); });

// ---- transfer cards --------------------------------------------------------
function renderTransfer(t) {
  const prev = state.transfers.get(t.id) || {};
  const m = { ...prev, ...Object.fromEntries(Object.entries(t).filter(([, v]) => v !== "" && v !== undefined)) };
  if (t.direction === "receive" && !m.peer) m.peer = state.names.get(t.id) || "";
  state.transfers.set(t.id, m);
  let card = document.querySelector(`[data-tid="${CSS.escape(t.id)}"]`);
  if (!card) {
    card = document.createElement("div"); card.dataset.tid = t.id;
    card.innerHTML = '<div class="trow"><div><div class="t-title"></div><div class="t-sub"></div></div><button class="btn ghost small"></button></div><div class="bar"><i></i></div>';
    $("transfers").prepend(card);
    card.querySelector("button").addEventListener("click", () => {
      const cur = state.transfers.get(t.id);
      if (["waiting", "transferring"].includes(cur.state) && cur.direction === "send") go().CancelTransfer(t.id); else { card.remove(); state.transfers.delete(t.id); }
    });
  }
  const finished = ["done", "declined", "cancelled", "failed"].includes(m.state);
  card.className = "tcard " + m.state;
  card.querySelector(".t-title").textContent = m.direction === "send" ? T.sendingTo(m.peer) : `${T.receiving}${m.peer ? " – " + m.peer : ""}`;
  let sub = "";
  if (m.state === "waiting") sub = T.waiting + (m.sas || "…");
  else if (finished) sub = T.st[m.state] + (m.error ? ": " + m.error : "");
  else sub = `${m.file || ""} · ${fmtSize(m.done || 0)} / ${fmtSize(m.total || 0)}`;
  card.querySelector(".t-sub").textContent = sub;
  const pct = m.total ? Math.min(100, (m.done / m.total) * 100) : 0;
  card.querySelector(".bar > i").style.width = (m.state === "waiting" ? 0 : finished && m.state === "done" ? 100 : pct) + "%";
  card.querySelector("button").textContent = finished || m.direction === "receive" ? T.close : T.cancel;
}

function showFatal(msg) { const b = $("fatal"); b.textContent = msg; b.hidden = false; }

// ---- startup / key storage decision ---------------------------------------
let mainLoaded = false;
function btn(label, cls, fn) {
  const b = document.createElement("button"); b.className = "btn " + cls; b.textContent = label; b.addEventListener("click", fn); return b;
}
function applyStartup(info) {
  const dlg = $("startup"), K = T.ks;
  if (info.state === "ok") { dlg.hidden = true; loadMain(); return; }
  const views = {
    needsConsent: [K.needsConsentTitle, K.needsConsentText, info.keyFile, [btn(K.quit, "ghost", () => go().ResolveKeyStorage(false)), btn(K.continueUnprotected, "primary", () => go().ResolveKeyStorage(true))]],
    keyStoreUnavailable: [K.unavailableTitle, K.unavailableText, info.message, [btn(K.quit, "ghost", () => go().Quit()), btn(K.retry, "primary", () => go().RetryStartup())]],
    keyLost: [K.lostTitle, K.lostText, "", [btn(K.quit, "ghost", () => go().Quit()), btn(K.newIdentity, "primary", () => go().ResetIdentity())]],
    error: [K.errorTitle, info.message, "", [btn(K.quit, "ghost", () => go().Quit()), btn(K.retry, "primary", () => go().RetryStartup())]],
  };
  const v = views[info.state]; if (!v) return;
  $("st-title").textContent = v[0]; $("st-text").textContent = v[1];
  $("st-path").textContent = v[2]; $("st-path").hidden = !v[2];
  $("st-actions").replaceChildren(...v[3]);
  dlg.hidden = false;
}
function loadMain() {
  if (mainLoaded) return; mainLoaded = true;
  go().GetSelf().then((s) => {
    $("self").textContent = `${T.you}: ${s.name} · ${s.short}`; $("self").title = s.fingerprint;
    if (s.protection === "unprotected") { $("warn").textContent = T.ks.warnUnprotected; $("warn").hidden = false; }
  });
  go().GetPeers().then((p) => { state.peers = p || []; renderPeers(); });
}

// ---- bootstrap -------------------------------------------------------------
function boot() {
  const rt = window.runtime;
  rt.EventsOn("startup", applyStartup);
  rt.EventsOn("peers", (p) => { state.peers = p || []; renderPeers(); });
  rt.EventsOn("incoming", showIncoming);
  rt.EventsOn("incoming:cancelled", (id) => { if (state.incoming && state.incoming.id === id) closeIncoming(); });
  rt.EventsOn("transfer", renderTransfer);
  rt.EventsOn("fatal", showFatal);
  go().GetStartup().then(applyStartup);
  renderItems();
}
window.addEventListener("DOMContentLoaded", () => {
  renderPeers(); renderItems();
  // The Wails bridge may be injected a moment after DOMContentLoaded.
  let tries = 0;
  const wait = setInterval(() => {
    if (window.runtime && window.go && window.go.main) { clearInterval(wait); boot(); }
    else if (++tries > 50) clearInterval(wait);
  }, 50);
});
