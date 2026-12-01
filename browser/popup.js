// The toolbar button: this site's logins, their two-step codes, and unlocking.
const main = document.getElementById("main");
const state = document.getElementById("state");
const ask = (m) => chrome.runtime.sendMessage(m);

const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

function say(text, bad) {
  main.replaceChildren(el("div", bad ? "msg bad" : "msg", text));
}

function wide(label, primary, run) {
  const b = el("button", primary ? "wide main" : "wide", label);
  b.addEventListener("click", run);
  return b;
}

async function show() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  const r = await ask({ op: "popup", tab: tab.id });
  state.textContent = { unlocked: "Unlocked", page: "Unlocked", locked: "Locked", absent: "Locked" }[r.state] || "";
  if (r.state === "error") return say(r.error || "Oxivault can't be reached.", true);
  if (r.state === "locked" || r.state === "absent") return lockedView(r.fingerprint);
  const lock = wide("Lock", false, async () => {
    await ask({ op: "lock" });
    show();
  });
  if (r.state === "page") return main.replaceChildren(el("div", "msg", "Unlocked. Open a web page to see its logins."), lock);
  if (!r.logins.length) {
    main.replaceChildren(el("div", "msg", `No logins saved for ${r.host}. Sign in and Oxivault offers to save it.`), lock);
    return;
  }
  main.replaceChildren(el("div", "msg", `Logins for ${r.host}`));
  for (const l of r.logins) {
    const row = el("div", "row");
    const who = el("div", "who");
    who.append(el("div", "name", l.name), el("div", "sub", l.username || "(no username)"));
    row.append(who);
    if (l.totp) {
      const code = el("button", "", "Code");
      code.title = "Copy the two-step code";
      code.addEventListener("click", async () => {
        const c = await ask({ op: "totp", tab: tab.id, id: l.id });
        if (c.totp) {
          await navigator.clipboard.writeText(c.totp);
          code.textContent = c.totp;
          code.className = "code";
        }
      });
      row.append(code);
    }
    const fill = el("button", "main", "Fill");
    fill.addEventListener("click", async () => {
      const f = await ask({ op: "fill", tab: tab.id, id: l.id });
      if (f && f.ok) window.close();
      else say(f && f.error ? `Couldn't fill: ${f.error}` : "Couldn't fill this page.", true);
    });
    row.append(fill);
    main.append(row);
  }
  main.append(lock);
}

function lockedView(fingerprint, error) {
  const form = el("form");
  const pw = el("input");
  pw.type = "password";
  pw.placeholder = "Master password";
  pw.autocomplete = "off";
  pw.className = "pw";
  const go = el("button", "wide main", "Unlock");
  go.type = "submit";
  form.append(pw, go);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!pw.value) return pw.focus();
    go.disabled = true;
    go.textContent = "Unlocking…";
    const r = await ask({ op: "unlock", password: pw.value });
    pw.value = "";
    if (r.state === "unlocked") show();
    else lockedView(fingerprint, r.error || "Still locked");
  });
  const parts = [el("div", "msg", "Your vault is locked."), form];
  if (error) parts.push(el("div", "msg bad", error));
  if (fingerprint) parts.push(wide("Use fingerprint", false, unlock));
  parts.push(wide("Open the Oxivault window", false, open));
  main.replaceChildren(...parts);
  pw.focus();
}

async function unlock() {
  say("Touch the fingerprint reader…");
  const r = await ask({ op: "unlock" });
  if (r.state === "unlocked") show();
  else lockedView(true, r.error || "Still locked");
}

async function open() {
  await ask({ op: "open" });
  window.close();
}

show();
