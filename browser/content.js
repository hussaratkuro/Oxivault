// Oxivault add-on, in each web page: offers saved logins under login and
// two-step code fields, fills one only when you click it, and offers to save
// a login after you sign in. Its own boxes live in a closed shadow root, so
// the page's scripts can't read or click them.
(() => {
  if (window.__oxivault) return;
  window.__oxivault = true;

  const send = (msg) =>
    new Promise((resolve) => {
      try {
        chrome.runtime.sendMessage(msg, (r) => resolve(chrome.runtime.lastError ? { state: "error" } : r || {}));
      } catch {
        resolve({ state: "error" }); // the add-on was reloaded; this page has an old copy
      }
    });

  // ── fields ──────────────────────────────────────────────────────────────
  const TEXTY = new Set(["text", "email", "tel", ""]);
  const OTP = /one.?time|\botp\b|totp|2fa|mfa|two.?(factor|step)|verification.?code|auth.*code|security.?code|passcode/i;
  const USER = /^(user(name)?|login|e-?mail|identifier|account|uid)$|user.?name|login|e-?mail/i;

  const isInput = (el) => el instanceof HTMLInputElement;
  const isPassword = (el) => isInput(el) && el.type === "password";
  const hint = (el) => [el.name, el.id, el.placeholder, el.getAttribute("aria-label"), el.getAttribute("autocomplete")].join(" ");
  const shown = (el) => {
    if (el.disabled || el.readOnly) return false;
    const r = el.getBoundingClientRect();
    const cs = getComputedStyle(el);
    return r.width > 1 && r.height > 1 && cs.visibility !== "hidden" && cs.display !== "none" && cs.opacity !== "0";
  };
  const isOtp = (el) => isInput(el) && ["text", "tel", "number", ""].includes(el.type) && (el.autocomplete === "one-time-code" || OTP.test(hint(el)));
  const scope = (el) => el.form || el.closest("form") || document;
  const passwords = (root) => [...root.querySelectorAll("input[type=password]")].filter(shown);
  const texts = (root) => [...root.querySelectorAll("input")].filter((i) => TEXTY.has(i.type) && shown(i) && !isOtp(i));

  function usernameFor(pw) {
    const fields = texts(scope(pw));
    const tagged = fields.find((i) => /username|email/.test(i.autocomplete));
    if (tagged) return tagged;
    let before = null;
    for (const i of fields) if (i.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING) before = i;
    return before;
  }

  /** "login", "otp" or null for a field. */
  function kindOf(el) {
    if (isPassword(el)) return el.autocomplete === "new-password" ? null : "login";
    if (!isInput(el)) return null;
    if (isOtp(el)) return "otp";
    if (!TEXTY.has(el.type)) return null;
    if (/username|email/.test(el.autocomplete)) return "login";
    if (passwords(scope(el)).some((p) => usernameFor(p) === el)) return "login";
    // A username-first page: its password comes on the next step.
    return el.form && USER.test(hint(el)) && passwords(document).length === 0 ? "login" : null;
  }

  let filling = false;
  let filled = null; // what we put in, so it isn't offered for saving again

  function setValue(el, value) {
    el.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function fillLogin(field, c) {
    filling = true;
    try {
      const pw = isPassword(field) ? field : passwords(scope(field || document))[0];
      let user = pw ? usernameFor(pw) : null;
      if (field && !isPassword(field) && kindOf(field) === "login") user = field;
      if (!user && !pw) user = texts(document).find((i) => kindOf(i) === "login");
      if (user && c.username) setValue(user, c.username);
      if (pw && c.password) setValue(pw, c.password);
      filled = { username: c.username, password: c.password };
      (pw || user)?.focus();
    } finally {
      filling = false;
    }
  }

  function fillCode(field, code) {
    filling = true;
    try {
      if (field.maxLength === 1) {
        // One box per digit.
        const boxes = [...scope(field).querySelectorAll("input")].filter((i) => shown(i) && i.maxLength === 1);
        const start = Math.max(0, boxes.indexOf(field));
        [...code].forEach((d, k) => boxes[start + k] && setValue(boxes[start + k], d));
      } else {
        setValue(field, code);
      }
    } finally {
      filling = false;
    }
  }

  // ── Oxivault's own boxes ────────────────────────────────────────────────
  let root = null;
  const CSS = `
    :host { all: initial; }
    * { box-sizing: border-box; font: 13px/1.35 system-ui, sans-serif; }
    .menu, .bar { position: fixed; background: #1e1e2e; color: #cdd6f4; border: 1px solid #45475a; border-radius: 10px;
      box-shadow: 0 8px 28px rgba(0,0,0,.35); overflow: hidden; }
    .menu { min-width: 220px; max-width: 380px; }
    .head { padding: 6px 10px; font-size: 11px; color: #cba6f7; letter-spacing: .04em; border-bottom: 1px solid #313244; }
    button.row { display: block; width: 100%; text-align: left; padding: 7px 10px; border: 0; background: none; color: inherit; cursor: pointer; }
    button.row:hover, button.row:focus { background: #313244; outline: none; }
    .name { font-weight: 600; }
    .sub { color: #a6adc8; font-size: 12px; }
    .bar { top: 14px; right: 14px; width: 330px; padding: 14px; }
    .title { font-weight: 600; margin-bottom: 4px; }
    .note { color: #a6adc8; font-size: 12px; margin-bottom: 10px; }
    .buttons { display: flex; gap: 8px; }
    .buttons button { padding: 6px 12px; border-radius: 6px; border: 1px solid #45475a; background: none; color: #cdd6f4; cursor: pointer; }
    .buttons .main { background: #cba6f7; border-color: #cba6f7; color: #1e1e2e; font-weight: 600; }
    .ok { color: #a6e3a1; } .bad { color: #f38ba8; }
  `;

  function ui() {
    if (root && root.host.isConnected) return root;
    const host = document.createElement("oxivault-ui");
    host.style.cssText = "all: initial; position: fixed; top: 0; left: 0; z-index: 2147483647;";
    root = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = CSS;
    root.append(style);
    document.documentElement.append(host);
    return root;
  }

  const el = (tag, cls, text) => {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };

  /** A button that only reacts to a real click. */
  function action(label, sub, run) {
    const b = el("button", "row");
    b.append(el("div", "name", label));
    if (sub) b.append(el("div", "sub", sub));
    b.addEventListener("mousedown", (e) => e.preventDefault()); // the field keeps its focus
    b.addEventListener("click", (e) => {
      if (e.isTrusted) run();
    });
    return b;
  }

  let menu = null;
  let menuFor = null;

  function hideMenu() {
    menu?.remove();
    menu = menuFor = null;
  }

  function place() {
    if (!menu || !menuFor) return;
    const r = menuFor.getBoundingClientRect();
    menu.style.left = `${Math.max(4, Math.min(r.left, innerWidth - menu.offsetWidth - 4))}px`;
    const below = r.bottom + 4;
    menu.style.top = `${below + menu.offsetHeight > innerHeight ? Math.max(4, r.top - menu.offsetHeight - 4) : below}px`;
    menu.style.minWidth = `${Math.min(380, Math.max(220, r.width))}px`;
  }

  function showMenu(field, rows) {
    hideMenu();
    if (!rows.length) return;
    menu = el("div", "menu");
    menu.append(el("div", "head", "OXIVAULT"), ...rows);
    menuFor = field;
    ui().append(menu);
    place();
  }

  async function offer(field) {
    const kind = kindOf(field);
    if (!kind) return hideMenu();
    const typed = field.value;
    const r = await send({ op: "logins" });
    // Moved on, or typed meanwhile: not picking from the list.
    if (document.activeElement !== field || field.value !== typed) return;
    if (r.state === "unlocked") {
      const list = kind === "otp" ? r.logins.filter((l) => l.totp) : r.logins;
      const rows = list.map((l) =>
        action(kind === "otp" ? `Two-step code · ${l.name}` : l.name, l.username || "(no username)", () => use(field, kind, l.id)),
      );
      return showMenu(field, rows);
    }
    if (r.state === "locked" || r.state === "absent") {
      const rows = [];
      if (r.fingerprint) rows.push(action("Unlock with your fingerprint", r.unlocking ? "Touch the fingerprint reader" : "Then pick a login", () => unlock(field)));
      rows.push(action("Unlock with your master password", "In the Oxivault button's window", () => askPassword(field)));
      return showMenu(field, rows);
    }
    hideMenu();
  }

  async function askPassword(field) {
    const r = await send({ op: "password" });
    showMenu(field, [action(r.error ? r.error : "Type it in the Oxivault window, then come back here", "", () => offer(field))]);
  }

  async function unlock(field) {
    showMenu(field, [action("Touch the fingerprint reader…", "", () => {})]);
    const r = await send({ op: "unlock" });
    if (r.state === "unlocked") {
      field.focus();
      offer(field);
    } else {
      showMenu(field, [action("Oxivault is still locked", r.error || "", () => offer(field))]);
    }
  }

  async function use(field, kind, id) {
    hideMenu();
    const c = await send({ op: "fill", id });
    if (c.error) return;
    if (kind === "otp") {
      if (c.totp) fillCode(field, c.totp);
    } else {
      fillLogin(field, c);
    }
  }

  // ── offering to save ────────────────────────────────────────────────────
  let bar = null;
  let lastSent = "";

  function showBar(o) {
    bar?.remove();
    bar = el("div", "bar");
    const verb = o.kind === "updated" ? "Update" : "Save";
    const title = o.kind === "updated" ? `Update the password for ${o.username || "this login"} on ${o.host}?` : `Save this login for ${o.host} in Oxivault?`;
    const note = el("div", "note", o.locked ? "Oxivault is locked: unlock it with the Oxivault button first (or your fingerprint, when you save)." : o.username ? `Username: ${o.username}` : "No username was found on the page.");
    const yes = el("button", "main", verb);
    const no = el("button", "", "Not now");
    const buttons = el("div", "buttons");
    buttons.append(yes, no);
    bar.append(el("div", "title", title), note, buttons);
    yes.addEventListener("click", async (e) => {
      if (!e.isTrusted) return;
      yes.disabled = no.disabled = true;
      note.textContent = o.locked ? "Touch the fingerprint reader…" : "Saving…";
      const r = await send({ op: "save_pending" });
      note.className = r.error ? "note bad" : "note ok";
      note.textContent = r.error ? `${r.error}. Unlock with the Oxivault button, then press ${verb} again.` : r.result === "updated" ? "Password updated in Oxivault" : "Saved in Oxivault";
      if (r.error) yes.disabled = no.disabled = false; // try again once unlocked
      else setTimeout(() => bar?.remove(), 2500);
    });
    no.addEventListener("click", (e) => {
      if (!e.isTrusted) return;
      send({ op: "dismiss" });
      bar.remove();
    });
    ui().append(bar);
  }

  function capture(where) {
    const pws = passwords(where).filter((p) => p.value);
    if (!pws.length) {
      // A username on its own page, for the password page after it.
      const u = texts(where).find((i) => i.value && kindOf(i) === "login");
      if (u) send({ op: "username", username: u.value });
      return;
    }
    // Sign-up and change forms repeat the new password; it's the last one.
    const pw = pws.find((p) => p.autocomplete === "new-password") || pws[pws.length - 1];
    const user = usernameFor(pws[0]);
    const username = user ? user.value : "";
    if (filled && filled.password === pw.value && (!username || filled.username === username)) return;
    const sig = `${username}\u0000${pw.value}`;
    if (sig === lastSent) return;
    lastSent = sig;
    send({ op: "captured", username, password: pw.value }).then((r) => r.offer && showBar(r.offer));
  }

  // ── events ──────────────────────────────────────────────────────────────
  document.addEventListener("focusin", (e) => {
    if (!filling && e.target !== menuFor) offer(e.target);
  }, true);
  // A click into a field that already has the focus opens the list again too.
  document.addEventListener("click", (e) => {
    if (e.isTrusted && !filling && isInput(e.target) && !(menu && menuFor === e.target)) offer(e.target);
  }, true);
  document.addEventListener("focusout", (e) => {
    if (e.target === menuFor) setTimeout(() => document.activeElement !== menuFor && hideMenu(), 150);
  }, true);
  // Typing means you're not picking from the list: it gets out of the way.
  document.addEventListener("input", (e) => {
    if (!filling && e.target === menuFor) hideMenu();
  }, true);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") hideMenu();
    if (e.key === "Enter" && isInput(e.target)) capture(scope(e.target));
  }, true);
  document.addEventListener("submit", (e) => capture(e.target), true);
  document.addEventListener("click", (e) => {
    const b = e.target instanceof Element && e.target.closest("button, input[type=submit], input[type=button], [role=button]");
    if (b) capture(scope(b));
  }, true);
  addEventListener("scroll", place, true);
  addEventListener("resize", place);

  chrome.runtime.onMessage.addListener((m, _sender, reply) => {
    if (m.op === "fill_with" || m.op === "fill_first") {
      // The keyboard shortcut goes to every frame; the one you're typing in answers.
      if (m.op === "fill_first" && !document.hasFocus() && window !== top) return false;
      fillFromOutside(m).then(reply);
      return true;
    }
    return false;
  });

  async function fillFromOutside(m) {
    const active = document.activeElement;
    const field = kindOf(active) ? active : passwords(document)[0] || texts(document).find((i) => kindOf(i) === "login");
    if (!field) return { error: "No login field on this page" };
    let id = m.id;
    if (!id) {
      const r = await send({ op: "logins" });
      if (r.state !== "unlocked" || !r.logins.length) return offer(field).then(() => ({ error: r.state }));
      id = r.logins[0].id;
    }
    const c = await send({ op: "fill", id });
    if (c.error) return c;
    if (kindOf(field) === "otp") c.totp && fillCode(field, c.totp);
    else fillLogin(field, c);
    return { ok: true };
  }

  if (window === top) send({ op: "pending" }).then((r) => r.offer && showBar(r.offer));
})();
