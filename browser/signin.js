// Oxivault's sign-in window for password-protected pages: unlock, pick a
// saved login, or type one (saved in Oxivault when ticked).
const key = location.hash.slice(1);
const main = document.getElementById("main");
const state = document.getElementById("state");
const ask = (m) => chrome.runtime.sendMessage({ ...m, key });

const el = (tag, cls, text) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
};

function input(type, placeholder, value = "") {
  const i = el("input", "pw");
  i.type = type;
  i.placeholder = placeholder;
  i.value = value;
  i.autocomplete = "off";
  return i;
}

function button(label, cls, run) {
  const b = el("button", cls, label);
  b.type = "button";
  b.addEventListener("click", run);
  return b;
}

async function show(error) {
  const r = await ask({ op: "auth_info" });
  if (r.error && !r.host) return main.replaceChildren(el("div", "msg bad", r.error));
  state.textContent = r.state === "unlocked" ? "Unlocked" : "Locked";
  const parts = [el("div", "msg", `${r.host} asks you to sign in.`)];
  if (r.realm) parts.push(el("div", "msg", `It says: “${r.realm}”`));
  if (r.note) parts.push(el("div", "msg bad", r.note));
  if (error) parts.push(el("div", "msg bad", error));

  if (r.state === "unlocked") {
    for (const l of r.logins) {
      const row = el("div", "row");
      const who = el("div", "who");
      who.append(el("div", "name", l.username || "(no username)"), el("div", "sub", l.name));
      row.append(who, button("Sign in", "main", async () => {
        const a = await ask({ op: "auth_pick", id: l.id });
        if (a.error) show(a.error);
      }));
      parts.push(row);
    }
  } else {
    const pw = input("password", "Master password");
    const unlock = el("form");
    unlock.append(pw, button("Unlock Oxivault", "wide main", () => unlock.requestSubmit()));
    unlock.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!pw.value) return pw.focus();
      const u = await ask({ op: "unlock", password: pw.value });
      pw.value = "";
      show(u.state === "unlocked" ? "" : u.error || "Still locked");
    });
    parts.push(el("div", "msg", "Your vault is locked: unlock it to use or save a login."), unlock);
    if (r.fingerprint) {
      parts.push(button("Use fingerprint", "wide", async () => {
        main.replaceChildren(el("div", "msg", "Touch the fingerprint reader…"));
        const u = await ask({ op: "unlock" });
        show(u.state === "unlocked" ? "" : u.error || "Still locked");
      }));
    }
  }

  // Typing a login: sent to the site, and saved in Oxivault when ticked.
  const form = el("form", "section");
  const user = input("text", "Username");
  const pass = input("password", "Password");
  const save = el("input");
  save.type = "checkbox";
  save.checked = r.state === "unlocked";
  save.disabled = r.state !== "unlocked";
  const saveLabel = el("label", "check");
  saveLabel.append(save, document.createTextNode(r.state === "unlocked" ? "Save in Oxivault" : "Save in Oxivault (unlock first)"));
  form.append(el("div", "msg", r.logins.length ? "Or type another login" : "Type the login"), user, pass, saveLabel, button("Sign in", "wide main", () => form.requestSubmit()));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!pass.value) return pass.focus();
    const a = await ask({ op: "auth_typed", username: user.value, password: pass.value, save: save.checked });
    if (a.error) show(a.error);
  });
  parts.push(form, button("Use the browser's own sign-in box", "link", () => ask({ op: "auth_browser" })));
  main.replaceChildren(...parts);
  (r.state === "unlocked" ? (r.logins.length ? null : user) : main.querySelector("input"))?.focus();
}

show();
