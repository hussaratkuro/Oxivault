// Oxivault add-on: talks to Oxivault through its helper (native messaging).
// The helper stays connected while the browser runs: it holds the vault while
// unlocked here, so the Oxivault window needn't be open. Pages never talk to
// the helper themselves: they ask here, and every answer is for the address
// the browser says the asking frame has, never one the page claims.

const HOST = "com.oxivault.browser";
const OFFER_FOR = 2 * 60 * 1000; // how long "save this login?" waits for the next page
const USER_FOR = 10 * 60 * 1000; // a username typed on its own page, for the password page after

let port = null;
let nextId = 1;
const waiting = new Map();

function connect() {
  port = chrome.runtime.connectNative(HOST);
  port.onMessage.addListener((m) => {
    const done = waiting.get(m.seq);
    if (!done) return;
    waiting.delete(m.seq);
    const { seq, ...answer } = m;
    done(answer);
  });
  port.onDisconnect.addListener(() => {
    const why = chrome.runtime.lastError?.message || "the helper stopped";
    port = null;
    for (const done of waiting.values()) done({ state: "error", error: "Oxivault's browser link isn't working (run Oxivault's install script): " + why });
    waiting.clear();
  });
}

function native(msg) {
  return new Promise((resolve) => {
    // Each question's number ("seq"); "id" is a login's.
    const seq = nextId++;
    const slow = msg.op === "unlock" ? 60000 : 20000;
    const timer = setTimeout(() => waiting.delete(seq) && resolve({ state: "error", error: "Oxivault didn't answer" }), slow);
    waiting.set(seq, (r) => {
      clearTimeout(timer);
      resolve(r);
    });
    try {
      if (!port) connect();
      port.postMessage({ ...msg, seq });
    } catch (e) {
      waiting.delete(seq);
      clearTimeout(timer);
      resolve({ state: "error", error: String(e) });
    }
  });
}

const webUrl = (u) => (typeof u === "string" && /^https?:\/\//i.test(u) ? u : null);
const hostOf = (u) => new URL(u).hostname.replace(/^www\./, "");
const sameSite = (a, b) => {
  const [x, y] = [hostOf(a), hostOf(b)];
  return x === y || x.endsWith("." + y) || y.endsWith("." + x);
};
const isLocked = (r) => r.error === "locked" || r.state === "locked" || r.state === "absent";

async function logins(url) {
  const r = await native({ op: "logins", url });
  if (r.logins) return { state: "unlocked", logins: r.logins };
  if (isLocked(r)) {
    const s = await native({ op: "status" });
    return { state: s.state || "locked", fingerprint: !!s.fingerprint, unlocking: !!s.unlocking };
  }
  return { state: "error", error: r.error };
}

async function getSession(key) {
  return (await chrome.storage.session.get(key))[key];
}

// The save offer and the password stay in the browser's memory (session
// storage), which the pages' scripts can't reach.
async function captured(tab, url, m) {
  let username = String(m.username || "");
  if (!username) {
    const u = await getSession(`u:${tab}`);
    if (u && sameSite(u.url, url) && Date.now() - u.at < USER_FOR) username = u.username;
  }
  const password = String(m.password || "");
  const r = await native({ op: "save", url, username, password, dry_run: true });
  if (r.result === "same" || (r.error && !isLocked(r))) return {};
  const offer = { kind: isLocked(r) ? "save" : r.result, host: r.host || hostOf(url), username, locked: isLocked(r) };
  await chrome.storage.session.set({ [`p:${tab}`]: { url, username, password, at: Date.now(), offer } });
  return { offer };
}

async function savePending(tab) {
  const p = await getSession(`p:${tab}`);
  if (!p) return { error: "Nothing to save" };
  const req = { op: "save", url: p.url, username: p.username, password: p.password };
  let r = await native(req);
  if (isLocked(r)) {
    const u = await native({ op: "unlock" });
    if (u.state !== "unlocked") return { error: u.error || "Oxivault stayed locked" };
    r = await native(req);
  }
  if (!r.error) await chrome.storage.session.remove(`p:${tab}`);
  return r;
}

async function fromPage(m, sender) {
  const url = webUrl(sender.url);
  const tab = sender.tab && sender.tab.id;
  if (!url || tab === undefined) return { state: "error", error: "not a web page" };
  switch (m.op) {
    case "logins":
      return logins(url);
    case "fill":
      return native({ op: "fill", url, id: String(m.id) });
    case "unlock":
      return native({ op: "unlock" });
    case "open":
      return native({ op: "open" });
    case "password":
      // The master password is typed in the add-on's own window, never into the page.
      try {
        await chrome.action.openPopup();
        return {};
      } catch {
        return { error: "Click the Oxivault button in the toolbar to type your master password" };
      }
    case "username":
      await chrome.storage.session.set({ [`u:${tab}`]: { url, username: String(m.username || ""), at: Date.now() } });
      return {};
    case "captured":
      return captured(tab, url, m);
    case "pending": {
      const p = await getSession(`p:${tab}`);
      return p && Date.now() - p.at < OFFER_FOR ? { offer: p.offer } : {};
    }
    case "save_pending":
      return savePending(tab);
    case "dismiss":
      await chrome.storage.session.remove(`p:${tab}`);
      return {};
  }
  return { error: "unknown request" };
}

async function fromPopup(m) {
  if (String(m.op).startsWith("auth_")) return fromSignIn(m);
  switch (m.op) {
    case "unlock":
      return native({ op: "unlock", password: typeof m.password === "string" ? m.password : undefined });
    case "lock":
      return native({ op: "lock" });
    case "open":
      return native({ op: "open" });
  }
  const tab = await chrome.tabs.get(m.tab);
  const url = webUrl(tab.url);
  if (!url) {
    const s = await native({ op: "status" });
    return s.state === "unlocked" ? { state: "page" } : { ...s, state: s.state || "error" };
  }
  switch (m.op) {
    case "popup":
      return { ...(await logins(url)), host: hostOf(url) };
    case "totp":
      return native({ op: "totp", url, id: String(m.id) });
    case "fill":
      // The page's own frame asks for the login, so it's checked against its address.
      return chrome.tabs.sendMessage(m.tab, { op: "fill_with", id: m.id }, { frameId: 0 });
  }
  return { error: "unknown request" };
}

chrome.runtime.onMessage.addListener((m, sender, reply) => {
  if (sender.id !== chrome.runtime.id) return false;
  // The add-on's own window (a popup, or opened as a tab); pages have their own address.
  const ours = typeof sender.url === "string" && sender.url.startsWith(chrome.runtime.getURL(""));
  (ours ? fromPopup(m) : fromPage(m, sender)).then(reply, (e) => reply({ error: String(e) }));
  return true;
});

chrome.commands.onCommand.addListener(async (command) => {
  if (command !== "fill") return;
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (tab && webUrl(tab.url)) chrome.tabs.sendMessage(tab.id, { op: "fill_first" }).catch(() => {});
});

// Oxivault keeps the logins now, so the browser's own offer to save them and
// its address and email suggestions (whose pop-ups would also cover Oxivault's
// list) stay off.
function quietBrowser() {
  const s = chrome.privacy.services;
  for (const setting of [s.passwordSavingEnabled, s.autofillAddressEnabled]) {
    setting?.get({}, (d) => {
      if (d && d.value !== false && d.levelOfControl === "controllable_by_this_extension") setting.set({ value: false });
    });
  }
}
chrome.runtime.onInstalled.addListener(quietBrowser);
chrome.runtime.onStartup.addListener(quietBrowser);
quietBrowser();
connect(); // the helper holds the vault while the browser runs

// Password-protected pages (htpasswd: the browser's own sign-in box, which
// add-ons can't read). With the vault unlocked and exactly one login saved for
// that site, it's sent at once. Otherwise (locked, none, several, or the saved
// one refused) Oxivault's own sign-in window asks: unlock, pick a login, or
// type one, which is then saved. "Use the browser's box" leaves it to Vivaldi.
const answered = new Set();
const asking = new Map(); // window key -> what it asks about, and how to answer
const askingTabs = new Set();
let nextAsk = 1;

async function signIn(d) {
  if (d.isProxy) return {};
  const refused = answered.has(d.requestId);
  answered.add(d.requestId);
  setTimeout(() => answered.delete(d.requestId), 300000);
  const r = await native({ op: "logins", url: d.url });
  if (!refused && r.logins && r.logins.length === 1) {
    const c = await native({ op: "fill", url: d.url, id: r.logins[0].id });
    if (c.password) return { authCredentials: { username: c.username || "", password: c.password } };
  }
  if (r.state === "error") return {};
  return askInWindow(d, refused ? "The saved login was refused. Type the right one (it's updated in Oxivault)." : "");
}

function askInWindow(d, note) {
  if (askingTabs.has(d.tabId)) return Promise.resolve({});
  askingTabs.add(d.tabId);
  return new Promise((resolve) => {
    const key = String(nextAsk++);
    let windowId = null;
    const done = (answer) => {
      if (!asking.has(key)) return;
      asking.delete(key);
      askingTabs.delete(d.tabId);
      resolve(answer);
      if (windowId !== null) chrome.windows.remove(windowId).catch(() => {});
    };
    asking.set(key, { url: d.url, host: new URL(d.url).host, realm: d.realm || "", note, done, closed: (id) => id === windowId && done({}) });
    chrome.windows.create({ url: chrome.runtime.getURL(`signin.html#${key}`), type: "popup", width: 420, height: 660, focused: true }, (w) => {
      if (chrome.runtime.lastError || !w) return done({});
      windowId = w.id;
    });
    setTimeout(() => done({}), 5 * 60 * 1000);
  });
}

chrome.windows.onRemoved.addListener((id) => {
  for (const a of [...asking.values()]) a.closed(id);
});

// The sign-in window's questions; the address is always the one that asked.
async function fromSignIn(m) {
  const a = asking.get(String(m.key));
  if (!a) return { error: "This sign-in is over" };
  switch (m.op) {
    case "auth_info": {
      const r = await native({ op: "logins", url: a.url });
      const s = r.logins ? { state: "unlocked" } : await native({ op: "status" });
      return { host: a.host, realm: a.realm, note: a.note, state: s.state, fingerprint: !!s.fingerprint, logins: r.logins || [] };
    }
    case "auth_pick": {
      const c = await native({ op: "fill", url: a.url, id: String(m.id) });
      if (!c.password) return { error: c.error || "That login has no password" };
      a.done({ authCredentials: { username: c.username || "", password: c.password } });
      return { ok: true };
    }
    case "auth_typed": {
      const username = String(m.username || "");
      const password = String(m.password || "");
      if (!password) return { error: "Type the password" };
      if (m.save) {
        const r = await native({ op: "save", url: a.url, username, password });
        if (r.error) return { error: r.error };
      }
      a.done({ authCredentials: { username, password } });
      return { ok: true };
    }
    case "auth_browser":
      a.done({});
      return { ok: true };
  }
  return { error: "unknown request" };
}

chrome.webRequest.onAuthRequired.addListener(
  (d, reply) => {
    signIn(d).then(reply, () => reply({}));
  },
  { urls: ["http://*/*", "https://*/*"], types: ["main_frame", "sub_frame"] },
  ["asyncBlocking"],
);

chrome.tabs.onRemoved.addListener((tab) => chrome.storage.session.remove([`p:${tab}`, `u:${tab}`]));
