const $ = (id) => document.getElementById(id);
const MASK = "••••••••••";
let token = sessionStorage.getItem("token");
let initialized = false;

// ---------- Yordamchilar ----------
function toast(msg) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.add("show");
  setTimeout(() => t.classList.remove("show"), 1800);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      Authorization: "Bearer " + token,
    },
  });
  if (res.status === 401 && path !== "/unlock") {
    lock(false);
    throw new Error("Sessiya tugadi. Qayta kiring.");
  }
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    const detail = Array.isArray(data.detail)
      ? "Kiritilgan ma'lumot noto'g'ri (master parol kamida 10 belgi)."
      : data.detail;
    throw new Error(detail || "Xatolik yuz berdi.");
  }
  return res.status === 204 ? null : res.json();
}

function show(view) {
  $("auth").classList.toggle("hidden", view !== "auth");
  $("vault").classList.toggle("hidden", view !== "vault");
}

// ---------- Parol kuchi ----------
function strength(p) {
  if (!p) return { level: 0, text: "" };
  const kinds = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(p)).length;
  if (p.length >= 14 && kinds >= 3) return { level: 3, text: "Kuchli" };
  if (p.length >= 10 && kinds >= 2) return { level: 2, text: "O'rtacha" };
  return { level: 1, text: "Kuchsiz" };
}

function updateStrength() {
  const { level, text } = strength($("f-pass").value);
  const bar = $("strength-bar");
  bar.style.width = ["0%", "33%", "66%", "100%"][level];
  bar.dataset.level = level;
  $("strength-text").textContent = text;
  $("strength-text").dataset.level = level;
}

// ---------- Kirish ----------
function setupAuthScreen() {
  $("auth-hint").textContent = initialized
    ? "Omborxonani ochish uchun master parolni kiriting."
    : "Birinchi marta: yangi master parol o'ylab toping (kamida 10 belgi). Uni unutsangiz, tiklab bo'lmaydi.";
  $("auth-btn").textContent = initialized ? "Ochish" : "Omborxona yaratish";
  $("master").autocomplete = initialized ? "current-password" : "new-password";
  show("auth");
}

async function submitAuth() {
  $("auth-error").textContent = "";
  const body = JSON.stringify({ master_password: $("master").value });
  try {
    if (!initialized) {
      await api("/setup", { method: "POST", body });
      initialized = true;
    }
    const data = await api("/unlock", { method: "POST", body });
    token = data.token;
    sessionStorage.setItem("token", token);
    $("master").value = "";
    await openVault();
  } catch (e) {
    $("auth-error").textContent = e.message;
  }
}

function lock(callServer = true) {
  if (callServer && token) api("/lock", { method: "POST" }).catch(() => {});
  token = null;
  sessionStorage.removeItem("token");
  $("list").replaceChildren();
  setupAuthScreen();
}

// ---------- Akkauntlar ----------
async function openVault() {
  show("vault");
  await loadList();
}

async function loadList() {
  const q = encodeURIComponent($("search").value);
  const items = await api("/accounts?q=" + q);
  const list = $("list");
  list.replaceChildren();
  $("empty").classList.toggle("hidden", items.length > 0);
  items.forEach((a) => list.appendChild(renderItem(a)));
}

function renderItem(a) {
  const li = document.createElement("li");
  li.className = "item";

  const avatar = document.createElement("div");
  avatar.className = "avatar av" + (a.site.charCodeAt(0) % 3);
  avatar.setAttribute("aria-hidden", "true");
  avatar.textContent = a.site.charAt(0).toUpperCase();

  const info = document.createElement("div");
  info.className = "info";
  const title = document.createElement("div");
  title.className = "title";
  title.textContent = a.site;
  const sub = document.createElement("div");
  sub.className = "sub";
  sub.textContent = a.username + (a.notes ? " · " + a.notes : "");
  info.append(title, sub);

  const pw = document.createElement("div");
  pw.className = "pw";
  pw.textContent = MASK;

  const actions = document.createElement("div");
  actions.className = "actions";

  let revealed = false;
  const showBtn = button("Ko'rsatish", "secondary", async () => {
    if (revealed) {
      pw.textContent = MASK;
      pw.classList.remove("open");
      showBtn.textContent = "Ko'rsatish";
      revealed = false;
      return;
    }
    const full = await api("/accounts/" + a.id);
    pw.textContent = full.password;
    pw.classList.add("open");
    showBtn.textContent = "Yashirish";
    revealed = true;
  });

  const copyBtn = button("Nusxalash", "secondary", async () => {
    const full = await api("/accounts/" + a.id);
    await navigator.clipboard.writeText(full.password);
    toast("Parol nusxalandi");
  });

  const delBtn = button("O'chirish", "danger", async () => {
    if (!confirm(a.site + " akkauntini o'chirasizmi?")) return;
    await api("/accounts/" + a.id, { method: "DELETE" });
    await loadList();
  });

  actions.append(showBtn, copyBtn, delBtn);
  li.append(avatar, info, pw, actions);
  return li;
}

function button(text, cls, onClick) {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = text;
  b.className = cls;
  b.addEventListener("click", () => onClick().catch((e) => toast(e.message)));
  return b;
}

async function addAccount() {
  $("add-error").textContent = "";
  const site = $("f-site").value.trim();
  const username = $("f-user").value.trim();
  const password = $("f-pass").value;
  if (!site || !username || !password) {
    $("add-error").textContent = "Sayt, login va parolni kiriting.";
    return;
  }
  try {
    await api("/accounts", {
      method: "POST",
      body: JSON.stringify({ site, username, password, notes: $("f-notes").value }),
    });
    ["f-site", "f-user", "f-pass", "f-notes"].forEach((id) => ($(id).value = ""));
    updateStrength();
    toast("Saqlandi");
    await loadList();
  } catch (e) {
    $("add-error").textContent = e.message;
  }
}

async function generatePassword() {
  const data = await fetch("/generate?length=20").then((r) => r.json());
  $("f-pass").value = data.password;
  updateStrength();
}

// ---------- Hodisalar ----------
$("auth-btn").addEventListener("click", submitAuth);
$("master").addEventListener("keydown", (e) => e.key === "Enter" && submitAuth());
$("lock-btn").addEventListener("click", () => lock(true));
$("add-btn").addEventListener("click", addAccount);
$("gen-btn").addEventListener("click", generatePassword);
$("f-pass").addEventListener("input", updateStrength);

let timer;
$("search").addEventListener("input", () => {
  clearTimeout(timer);
  timer = setTimeout(() => loadList().catch((e) => toast(e.message)), 250);
});

// ---------- Boshlash ----------
(async function init() {
  const s = await fetch("/status").then((r) => r.json());
  initialized = s.initialized;
  if (token) {
    try {
      await openVault();
      return;
    } catch (_) {
      /* token eskirgan */
    }
  }
  setupAuthScreen();
})();