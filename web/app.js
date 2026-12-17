"use strict";
// Находит элемент страницы по идентификатору.
const $ = id => document.getElementById(id);
const statusText = {
  UNVERIFIED: "Не проверен", VERIFIED: "Целостность подтверждена", CORRUPTED: "Повреждён",
  MISSING: "Файл отсутствует", READ_ERROR: "Ошибка чтения", CRYPTO_ERROR: "Ошибка криптографии"
};
const events = {
  REGISTER: "Регистрация", LOGIN: "Вход", LOGOUT: "Выход", ACCESS: "Доступ",
  UPLOAD: "Загрузка", DOWNLOAD: "Скачивание", VERIFY: "Проверка",
  RENAME: "Переименование", DELETE: "Удаление"
};
const outcomes = { OK: "Успешно", DENIED: "Отказано", ERROR: "Ошибка", NOT_FOUND_OR_DENIED: "Файл недоступен" };
let csrf = "";
const offset = { files: 0, registry: 0, audit: 0 };
const navigation = [...document.querySelectorAll(".nav-item")];
const emptyText = {
  files: "Нет файлов по выбранным условиям.",
  registry: "Нет записей по выбранным условиям.",
  events: "В журнале пока нет событий."
};

// Показывает сообщение или ошибку.
function notify(text = "", error = false) {
  const id = $("account").hidden ? "authMessage" : "message";
  $(id).textContent = text;
  $(id).dataset.kind = error ? "error" : "";
}

// Переключает формы входа и регистрации.
function authScreen(register, focus = true) {
  $("signIn").hidden = register;
  $("signUp").hidden = !register;
  if (focus) $(register ? "register" : "login").elements.login.focus();
}

// Открывает выбранный раздел кабинета.
function showPanel(panel, focus = false) {
  for (const button of navigation) {
    const active = button.dataset.panel === panel;
    $(button.dataset.panel).hidden = !active;
    if (active) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  if (focus) $(panel).querySelector("h1").focus();
}

// Переключает экран авторизации и личный кабинет.
function visibility(user) {
  csrf = user?.csrf_token ?? "";
  $("user").textContent = user?.login ?? "";
  $("avatar").textContent = user?.login?.[0]?.toUpperCase() ?? "";
  $("guest").hidden = Boolean(user);
  $("account").hidden = !user;
  $("authMessage").textContent = "";
  $("message").textContent = "";
  if (!user) {
    authScreen(false, false);
    for (const id of ["files", "registry", "events"]) $(id).replaceChildren();
    for (const key of Object.keys(offset)) offset[key] = 0;
  }
}
// Отправляет запрос к серверу и читает ответ.
async function api(path, method = "GET", value) {
  const headers = {};
  let body;
  if (method !== "GET" && csrf) headers["X-CSRF-Token"] = csrf;
  if (value instanceof FormData) body = value;
  else if (value !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(value);
  }
  const reply = await fetch(path, { method, headers, body, credentials: "same-origin" });
  if (!reply.ok) {
    if (reply.status === 401 && csrf) visibility(null);
    const data = await reply.json().catch(() => null);
    const hint = reply.status === 413 ? "Запрос превышает допустимый размер" : "Ошибка запроса";
    throw new Error(data?.message ?? hint);
  }
  return reply.status === 204 ? null : reply.json();
}
// Подключает обработчик события и выводит ошибки.
function bind(node, event, task) {
  node.addEventListener(event, async e => {
    e.preventDefault();
    const button = e.submitter ?? (node.tagName === "BUTTON" ? node : null);
    if (button) button.disabled = true;
    notify("Выполняется…");
    try {
      notify((await task()) ?? "");
    } catch (error) {
      notify(error.message ?? "Не удалось выполнить операцию", true);
    } finally {
      if (button) button.disabled = false;
    }
  });
}
// Создаёт кнопку с заданным действием.
function action(text, callback, danger = false) {
  const b = document.createElement("button");
  b.type = "button";
  b.textContent = text;
  if (danger) b.classList.add("danger");
  bind(b, "click", callback);
  return b;
}
// Заполняет таблицу данными.
function table(target, columns, rows, columnClasses = []) {
  target.replaceChildren();
  if (!rows.length) {
    const message = document.createElement("p");
    message.className = "empty-state";
    message.textContent = emptyText[target.id];
    target.removeAttribute("tabindex");
    target.append(message);
    return;
  }
  target.tabIndex = 0;
  // Заполняет таблицу данными.
  const table = document.createElement("table");
  const header = table.createTHead().insertRow();
  for (const column of columns) {
    const th = document.createElement("th");
    th.scope = "col";
    th.textContent = column;
    header.append(th);
  }
  const body = table.createTBody();
  for (const row of rows) {
    const tr = body.insertRow();
    for (const [index, value] of row.entries()) {
      const cell = tr.insertCell();
      if (columnClasses[index]) cell.className = columnClasses[index];
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value;
    }
  }
  target.append(table);
}
// Собирает кнопки действий в один блок.
function actions(...nodes) {
  const group = document.createElement("div");
  group.className = "row-actions";
  group.append(...nodes);
  return group;
}
// Преобразует код состояния в подпись для пользователя.
function status(state) {
  const badge = document.createElement("span");
  badge.className = "status";
  badge.dataset.state = state;
  badge.textContent = statusText[state] ?? outcomes[state] ?? state;
  return badge;
}
// Показывает дату в местном времени.
const time = seconds => seconds ? new Date(seconds * 1000).toLocaleString("ru-RU") : "—";
// Создаёт кнопки действий для одного файла.
function fileButtons(file) {
  const base = "/api/files/" + file.id;
  const download = document.createElement("a");
  download.href = base + "/download";
  download.target = "_blank";
  download.rel = "noopener";
  download.className = "button";
  download.textContent = "Скачать";
  const buttons = [
    download,
    action("Проверить", async () => {
      const record = await api(base + "/verify", "POST");
      await refreshFiles();
      return statusText[record.status];
    }),
    action("Переименовать", async () => {
      const name = prompt("Отображаемое имя", file.name);
      if (name === null) return;
      await api(base, "PATCH", { name });
      await refreshFiles();
      return "Имя изменено.";
    }),
    action("Удалить", async () => {
      if (!confirm("Удалить файл «" + file.name + "»?")) return;
      await api(base, "DELETE");
      await refreshFiles();
      return "Файл удалён.";
    }, true)
  ];
  if (file.checked_at) buttons.push(action("В реестр", async () => {
    const note = prompt("Примечание к результату проверки (можно оставить пустым)", "");
    if (note === null) return;
    await api("/api/registry", "POST", { file: file.id, note });
    await refreshRegistry();
    return "Результат сохранён в реестре.";
  }));
  return actions(...buttons);
}
// Загружает текущую страницу списка файлов.
async function refreshFiles() {
  const filter = new FormData($("filter"));
  const q = new URLSearchParams(filter);
  for (const key of ["after", "before"]) {
    if (!q.get(key)) continue;
    const seconds = Date.parse(q.get(key) + "T00:00:00") / 1000;
    q.set(key, String(seconds + (key === "before" ? 86399 : 0)));
  }
  q.set("offset", offset.files);
  const page = await api("/api/files?" + q);
  table($("files"), ["Имя", "Байты", "Загружен", "Проверка", "Проверен в", "Действия"],
    page.items.map(f => [f.name, f.size, time(f.created_at), status(f.status), time(f.checked_at), fileButtons(f)]),
    ["file-name", "", "date", "", "date"]);
  $("filePrev").hidden = offset.files === 0;
  $("fileNext").hidden = page.next_offset === undefined || page.next_offset >= 1000;
}
// Показывает полученные записи проверок.
function showChecks(items, readOnly) {
  table($("registry"), ["Идентификатор", "Файл", "Проверен в", "Результат", "Примечание", "Действия"],
    items.map(row => [row.id, row.file, time(row.checked_at), status(row.status), row.note, readOnly ? "—" : actions(
      action("Изменить примечание", async () => {
        const note = prompt("Примечание", row.note);
        if (note === null) return;
        await api("/api/registry/" + row.id, "PATCH", { note });
        await refreshRegistry();
        return "Примечание изменено.";
      }),
      action("Удалить запись", async () => {
        if (!confirm("Удалить запись реестра?")) return;
        await api("/api/registry/" + row.id, "DELETE");
        await refreshRegistry();
        return "Запись удалена.";
      }, true)
    )]), ["identifier", "identifier", "date"]);
}
// Загружает записи реестра с текущим фильтром.
async function refreshRegistry() {
  const query = new URLSearchParams(new FormData($("registryFilter")));
  query.set("offset", offset.registry);
  const page = await api("/api/registry?" + query);
  showChecks(page.items, query.get("report") === "1");
  $("registryPrev").hidden = offset.registry === 0;
  $("registryNext").hidden = page.next_offset === undefined || page.next_offset >= 1000;
}
// Открывает PDF сохранённого отчёта в отдельной вкладке.
async function openReportPdf() {
  const tab = window.open("about:blank", "_blank");
  if (!tab) throw new Error("Разрешите открывать новые вкладки для Secure Storage.");
  tab.opener = null;
  tab.document.title = "Подготовка PDF-отчёта";
  tab.document.body.textContent = "Подготавливаем PDF-отчёт…";
  const session = csrf;
  let url;
  try {
    const [{ items }, { createReportPdf }] = await Promise.all([
      api("/api/report/preview"), import("/report-pdf.js")
    ]);
    if (tab.closed || csrf !== session) return;
    const rows = items.map(row => [
      row.id, row.file, time(row.checked_at), statusText[row.status] ?? row.status, row.note || "—"
    ]);
    const pdf = await createReportPdf(rows);
    if (tab.closed || csrf !== session) return;
    url = URL.createObjectURL(pdf);
    tab.location.replace(url);
    const cleanup = window.setInterval(() => {
      if (tab.closed) {
        URL.revokeObjectURL(url);
        window.clearInterval(cleanup);
      }
    }, 2000);
    return "PDF-отчёт открыт в новой вкладке.";
  } catch (error) {
    if (url) URL.revokeObjectURL(url);
    tab.close();
    throw error;
  } finally {
    if (!url && !tab.closed) tab.close();
  }
}
// Загружает страницу журнала действий.
async function refreshAudit() {
  const page = await api("/api/audit?offset=" + offset.audit);
  table($("events"), ["Время", "Событие", "Результат", "Файл"],
    page.items.map(row => [time(row.time), events[row.event] ?? row.event,
      status(row.result), row.file || "—"]), ["date", "", "", "identifier"]);
  $("auditPrev").hidden = offset.audit === 0;
  $("auditNext").hidden = page.next_offset === undefined || page.next_offset >= 10000;
}
// Открывает кабинет и загружает его данные.
async function openAccount(user, focus = false) {
  visibility(user);
  showPanel("filesPanel", focus);
  await Promise.all([refreshFiles(), refreshRegistry(), refreshAudit()]);
}
for (const button of navigation) {
  button.addEventListener("click", () => {
    notify();
    showPanel(button.dataset.panel, true);
    if (button.dataset.panel === "auditPanel") refreshAudit().catch(error => notify(error.message, true));
  });
}
$("showRegister").addEventListener("click", () => { notify(); authScreen(true); });
$("showLogin").addEventListener("click", () => { notify(); authScreen(false); });
for (const select of document.querySelectorAll(".statuses")) {
  select.add(new Option("Все", ""));
  for (const [value, label] of Object.entries(statusText)) {
    if (value !== "UNVERIFIED" || select.form.id === "filter") select.add(new Option(label, value));
  }
}
bind($("register"), "submit", async () => {
  const form = $("register");
  const fields = Object.fromEntries(new FormData(form));
  form.elements.password.value = "";
  await api("/api/auth/register", "POST", fields);
  authScreen(false, false);
  $("login").elements.login.value = fields.login;
  $("login").elements.password.focus();
  return "Аккаунт создан. Войдите с новым паролем.";
});
bind($("login"), "submit", async () => {
  const form = $("login");
  const fields = Object.fromEntries(new FormData(form));
  form.elements.password.value = "";
  await openAccount(await api("/api/auth/login", "POST", fields), true);
  return "Вход выполнен.";
});
bind($("logout"), "click", async () => {
  await api("/api/auth/logout", "POST");
  visibility(null);
  $("login").elements.login.focus();
  return "Вы вышли.";
});
bind($("upload"), "submit", async () => {
  const fields = new FormData($("upload"));
  if (fields.get("file").size > 100 * 1024 * 1024) throw new Error("Файл превышает 100 МиБ");
  await api("/api/files", "POST", fields);
  $("upload").reset();
  offset.files = 0;
  await refreshFiles();
  return "Файл сохранён.";
});
bind($("filter"), "submit", async () => { offset.files = 0; await refreshFiles(); });
bind($("verifyAll"), "click", async () => {
  const result = await api("/api/files/verify-all", "POST");
  await refreshFiles();
  return "Проверено файлов: " + result.items.length;
});
bind($("registryFilter"), "submit", async () => { offset.registry = 0; await refreshRegistry(); });
bind($("findCheck"), "submit", async () => {
  const id = new FormData($("findCheck")).get("id").trim();
  showChecks([await api("/api/registry/" + encodeURIComponent(id))], false);
  $("registryPrev").hidden = $("registryNext").hidden = true;
});
bind($("report"), "click", async () => {
  const state = new FormData($("registryFilter")).get("state");
  const result = await api("/api/report", "POST", { state });
  $("registryFilter").elements.report.value = "1";
  offset.registry = 0;
  await refreshRegistry();
  return "Записей в отчёте: " + result.count;
});
bind($("previewReport"), "click", openReportPdf);
bind($("audit"), "click", async () => { offset.audit = 0; await refreshAudit(); });
for (const [prefix, key, refresh] of [
  ["file", "files", refreshFiles], ["registry", "registry", refreshRegistry], ["audit", "audit", refreshAudit]
]) {
  bind($(prefix + "Prev"), "click", async () => { offset[key] -= 100; await refresh(); });
  bind($(prefix + "Next"), "click", async () => { offset[key] += 100; await refresh(); });
}
api("/api/me").then(user => openAccount(user), () => visibility(null))
  .catch(error => notify(error.message, true));
