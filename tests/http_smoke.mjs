import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, open, realpath, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

// Находит свободный локальный порт для тестового сервера.
async function localPort() {
  const socket = createServer().listen(0, "127.0.0.1");
  await once(socket, "listening");
  const port = socket.address().port;
  const closed = once(socket, "close");
  socket.close();
  await closed;
  return port;
}

// Ждёт, пока сервер начнёт отвечать.
async function waitForServer(server, origin) {
  const deadline = Date.now() + 45_000;
  while (Date.now() < deadline) {
    assert.equal(server.exitCode, null, "Сервер завершился при запуске");
    const response = await fetch(origin, { signal: AbortSignal.timeout(1000) }).catch(() => null);
    if (response) {
      assert.equal(response.status, 200);
      assert.match(await response.text(), /app\.js/);
      return;
    }
    await delay(150);
  }
  assert.fail("Сервер не запустился вовремя");
}

// Запускает сквозную проверку во временном хранилище PostgreSQL.
async function smoke(executable, assets) {
  assert.match(process.env.PGDATABASE || "", /^ss_test_/, "Нужна пустая база с префиксом ss_test_");
  const root = await mkdtemp(join(await realpath(tmpdir()), "ss-http-"));
  let server;
  let stopped;
  try {
    const data = join(root, "data");
    const key = join(root, "keys", "master.key");
    const port = await localPort();
    const origin = `http://127.0.0.1:${port}`;
    const init = spawnSync(executable, ["init", data, key], { stdio: "inherit" });
    if (init.error) throw init.error;
    assert.equal(init.status, 0, "Не удалось подготовить тестовое хранилище");

    server = spawn(executable, ["serve", data, key, assets, String(port), origin], { stdio: "inherit" });
    stopped = new Promise(resolve => server.once("close", resolve));
    await once(server, "spawn");
    await waitForServer(server, origin);

    // Отправляет HTTP-запрос и проверяет код ответа.
    async function request(method, path, expected = 200, { json, auth, file, csrf = true } = {}) {
      const headers = {};
      if (method !== "GET") headers.Origin = origin;
      if (auth) {
        headers.Cookie = auth.cookie;
        if (csrf) headers["X-CSRF-Token"] = auth.csrf;
      }
      let body;
      if (json !== undefined) {
        headers["Content-Type"] = "application/json";
        body = JSON.stringify(json);
      }
      if (file) {
        body = new FormData();
        body.set("file", new Blob([file], { type: "application/octet-stream" }), "sample.bin");
      }
      const reply = await fetch(origin + path, { method, headers, body, signal: AbortSignal.timeout(20_000) });
      const data = Buffer.from(await reply.arrayBuffer());
      assert.equal(reply.status, expected, `${method} ${path}: ${data.subarray(0, 240)}`);
      const isJson = reply.headers.get("content-type")?.includes("application/json");
      return { data: isJson && data.length ? JSON.parse(data.toString("utf8")) : data, headers: reply.headers };
    }

    // Регистрирует пользователя и возвращает данные его сессии.
    async function account(login) {
      const json = { login, password: "course-test-only-2026" };
      await request("POST", "/api/auth/register", 201, { json });
      const { data, headers } = await request("POST", "/api/auth/login", 200, { json });
      const cookie = headers.get("set-cookie");
      assert.match(cookie, /HttpOnly/i);
      return { cookie: cookie.split(";", 1)[0], csrf: data.csrf_token };
    }

    const alice = await account("student_a");
    const bob = await account("student_b");
    const own = { auth: alice };
    await request("GET", "/api/report/preview", 401);
    await request("GET", "/api/report/preview", 404, own);
    await request("POST", "/api/report", 201, { ...own, json: { state: "" } });
    const empty = await request("GET", "/api/report/preview", 200, own);
    assert.deepEqual(empty.data.items, []);

    const plain = Buffer.alloc(256 * 1025);
    for (let index = 0; index < plain.length; index += 1) plain[index] = index % 256;
    const uploaded = await request("POST", "/api/files", 201, { ...own, file: plain });
    const id = uploaded.data.id;
    const url = `/api/files/${id}`;
    await request("POST", `${url}/verify`, 403, { ...own, csrf: false });
    await request("GET", `${url}/download`, 404, { auth: bob });
    const verified = await request("POST", `${url}/verify`, 200, own);
    assert.equal(verified.data.status, "VERIFIED");
    const downloaded = await request("GET", `${url}/download`, 200, own);
    assert.deepEqual(downloaded.data, plain);

    const archived = await request("POST", "/api/registry", 201, { ...own, json: { file: id, note: "контроль" } });
    const entry = `/api/registry/${archived.data.id}`;
    await request("PATCH", entry, 204, { ...own, json: { note: "готово" } });
    const reportOptions = { ...own, json: { state: "VERIFIED" } };
    await request("POST", "/api/report", 201, reportOptions);
    const report = await request("GET", "/api/report", 200, own);
    assert.equal(report.data.subarray(0, 4).toString("ascii"), "SSRP");
    assert.equal(report.data.length, 338);
    const checks = await request("GET", "/api/registry?report=1", 200, own);
    assert.equal(checks.data.items[0].note, "готово");
    await request("GET", "/api/report/preview", 404, { auth: bob });
    await request("PATCH", entry, 204, { ...own, json: { note: "изменено" } });
    const preview = await request("GET", "/api/report/preview", 200, own);
    assert.deepEqual(preview.data.items, checks.data.items);

    for (let index = 0; index < 100; index += 1) {
      await request("POST", "/api/registry", 201, { ...own, json: { file: id, note: `запись ${index}` } });
    }
    await request("POST", "/api/report", 201, reportOptions);
    const fullPreview = await request("GET", "/api/report/preview", 200, own);
    assert.equal(fullPreview.data.items.length, 101);

    const encrypted = await open(join(data, "objects", `${id}.enc`), "r+");
    try {
      const byte = Buffer.alloc(1);
      const { bytesRead } = await encrypted.read(byte, 0, 1, 60);
      assert.equal(bytesRead, 1);
      byte[0] ^= 1;
      await encrypted.write(byte, 0, 1, 60);
    } finally {
      await encrypted.close();
    }
    const damaged = await request("POST", `${url}/verify`, 200, own);
    assert.equal(damaged.data.status, "CORRUPTED");
    const denied = await request("GET", `${url}/download`, 409, own);
    assert.equal(denied.data.code, 409);
    await request("DELETE", url, 204, own);
    await request("POST", "/api/auth/logout", 204, own);
    await request("GET", "/api/me", 401, own);

    console.log("HTTP-проверки пройдены. SHA-256 скачанного файла", createHash("sha256").update(downloaded.data).digest("hex"));
  } finally {
    if (server) {
      server.kill();
      await stopped;
    }
    await rm(root, { recursive: true, force: true, maxRetries: 3 });
  }
}

assert.equal(process.argv.length, 4, "Запуск: node tests/http_smoke.mjs EXECUTABLE WEB_DIRECTORY");
await smoke(await realpath(process.argv[2]), await realpath(process.argv[3]));
