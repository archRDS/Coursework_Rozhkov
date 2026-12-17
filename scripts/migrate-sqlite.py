from __future__ import annotations

import argparse
from contextlib import closing, contextmanager
import hashlib
import hmac
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import sys


# Блокирует каталог, пока идёт перенос данных.
@contextmanager
def lock_storage(path: Path):
    # Use the same exclusive file lock as the Windows or Linux server.
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.CreateFileW.argtypes = (
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
        )
        api.CreateFileW.restype = wintypes.HANDLE
        api.CloseHandle.argtypes = (wintypes.HANDLE,)
        handle = api.CreateFileW(str(path), 0x40000000, 0, None, 4, 0x00200000, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ValueError("Остановите сервер и проверьте доступ к instance.lock")
        try:
            if path.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError("instance.lock не должен быть ссылкой")
            yield
        finally:
            api.CloseHandle(handle)
    else:
        import fcntl

        handle = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as error:
                raise ValueError("Остановите сервер перед переносом") from error
            yield
        finally:
            os.close(handle)


# Читает именованные запросы из закрытого файла.
def read_queries(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    blocks = re.split(r"^-- name: ([a-z0-9_]+)\s*\n", text, flags=re.MULTILINE)
    return {name: body.strip() for name, body in zip(blocks[1::2], blocks[2::2], strict=True)}


# Проверяет параметры подключения PostgreSQL из окружения.
def postgres_environment() -> dict[str, str]:
    env = os.environ.copy()
    host = env.get("PGHOST", "")
    database = env.get("PGDATABASE", "")
    if not host or not env.get("PGUSER") or not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", database):
        raise ValueError("Задайте PGHOST, PGUSER и простое имя PGDATABASE в окружении")
    if "," in host or "PGHOSTADDR" in env or "PGSERVICE" in env:
        raise ValueError("Используйте один PGHOST без PGHOSTADDR и PGSERVICE")
    local = host in {"127.0.0.1", "::1"} or host.startswith("/")
    mode = env.setdefault("PGSSLMODE", "verify-full")
    if mode != "verify-full" and not (local and mode == "disable"):
        raise ValueError("Для удалённого PostgreSQL требуется PGSSLMODE=verify-full")
    env.update(PGGSSENCMODE="disable", PGCLIENTENCODING="UTF8", PGCONNECT_TIMEOUT="5")
    return env


# Подготавливает значение для передачи в PostgreSQL.
def encode_value(value: object) -> str:
    if value is None:
        return r"\N"
    if isinstance(value, bytes):
        return r"\\x" + value.hex()
    return str(value).replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n").replace("\r", "\\r")


# Переносит строки из старой базы в новую.
def transfer_rows(source: sqlite3.Connection, version: int, queries: dict[str, str], target):
    # Отправляет строку в запущенный psql.
    def write(line: str):
        target.write((line + "\n").encode("utf-8"))

    for name in ("connection_settings", "import_lock", "schema_base"):
        write(queries[name])

    tables = ["settings", "users", "files", "audit"]
    if version == 2:
        tables.extend(("user_surnames", "user_given_names", "user_patronymics"))
    for table in tables:
        write(queries["import_" + table])
        for row in source.execute(queries["legacy_" + table]):
            write("\t".join(encode_value(value) for value in row))
        write(r"\.")
    write(queries["import_fix_sequence"])


# Переносит старое хранилище SQLite в PostgreSQL.
def migrate(data: Path, key: Path, query_file: Path):
    queries = read_queries(query_file)
    env = postgres_environment()
    data = Path(os.path.abspath(data))
    key = Path(os.path.abspath(key))
    file = data / "meta.sqlite3"
    if data.resolve(strict=True) != data or file.is_symlink() or not file.is_file():
        raise ValueError("Укажите каталог старого хранилища с файлом meta.sqlite3")
    if key.resolve(strict=True) != key or key.is_relative_to(data) or not key.is_file():
        raise ValueError("Мастер-ключ должен быть обычным файлом вне каталога данных")
    with lock_storage(data / "instance.lock"):
        with closing(sqlite3.connect(file.as_uri() + "?mode=ro", uri=True)) as source:
            source.execute(queries["transaction_begin"])
            version = source.execute(queries["legacy_version"]).fetchone()[0]
            if version not in (1, 2):
                raise ValueError("Поддерживаются версии SQLite-схемы 1 и 2")
            settings = source.execute(queries["legacy_settings"]).fetchall()
            with key.open("rb") as key_file:
                secret = key_file.read(33)
            if (len(secret) != 32 or len(settings) != 1 or settings[0][0] != 1 or
                not hmac.compare_digest(hashlib.sha256(secret).digest(), settings[0][1])):
                raise ValueError("Мастер-ключ не соответствует исходной базе")
            del secret
            # One transaction creates the entire schema and copies records. Output may
            # contain private row data in case of a COPY error, so never print it.
            with subprocess.Popen(
                ["psql", "-X", "-w", "-q", "--single-transaction", "-v", "ON_ERROR_STOP=1", "-f", "-"],
                env=env, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            ) as process:
                try:
                    with process.stdin as target:
                        transfer_rows(source, version, queries, target)
                except BaseException:
                    process.terminate()
                    raise
                if process.wait():
                    raise ValueError("PostgreSQL не принял перенос. Проверьте подключение и пустую целевую базу")


# Читает аргументы и запускает перенос.
def main():
    parser = argparse.ArgumentParser(description="Перенос метаданных Secure Storage из SQLite в PostgreSQL")
    parser.add_argument("data", type=Path, help="каталог старого хранилища с meta.sqlite3")
    parser.add_argument("key", type=Path, help="исходный мастер-ключ")
    parser.add_argument("--queries", type=Path, default=Path(__file__).resolve().parents[1] / ".queries.sql")
    args = parser.parse_args()
    try:
        migrate(args.data, args.key, args.queries)
    except FileNotFoundError:
        sys.exit("Проверьте наличие psql в PATH, исходной базы, ключа и файла запросов")
    except ValueError as error:
        sys.exit(str(error))
    except (OSError, sqlite3.Error, KeyError, TypeError):
        sys.exit("Не удалось перенести данные. Проверьте доступ, версию SQL и целостность исходной базы")
    print("Метаданные перенесены. Запустите Secure Storage с тем же каталогом данных и мастер-ключом.")


if __name__ == "__main__":
    main()
