#include "db.hpp"
#include "crypto.hpp"

namespace ss {
namespace {
void check(int code) {
    if (code == SQLITE_OK) return;
    if (code == SQLITE_BUSY || code == SQLITE_LOCKED) throw Error(503, "База данных занята");
    if (code == SQLITE_FULL) throw Error(507, "Недостаточно места на диске");
    throw Error(500, "Ошибка базы данных");
}
constexpr auto schema = R"sql(
CREATE TABLE settings (id INTEGER PRIMARY KEY CHECK(id=1), key_hash BLOB NOT NULL CHECK(length(key_hash)=32)) STRICT;
CREATE TABLE users (
 id BLOB NOT NULL PRIMARY KEY CHECK(length(id)=16),
 login TEXT NOT NULL UNIQUE CHECK(length(login) BETWEEN 3 AND 64),
 password_hash TEXT NOT NULL, created INTEGER NOT NULL
) STRICT;
CREATE TABLE sessions (
 token BLOB NOT NULL PRIMARY KEY CHECK(length(token)=32),
 owner BLOB NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 csrf BLOB NOT NULL CHECK(length(csrf)=32),
 expires INTEGER NOT NULL
) STRICT;
CREATE INDEX sessions_expiry ON sessions(expires);
CREATE INDEX sessions_owner ON sessions(owner);
CREATE TABLE files (
 id BLOB NOT NULL PRIMARY KEY CHECK(length(id)=16),
 owner BLOB NOT NULL REFERENCES users(id),
 name TEXT NOT NULL CHECK(length(CAST(name AS BLOB)) BETWEEN 1 AND 255),
 original_name TEXT NOT NULL CHECK(length(CAST(original_name AS BLOB)) BETWEEN 1 AND 255),
 size INTEGER NOT NULL CHECK(size BETWEEN 0 AND 104857600),
 created INTEGER NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('PENDING','READY','DELETING')),
 integrity TEXT NOT NULL DEFAULT 'UNVERIFIED' CHECK(integrity IN
 ('UNVERIFIED','VERIFIED','CORRUPTED','MISSING','READ_ERROR','CRYPTO_ERROR')),
 checked INTEGER NOT NULL DEFAULT 0, verified INTEGER NOT NULL DEFAULT 0,
 digest BLOB CHECK(length(digest)=32),
 wrap_nonce BLOB CHECK(length(wrap_nonce)=12),
 wrapped_key BLOB CHECK(length(wrapped_key)=32),
 wrap_tag BLOB CHECK(length(wrap_tag)=16),
 CHECK(state<>'READY' OR (digest IS NOT NULL AND wrap_nonce IS NOT NULL
 AND wrapped_key IS NOT NULL AND wrap_tag IS NOT NULL))
) STRICT;
CREATE INDEX files_owner_created ON files(owner,created,id);
CREATE INDEX files_owner_name ON files(owner,name,id);
CREATE INDEX files_owner_integrity ON files(owner,integrity,id);
CREATE TABLE audit (
 seq INTEGER PRIMARY KEY, owner BLOB REFERENCES users(id), file BLOB CHECK(length(file)=16),
 event TEXT NOT NULL, outcome TEXT NOT NULL, created INTEGER NOT NULL
) STRICT;
CREATE INDEX audit_owner_order ON audit(owner,seq DESC);
PRAGMA user_version=1;
)sql";
}
Statement::Statement(sqlite3* db, std::string_view sql) {
    sqlite3_stmt* raw{};
    const int code = sqlite3_prepare_v2(db, sql.data(), static_cast<int>(sql.size()), &raw, nullptr);
    stmt_.reset(raw);
    check(code);
}
void Statement::bind(int i, std::string_view s) {
    check(sqlite3_bind_text(stmt_.get(), i, s.empty() ? "" : s.data(),
          static_cast<int>(s.size()), SQLITE_TRANSIENT));
}
void Statement::bind(int i, std::int64_t n) { check(sqlite3_bind_int64(stmt_.get(), i, n)); }
void Statement::bind(int i, std::span<const Byte> data) {
    check(sqlite3_bind_blob(stmt_.get(), i, data.data(), static_cast<int>(data.size()), SQLITE_TRANSIENT));
}
void Statement::null(int i) { check(sqlite3_bind_null(stmt_.get(), i)); }
bool Statement::row() {
    const auto code = sqlite3_step(stmt_.get());
    if (code == SQLITE_ROW) return true;
    if (code == SQLITE_DONE) return false;
    check(code);
    return false;
}
void Statement::run() { if (row()) throw Error(500, "Неожиданный результат запроса"); }
std::int64_t Statement::integer(int i) const { return sqlite3_column_int64(stmt_.get(), i); }
std::string Statement::text(int i) const {
    const auto* raw = reinterpret_cast<const char*>(sqlite3_column_text(stmt_.get(), i));
    return raw ? std::string(raw, static_cast<std::size_t>(sqlite3_column_bytes(stmt_.get(), i))) : "";
}
Db::Db(const fs::path& path, const Digest& hash, bool init) {
    sqlite3* raw{};
    const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_NOFOLLOW |
                      (init ? SQLITE_OPEN_CREATE : 0);
    const int code = sqlite3_open_v2(path_utf8(path).c_str(), &raw, flags, nullptr);
    db_.reset(raw);
    check(code);
    check(sqlite3_busy_timeout(db_.get(), 2000));
    exec("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL");
    auto version = query("PRAGMA user_version");
    if (!version.row()) throw Error(500, "Не удалось прочитать версию БД");
    const auto number = version.integer(0);
    version.row();
    if (init && number == 0) {
        Transaction tx(*this);
        exec(schema);
        run("INSERT INTO settings VALUES(1,?)", hash);
        tx.commit();
    } else if (number != 1) {
        throw Error(500, "Неподдерживаемая версия базы данных");
    }
    auto key = query("SELECT key_hash FROM settings WHERE id=1");
    if (!key.row() || !equal(hash, key.bytes<32>(0))) throw Error(500, "Мастер-ключ не соответствует базе данных");
}
void Db::exec(const char* sql) { check(sqlite3_exec(db_.get(), sql, nullptr, nullptr, nullptr)); }
int Db::changes() const { return sqlite3_changes(db_.get()); }
}
