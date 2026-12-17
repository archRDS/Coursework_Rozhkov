#include "db.hpp"
#include "crypto.hpp"
#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <fstream>

using namespace std;

// Читает обязательную настройку из окружения.
static const char* required_env(const char* name) {
    const char* value = getenv(name);
    if (!value || !*value) throw Error(500, "Задайте PGHOST, PGDATABASE и PGUSER в окружении");
    return value;
}

// Открывает соединение с PostgreSQL с проверкой настроек TLS.
static PGconn* connect() {
    const string_view host = required_env("PGHOST");
    const auto* database = required_env("PGDATABASE");
    const auto* user = required_env("PGUSER");
    const bool local = host == "127.0.0.1" || host == "::1" || host.starts_with('/');
    if (host.find(',') != host.npos || getenv("PGHOSTADDR") || getenv("PGSERVICE"))
        throw Error(500, "Для PostgreSQL задайте один PGHOST без PGHOSTADDR и PGSERVICE");
    const auto* mode = getenv("PGSSLMODE");
    if (mode && string_view(mode) != "verify-full" && !(local && string_view(mode) == "disable"))
        throw Error(500, "Для удалённого PostgreSQL требуется PGSSLMODE=verify-full");

    const char* keys[] = {"host", "dbname", "user", "connect_timeout", "sslmode", "gssencmode", nullptr};
    const char* values[] = {host.data(), database, user, "5", mode ? mode : "verify-full", "disable", nullptr};
    return PQconnectdbParams(keys, values, 0);
}

// Подавляет служебные сообщения PostgreSQL.
static void discard_notice(void*, const char*) {}

// Переводит ошибки PostgreSQL в сообщения приложения.
static void check(PGresult* result, ExecStatusType expected) {
    if (result && PQresultStatus(result) == expected) return;
    const auto* raw = result ? PQresultErrorField(result, PG_DIAG_SQLSTATE) : nullptr;
    const string_view state = raw ? raw : "";
    if (!result || state.starts_with("08") || state == "57P01" || state == "55P03" ||
        state == "57014" || state == "40001" || state == "40P01")
        throw Error(503, "PostgreSQL недоступен или занят");
    if (state == "53100") throw Error(507, "Недостаточно места для PostgreSQL");
    if (state == "23505") throw Error(409, "Запись уже существует");
    throw Error(500, "Ошибка операции PostgreSQL");
}

// Выделяет место для параметра по его номеру.
Statement::Parameter& Statement::parameter(int index) {
    if (result_ || index < 1) throw Error(500, "Некорректный параметр запроса");
    const auto size = static_cast<size_t>(index);
    if (size > parameters_.size()) parameters_.resize(size);
    return parameters_[size - 1];
}

// Передаёт текстовое значение параметра.
void Statement::bind(int index, string_view value) {
    if (value.find('\0') != value.npos) throw Error(400, "Недопустимый символ в текстовом поле");
    parameter(index) = {string(value)};
}

// Передаёт целое число как параметр.
void Statement::bind(int index, int64_t value) {
    parameter(index) = {to_string(value)};
}

// Передаёт двоичное значение параметра.
void Statement::bind(int index, span<const Byte> value) {
    parameter(index) = {string(reinterpret_cast<const char*>(value.data()), value.size()), true};
}

// Передаёт явный SQL NULL.
void Statement::null(int index) { parameter(index) = {{}, false, true}; }

// Отправляет запрос и параметры в PostgreSQL.
void Statement::execute() {
    if (result_) return;
    vector<const char*> values;
    vector<int> lengths, formats;
    for (const auto& param : parameters_) {
        values.push_back(param.is_null ? nullptr : param.value.c_str());
        lengths.push_back(static_cast<int>(param.value.size()));
        formats.push_back(param.binary ? 1 : 0);
    }
    result_.reset(PQexecParams(connection_, sql_.c_str(), static_cast<int>(values.size()),
                               nullptr, values.data(), lengths.data(), formats.data(), 0));
}

// Переходит к следующей строке результата.
bool Statement::row() {
    execute();
    check(result_.get(), PGRES_TUPLES_OK);
    if (row_ < PQntuples(result_.get())) ++row_;
    return row_ < PQntuples(result_.get());
}

// Выполняет запрос без чтения результата.
void Statement::run() {
    execute();
    check(result_.get(), PGRES_COMMAND_OK);
}

// Читает текст из колонки.
string Statement::text(int col) const {
    return PQgetvalue(result_.get(), row_, col);
}

// Читает целое число из колонки.
int64_t Statement::integer(int col) const {
    const auto value = text(col);
    int64_t number{};
    const auto* end = value.data() + value.size();
    const auto [last, status] = from_chars(value.data(), end, number);
    if (status != errc{} || last != end) throw Error(500, "Повреждены метаданные PostgreSQL");
    return number;
}

// Читает бинарную колонку в готовый буфер.
void Statement::read_bytes(int col, span<Byte> output) const {
    if (PQgetisnull(result_.get(), row_, col)) throw Error(500, "Повреждены метаданные PostgreSQL");
    auto* raw = reinterpret_cast<const unsigned char*>(PQgetvalue(result_.get(), row_, col));
    size_t size{};
    unique_ptr<unsigned char, decltype(&PQfreemem)> decoded(PQunescapeBytea(raw, &size), PQfreemem);
    if (!decoded || size != output.size()) throw Error(500, "Повреждены метаданные PostgreSQL");
    copy_n(decoded.get(), size, output.begin());
}

// Загружает именованные запросы и открывает PostgreSQL.
Db::Db(const filesystem::path& query_file) {
    ifstream input(query_file);
    if (!input) throw Error(500, "Не удалось открыть серверный файл .queries.sql");
    constexpr string_view marker = "-- name: ";
    string* statement = nullptr;
    string line;
    while (getline(input, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.starts_with(marker)) {
            const auto name = line.substr(marker.size());
            auto [entry, added] = queries_.try_emplace(name);
            if (name.empty() || !added) throw Error(500, "Некорректное имя запроса в .queries.sql");
            statement = &entry->second;
        } else if (statement) {
            *statement += line + '\n';
        }
    }
    if (!input.eof() || input.bad() || queries_.empty())
        throw Error(500, "Не удалось прочитать серверные запросы");

    connection_.reset(connect());
    if (!connection_ || PQstatus(connection_.get()) != CONNECTION_OK)
        throw Error(503, "Не удалось подключиться к PostgreSQL. Проверьте окружение и доступ к базе");
    PQsetNoticeProcessor(connection_.get(), discard_notice, nullptr);
    exec("connection_settings");
    auto lock = query("storage_lock");
    if (!lock.row()) throw Error(503, "База PostgreSQL уже используется приложением");
}

// Проверяет, создана ли схема хранилища.
bool Db::initialized() { return query("schema_exists").row(); }

// Создаёт схему и сохраняет хеш мастер-ключа.
void Db::initialize(const Digest& hash) {
    Transaction tx(*this);
    exec("schema_base");
    run("store_master_key_hash", hash);
    tx.commit();
}

// Сверяет мастер-ключ с хешем в базе.
void Db::verify_key(const Digest& hash) {
    if (!initialized()) throw Error(409, "Хранилище PostgreSQL не инициализировано");
    auto settings = query("master_key_hash");
    if (!settings.row() || settings.integer(1) != 1)
        throw Error(500, "Неподдерживаемая версия схемы PostgreSQL");
    if (!same_bytes(hash, settings.bytes<32>(0)))
        throw Error(500, "Мастер-ключ не соответствует базе данных");
}

// Находит запрос из закрытого файла по имени.
const string& Db::sql(string_view name) const {
    const auto entry = queries_.find(name);
    if (entry == queries_.end() || entry->second.find_first_not_of(" \t\r\n") == string::npos)
        throw Error(500, "В .queries.sql отсутствует нужный запрос");
    return entry->second;
}

// Выполняет именованную команду без параметров.
void Db::exec(string_view name) {
    unique_ptr<PGresult, decltype(&PQclear)> result(PQexec(connection_.get(), sql(name).c_str()), PQclear);
    check(result.get(), PGRES_COMMAND_OK);
    if (name == "transaction_commit" && string_view(PQcmdStatus(result.get())) != "COMMIT")
        throw Error(500, "Транзакция PostgreSQL не сохранена");
}
