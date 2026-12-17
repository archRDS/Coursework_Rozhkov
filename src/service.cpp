#include "service.hpp"
#include <sodium.h>
#include <algorithm>
#include <chrono>
#include <iostream>

using namespace std;

constexpr int64_t max_objects = 1000;

// Проверяет путь и создаёт закрытый каталог данных.
static filesystem::path prepare(const filesystem::path& p) {
    auto path = filesystem::absolute(p).lexically_normal();
    private_directory(path);
    if (filesystem::weakly_canonical(path) != path)
        throw Error(500, "Путь к каталогу данных содержит ссылку");
    return path;
}

// Проверяет, что мастер-ключ находится вне каталога данных.
static void validate_key_location(const filesystem::path& root, const filesystem::path& key) {
    if (filesystem::weakly_canonical(key.parent_path()) != key.parent_path())
        throw Error(500, "Путь к ключу содержит ссылку");
    auto relative = key.lexically_relative(root);
    if (!relative.empty() && *relative.begin() != "..")
        throw Error(400, "Ключ должен находиться вне каталога данных");
}

// Собирает сведения о файле из строки запроса.
static Record record(Statement& s, bool key = false) {
    Record r;
    r.id = s.bytes<16>(0); r.owner = s.bytes<16>(1); r.name = s.text(2);
    r.size = static_cast<uint64_t>(s.integer(3)); r.created = s.integer(4);
    r.state = s.text(5); r.integrity = s.text(6); r.checked = s.integer(7); r.verified = s.integer(8);
    r.original_name = s.text(13);
    if (key) {
        r.digest = s.bytes<32>(9); r.key.nonce = s.bytes<12>(10);
        r.key.data = s.bytes<32>(11); r.key.tag = s.bytes<16>(12);
    }
    return r;
}

// Проверяет, что запрошенный порядок сортировки допустим.
static bool valid_sort(string_view order) {
    constexpr string_view allowed[] = {"newest","oldest","name","name-desc","size","size-desc"};
    return ranges::find(allowed, order) != end(allowed);
}

// Проверяет отдельную часть имени пользователя.
static void validate_name_part(string_view value) {
    if (value.empty()) return;
    if (value.size() > 128 || !valid_utf8(value) ||
        !ranges::all_of(value, [](unsigned char c) {
            return c >= 128 || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                   c == '-' || c == '\'';
        })) throw Error(400, "Фамилию, имя и отчество указывают отдельно");
}

// Проверяет пароль и приводит логин к нижнему регистру.
static void credentials(string& login, string_view password) {
    if (login.size() < 3 || login.size() > 64 || !ranges::all_of(login, [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
               (c >= 'A' && c <= 'Z') || c == '_' || c == '-' || c == '.';
    })) throw Error(400, "Логин: 3–64 латинских символа, цифры, точка, дефис или подчёркивание");
    for (char& c : login) if (c >= 'A' && c <= 'Z') c += 'a'-'A';
    if (password.size() < 12 || password.size() > 128 || password.find('\0') != password.npos ||
        !valid_utf8(password)) throw Error(400, "Пароль должен занимать от 12 до 128 байт");
}

// Вычисляет хеш пароля с помощью Argon2id.
static string password_hash(string_view password) {
    array<char,crypto_pwhash_STRBYTES> hash{};
    if (crypto_pwhash_str_alg(hash.data(), password.data(), password.size(),
        crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
        crypto_pwhash_ALG_ARGON2ID13) != 0) throw Error(503, "Сервис проверки пароля занят");
    return hash.data();
}

// Ограничивает число одновременных проверок пароля.
struct PasswordSlot {
    counting_semaphore<2>& semaphore;

    // Занимает место для операции с паролем.
    explicit PasswordSlot(counting_semaphore<2>& s) : semaphore(s) {
        if (!s.try_acquire()) throw Error(429, "Слишком много запросов входа");
    }

    // Освобождает место для следующей операции.
    ~PasswordSlot() { semaphore.release(); }
};

// Проверяет формат токена сессии.
static bool token_ok(string_view token) {
    Bytes<32> ignored{};
    return from_hex(token, ignored.data(), ignored.size());
}

// Вычисляет токен CSRF из токена сессии.
static string csrf(string_view token) { return to_hex(sha256("SecureStorage CSRF v1:" + string(token))); }

// Создаёт новую базу хранилища и мастер-ключ.
void Service::initialize(const filesystem::path& data, const filesystem::path& key_path, const filesystem::path& query_file) {
    auto root = prepare(data);
    auto key = filesystem::absolute(key_path).lexically_normal();
    private_directory(key.parent_path());
    validate_key_location(root, key);
    ProcessLock lock(root / "instance.lock");
    for (const auto& entry : filesystem::directory_iterator(root)) {
        if (entry.path().filename() != "instance.lock")
            throw Error(409, "Для нового хранилища нужен пустой каталог данных");
    }
    Db db(query_file);
    if (db.initialized()) throw Error(409, "Эта база PostgreSQL уже содержит хранилище");
    Crypto::init_key(key);
    Crypto crypto(key);
    sync_directory(root);
    db.initialize(crypto.fingerprint());
}

// Открывает хранилище и устраняет следы прерванных операций.
Service::Service(const filesystem::path& data, const filesystem::path& key, const filesystem::path& query_file)
    : root_(prepare(data)), objects_(root_/"objects"), scratch_(root_/"scratch"),
      lock_(root_/"instance.lock"), crypto_([&] {
          auto path = filesystem::absolute(key).lexically_normal();
          validate_key_location(root_, path);
          return path;
      }()),
      db_(query_file), registry_([&] {
          db_.verify_key(crypto_.fingerprint());
          return root_/"registry";
      }()) {
    private_directory(objects_);
    private_directory(scratch_);
    private_directory(root_/"quarantine");
    if (sodium_init() < 0) throw Error(500, "Не удалось инициализировать libsodium");
    Bytes<32> dummy{};
    random_bytes(dummy);
    dummy_hash_ = password_hash(to_hex(dummy));
    reconcile();
}

// Строит путь к зашифрованному файлу или его черновику.
filesystem::path Service::object(const Id& id, bool staged) const {
    return objects_/(uuid(id)+(staged ? ".part" : ".enc"));
}

// Записывает действие пользователя в журнал.
void Service::audit(const Id* owner, const Id* file, string_view event, string_view outcome) {
    auto sql = db_.query("audit_add");
    if (owner) sql.bind(1,*owner); else sql.null(1);
    if (file) sql.bind(2,*file); else sql.null(2);
    sql.bind(3,event); sql.bind(4,outcome); sql.bind(5,now()); sql.run();
    db_.exec("audit_trim");
}

// Убирает временные файлы и завершает прерванные операции.
void Service::reconcile() {
    vector<pair<Id,string>> pending;
    auto query = db_.query("files_unfinished");
    while (query.row()) pending.emplace_back(query.bytes<16>(0),query.text(1));
    for (const auto& [id,state] : pending) {
        erase_file(object(id,true));
        erase_file(object(id));
        db_.run("file_discard_unfinished", id);
        audit(nullptr, &id, "RECOVERY", state);
    }
    for (const auto& item : filesystem::directory_iterator(objects_)) {
        auto extension = item.path().extension();
        if (extension == ".part") { erase_file(item.path()); continue; }
        if (extension != ".enc") continue;
        optional<Id> id;
        try { id = parse_uuid(item.path().stem().string()); } catch (const Error&) {}
        if (id && db_.query("file_ready", *id).row()) continue;
        auto target = root_/"quarantine"/(uuid(random_id())+".enc");
        error_code ec;
        filesystem::rename(item.path(),target,ec);
        if (ec) throw Error(500,"Не удалось изолировать осиротевший файл");
        sync_directory(objects_); sync_directory(target.parent_path());
    }
    for (const auto& item : filesystem::directory_iterator(root_/"registry"))
        if (item.path().extension() == ".part") erase_file(item.path());
    for (const auto& item : filesystem::directory_iterator(scratch_))
        if (item.path().extension() == ".tmp" || item.path().filename().string().starts_with("download-"))
            erase_file(item.path());
    db_.run("sessions_expire", now());
}

// Ограничивает число попыток входа и регистрации.
void Service::limit_auth(string_view name, bool registration) {
    const auto minute = now()/60;
    if (minute_ != minute) { attempts_.clear(); minute_ = minute; }
    const auto global = registration ? "register" : "login";
    auto key = string(global)+":"+string(name);
    if (attempts_[global] >= 30 || attempts_[key] >= 6)
        throw Error(429, "Слишком много попыток, повторите через минуту");
    ++attempts_[global]; ++attempts_[key];
}

// Создаёт учётную запись и сохраняет отдельные части имени.
void Service::register_user(string login, string_view password, const PersonName& name) {
    credentials(login,password);
    validate_name_part(name.surname);
    validate_name_part(name.given_name);
    validate_name_part(name.patronymic);
    { lock_guard guard(mutex_); limit_auth(login,true); }
    PasswordSlot slot(passwords_);
    const auto hash = password_hash(password);
    lock_guard guard(mutex_);
    if (db_.query("user_exists", login).row())
        throw Error(409, "Логин уже занят");
    if (db_.query("users_limit_reached").row())
        throw Error(422, "Лимит учётных записей");
    auto id = random_id();
    Transaction tx(db_);
    db_.run("user_add",id,login,hash,now());
    if (!name.surname.empty()) db_.run("user_add_surname",id,name.surname);
    if (!name.given_name.empty()) db_.run("user_add_given_name",id,name.given_name);
    if (!name.patronymic.empty()) db_.run("user_add_patronymic",id,name.patronymic);
    audit(&id,nullptr,"REGISTER","OK");
    tx.commit();
}

// Проверяет пароль и выдаёт новый токен сессии.
Session Service::login(string login, string_view password, string_view previous) {
    credentials(login,password);
    optional<Id> id;
    string hash = dummy_hash_;
    {
        lock_guard guard(mutex_);
        limit_auth(login,false);
        auto statement = db_.query("user_credentials",login);
        if (statement.row()) { id = statement.bytes<16>(0); hash = statement.text(1); }
    }
    PasswordSlot slot(passwords_);
    // Only accept hashes produced by the configured Argon2id profile.
    const auto good_parameters =
        crypto_pwhash_str_needs_rehash(hash.c_str(), crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                      crypto_pwhash_MEMLIMIT_INTERACTIVE) == 0;
    const auto valid = crypto_pwhash_str_verify(good_parameters ? hash.c_str() : dummy_hash_.c_str(),
                                              password.data(), password.size()) == 0;
    lock_guard guard(mutex_);
    if (!id || !valid || !good_parameters) {
        audit(id ? &*id : nullptr,nullptr,"LOGIN","DENIED");
        throw Error(401, "Неверный логин или пароль");
    }
    Bytes<32> raw{};
    random_bytes(raw);
    auto token = to_hex(raw), protection = csrf(token);
    sodium_memzero(raw.data(),raw.size());
    Transaction tx(db_);
    db_.run("sessions_expire", now());
    if (token_ok(previous)) db_.run("session_delete",sha256(previous));
    db_.run("sessions_trim", *id);
    db_.run("session_add",sha256(token),*id,sha256(protection),now()+8*3600);
    audit(&*id,nullptr,"LOGIN","OK");
    tx.commit();
    return {{*id,move(login),move(protection)},move(token)};
}

// Находит действующую сессию по токену.
Identity Service::authenticate(string_view token) {
    if (!token_ok(token)) throw Error(401,"Требуется вход");
    lock_guard guard(mutex_);
    auto s = db_.query("session_identity",sha256(token),now());
    if (!s.row()) throw Error(401,"Сессия истекла");
    auto protection = csrf(token);
    if (!same_bytes(s.bytes<32>(2),sha256(protection))) throw Error(401,"Сессия повреждена");
    return {s.bytes<16>(0),s.text(1),move(protection)};
}

// Завершает сессию пользователя.
void Service::logout(string_view token, const Id& owner) {
    lock_guard guard(mutex_);
    Transaction tx(db_);
    db_.run("session_delete_for_owner",sha256(token),owner);
    audit(&owner,nullptr,"LOGOUT","OK");
    tx.commit();
}

// Ищет файл только среди файлов владельца.
Record Service::owned(const Id& owner, const Id& id) {
    auto stmt = db_.query("file_by_owner",
                          id,owner);
    if (stmt.row()) return record(stmt,true);
    audit(&owner,&id,"ACCESS","NOT_FOUND_OR_DENIED");
    throw Error(404, "Файл не найден");
}

// Проверяет квоту, шифрует файл и сохраняет метаданные.
Record Service::upload(const Id& owner, string name, string_view data) {
    validate_name(name);
    if (data.size() > max_file) throw Error(413,"Файл больше 100 МиБ");
    lock_guard guard(mutex_);
    Record r;
    r.id = random_id();
    r.owner = owner;
    r.name = move(name);
    r.size = data.size();
    r.original_name = r.name;
    r.created = now();
    r.state = "READY";
    r.integrity = "UNVERIFIED";
    if (filesystem::space(root_).available < r.size + 64*MiB) throw Error(507,"Недостаточно места на диске");
    {
        Transaction tx(db_);
        auto limits = db_.query("owner_file_quota", owner);
        if (!limits.row() || static_cast<uint64_t>(limits.integer(0)) + r.size > user_quota ||
            limits.integer(1) >= max_objects) throw Error(422,"Превышена квота пользователя");
        db_.run("file_add_pending",
                r.id,r.owner,r.name,r.original_name,static_cast<int64_t>(r.size),r.created);
        tx.commit();
    }
    auto stage = object(r.id,true), final = object(r.id);
    try {
        auto out = File::create(stage);
        crypto_.seal(data,out,r);
        out.sync();
        out.close();
        publish(stage,final);
        Transaction tx(db_);
        db_.run("file_confirm_upload",
                r.digest,r.key.nonce,r.key.data,r.key.tag,r.id);
        audit(&owner,&r.id,"UPLOAD","OK");
        tx.commit();
    } catch (...) {
        try {
            erase_file(stage);
            if (db_.query("file_pending",r.id).row()) {
                erase_file(final);
                db_.run("file_discard_pending",r.id);
            }
            audit(&owner,&r.id,"UPLOAD","ERROR");
        } catch (...) { cerr << "Ошибка очистки загрузки, восстановление при следующем запуске\n"; }
        throw;
    }
    return r;
}

// Возвращает страницу файлов владельца.
vector<Record> Service::list(const Id& owner, const Listing& f) {
    if (f.name.size() > 255 || f.offset < 0 || f.offset > max_objects || f.after < 0 ||
        f.before < 0 || (f.before && f.before < f.after))
        throw Error(400,"Некорректный фильтр");
    if (!valid_sort(f.sort)) throw Error(400,"Неизвестная сортировка");
    lock_guard guard(mutex_);
    auto s = db_.query("files_list", owner,f.name,f.integrity,f.after,f.before,f.offset,f.sort);
    vector<Record> result;
    while (s.row()) result.push_back(record(s));
    return result;
}

// Меняет отображаемое имя файла владельца.
Record Service::rename(const Id& owner, const Id& id, string name) {
    validate_name(name);
    lock_guard guard(mutex_);
    auto r = owned(owner,id);
    Transaction tx(db_);
    db_.run("file_rename",name,id,owner);
    audit(&owner,&id,"RENAME","OK");
    tx.commit();
    r.name = move(name);
    return r;
}

// Проверяет целостность файла и обновляет его статус.
Record Service::inspect(Record r, File* out) {
    optional<File> in;
    try { in.emplace(File::open(object(r.id))); }
    catch (const Error& e) { r.integrity = e.status == 404 ? "MISSING" : "READ_ERROR"; }
    if (in) {
        try { crypto_.verify(*in,r,out); r.integrity = "VERIFIED"; }
        catch (const IoError&) { r.integrity = "READ_ERROR"; }
        catch (const Error& e) {
            r.integrity = e.status == 409 ? "CORRUPTED" : "CRYPTO_ERROR";
        }
    }
    r.checked = now();
    if (r.integrity == "VERIFIED") r.verified = r.checked;
    Transaction tx(db_);
    db_.run("file_update_integrity",
            r.integrity,r.checked,r.verified,r.id,r.owner);
    audit(&r.owner,&r.id,"VERIFY",r.integrity);
    tx.commit();
    return r;
}

// Проверяет один файл владельца.
Record Service::verify(const Id& owner, const Id& id) {
    lock_guard guard(mutex_);
    return inspect(owned(owner,id),nullptr);
}

// Проверяет файлы владельца в пределах лимита времени.
vector<Record> Service::verify_all(const Id& owner) {
    lock_guard guard(mutex_);
    auto s = db_.query("files_for_verification",owner);
    vector<Record> result;
    uint64_t total = 0;
    while (s.row()) {
        result.push_back(record(s,true));
        total += result.back().size;
        if (result.size() > 100 || total > 500*MiB) throw Error(422,"Проверяйте файлы по отдельности");
    }
    const auto deadline = chrono::steady_clock::now()+chrono::seconds(30);
    for (auto& r : result) {
        if (chrono::steady_clock::now() > deadline) throw Error(503,"Время пакетной проверки истекло");
        r = inspect(move(r),nullptr);
    }
    return result;
}

// Проверяет файл и готовит его к скачиванию.
Download Service::download(const Id& owner, const Id& id) {
    lock_guard guard(mutex_);
    auto r = owned(owner,id);
    if (filesystem::space(root_).available < r.size + 64*MiB) throw Error(507,"Недостаточно места на диске");
    auto temp = File::scratch(scratch_);
    r = inspect(move(r),&temp);
    if (r.integrity != "VERIFIED") {
        audit(&owner,&id,"DOWNLOAD",r.integrity);
        throw Error(409,"Файл не прошёл проверку целостности");
    }
    audit(&owner,&id,"DOWNLOAD","VERIFIED");
    return {move(r.name),r.size,move(temp)};
}

// Удаляет файл владельца с диска и из базы.
void Service::remove(const Id& owner, const Id& id) {
    lock_guard guard(mutex_);
    owned(owner,id);
    db_.run("file_mark_deleting",id,owner);
    erase_file(object(id));
    Transaction tx(db_);
    db_.run("file_delete",id,owner);
    audit(&owner,&id,"DELETE","OK");
    tx.commit();
}

// Возвращает страницу журнала действий пользователя.
vector<Audit> Service::audits(const Id& owner, int64_t offset) {
    lock_guard guard(mutex_);
    auto s = db_.query("audit_list",owner,offset);
    vector<Audit> result;
    while (s.row()) result.push_back({s.text(0),s.text(1),s.integer(3) ? uuid(s.bytes<16>(4)) : "",s.integer(2)});
    return result;
}

// Добавляет последний результат проверки файла в реестр.
CheckRecord Service::archive(const Id& owner, const Id& id, string note) {
    lock_guard guard(mutex_);
    return registry_.add(owner,owned(owner,id),move(note));
}

// Изменяет примечание или удаляет запись реестра.
void Service::edit_check(const Id& owner, const Id& id, optional<string> note) {
    lock_guard guard(mutex_);
    registry_.edit(owner,id,move(note));
}

// Находит запись в реестре владельца.
CheckRecord Service::find_check(const Id& owner, const Id& id) {
    lock_guard guard(mutex_);
    auto item = registry_.find(owner,id);
    if (!item) throw Error(404,"Запись не найдена");
    return move(*item);
}

// Показывает страницу реестра или сохранённого отчёта.
vector<CheckRecord> Service::checks(const Id& owner, bool report, string_view filter,
                                         bool newest, size_t offset) {
    lock_guard guard(mutex_);
    return registry_.list(owner,report,filter,newest,offset);
}

// Формирует бинарный отчёт по выбранному фильтру.
size_t Service::make_report(const Id& owner, string_view filter) {
    lock_guard guard(mutex_);
    return registry_.export_report(owner,filter);
}

// Возвращает сохранённые записи для просмотра отчёта.
vector<CheckRecord> Service::report_records(const Id& owner) {
    lock_guard guard(mutex_);
    return registry_.report_records(owner);
}

// Открывает бинарный отчёт владельца.
File Service::report(const Id& owner) {
    lock_guard guard(mutex_);
    return registry_.open_report(owner);
}
