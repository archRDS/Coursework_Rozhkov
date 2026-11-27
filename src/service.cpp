#include "service.hpp"
#include <sodium.h>
#include <algorithm>
#include <chrono>
#include <iostream>

namespace ss {
namespace {
constexpr std::string_view fields =
    "id,owner,name,size,created,state,integrity,checked,verified,digest,wrap_nonce,wrapped_key,wrap_tag,original_name";
constexpr std::int64_t max_objects = 1000;
fs::path prepare(const fs::path& p) {
    auto path = fs::absolute(p).lexically_normal();
    private_directory(path);
    if (fs::weakly_canonical(path) != path)
        throw Error(500, "Путь к каталогу данных содержит ссылку");
    return path;
}
void validate_key_location(const fs::path& root, const fs::path& key) {
    if (fs::weakly_canonical(key.parent_path()) != key.parent_path())
        throw Error(500, "Путь к ключу содержит ссылку");
    auto relative = key.lexically_relative(root);
    if (!relative.empty() && *relative.begin() != "..")
        throw Error(400, "Ключ должен находиться вне каталога данных");
}
Record record(Statement& s, bool key = false) {
    Record r;
    r.id = s.bytes<16>(0); r.owner = s.bytes<16>(1); r.name = s.text(2);
    r.size = static_cast<std::uint64_t>(s.integer(3)); r.created = s.integer(4);
    r.state = s.text(5); r.integrity = s.text(6); r.checked = s.integer(7); r.verified = s.integer(8);
    r.original_name = s.text(13);
    if (key) {
        r.digest = s.bytes<32>(9); r.key.nonce = s.bytes<12>(10);
        r.key.data = s.bytes<32>(11); r.key.tag = s.bytes<16>(12);
    }
    return r;
}
void credentials(std::string& login, std::string_view password) {
    if (login.size() < 3 || login.size() > 64 || !std::ranges::all_of(login, [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
               (c >= 'A' && c <= 'Z') || c == '_' || c == '-' || c == '.';
    })) throw Error(400, "Логин: 3–64 латинских символа, цифры, точка, дефис или подчёркивание");
    for (char& c : login) if (c >= 'A' && c <= 'Z') c += 'a'-'A';
    if (password.size() < 12 || password.size() > 128 || password.find('\0') != password.npos ||
        !valid_utf8(password)) throw Error(400, "Пароль должен занимать от 12 до 128 байт");
}
std::string password_hash(std::string_view password) {
    std::array<char,crypto_pwhash_STRBYTES> hash{};
    if (crypto_pwhash_str_alg(hash.data(), password.data(), password.size(),
        crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
        crypto_pwhash_ALG_ARGON2ID13) != 0) throw Error(503, "Сервис проверки пароля занят");
    return hash.data();
}
struct PasswordSlot {
    std::counting_semaphore<2>& semaphore;
    explicit PasswordSlot(std::counting_semaphore<2>& s) : semaphore(s) {
        if (!s.try_acquire()) throw Error(429, "Слишком много запросов входа");
    }
    ~PasswordSlot() { semaphore.release(); }
};
bool token_ok(std::string_view token) {
    Bytes<32> ignored{};
    return from_hex(token, ignored.data(), ignored.size());
}
std::string csrf(std::string_view token) { return hex(sha256("SecureStorage CSRF v1:" + std::string(token))); }
}
void Service::initialize(const fs::path& data, const fs::path& key_path) {
    auto root = prepare(data);
    auto key = fs::absolute(key_path).lexically_normal();
    private_directory(key.parent_path());
    validate_key_location(root, key);
    ProcessLock lock(root / "instance.lock");
    if (fs::exists(root / "meta.sqlite3")) throw Error(409, "Хранилище уже инициализировано");
    Crypto::init_key(key);
    Crypto crypto(key);
    Db db(root / "meta.sqlite3", crypto.fingerprint(), true);
    sync_directory(root);
}
Service::Service(const fs::path& data, const fs::path& key)
    : root_(prepare(data)), objects_(root_/"objects"), scratch_(root_/"scratch"),
      lock_(root_/"instance.lock"), crypto_([&] {
          auto path = fs::absolute(key).lexically_normal();
          validate_key_location(root_, path);
          return path;
      }()),
      db_(root_/"meta.sqlite3", crypto_.fingerprint(), false), registry_(root_/"registry") {
    private_directory(objects_);
    private_directory(scratch_);
    private_directory(root_/"quarantine");
    if (sodium_init() < 0) throw Error(500, "Не удалось инициализировать libsodium");
    Bytes<32> dummy{};
    random_bytes(dummy);
    dummy_hash_ = password_hash(hex(dummy));
    reconcile();
}
fs::path Service::object(const Id& id, bool staged) const {
    return objects_/(uuid(id)+(staged ? ".part" : ".enc"));
}
void Service::audit(const Id* owner, const Id* file, std::string_view event, std::string_view outcome) {
    auto sql = db_.query("INSERT INTO audit(owner,file,event,outcome,created) VALUES(?1,?2,?3,?4,?5)");
    if (owner) sql.bind(1,*owner); else sql.null(1);
    if (file) sql.bind(2,*file); else sql.null(2);
    sql.bind(3,event); sql.bind(4,outcome); sql.bind(5,now()); sql.run();
    db_.exec("DELETE FROM audit WHERE seq <= (SELECT MAX(seq) - 10000 FROM audit)");
}
void Service::reconcile() {
    std::vector<std::pair<Id,std::string>> pending;
    auto query = db_.query("SELECT id,state FROM files WHERE state <> 'READY'");
    while (query.row()) pending.emplace_back(query.bytes<16>(0),query.text(1));
    for (const auto& [id,state] : pending) {
        erase_file(object(id,true));
        erase_file(object(id));
        db_.run("DELETE FROM files WHERE id=? AND state<>'READY'", id);
        audit(nullptr, &id, "RECOVERY", state);
    }
    for (const auto& item : fs::directory_iterator(objects_)) {
        auto extension = item.path().extension();
        if (extension == ".part") { erase_file(item.path()); continue; }
        if (extension != ".enc") continue;
        std::optional<Id> id;
        try { id = parse_uuid(item.path().stem().string()); } catch (const Error&) {}
        if (id && db_.query("SELECT 1 FROM files WHERE id=? AND state='READY'", *id).row()) continue;
        auto target = root_/"quarantine"/(uuid(random_id())+".enc");
        std::error_code ec;
        fs::rename(item.path(),target,ec);
        if (ec) throw Error(500,"Не удалось изолировать осиротевший файл");
        sync_directory(objects_); sync_directory(target.parent_path());
    }
    for (const auto& item : fs::directory_iterator(root_/"registry"))
        if (item.path().extension() == ".part") erase_file(item.path());
    for (const auto& item : fs::directory_iterator(scratch_))
        if (item.path().extension() == ".tmp" || item.path().filename().string().starts_with("download-"))
            erase_file(item.path());
    db_.run("DELETE FROM sessions WHERE expires<=?", now());
}
void Service::limit_auth(std::string_view name, bool registration) {
    const auto minute = now()/60;
    if (minute_ != minute) { attempts_.clear(); minute_ = minute; }
    const auto global = registration ? "register" : "login";
    auto key = std::string(global)+":"+std::string(name);
    if (attempts_[global] >= 30 || attempts_[key] >= 6)
        throw Error(429, "Слишком много попыток, повторите через минуту");
    ++attempts_[global]; ++attempts_[key];
}
void Service::register_user(std::string login, std::string_view password) {
    credentials(login,password);
    { std::lock_guard guard(mutex_); limit_auth(login,true); }
    PasswordSlot slot(passwords_);
    const auto hash = password_hash(password);
    std::lock_guard guard(mutex_);
    if (db_.query("SELECT 1 FROM users WHERE login=?", login).row())
        throw Error(409, "Логин уже занят");
    if (db_.query("SELECT id FROM users LIMIT 1 OFFSET 9999").row())
        throw Error(422, "Лимит учётных записей");
    auto id = random_id();
    Transaction tx(db_);
    db_.run("INSERT INTO users VALUES(?,?,?,?)",id,login,hash,now());
    audit(&id,nullptr,"REGISTER","OK");
    tx.commit();
}
Session Service::login(std::string login, std::string_view password, std::string_view previous) {
    credentials(login,password);
    std::optional<Id> id;
    std::string hash = dummy_hash_;
    {
        std::lock_guard guard(mutex_);
        limit_auth(login,false);
        auto statement = db_.query("SELECT id,password_hash FROM users WHERE login=?",login);
        if (statement.row()) { id = statement.bytes<16>(0); hash = statement.text(1); }
    }
    PasswordSlot slot(passwords_);
    // Only accept hashes produced by the configured Argon2id profile.
    const auto good_parameters =
        crypto_pwhash_str_needs_rehash(hash.c_str(), crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                      crypto_pwhash_MEMLIMIT_INTERACTIVE) == 0;
    const auto valid = crypto_pwhash_str_verify(good_parameters ? hash.c_str() : dummy_hash_.c_str(),
                                              password.data(), password.size()) == 0;
    std::lock_guard guard(mutex_);
    if (!id || !valid || !good_parameters) {
        audit(id ? &*id : nullptr,nullptr,"LOGIN","DENIED");
        throw Error(401, "Неверный логин или пароль");
    }
    Bytes<32> raw{};
    random_bytes(raw);
    auto token = hex(raw), protection = csrf(token);
    sodium_memzero(raw.data(),raw.size());
    Transaction tx(db_);
    db_.run("DELETE FROM sessions WHERE expires<=?", now());
    if (token_ok(previous)) db_.run("DELETE FROM sessions WHERE token=?",sha256(previous));
    db_.run("DELETE FROM sessions WHERE token IN (SELECT token FROM sessions WHERE owner=? "
            "ORDER BY expires DESC,token LIMIT -1 OFFSET 7)", *id);
    db_.run("INSERT INTO sessions VALUES(?,?,?,?)",sha256(token),*id,sha256(protection),now()+8*3600);
    audit(&*id,nullptr,"LOGIN","OK");
    tx.commit();
    return {{*id,std::move(login),std::move(protection)},std::move(token)};
}
Identity Service::authenticate(std::string_view token) {
    if (!token_ok(token)) throw Error(401,"Требуется вход");
    std::lock_guard guard(mutex_);
    auto s = db_.query("SELECT users.id,users.login,sessions.csrf FROM sessions JOIN users "
        "ON users.id=sessions.owner WHERE token=? AND expires>?",sha256(token),now());
    if (!s.row()) throw Error(401,"Сессия истекла");
    auto protection = csrf(token);
    if (!equal(s.bytes<32>(2),sha256(protection))) throw Error(401,"Сессия повреждена");
    return {s.bytes<16>(0),s.text(1),std::move(protection)};
}
void Service::logout(std::string_view token, const Id& owner) {
    std::lock_guard guard(mutex_);
    Transaction tx(db_);
    db_.run("DELETE FROM sessions WHERE token=? AND owner=?",sha256(token),owner);
    audit(&owner,nullptr,"LOGOUT","OK");
    tx.commit();
}
Record Service::owned(const Id& owner, const Id& id) {
    auto stmt = db_.query("SELECT "+std::string(fields)+" FROM files WHERE id=? AND owner=? AND state='READY'",
                          id,owner);
    if (stmt.row()) return record(stmt,true);
    audit(&owner,&id,"ACCESS","NOT_FOUND_OR_DENIED");
    throw Error(404, "Файл не найден");
}
Record Service::upload(const Id& owner, std::string name, std::string_view data) {
    validate_name(name);
    if (data.size() > max_file) throw Error(413,"Файл больше 100 МиБ");
    std::lock_guard guard(mutex_);
    Record r;
    r.id = random_id(); r.owner = owner; r.name = std::move(name); r.size = data.size();
    r.original_name = r.name;
    r.created = now(); r.state = "READY"; r.integrity = "UNVERIFIED";
    if (fs::space(root_).available < r.size + 64*MiB) throw Error(507,"Недостаточно места на диске");
    {
        Transaction tx(db_);
        auto limits = db_.query("SELECT COALESCE(SUM(size),0),COUNT(*) FROM files WHERE owner=?", owner);
        if (!limits.row() || static_cast<std::uint64_t>(limits.integer(0)) + r.size > user_quota ||
            limits.integer(1) >= max_objects) throw Error(422,"Превышена квота пользователя");
        db_.run("INSERT INTO files(id,owner,name,original_name,size,created,state) VALUES(?,?,?,?,?,?,'PENDING')",
                r.id,r.owner,r.name,r.original_name,static_cast<std::int64_t>(r.size),r.created);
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
        db_.run("UPDATE files SET state='READY',digest=?,wrap_nonce=?,wrapped_key=?,wrap_tag=? WHERE id=?",
                r.digest,r.key.nonce,r.key.data,r.key.tag,r.id);
        audit(&owner,&r.id,"UPLOAD","OK");
        tx.commit();
    } catch (...) {
        try {
            erase_file(stage);
            if (db_.query("SELECT 1 FROM files WHERE id=? AND state='PENDING'",r.id).row()) {
                erase_file(final);
                db_.run("DELETE FROM files WHERE id=? AND state='PENDING'",r.id);
            }
            audit(&owner,&r.id,"UPLOAD","ERROR");
        } catch (...) { std::cerr << "Ошибка очистки загрузки, восстановление при следующем запуске\n"; }
        throw;
    }
    return r;
}
std::vector<Record> Service::list(const Id& owner, const Listing& f) {
    if (f.name.size() > 255 || f.offset < 0 || f.offset > max_objects || f.after < 0 ||
        f.before < 0 || (f.before && f.before < f.after))
        throw Error(400,"Некорректный фильтр");
    std::string_view order;
    if (f.sort == "newest") order = "created DESC,id";
    else if (f.sort == "oldest") order = "created,id";
    else if (f.sort == "name") order = "name COLLATE NOCASE,id";
    else if (f.sort == "name-desc") order = "name COLLATE NOCASE DESC,id";
    else if (f.sort == "size") order = "size,id";
    else if (f.sort == "size-desc") order = "size DESC,id";
    else throw Error(400,"Неизвестная сортировка");
    std::lock_guard guard(mutex_);
    auto s = db_.query("SELECT "+std::string(fields)+" FROM files WHERE owner=?1 AND state='READY' "
        "AND instr(lower(name),lower(?2))>0 AND (?3='' OR integrity=?3) AND created>=?4 "
        "AND (?5=0 OR created<=?5) ORDER BY "+std::string(order)+" LIMIT 100 OFFSET ?6",
        owner,f.name,f.integrity,f.after,f.before,f.offset);
    std::vector<Record> result;
    while (s.row()) result.push_back(record(s));
    return result;
}
Record Service::rename(const Id& owner, const Id& id, std::string name) {
    validate_name(name);
    std::lock_guard guard(mutex_);
    auto r = owned(owner,id);
    Transaction tx(db_);
    db_.run("UPDATE files SET name=? WHERE id=? AND owner=?",name,id,owner);
    audit(&owner,&id,"RENAME","OK");
    tx.commit();
    r.name = std::move(name);
    return r;
}
Record Service::inspect(Record r, File* out) {
    std::optional<File> in;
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
    db_.run("UPDATE files SET integrity=?,checked=?,verified=? WHERE id=? AND owner=?",
            r.integrity,r.checked,r.verified,r.id,r.owner);
    audit(&r.owner,&r.id,"VERIFY",r.integrity);
    tx.commit();
    return r;
}
Record Service::verify(const Id& owner, const Id& id) {
    std::lock_guard guard(mutex_);
    return inspect(owned(owner,id),nullptr);
}
std::vector<Record> Service::verify_all(const Id& owner) {
    std::lock_guard guard(mutex_);
    auto s = db_.query("SELECT "+std::string(fields)+" FROM files WHERE owner=? AND state='READY' LIMIT 101",owner);
    std::vector<Record> result;
    std::uint64_t total = 0;
    while (s.row()) {
        result.push_back(record(s,true));
        total += result.back().size;
        if (result.size() > 100 || total > 500*MiB) throw Error(422,"Проверяйте файлы по отдельности");
    }
    const auto deadline = std::chrono::steady_clock::now()+std::chrono::seconds(30);
    for (auto& r : result) {
        if (std::chrono::steady_clock::now() > deadline) throw Error(503,"Время пакетной проверки истекло");
        r = inspect(std::move(r),nullptr);
    }
    return result;
}
Download Service::download(const Id& owner, const Id& id) {
    std::lock_guard guard(mutex_);
    auto r = owned(owner,id);
    if (fs::space(root_).available < r.size + 64*MiB) throw Error(507,"Недостаточно места на диске");
    auto temp = File::scratch(scratch_);
    r = inspect(std::move(r),&temp);
    if (r.integrity != "VERIFIED") {
        audit(&owner,&id,"DOWNLOAD",r.integrity);
        throw Error(409,"Файл не прошёл проверку целостности");
    }
    audit(&owner,&id,"DOWNLOAD","VERIFIED");
    return {std::move(r.name),r.size,std::move(temp)};
}
void Service::remove(const Id& owner, const Id& id) {
    std::lock_guard guard(mutex_);
    owned(owner,id);
    db_.run("UPDATE files SET state='DELETING' WHERE id=? AND owner=?",id,owner);
    erase_file(object(id));
    Transaction tx(db_);
    db_.run("DELETE FROM files WHERE id=? AND owner=?",id,owner);
    audit(&owner,&id,"DELETE","OK");
    tx.commit();
}
std::vector<Audit> Service::audits(const Id& owner, std::int64_t offset) {
    std::lock_guard guard(mutex_);
    auto s = db_.query("SELECT event,outcome,created,COALESCE(length(file),0),file FROM audit "
                       "WHERE owner=? ORDER BY seq DESC LIMIT 100 OFFSET ?",owner,offset);
    std::vector<Audit> result;
    while (s.row()) result.push_back({s.text(0),s.text(1),s.integer(3) ? uuid(s.bytes<16>(4)) : "",s.integer(2)});
    return result;
}
CheckRecord Service::archive(const Id& owner, const Id& id, std::string note) {
    std::lock_guard guard(mutex_);
    return registry_.add(owner,owned(owner,id),std::move(note));
}
void Service::edit_check(const Id& owner, const Id& id, std::optional<std::string> note) {
    std::lock_guard guard(mutex_);
    registry_.edit(owner,id,std::move(note));
}
CheckRecord Service::find_check(const Id& owner, const Id& id) {
    std::lock_guard guard(mutex_);
    auto item = registry_.find(owner,id);
    if (!item) throw Error(404,"Запись не найдена");
    return std::move(*item);
}
std::vector<CheckRecord> Service::checks(const Id& owner, bool report, std::string_view filter,
                                         bool newest, std::size_t offset) {
    std::lock_guard guard(mutex_);
    return registry_.list(owner,report,filter,newest,offset);
}
std::size_t Service::make_report(const Id& owner, std::string_view filter) {
    std::lock_guard guard(mutex_);
    return registry_.export_report(owner,filter);
}
File Service::report(const Id& owner) {
    std::lock_guard guard(mutex_);
    return registry_.open_report(owner);
}
}
