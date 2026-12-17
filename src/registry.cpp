#include "registry.hpp"
#include "crypto.hpp"
#include <algorithm>
#include <functional>
#include <limits>

using namespace std;

using Header = Bytes<8>;
constexpr Header registry_magic{'S','S','R','G',1,0,0,0};
constexpr Header report_magic{'S','S','R','P',1,0,0,0};
constexpr array<string_view,5> statuses{
    "VERIFIED","CORRUPTED","MISSING","READ_ERROR","CRYPTO_ERROR"};
constexpr size_t cap = 1000;
using Raw = Bytes<330>; // UUIDs, uint64 BE time, status, note length, 256 bytes, SHA-256.

// Проверяет длину и формат примечания.
static void validate_note(string_view note) {
    if (note.size() > 255 || !valid_utf8(note) ||
        ranges::any_of(note, [](Byte c){ return c < 32 || c == 127; }))
        throw Error(400, "Примечание должно содержать до 255 байт текста");
}

// Возвращает номер статуса для записи в бинарный файл.
static size_t index(string_view status) {
    const auto it = ranges::find(statuses, status);
    if (it == statuses.end()) throw Error(400, "Неизвестный результат проверки");
    return static_cast<size_t>(it-statuses.begin());
}

// Записывает проверку и её контрольную сумму.
static void write_record(File& out, const CheckRecord& record) {
    Raw raw{};
    ranges::copy(record.id, raw.begin());
    ranges::copy(record.file, raw.begin()+16);
    for (int i = 0; i < 8; ++i)
        raw[39-i] = static_cast<Byte>(static_cast<uint64_t>(record.checked) >> (8*i));
    raw[40] = static_cast<Byte>(index(record.result));
    raw[41] = static_cast<Byte>(record.note.size());
    ranges::copy(record.note, raw.begin()+42);
    const auto digest = sha256(span(raw).first<298>());
    ranges::copy(digest, raw.begin()+298);
    out.write(raw);
}

// Читает одну запись и проверяет её контрольную сумму.
static CheckRecord decode(const Raw& raw) {
    const auto bytes = span(raw);
    if (!same_bytes(sha256(bytes.first<298>()), bytes.last<32>()) ||
        raw[40] >= statuses.size()) throw Error(409, "Повреждена запись реестра");
    for (size_t i = 42U + raw[41]; i < 298; ++i)
        if (raw[i]) throw Error(409, "Повреждена запись реестра");
    CheckRecord item;
    copy_n(raw.begin(), 16, item.id.begin());
    copy_n(raw.begin()+16, 16, item.file.begin());
    uint64_t date = 0;
    for (int i = 32; i < 40; ++i) date = (date << 8) | raw[i];
    if (!date || date > static_cast<uint64_t>(numeric_limits<Timestamp>::max()))
        throw Error(409, "Повреждена дата проверки");
    item.checked = static_cast<Timestamp>(date);
    item.result = statuses[raw[40]];
    item.note.assign(reinterpret_cast<const char*>(raw.data()+42), raw[41]);
    validate_note(item.note);
    return item;
}

// Проверяет заголовок и последовательно читает записи.
static void scan(const filesystem::path& path, const Header& magic,
          const function<bool(CheckRecord)>& visitor, bool required = false) {
    optional<File> input;
    try { input.emplace(File::open(path)); }
    catch (const Error& e) {
        if (e.status != 404) throw;
        if (required) throw Error(404, "Сначала сформируйте отчёт в реестре проверок");
        return;
    }
    Header found{};
    input->exact(found);
    if (found != magic) throw Error(409, "Неверный формат реестра");
    Raw raw{};
    size_t count = 0;
    while (auto n = input->read(raw)) {
        if (n != raw.size() || ++count > cap) throw Error(409, "Неверная длина реестра");
        if (!visitor(decode(raw))) return;
    }
}

// Записывает новую версию во временный файл и заменяет старую.
template<class Action> static void rewrite(const filesystem::path& target, const Header& header, Action action) {
    auto temp = target.parent_path() / (uuid(random_id()) + ".part");
    auto file = File::create(temp);
    try {
        file.write(header);
        action(file);
        file.sync();
        file.close();
        replace_file(temp, target);
    } catch (...) {
        error_code ignored;
        try { file.close(); } catch (...) {}
        filesystem::remove(temp, ignored);
        throw;
    }
}

// Готовит закрытый каталог реестра.
Registry::Registry(filesystem::path root) : root_(move(root)) { private_directory(root_); }

// Строит путь к реестру или отчёту владельца.
filesystem::path Registry::path(const Id& owner, bool report) const {
    return root_ / (uuid(owner) + (report ? ".ssrp" : ".ssrg"));
}

// Сохраняет результат проверки в реестре.
CheckRecord Registry::add(const Id& owner, const Record& record, string note) {
    validate_note(note);
    if (record.owner != owner || record.checked == 0) throw Error(409, "Сначала проверьте файл");
    CheckRecord entry{random_id(), record.id, record.checked, record.integrity, move(note)};
    auto target = path(owner, false);
    rewrite(target, registry_magic, [&](File& out) {
        size_t count = 0;
        scan(target, registry_magic, [&](CheckRecord item) {
            if (++count >= cap) throw Error(422, "Лимит записей реестра");
            write_record(out, item);
            return true;
        });
        write_record(out, entry);
    });
    return entry;
}

// Меняет примечание или удаляет запись.
void Registry::edit(const Id& owner, const Id& id, optional<string> note) {
    if (note) validate_note(*note);
    auto target = path(owner, false);
    rewrite(target, registry_magic, [&](File& out) {
        bool found = false;
        scan(target, registry_magic, [&](CheckRecord item) {
            if (item.id == id) {
                found = true;
                if (!note) return true;
                item.note = *note;
            }
            write_record(out, item);
            return true;
        });
        if (!found) throw Error(404, "Запись не найдена");
    });
}

// Ищет одну запись по UUID.
optional<CheckRecord> Registry::find(const Id& owner, const Id& id) {
    optional<CheckRecord> result;
    scan(path(owner,false), registry_magic, [&](CheckRecord item) {
        if (item.id != id) return true;
        result = move(item);
        return false;
    });
    return result;
}

// Возвращает страницу записей с фильтром и сортировкой.
vector<CheckRecord> Registry::list(const Id& owner, bool report, string_view filter,
                                       bool newest, size_t offset) {
    if (!filter.empty()) index(filter);
    vector<CheckRecord> entries;
    scan(path(owner,report), report ? report_magic : registry_magic, [&](CheckRecord item) {
        if (filter.empty() || filter == item.result) entries.push_back(move(item));
        return true;
    });
    ranges::sort(entries, [newest](const CheckRecord& a, const CheckRecord& b) {
        if (a.checked != b.checked) return newest ? a.checked > b.checked : a.checked < b.checked;
        return a.id < b.id;
    });
    auto begin = min(offset, entries.size());
    auto end = min(begin+100, entries.size());
    return {entries.begin()+begin, entries.begin()+end};
}

// Сохраняет подходящие записи в отдельный бинарный отчёт.
size_t Registry::export_report(const Id& owner, string_view filter) {
    if (!filter.empty()) index(filter);
    size_t count = 0;
    rewrite(path(owner,true), report_magic, [&](File& out) {
        scan(path(owner,false), registry_magic, [&](CheckRecord item) {
            if (filter.empty() || filter == item.result) { write_record(out, item); ++count; }
            return true;
        });
    });
    return count;
}

// Читает все записи из сохранённого отчёта.
vector<CheckRecord> Registry::report_records(const Id& owner) {
    vector<CheckRecord> entries;
    scan(path(owner,true), report_magic, [&](CheckRecord item) {
        entries.push_back(move(item));
        return true;
    }, true);
    return entries;
}

// Открывает сохранённый бинарный отчёт для скачивания.
File Registry::open_report(const Id& owner) { return File::open(path(owner, true)); }
