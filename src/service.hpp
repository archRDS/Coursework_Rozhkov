#pragma once
#include "crypto.hpp"
#include "db.hpp"
#include "registry.hpp"
#include <mutex>
#include <optional>
#include <semaphore>
#include <unordered_map>

// Хранит данные пользователя и его токен CSRF.
struct Identity { Id owner{}; std::string login, csrf; };

// Хранит данные пользователя и токен входа.
struct Session { Identity identity; std::string token; };

// Описывает одно событие журнала действий.
struct Audit { std::string event, outcome, file; Timestamp time{}; };

// Хранит фамилию, имя и отчество по отдельности.
struct PersonName {
    std::string surname;
    std::string given_name;
    std::string patronymic;
};

// Задаёт фильтры, сортировку и страницу списка файлов.
struct Listing {
    std::string name, integrity, sort{"newest"};
    Timestamp after{}, before{};
    std::int64_t offset{};
};

// Хранит проверенный файл для скачивания.
struct Download { std::string name; std::uint64_t size{}; File file; };

// Выполняет операции хранилища и проверяет права пользователя.
class Service {
    std::filesystem::path root_, objects_, scratch_;
    ProcessLock lock_;
    Crypto crypto_;
    Db db_;
    Registry registry_;
    std::mutex mutex_;
    std::counting_semaphore<2> passwords_{2};
    std::string dummy_hash_;
    std::unordered_map<std::string, unsigned> attempts_;
    Timestamp minute_{};

    // Строит путь к зашифрованному файлу или его черновику.
    std::filesystem::path object(const Id&, bool staged = false) const;

    // Ищет файл только среди файлов владельца.
    Record owned(const Id&, const Id&);

    // Записывает действие пользователя в журнал.
    void audit(const Id*, const Id*, std::string_view event, std::string_view outcome);

    // Убирает временные файлы и завершает прерванные операции.
    void reconcile();

    // Проверяет целостность файла и обновляет его статус.
    Record inspect(Record, File*);

    // Ограничивает число попыток входа и регистрации.
    void limit_auth(std::string_view, bool registration);
public:
    // Создаёт новую базу хранилища и мастер-ключ.
    static void initialize(const std::filesystem::path& data, const std::filesystem::path& key, const std::filesystem::path& query_file);

    // Открывает хранилище и устраняет следы прерванных операций.
    Service(const std::filesystem::path& data, const std::filesystem::path& key, const std::filesystem::path& query_file);

    // Создаёт учётную запись и сохраняет отдельные части имени.
    void register_user(std::string login, std::string_view password, const PersonName& name = {});

    // Проверяет пароль и выдаёт новый токен сессии.
    Session login(std::string login, std::string_view password, std::string_view previous);

    // Находит действующую сессию по токену.
    Identity authenticate(std::string_view token);

    // Завершает сессию пользователя.
    void logout(std::string_view token, const Id&);

    // Проверяет квоту, шифрует файл и сохраняет метаданные.
    Record upload(const Id&, std::string name, std::string_view data);

    // Возвращает страницу файлов владельца.
    std::vector<Record> list(const Id&, const Listing&);

    // Меняет отображаемое имя файла владельца.
    Record rename(const Id&, const Id&, std::string name);

    // Проверяет один файл владельца.
    Record verify(const Id&, const Id&);

    // Проверяет файлы владельца в пределах лимита времени.
    std::vector<Record> verify_all(const Id&);

    // Проверяет файл и готовит его к скачиванию.
    Download download(const Id&, const Id&);

    // Удаляет файл владельца с диска и из базы.
    void remove(const Id&, const Id&);

    // Возвращает страницу журнала действий пользователя.
    std::vector<Audit> audits(const Id&, std::int64_t offset);

    // Добавляет последний результат проверки файла в реестр.
    CheckRecord archive(const Id&, const Id&, std::string note);

    // Изменяет примечание или удаляет запись реестра.
    void edit_check(const Id&, const Id&, std::optional<std::string> note);

    // Находит запись в реестре владельца.
    CheckRecord find_check(const Id&, const Id&);

    // Показывает страницу реестра или сохранённого отчёта.
    std::vector<CheckRecord> checks(const Id&, bool report, std::string_view filter,
                                   bool newest, std::size_t offset);

    // Формирует бинарный отчёт по выбранному фильтру.
    std::size_t make_report(const Id&, std::string_view filter);

    // Возвращает сохранённые записи для просмотра отчёта.
    std::vector<CheckRecord> report_records(const Id& owner);

    // Открывает бинарный отчёт владельца.
    File report(const Id&);
};
