#pragma once
#include "disk.hpp"
#include <optional>
#include <vector>

// Хранит результат одной проверки файла.
struct CheckRecord {
    Id id{}, file{};
    Timestamp checked{};
    std::string result, note;
};

// Ведёт бинарный реестр проверок и сохранённые отчёты.
class Registry {
    std::filesystem::path root_;

    // Строит путь к реестру или отчёту владельца.
    std::filesystem::path path(const Id&, bool report) const;
public:
    // Готовит закрытый каталог реестра.
    explicit Registry(std::filesystem::path root);

    // Сохраняет результат проверки в реестре.
    CheckRecord add(const Id&, const Record&, std::string note);

    // Меняет примечание или удаляет запись.
    void edit(const Id&, const Id&, std::optional<std::string> note);

    // Ищет одну запись по UUID.
    std::optional<CheckRecord> find(const Id&, const Id&);

    // Возвращает страницу записей с фильтром и сортировкой.
    std::vector<CheckRecord> list(const Id&, bool report, std::string_view filter,
                                  bool newest, std::size_t offset = 0);

    // Сохраняет подходящие записи в отдельный бинарный отчёт.
    std::size_t export_report(const Id&, std::string_view filter);

    // Читает все записи из сохранённого отчёта.
    std::vector<CheckRecord> report_records(const Id& owner);

    // Открывает сохранённый бинарный отчёт для скачивания.
    File open_report(const Id&);
};
