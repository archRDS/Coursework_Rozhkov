#pragma once
#include "disk.hpp"
#include <optional>
#include <vector>

namespace ss {
struct CheckRecord {
    Id id{}, file{};
    Timestamp checked{};
    std::string result, note;
};
class Registry {
    fs::path root_;
    fs::path path(const Id&, bool report) const;
public:
    explicit Registry(fs::path root);
    CheckRecord add(const Id&, const Record&, std::string note);
    void edit(const Id&, const Id&, std::optional<std::string> note);
    std::optional<CheckRecord> find(const Id&, const Id&);
    std::vector<CheckRecord> list(const Id&, bool report, std::string_view filter,
                                  bool newest, std::size_t offset = 0);
    std::size_t export_report(const Id&, std::string_view filter);
    File open_report(const Id&);
};
}
