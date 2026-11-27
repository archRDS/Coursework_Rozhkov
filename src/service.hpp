#pragma once
#include "crypto.hpp"
#include "db.hpp"
#include "registry.hpp"
#include <mutex>
#include <optional>
#include <semaphore>
#include <unordered_map>

namespace ss {
struct Identity { Id owner{}; std::string login, csrf; };
struct Session { Identity identity; std::string token; };
struct Audit { std::string event, outcome, file; Timestamp time{}; };
struct Listing {
    std::string name, integrity, sort{"newest"};
    Timestamp after{}, before{};
    std::int64_t offset{};
};
struct Download { std::string name; std::uint64_t size{}; File file; };
class Service {
    fs::path root_, objects_, scratch_;
    ProcessLock lock_;
    Crypto crypto_;
    Db db_;
    Registry registry_;
    std::mutex mutex_;
    std::counting_semaphore<2> passwords_{2};
    std::string dummy_hash_;
    std::unordered_map<std::string, unsigned> attempts_;
    Timestamp minute_{};

    fs::path object(const Id&, bool staged = false) const;
    Record owned(const Id&, const Id&);
    void audit(const Id*, const Id*, std::string_view event, std::string_view outcome);
    void reconcile();
    Record inspect(Record, File*);
    void limit_auth(std::string_view, bool registration);
public:
    static void initialize(const fs::path& data, const fs::path& key);
    Service(const fs::path& data, const fs::path& key);
    void register_user(std::string login, std::string_view password);
    Session login(std::string login, std::string_view password, std::string_view previous);
    Identity authenticate(std::string_view token);
    void logout(std::string_view token, const Id&);
    Record upload(const Id&, std::string name, std::string_view data);
    std::vector<Record> list(const Id&, const Listing&);
    Record rename(const Id&, const Id&, std::string name);
    Record verify(const Id&, const Id&);
    std::vector<Record> verify_all(const Id&);
    Download download(const Id&, const Id&);
    void remove(const Id&, const Id&);
    std::vector<Audit> audits(const Id&, std::int64_t offset);
    CheckRecord archive(const Id&, const Id&, std::string note);
    void edit_check(const Id&, const Id&, std::optional<std::string> note);
    CheckRecord find_check(const Id&, const Id&);
    std::vector<CheckRecord> checks(const Id&, bool report, std::string_view filter,
                                   bool newest, std::size_t offset);
    std::size_t make_report(const Id&, std::string_view filter);
    File report(const Id&);
};
}
