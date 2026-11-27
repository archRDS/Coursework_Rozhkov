#pragma once
#include "disk.hpp"
#include <sqlite3.h>
#include <algorithm>
#include <memory>

namespace ss {
class Statement {
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> stmt_{nullptr, sqlite3_finalize};
public:
    Statement(sqlite3*, std::string_view sql);
    void bind(int i, std::string_view);
    void bind(int i, std::int64_t);
    void bind(int i, std::span<const Byte>);
    void null(int i);
    bool row();
    void run();
    std::int64_t integer(int i) const;
    std::string text(int i) const;
    template<std::size_t N> Bytes<N> bytes(int i) const {
        Bytes<N> result{};
        auto* bytes = static_cast<const Byte*>(sqlite3_column_blob(stmt_.get(), i));
        if (!bytes || sqlite3_column_bytes(stmt_.get(), i) != static_cast<int>(N))
            throw Error(500, "Повреждены метаданные");
        std::copy_n(bytes, N, result.begin());
        return result;
    }
};
class Db {
    std::unique_ptr<sqlite3, decltype(&sqlite3_close_v2)> db_{nullptr, sqlite3_close_v2};
public:
    Db(const fs::path&, const Digest&, bool init);
    void exec(const char* sql);
    int changes() const;
    template<class... Args> Statement query(std::string_view sql, const Args&... args) {
        Statement stmt(db_.get(), sql);
        if constexpr (sizeof...(args) > 0) {
            int idx = 0;
            ((stmt.bind(++idx, args)), ...);
        }
        return stmt;
    }
    template<class... Args> void run(std::string_view sql, const Args&... args) {
        query(sql, args...).run();
    }
};
class Transaction {
    Db& db_;
    bool committed_{false};
public:
    explicit Transaction(Db& db) : db_(db) { db_.exec("BEGIN IMMEDIATE"); }
    Transaction(const Transaction&) = delete;
    ~Transaction() { if (!committed_) { try { db_.exec("ROLLBACK"); } catch (...) {} } }
    void commit() { db_.exec("COMMIT"); committed_ = true; }
};
}
