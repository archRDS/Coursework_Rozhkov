#pragma once
#include "disk.hpp"
#include <libpq-fe.h>
#include <map>
#include <memory>
#include <vector>

// Хранит параметры запроса и его результат.
class Statement {
    // Хранит значение, формат и признак NULL.
    struct Parameter {
        std::string value;
        bool binary = false;
        bool is_null = false;
    };
    PGconn* connection_;
    const std::string& sql_;
    std::vector<Parameter> parameters_;
    std::unique_ptr<PGresult, decltype(&PQclear)> result_{nullptr, PQclear};
    int row_ = -1;

    // Выделяет место для параметра по его номеру.
    Parameter& parameter(int index);

    // Отправляет запрос и параметры в PostgreSQL.
    void execute();
public:
    // Готовит запрос для указанного подключения.
    Statement(PGconn* connection, const std::string& sql) : connection_(connection), sql_(sql) {}

    // Передаёт текстовое значение параметра.
    void bind(int index, std::string_view value);

    // Передаёт целое число как параметр.
    void bind(int index, std::int64_t value);

    // Передаёт двоичное значение параметра.
    void bind(int index, std::span<const Byte> value);

    // Передаёт явный SQL NULL.
    void null(int index);

    // Переходит к следующей строке результата.
    bool row();

    // Выполняет команду без чтения результата.
    void run();

    // Читает целое число из колонки.
    std::int64_t integer(int col) const;

    // Читает текст из колонки.
    std::string text(int col) const;

    // Читает бинарную колонку в готовый буфер.
    void read_bytes(int col, std::span<Byte> output) const;

    // Возвращает бинарную колонку в массиве заданного размера.
    template<std::size_t N> Bytes<N> bytes(int col) const {
        Bytes<N> result{};
        read_bytes(col, result);
        return result;
    }
};

// Управляет подключением и читает запросы из закрытого файла.
class Db {
    std::map<std::string, std::string, std::less<>> queries_;
    std::unique_ptr<PGconn, decltype(&PQfinish)> connection_{nullptr, PQfinish};

    // Находит запрос из закрытого файла по имени.
    const std::string& sql(std::string_view name) const;
public:
    // Загружает именованные запросы и открывает PostgreSQL.
    explicit Db(const std::filesystem::path& query_file);

    // Проверяет, создана ли схема хранилища.
    bool initialized();

    // Создаёт схему и сохраняет хеш мастер-ключа.
    void initialize(const Digest& hash);

    // Сверяет мастер-ключ с хешем в базе.
    void verify_key(const Digest& hash);

    // Выполняет именованную команду без параметров.
    void exec(std::string_view name);

    // Подставляет параметры в именованный запрос.
    template<class... Args> Statement query(std::string_view name, const Args&... args) {
        Statement statement(connection_.get(), sql(name));
        if constexpr (sizeof...(args) > 0) {
            int position = 1;
            (statement.bind(position++, args), ...);
        }
        return statement;
    }

    // Выполняет именованный запрос с параметрами.
    template<class... Args> void run(std::string_view name, const Args&... args) {
        query(name, args...).run();
    }
};

// Отменяет незавершённую транзакцию при выходе из блока.
class Transaction {
    Db& db_;
    bool committed_ = false;
public:
    // Начинает транзакцию.
    explicit Transaction(Db& db) : db_(db) { db_.exec("transaction_begin"); }

    // Запрещает копирование объекта.
    Transaction(const Transaction&) = delete;

    // Откатывает транзакцию, если она не подтверждена.
    ~Transaction() {
        if (!committed_) {
            try { db_.exec("transaction_rollback"); } catch (...) {}
        }
    }

    // Подтверждает изменения в транзакции.
    void commit() {
        db_.exec("transaction_commit");
        committed_ = true;
    }
};
