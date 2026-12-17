#pragma once
#include "disk.hpp"

// Заполняет буфер случайными байтами из OpenSSL.
void random_bytes(std::span<Byte>);

// Генерирует случайный UUID версии 4.
Id random_id();

// Вычисляет SHA-256 для переданных данных.
Digest sha256(std::span<const Byte>);

// Вычисляет SHA-256 для переданных данных.
Digest sha256(std::string_view);

// Сравнивает равные по длине буферы за постоянное время.
bool same_bytes(std::span<const Byte>, std::span<const Byte>);

// Шифрует файлы и управляет мастер-ключом.
class Crypto {
    Bytes<32> master_{};
public:
    // Загружает 32-байтный мастер-ключ из закрытого файла.
    explicit Crypto(const std::filesystem::path& master);

    // Стирает мастер-ключ из памяти.
    ~Crypto();

    // Запрещает копирование объекта.
    Crypto(const Crypto&) = delete;
    // Запрещает копирующее присваивание.
    Crypto& operator=(const Crypto&) = delete;

    // Создаёт новый мастер-ключ в отдельном файле.
    static void init_key(const std::filesystem::path&);

    // Возвращает хеш мастер-ключа для сверки с БД.
    Digest fingerprint() const;

    // Шифрует файл отдельным ключом и сохраняет контрольную сумму.
    void seal(std::string_view plaintext, File& output, Record& record) const;

    // Проверяет тег и хеш файла и при необходимости расшифровывает его.
    void verify(File& input, const Record&, File* verified_output = nullptr) const;
};
