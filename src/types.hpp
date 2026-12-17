#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

using Byte = unsigned char;
template<std::size_t N> using Bytes = std::array<Byte, N>;
using Id = Bytes<16>;
using Digest = Bytes<32>;
using Nonce = Bytes<12>;
using Tag = Bytes<16>;
inline constexpr std::uint64_t MiB = 1024 * 1024;
inline constexpr std::uint64_t max_file = 100 * MiB;
inline constexpr std::uint64_t user_quota = 1024 * MiB;

// Передаёт сообщение и HTTP-код ошибки.
struct Error : std::runtime_error {
    int status;

    // Сохраняет код ошибки и её описание.
    Error(int code, const char* message) : std::runtime_error(message), status(code) {}
};
using Timestamp = std::int64_t;

// Возвращает текущее время в секундах Unix.
Timestamp now();

// Преобразует байты в шестнадцатеричную строку.
std::string to_hex(const Byte* bytes, std::size_t size);

// Преобразует байты в шестнадцатеричную строку.
template<std::size_t N> std::string to_hex(const Bytes<N>& bytes) { return to_hex(bytes.data(), N); }

// Декодирует шестнадцатеричную строку заданной длины.
bool from_hex(std::string_view text, Byte* out, std::size_t size);

// Форматирует 16 байт как текстовый UUID.
std::string uuid(const Id&);

// Читает UUID в стандартной записи.
Id parse_uuid(std::string_view);

// Проверяет корректность кодировки UTF-8.
bool valid_utf8(std::string_view);

// Проверяет допустимость имени файла.
void validate_name(std::string_view);

// Хранит зашифрованный ключ файла, nonce и тег.
struct WrappedKey { Nonce nonce{}; Bytes<32> data{}; Tag tag{}; };

// Хранит данные о файле и результаты его проверки.
struct Record {
    Id id{}, owner{};
    std::string name, original_name;
    std::uint64_t size{};
    Timestamp created{}, checked{}, verified{};
    std::string state, integrity;
    Digest digest{};
    WrappedKey key{};
};
