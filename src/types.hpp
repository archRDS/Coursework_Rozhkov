#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <string_view>

namespace ss {
using Byte = unsigned char;
template<std::size_t N> using Bytes = std::array<Byte, N>;
using Id = Bytes<16>;
using Digest = Bytes<32>;
using Nonce = Bytes<12>;
using Tag = Bytes<16>;
inline constexpr std::uint64_t MiB = 1024 * 1024;
inline constexpr std::uint64_t max_file = 100 * MiB;
inline constexpr std::uint64_t user_quota = 1024 * MiB;

struct Error : std::runtime_error {
    int status;
    Error(int code, const char* message) : std::runtime_error(message), status(code) {}
};
using Timestamp = std::int64_t;
Timestamp now();
std::string hex(const Byte* bytes, std::size_t size);
template<std::size_t N> std::string hex(const Bytes<N>& bytes) { return hex(bytes.data(), N); }
bool from_hex(std::string_view text, Byte* out, std::size_t size);
std::string uuid(const Id&);
Id parse_uuid(std::string_view);
bool valid_utf8(std::string_view);
void validate_name(std::string_view);

struct WrappedKey { Nonce nonce{}; Bytes<32> data{}; Tag tag{}; };
struct Record {
    Id id{}, owner{};
    std::string name, original_name;
    std::uint64_t size{};
    Timestamp created{}, checked{}, verified{};
    std::string state, integrity;
    Digest digest{};
    WrappedKey key{};
};
}
