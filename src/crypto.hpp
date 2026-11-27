#pragma once
#include "disk.hpp"

namespace ss {
void random_bytes(std::span<Byte>);
Id random_id();
Digest sha256(std::span<const Byte>);
Digest sha256(std::string_view);
bool equal(std::span<const Byte>, std::span<const Byte>);

class Crypto {
    Bytes<32> master_{};
public:
    explicit Crypto(const fs::path& master);
    ~Crypto();
    Crypto(const Crypto&) = delete;
    Crypto& operator=(const Crypto&) = delete;
    static void init_key(const fs::path&);
    Digest fingerprint() const;
    void seal(std::string_view plaintext, File& output, Record& record) const;
    void verify(File& input, const Record&, File* verified_output = nullptr) const;
};
}
