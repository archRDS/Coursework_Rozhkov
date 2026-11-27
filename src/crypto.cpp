#include "crypto.hpp"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <sodium.h>
#include <algorithm>
#include <chrono>
#include <memory>

namespace ss {
namespace {
template<std::size_t N> struct Secret {
    Bytes<N> b{};
    ~Secret() { OPENSSL_cleanse(b.data(), b.size()); }
};
void require(bool ok) {
    if (!ok) throw Error(500, "Ошибка криптографической библиотеки");
}
class Hash {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx_{EVP_MD_CTX_new(), EVP_MD_CTX_free};
public:
    Hash() { require(ctx_ && EVP_DigestInit_ex(ctx_.get(), EVP_sha256(), nullptr) == 1); }
    void add(std::span<const Byte> bytes) {
        require(EVP_DigestUpdate(ctx_.get(), bytes.data(), bytes.size()) == 1);
    }
    Digest finish() {
        Digest digest{};
        unsigned int size{};
        require(EVP_DigestFinal_ex(ctx_.get(), digest.data(), &size) == 1 && size == digest.size());
        return digest;
    }
};
class Gcm {
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx_{
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free};
    bool seal_;
public:
    Gcm(bool seal, const Bytes<32>& key, const Nonce& nonce, std::span<const Byte> aad)
        : seal_(seal) {
        int ignored{};
        require(ctx_ && EVP_CipherInit_ex(ctx_.get(), EVP_aes_256_gcm(), nullptr,
                key.data(), nonce.data(), seal) == 1);
        require(EVP_CipherUpdate(ctx_.get(), nullptr, &ignored, aad.data(),
                static_cast<int>(aad.size())) == 1);
    }
    std::size_t update(std::span<const Byte> in, std::span<Byte> out) {
        if (in.empty()) return 0;
        require(in.size() <= 65536 && out.size() >= in.size());
        int written{};
        require(EVP_CipherUpdate(ctx_.get(), out.data(), &written, in.data(),
                static_cast<int>(in.size())) == 1 && written == static_cast<int>(in.size()));
        return static_cast<std::size_t>(written);
    }
    void finish(Tag& tag) {
        int used{};
        Secret<EVP_MAX_BLOCK_LENGTH> tail;
        if (!seal_) require(EVP_CIPHER_CTX_ctrl(ctx_.get(), EVP_CTRL_GCM_SET_TAG,
                          static_cast<int>(tag.size()), tag.data()) == 1);
        const auto ok = EVP_CipherFinal_ex(ctx_.get(), tail.b.data(), &used);
        if (!seal_ && ok != 1) throw Error(409, "Проверка подлинности файла не пройдена");
        require(ok == 1 && used == 0);
        if (seal_) require(EVP_CIPHER_CTX_ctrl(ctx_.get(), EVP_CTRL_GCM_GET_TAG,
                         static_cast<int>(tag.size()), tag.data()) == 1);
    }
};
Bytes<41> wrap_aad(const Record& record) {
    Bytes<41> data{'S','S','K','W',1,0,0,0,1};
    std::copy(record.owner.begin(), record.owner.end(), data.begin() + 9);
    std::copy(record.id.begin(), record.id.end(), data.begin() + 25);
    return data;
}
void wrapping_key(const Bytes<32>& master, const Bytes<41>& aad, Bytes<32>& out) {
    using Context = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
    Context ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    std::size_t n = out.size();
    require(ctx && EVP_PKEY_derive_init(ctx.get()) > 0 &&
        EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), master.data(), static_cast<int>(master.size())) > 0 &&
        EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), aad.data(), static_cast<int>(aad.size())) > 0 &&
        EVP_PKEY_derive(ctx.get(), out.data(), &n) > 0 && n == out.size());
}
Bytes<60> header(const Record& record, const Nonce& nonce) {
    Bytes<60> data{'S','S','E','N',1,1,0,0};
    std::copy(record.owner.begin(), record.owner.end(), data.begin() + 8);
    std::copy(record.id.begin(), record.id.end(), data.begin() + 24);
    std::copy(nonce.begin(), nonce.end(), data.begin() + 40);
    for (int i = 0; i < 8; ++i) data[59-i] = static_cast<Byte>(record.size >> (8*i));
    return data;
}
}
Timestamp now() {
    return std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}
std::string hex(const Byte* bytes, std::size_t size) {
    std::string result(2 * size + 1, '\0');
    sodium_bin2hex(result.data(), result.size(), bytes, size);
    result.pop_back();
    return result;
}
bool from_hex(std::string_view text, Byte* out, std::size_t n) {
    return text.size() == n * 2 &&
        sodium_hex2bin(out, n, text.data(), text.size(), nullptr, nullptr, nullptr) == 0;
}
std::string uuid(const Id& id) {
    auto s = hex(id);
    return s.substr(0,8)+"-"+s.substr(8,4)+"-"+s.substr(12,4)+"-"+s.substr(16,4)+"-"+s.substr(20);
}
Id parse_uuid(std::string_view text) {
    Id id{};
    if (text.size() != 36) throw Error(400, "Некорректный идентификатор");
    std::string raw;
    for (auto c : text) if (c != '-') raw += c;
    if (!from_hex(raw, id.data(), id.size()) || uuid(id) != text)
        throw Error(400, "Некорректный идентификатор");
    return id;
}
bool valid_utf8(std::string_view s) {
    for (std::size_t i = 0; i < s.size();) {
        auto c = static_cast<Byte>(s[i++]);
        if (c < 0x80) continue;
        if (c < 0xc2 || c > 0xf4) return false;
        std::size_t rest = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
        if (s.size()-i < rest) return false;
        auto first = static_cast<Byte>(s[i]);
        if ((c == 0xe0 && first < 0xa0) || (c == 0xed && first >= 0xa0) ||
            (c == 0xf0 && first < 0x90) || (c == 0xf4 && first >= 0x90)) return false;
        while (rest--) if ((static_cast<Byte>(s[i++]) & 0xc0) != 0x80) return false;
    }
    return true;
}
void validate_name(std::string_view s) {
    if (s.empty() || s.size() > 255 || s == "." || s == ".." || !valid_utf8(s) ||
        std::ranges::any_of(s, [](Byte c){ return c < 32 || c == 127 || c == '/' || c == '\\'; }))
        throw Error(400, "Некорректное имя файла");
}
void random_bytes(std::span<Byte> out) {
    require(out.size() <= 65536 && RAND_bytes(out.data(), static_cast<int>(out.size())) == 1);
}
Id random_id() {
    Id id{};
    random_bytes(id);
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    return id;
}
Digest sha256(std::span<const Byte> bytes) { Hash hash; hash.add(bytes); return hash.finish(); }
Digest sha256(std::string_view text) {
    return sha256(std::span(reinterpret_cast<const Byte*>(text.data()), text.size()));
}
bool equal(std::span<const Byte> a, std::span<const Byte> b) {
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}
Crypto::Crypto(const fs::path& path) {
    auto in = File::open(path);
    Secret<32> secret;
    in.exact(secret.b);
    Bytes<1> extra{};
    if (in.read(extra)) throw Error(500, "Неверная длина мастер-ключа");
    master_ = secret.b;
}
Crypto::~Crypto() { OPENSSL_cleanse(master_.data(), master_.size()); }
void Crypto::init_key(const fs::path& path) {
    Secret<32> secret;
    random_bytes(secret.b);
    auto out = File::create(path);
    out.write(secret.b);
    out.sync();
    out.close();
    sync_directory(path.parent_path());
}
Digest Crypto::fingerprint() const { return sha256(master_); }
void Crypto::seal(std::string_view plaintext, File& out, Record& record) const {
    if (plaintext.size() != record.size || record.size > max_file) throw Error(413, "Недопустимый размер");
    Secret<32> dek, kek;
    random_bytes(dek.b);
    Nonce nonce{};
    random_bytes(nonce);
    auto aad = wrap_aad(record);
    wrapping_key(master_, aad, kek.b);
    random_bytes(record.key.nonce);
    Gcm wrap(true, kek.b, record.key.nonce, aad);
    wrap.update(dek.b, record.key.data);
    wrap.finish(record.key.tag);

    auto h = header(record, nonce);
    out.write(h);
    Gcm gcm(true, dek.b, nonce, h);
    Hash digest;
    Bytes<65536> buffer{};
    while (!plaintext.empty()) {
        const auto n = std::min(plaintext.size(), buffer.size());
        auto block = std::span(reinterpret_cast<const Byte*>(plaintext.data()), n);
        digest.add(block);
        out.write(std::span(buffer).first(gcm.update(block, buffer)));
        plaintext.remove_prefix(n);
    }
    Tag tag{};
    gcm.finish(tag);
    out.write(tag);
    record.digest = digest.finish();
}
void Crypto::verify(File& in, const Record& record, File* output) const {
    if (record.size > max_file) throw Error(409, "Некорректный размер");
    Bytes<60> h{};
    in.exact(h);
    Nonce nonce{};
    std::copy_n(h.begin()+40, nonce.size(), nonce.begin());
    if (!equal(h, header(record, nonce))) throw Error(409, "Повреждён заголовок");
    auto aad = wrap_aad(record);
    Secret<32> dek, kek;
    wrapping_key(master_, aad, kek.b);
    Gcm unwrap(false, kek.b, record.key.nonce, aad);
    unwrap.update(record.key.data, dek.b);
    auto wrap_tag = record.key.tag;
    unwrap.finish(wrap_tag);

    Gcm gcm(false, dek.b, nonce, h);
    Hash hash;
    Bytes<65536> ciphertext{};
    Secret<65536> plaintext;
    for (auto remaining = record.size; remaining;) {
        const auto n = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, ciphertext.size()));
        auto chunk = std::span(ciphertext).first(n);
        in.exact(chunk);
        const auto read = std::span(plaintext.b).first(gcm.update(chunk, plaintext.b));
        hash.add(read);
        if (output) output->write(read);
        remaining -= n;
    }
    Tag tag{};
    in.exact(tag);
    Bytes<1> extra{};
    if (in.read(extra)) throw Error(409, "Длина файла не совпадает");
    gcm.finish(tag);
    if (!equal(hash.finish(), record.digest)) throw Error(409, "Контрольная сумма не совпадает");
    if (output) output->seek(0);
}
}
