#include "crypto.hpp"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <sodium.h>
#include <algorithm>
#include <chrono>
#include <memory>

using namespace std;

static constexpr size_t block_size = 64 * 1024;
static constexpr size_t header_size = 60;
static constexpr size_t nonce_offset = 40;

// Хранит секрет и стирает его из памяти при выходе из блока.
template<size_t N> struct SecretBuffer {
    Bytes<N> bytes{};
    // Очищает буфер с секретом.
    ~SecretBuffer() { OPENSSL_cleanse(bytes.data(), bytes.size()); }
};

// Останавливает операцию при ошибке OpenSSL.
static void check_crypto(bool ok) {
    if (!ok) throw Error(500, "Ошибка криптографической библиотеки");
}

// Считает SHA-256 по частям.
class Sha256 {
    unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx_{EVP_MD_CTX_new(), EVP_MD_CTX_free};
public:
    // Готовит контекст SHA-256.
    Sha256() { check_crypto(ctx_ && EVP_DigestInit_ex(ctx_.get(), EVP_sha256(), nullptr) == 1); }

    // Добавляет очередной блок к хешу.
    void add(span<const Byte> bytes) {
        check_crypto(EVP_DigestUpdate(ctx_.get(), bytes.data(), bytes.size()) == 1);
    }

    // Завершает вычисление и возвращает хеш.
    Digest finish() {
        Digest digest{};
        unsigned int size{};
        check_crypto(EVP_DigestFinal_ex(ctx_.get(), digest.data(), &size) == 1 && size == digest.size());
        return digest;
    }
};

// Задаёт режим шифрования или расшифрования.
enum class GcmMode { encrypt, decrypt };

// Шифрует или расшифровывает данные через AES-256-GCM.
class AesGcm {
    unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx_{
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free};
    bool encrypting_;
public:
    // Настраивает AES-GCM и передаёт данные для аутентификации.
    AesGcm(GcmMode mode, const Bytes<32>& key, const Nonce& nonce, span<const Byte> aad)
        : encrypting_(mode == GcmMode::encrypt) {
        int ignored{};
        check_crypto(ctx_ && EVP_CipherInit_ex(ctx_.get(), EVP_aes_256_gcm(), nullptr,
                key.data(), nonce.data(), encrypting_) == 1);
        check_crypto(EVP_CipherUpdate(ctx_.get(), nullptr, &ignored, aad.data(),
                static_cast<int>(aad.size())) == 1);
    }

    // Обрабатывает один блок и возвращает число записанных байт.
    size_t update(span<const Byte> in, span<Byte> out) {
        if (in.empty()) return 0;
        check_crypto(in.size() <= block_size && out.size() >= in.size());
        int written{};
        check_crypto(EVP_CipherUpdate(ctx_.get(), out.data(), &written, in.data(),
                static_cast<int>(in.size())) == 1 && written == static_cast<int>(in.size()));
        return static_cast<size_t>(written);
    }

    // Получает тег при шифровании или проверяет его при чтении.
    void finish_tag(Tag& tag) {
        int used{};
        SecretBuffer<EVP_MAX_BLOCK_LENGTH> tail;
        if (!encrypting_) {
            check_crypto(EVP_CIPHER_CTX_ctrl(ctx_.get(), EVP_CTRL_GCM_SET_TAG,
                static_cast<int>(tag.size()), tag.data()) == 1);
        }
        const auto ok = EVP_CipherFinal_ex(ctx_.get(), tail.bytes.data(), &used);
        if (!encrypting_ && ok != 1) throw Error(409, "Проверка подлинности файла не пройдена");
        check_crypto(ok == 1 && used == 0);
        if (encrypting_) {
            check_crypto(EVP_CIPHER_CTX_ctrl(ctx_.get(), EVP_CTRL_GCM_GET_TAG,
                static_cast<int>(tag.size()), tag.data()) == 1);
        }
    }
};

// Связывает ключ с владельцем и идентификатором файла.
static Bytes<41> key_context(const Record& record) {
    Bytes<41> data{'S','S','K','W',1,0,0,0,1};
    copy(record.owner.begin(), record.owner.end(), data.begin() + 9);
    copy(record.id.begin(), record.id.end(), data.begin() + 25);
    return data;
}

// Получает ключ для защиты ключа файла через HKDF.
static void derive_wrapping_key(const Bytes<32>& master, const Bytes<41>& aad, Bytes<32>& out) {
    using Context = unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
    Context ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    size_t n = out.size();
    check_crypto(ctx && EVP_PKEY_derive_init(ctx.get()) > 0 &&
        EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), master.data(), static_cast<int>(master.size())) > 0 &&
        EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), aad.data(), static_cast<int>(aad.size())) > 0 &&
        EVP_PKEY_derive(ctx.get(), out.data(), &n) > 0 && n == out.size());
}

// Собирает заголовок с владельцем, UUID, nonce и размером.
static Bytes<header_size> file_header(const Record& record, const Nonce& nonce) {
    Bytes<header_size> data{'S','S','E','N',1,1,0,0};
    copy(record.owner.begin(), record.owner.end(), data.begin() + 8);
    copy(record.id.begin(), record.id.end(), data.begin() + 24);
    copy(nonce.begin(), nonce.end(), data.begin() + nonce_offset);
    for (int i = 0; i < 8; ++i) data[header_size - 1 - i] = static_cast<Byte>(record.size >> (8*i));
    return data;
}

// Возвращает текущее время в секундах Unix.
Timestamp now() {
    return chrono::duration_cast<chrono::seconds>(
        chrono::system_clock::now().time_since_epoch()).count();
}

// Преобразует байты в шестнадцатеричную строку.
string to_hex(const Byte* bytes, size_t size) {
    string result(2 * size + 1, '\0');
    sodium_bin2hex(result.data(), result.size(), bytes, size);
    result.pop_back();
    return result;
}

// Декодирует шестнадцатеричную строку заданной длины.
bool from_hex(string_view text, Byte* out, size_t n) {
    return text.size() == n * 2 &&
        sodium_hex2bin(out, n, text.data(), text.size(), nullptr, nullptr, nullptr) == 0;
}

// Форматирует 16 байт как текстовый UUID.
string uuid(const Id& id) {
    const string text = to_hex(id);
    return text.substr(0, 8) + "-" + text.substr(8, 4) + "-" + text.substr(12, 4) +
           "-" + text.substr(16, 4) + "-" + text.substr(20);
}

// Читает UUID в стандартной записи.
Id parse_uuid(string_view text) {
    Id id{};
    if (text.size() != 36) throw Error(400, "Некорректный идентификатор");
    string raw;
    for (auto c : text) if (c != '-') raw += c;
    if (!from_hex(raw, id.data(), id.size()) || uuid(id) != text)
        throw Error(400, "Некорректный идентификатор");
    return id;
}

// Проверяет корректность кодировки UTF-8.
bool valid_utf8(string_view s) {
    for (size_t i = 0; i < s.size();) {
        auto c = static_cast<Byte>(s[i++]);
        if (c < 0x80) continue;
        if (c < 0xc2 || c > 0xf4) return false;
        size_t rest = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
        if (s.size()-i < rest) return false;
        auto first = static_cast<Byte>(s[i]);
        if ((c == 0xe0 && first < 0xa0) || (c == 0xed && first >= 0xa0) ||
            (c == 0xf0 && first < 0x90) || (c == 0xf4 && first >= 0x90)) return false;
        while (rest--) if ((static_cast<Byte>(s[i++]) & 0xc0) != 0x80) return false;
    }
    return true;
}

// Проверяет допустимость имени файла.
void validate_name(string_view s) {
    if (s.empty() || s.size() > 255 || s == "." || s == ".." || !valid_utf8(s) ||
        ranges::any_of(s, [](Byte c){ return c < 32 || c == 127 || c == '/' || c == '\\'; }))
        throw Error(400, "Некорректное имя файла");
}

// Заполняет буфер случайными байтами из OpenSSL.
void random_bytes(span<Byte> out) {
    check_crypto(out.size() <= block_size && RAND_bytes(out.data(), static_cast<int>(out.size())) == 1);
}

// Генерирует случайный UUID версии 4.
Id random_id() {
    Id id{};
    random_bytes(id);
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    return id;
}

// Вычисляет SHA-256 для переданных данных.
Digest sha256(span<const Byte> bytes) {
    Sha256 hash;
    hash.add(bytes);
    return hash.finish();
}

// Вычисляет SHA-256 для переданных данных.
Digest sha256(string_view text) {
    return sha256(span(reinterpret_cast<const Byte*>(text.data()), text.size()));
}

// Сравнивает равные по длине буферы за постоянное время.
bool same_bytes(span<const Byte> a, span<const Byte> b) {
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

// Загружает 32-байтный мастер-ключ из закрытого файла.
Crypto::Crypto(const filesystem::path& path) {
    auto in = File::open(path);
    SecretBuffer<32> secret;
    in.exact(secret.bytes);
    Bytes<1> extra{};
    if (in.read(extra)) throw Error(500, "Неверная длина мастер-ключа");
    master_ = secret.bytes;
}

// Стирает мастер-ключ из памяти.
Crypto::~Crypto() { OPENSSL_cleanse(master_.data(), master_.size()); }

// Создаёт новый мастер-ключ в отдельном файле.
void Crypto::init_key(const filesystem::path& path) {
    SecretBuffer<32> secret;
    random_bytes(secret.bytes);
    auto out = File::create(path);
    out.write(secret.bytes);
    out.sync();
    out.close();
    sync_directory(path.parent_path());
}

// Возвращает хеш мастер-ключа для сверки с БД.
Digest Crypto::fingerprint() const { return sha256(master_); }

// Шифрует файл отдельным ключом и сохраняет контрольную сумму.
void Crypto::seal(string_view plaintext, File& out, Record& record) const {
    if (plaintext.size() != record.size || record.size > max_file) throw Error(413, "Недопустимый размер");
    SecretBuffer<32> file_key;
    SecretBuffer<32> wrapping_key;
    random_bytes(file_key.bytes);
    Nonce nonce{};
    random_bytes(nonce);
    // Ключ файла шифруется отдельным ключом, полученным из мастер-ключа.
    const auto aad = key_context(record);
    derive_wrapping_key(master_, aad, wrapping_key.bytes);
    random_bytes(record.key.nonce);
    AesGcm wrap(GcmMode::encrypt, wrapping_key.bytes, record.key.nonce, aad);
    wrap.update(file_key.bytes, record.key.data);
    wrap.finish_tag(record.key.tag);

    // Заголовок остаётся открытым, но учитывается при проверке тега.
    const auto header = file_header(record, nonce);
    out.write(header);
    AesGcm gcm(GcmMode::encrypt, file_key.bytes, nonce, header);
    Sha256 digest;
    Bytes<block_size> buffer{};
    while (!plaintext.empty()) {
        const auto n = min(plaintext.size(), buffer.size());
        auto block = span(reinterpret_cast<const Byte*>(plaintext.data()), n);
        digest.add(block);
        const size_t written = gcm.update(block, buffer);
        out.write(span(buffer).first(written));
        plaintext.remove_prefix(n);
    }
    Tag tag{};
    gcm.finish_tag(tag);
    out.write(tag);
    record.digest = digest.finish();
}

// Проверяет тег и хеш файла и при необходимости расшифровывает его.
void Crypto::verify(File& in, const Record& record, File* output) const {
    if (record.size > max_file) throw Error(409, "Некорректный размер");
    Bytes<header_size> header{};
    in.exact(header);
    Nonce nonce{};
    copy_n(header.begin() + nonce_offset, nonce.size(), nonce.begin());
    if (!same_bytes(header, file_header(record, nonce))) throw Error(409, "Повреждён заголовок");
    auto aad = key_context(record);
    SecretBuffer<32> file_key;
    SecretBuffer<32> wrapping_key;
    derive_wrapping_key(master_, aad, wrapping_key.bytes);
    AesGcm unwrap(GcmMode::decrypt, wrapping_key.bytes, record.key.nonce, aad);
    unwrap.update(record.key.data, file_key.bytes);
    auto wrap_tag = record.key.tag;
    unwrap.finish_tag(wrap_tag);

    AesGcm gcm(GcmMode::decrypt, file_key.bytes, nonce, header);
    Sha256 hash;
    Bytes<block_size> ciphertext{};
    SecretBuffer<block_size> plaintext;
    uint64_t remaining = record.size;
    while (remaining > 0) {
        const auto n = static_cast<size_t>(min<uint64_t>(remaining, ciphertext.size()));
        auto chunk = span(ciphertext).first(n);
        in.exact(chunk);
        const size_t written = gcm.update(chunk, plaintext.bytes);
        const auto plain_block = span(plaintext.bytes).first(written);
        hash.add(plain_block);
        if (output) output->write(plain_block);
        remaining -= n;
    }
    Tag tag{};
    in.exact(tag);
    Bytes<1> extra{};
    if (in.read(extra)) throw Error(409, "Длина файла не совпадает");
    // Сначала проверяем подлинность содержимого, затем сверяем SHA-256.
    gcm.finish_tag(tag);
    if (!same_bytes(hash.finish(), record.digest)) throw Error(409, "Контрольная сумма не совпадает");
    if (output) output->seek(0);
}
