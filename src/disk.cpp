#include "disk.hpp"
#include "crypto.hpp"
#include <cerrno>
#include <system_error>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <fcntl.h>
#include <io.h>
#include <sddl.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace ss {
namespace {
[[noreturn]] void disk_error() {
    if (errno == ENOSPC) throw IoError(507, "Недостаточно места на диске");
    throw IoError(500, "Ошибка файловой операции");
}
#ifdef _WIN32
std::FILE* open_file(const fs::path& path, bool create) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | (create ? GENERIC_WRITE : 0),
        FILE_SHARE_READ, nullptr, create ? CREATE_NEW : OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        auto error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND)
            throw Error(404, "Файл отсутствует");
        if (error == ERROR_DISK_FULL) throw Error(507, "Недостаточно места на диске");
        throw Error(500, "Не удалось открыть файл");
    }
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
        info.nNumberOfLinks != 1) {
        CloseHandle(h);
        throw Error(500, "Файл имеет недопустимый тип");
    }
    int fd = _open_osfhandle(reinterpret_cast<intptr_t>(h), _O_BINARY | (create ? _O_RDWR : _O_RDONLY));
    if (fd < 0) { CloseHandle(h); disk_error(); }
    auto* file = _fdopen(fd, create ? "w+b" : "rb");
    if (!file) { _close(fd); disk_error(); }
    return file;
}
#else
std::FILE* open_file(const fs::path& path, bool create) {
    const int flags = create ? O_RDWR | O_CREAT | O_EXCL : O_RDONLY;
    const int fd = ::open(path.c_str(), flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (fd < 0) {
        if (errno == ENOENT) throw Error(404, "Файл отсутствует");
        disk_error();
    }
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0077) || st.st_nlink != 1) {
        ::close(fd);
        throw Error(500, "Недопустимые права или тип файла");
    }
    auto* file = fdopen(fd, create ? "w+b" : "rb");
    if (!file) { ::close(fd); disk_error(); }
    return file;
}
#endif
}
File::File(std::FILE* file) : file_(file, std::fclose) { if (!file) disk_error(); }
File File::create(const fs::path& p) { return File(open_file(p, true)); }
File File::open(const fs::path& p) { return File(open_file(p, false)); }
File File::scratch(const fs::path& directory) {
#ifdef _WIN32
    auto path = directory / (uuid(random_id()) + ".tmp");
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE, 0,
        nullptr, CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (h == INVALID_HANDLE_VALUE) throw Error(500, "Не удалось создать временный файл");
    int fd = _open_osfhandle(reinterpret_cast<intptr_t>(h), _O_BINARY | _O_RDWR);
    if (fd < 0) { CloseHandle(h); disk_error(); }
    auto* file = _fdopen(fd, "w+b");
    if (!file) { _close(fd); disk_error(); }
    return File(file);
#else
    auto pattern = (directory / "download-XXXXXX").string();
    int fd = mkostemp(pattern.data(), O_CLOEXEC);
    if (fd < 0) disk_error();
    if (::unlink(pattern.c_str()) != 0) { ::close(fd); disk_error(); }
    auto* file = fdopen(fd, "w+b");
    if (!file) { ::close(fd); disk_error(); }
    return File(file);
#endif
}
std::size_t File::read(std::span<Byte> b) {
    auto n = std::fread(b.data(), 1, b.size(), file_.get());
    if (n != b.size() && std::ferror(file_.get())) disk_error();
    return n;
}
void File::exact(std::span<Byte> b) {
    if (read(b) != b.size()) throw Error(409, "Файл усечён");
}
void File::write(std::span<const Byte> b) {
    if (!b.empty() && std::fwrite(b.data(), 1, b.size(), file_.get()) != b.size()) disk_error();
}
void File::seek(std::uint64_t offset) {
#ifdef _WIN32
    if (_fseeki64(file_.get(), static_cast<std::int64_t>(offset), SEEK_SET) != 0) disk_error();
#else
    if (fseeko(file_.get(), static_cast<off_t>(offset), SEEK_SET) != 0) disk_error();
#endif
}
void File::sync() {
    if (std::fflush(file_.get()) != 0) disk_error();
#ifdef _WIN32
    if (_commit(_fileno(file_.get())) != 0) disk_error();
#else
    if (fsync(fileno(file_.get())) != 0) disk_error();
#endif
}
void File::close() {
    if (file_ && std::fclose(file_.release()) != 0) disk_error();
}
void private_directory(const fs::path& path) {
#ifdef _WIN32
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)", SDDL_REVISION_1, &descriptor, nullptr))
        throw Error(500, "Не удалось создать правила доступа к каталогу");
    SECURITY_ATTRIBUTES sa{sizeof(sa), descriptor, FALSE};
    auto made = CreateDirectoryW(path.c_str(), &sa);
    auto error = GetLastError();
    LocalFree(descriptor);
    auto attrs = GetFileAttributesW(path.c_str());
    if ((!made && error != ERROR_ALREADY_EXISTS) || attrs == INVALID_FILE_ATTRIBUTES ||
        !(attrs & FILE_ATTRIBUTE_DIRECTORY) || (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
        throw Error(500, "Недопустимый каталог данных");
#else
    if (::mkdir(path.c_str(), 0700) != 0 && errno != EEXIST) disk_error();
    struct stat st{};
    if (lstat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 0077))
        throw Error(500, "Каталог данных должен принадлежать процессу и иметь права 0700");
#endif
}
void sync_directory(const fs::path& path) {
#ifndef _WIN32
    const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) disk_error();
    const auto result = fsync(fd);
    const auto saved = errno;
    ::close(fd);
    if (result != 0) { errno = saved; disk_error(); }
#else
    (void)path;
#endif
}
void publish(const fs::path& stage, const fs::path& dest) {
#ifdef _WIN32
    if (!MoveFileExW(stage.c_str(), dest.c_str(), MOVEFILE_WRITE_THROUGH))
        throw Error(500, "Не удалось опубликовать файл");
#else
    // link fails if the destination already exists; both paths use the same directory.
    if (::link(stage.c_str(), dest.c_str()) != 0) disk_error();
    if (::unlink(stage.c_str()) != 0) disk_error();
    sync_directory(dest.parent_path());
#endif
}
void replace_file(const fs::path& stage, const fs::path& dest) {
#ifdef _WIN32
    if (!MoveFileExW(stage.c_str(), dest.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        throw Error(500, "Не удалось заменить бинарный реестр");
#else
    if (::rename(stage.c_str(), dest.c_str()) != 0) disk_error();
    sync_directory(dest.parent_path());
#endif
}
void erase_file(const fs::path& path) {
    std::error_code error;
    fs::remove(path, error);
    if (error) throw Error(500, "Не удалось удалить файл");
    sync_directory(path.parent_path());
}
std::string path_utf8(const fs::path& path) {
    auto bytes = path.u8string();
    return {bytes.begin(), bytes.end()};
}
ProcessLock::ProcessLock(const fs::path& path) {
#ifdef _WIN32
    auto h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) throw Error(503, "Хранилище уже открыто");
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(h);
        throw Error(500, "Недопустимый файл блокировки");
    }
    handle_ = reinterpret_cast<std::intptr_t>(h);
#else
    int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) disk_error();
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        ::close(fd);
        throw Error(503, "Хранилище уже открыто");
    }
    handle_ = fd;
#endif
}
ProcessLock::~ProcessLock() {
#ifdef _WIN32
    CloseHandle(reinterpret_cast<HANDLE>(handle_));
#else
    ::close(static_cast<int>(handle_));
#endif
}
}
