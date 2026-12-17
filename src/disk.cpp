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

using namespace std;

// Сообщает об ошибке работы с диском.
[[noreturn]] static void disk_error() {
    if (errno == ENOSPC) throw IoError(507, "Недостаточно места на диске");
    throw IoError(500, "Ошибка файловой операции");
}
#ifdef _WIN32
// Открывает обычный файл с проверкой типа и прав доступа.
static FILE* open_file(const filesystem::path& path, bool create) {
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
// Открывает обычный файл с проверкой типа и прав доступа.
static FILE* open_file(const filesystem::path& path, bool create) {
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
// Принимает открытый файл под управление.
File::File(FILE* file) : file_(file, fclose) { if (!file) disk_error(); }

// Создаёт новый файл.
File File::create(const filesystem::path& p) { return File(open_file(p, true)); }

// Открывает существующий файл для чтения.
File File::open(const filesystem::path& p) { return File(open_file(p, false)); }

// Создаёт временный файл, который удаляется автоматически.
File File::scratch(const filesystem::path& directory) {
#ifdef _WIN32
    auto path = directory / (uuid(random_id()) + ".tmp");
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE, 0,
        nullptr, CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    if (h == INVALID_HANDLE_VALUE) throw Error(500, "Не удалось создать временный файл");
    int fd = _open_osfhandle(reinterpret_cast<intptr_t>(h), _O_BINARY | _O_RDWR);
    if (fd < 0) { CloseHandle(h); disk_error(); }
    auto* file = _fdopen(fd, "w+b");
    if (!file) { _close(fd); disk_error(); }

    // Принимает открытый файл под управление.
    return File(file);
#else
    auto path = directory / ("download-" + uuid(random_id()));
    auto file = File::create(path);
    if (::unlink(path.c_str()) != 0) disk_error();
    return file;
#endif
}

// Читает данные и возвращает число прочитанных байт.
size_t File::read(span<Byte> b) {
    auto n = fread(b.data(), 1, b.size(), file_.get());
    if (n != b.size() && ferror(file_.get())) disk_error();
    return n;
}

// Читает ровно столько байт, сколько ожидает вызывающий код.
void File::exact(span<Byte> b) {
    if (read(b) != b.size()) throw Error(409, "Файл усечён");
}

// Записывает переданный блок байт.
void File::write(span<const Byte> b) {
    if (!b.empty() && fwrite(b.data(), 1, b.size(), file_.get()) != b.size()) disk_error();
}

// Перемещает позицию чтения или записи.
void File::seek(uint64_t offset) {
#ifdef _WIN32
    if (_fseeki64(file_.get(), static_cast<int64_t>(offset), SEEK_SET) != 0) disk_error();
#else
    if (fseeko(file_.get(), static_cast<off_t>(offset), SEEK_SET) != 0) disk_error();
#endif
}

// Сбрасывает буферы файла на диск.
void File::sync() {
    if (fflush(file_.get()) != 0) disk_error();
#ifdef _WIN32
    if (_commit(_fileno(file_.get())) != 0) disk_error();
#else
    if (fsync(fileno(file_.get())) != 0) disk_error();
#endif
}

// Закрывает файл с проверкой ошибок.
void File::close() {
    if (file_ && fclose(file_.release()) != 0) disk_error();
}

// Создаёт закрытый каталог и проверяет его тип.
void private_directory(const filesystem::path& path) {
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

// Сохраняет изменения каталога там, где это требуется.
void sync_directory(const filesystem::path& path) {
#ifndef _WIN32
    const int fd = ::open(path.c_str(), O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) disk_error();
    const auto result = fsync(fd);
    const auto saved = errno;

    // Закрывает файл с проверкой ошибок.
    ::close(fd);
    if (result != 0) { errno = saved; disk_error(); }
#else
    (void)path;
#endif
}

// Переносит готовый файл на постоянное место без перезаписи.
void publish(const filesystem::path& stage, const filesystem::path& dest) {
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

// Атомарно заменяет существующий файл.
void replace_file(const filesystem::path& stage, const filesystem::path& dest) {
#ifdef _WIN32
    if (!MoveFileExW(stage.c_str(), dest.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        throw Error(500, "Не удалось заменить бинарный реестр");
#else
    if (::rename(stage.c_str(), dest.c_str()) != 0) disk_error();
    sync_directory(dest.parent_path());
#endif
}

// Удаляет файл и сохраняет изменение каталога.
void erase_file(const filesystem::path& path) {
    error_code error;
    filesystem::remove(path, error);
    if (error) throw Error(500, "Не удалось удалить файл");
    sync_directory(path.parent_path());
}

// Возвращает путь в кодировке UTF-8.
string path_utf8(const filesystem::path& path) {
    auto bytes = path.u8string();
    return {bytes.begin(), bytes.end()};
}

// Захватывает блокировку каталога.
ProcessLock::ProcessLock(const filesystem::path& path) {
#ifdef _WIN32
    auto h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                        FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) throw Error(503, "Хранилище уже открыто");
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(h, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(h);
        throw Error(500, "Недопустимый файл блокировки");
    }
    handle_ = reinterpret_cast<intptr_t>(h);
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

// Освобождает блокировку каталога.
ProcessLock::~ProcessLock() {
#ifdef _WIN32
    CloseHandle(reinterpret_cast<HANDLE>(handle_));
#else
    // Закрывает файл с проверкой ошибок.
    ::close(static_cast<int>(handle_));
#endif
}
