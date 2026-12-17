#include "http.hpp"
#include <charconv>
#include <iostream>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/stat.h>
#endif
#ifdef __APPLE__
#include <mach-o/dyld.h>
#include <vector>
#endif

using namespace std;

// Ищет закрытый файл SQL рядом с программой.
static filesystem::path query_file([[maybe_unused]] const filesystem::path& invoked_path) {
#ifdef _WIN32
    wstring path(32768, L'\0');
    const auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    if (length == 0 || length == path.size())
        throw Error(500, "Не удалось определить путь к программе");
    path.resize(length);
    auto executable = filesystem::path(path);
#elif defined(__APPLE__)
    uint32_t size = 1024;
    vector<char> path(size);
    if (_NSGetExecutablePath(path.data(), &size) != 0) {
        path.resize(size);
        if (_NSGetExecutablePath(path.data(), &size) != 0)
            throw Error(500, "Не удалось определить путь к программе");
    }
    auto executable = filesystem::canonical(path.data());
#else
    error_code error;
    auto executable = filesystem::read_symlink("/proc/self/exe", error);
    if (error) executable = filesystem::absolute(invoked_path);
#endif
    const auto file = executable.parent_path() / ".queries.sql";
    if (!filesystem::is_regular_file(file))
        throw Error(500, "Поместите закрытый файл .queries.sql рядом с программой");
    return file;
}

// Разбирает параметры запуска и выполняет нужную команду.
static int run(int argc, filesystem::path::value_type** argv) {
    // Files created by the HTTP adapter inherit this mask.
#ifndef _WIN32
    umask(0077);
#endif
    try {
        const auto command = argc > 1 ? path_utf8(filesystem::path(argv[1])) : "";
        if (argc == 4 && command == "init") {
            Service::initialize(filesystem::path(argv[2]),filesystem::path(argv[3]),query_file(argv[0]));
            cout << "Хранилище инициализировано\n";
            return 0;
        }
        if (argc != 7 || command != "serve") {
            cerr << "securestorage init DATA MASTER_KEY\n"
                      << "securestorage serve DATA MASTER_KEY WEB PORT PUBLIC_ORIGIN\n";
            return 2;
        }
        auto data = filesystem::absolute(filesystem::path(argv[2]));
        auto key = filesystem::path(argv[3]);
        auto web = filesystem::path(argv[4]);
        unsigned port{};
        const auto raw = path_utf8(filesystem::path(argv[5]));
        auto [end,status] = from_chars(raw.data(),raw.data()+raw.size(),port);
        if (status != errc{} || end != raw.data()+raw.size() || port == 0 || port > 65535)
            throw Error(400,"Недопустимый порт");
        auto origin = path_utf8(filesystem::path(argv[6]));
        const bool local = origin == "http://127.0.0.1:"+to_string(port);
        if (!local && (!origin.starts_with("https://") || origin.size() <= 8 ||
                       origin.find_first_of("/?#@ \t\r\n",8) != origin.npos))
            throw Error(400,"Используйте HTTPS origin или точный локальный адрес для разработки");
        Service service(data,key,query_file(argv[0]));
        cout << "SecureStorage, порт " << port << endl;
        serve(service,data/"http-spool",web,static_cast<uint16_t>(port),origin,local);
        return 0;
    } catch (const Error& error) {
        cerr << error.what() << '\n';
    } catch (const filesystem::filesystem_error& error) {
        cerr << "Ошибка файловой системы: " << error.code().message() << '\n';
    } catch (const exception&) {
        cerr << "Не удалось запустить хранилище\n";
    }
    return 1;
}
#ifdef _WIN32
// Получает аргументы Windows в Unicode.
int wmain(int argc, wchar_t** argv) { return run(argc, argv); }
#else
// Получает аргументы запуска Linux и macOS.
int main(int argc, char** argv) { return run(argc, argv); }
#endif
