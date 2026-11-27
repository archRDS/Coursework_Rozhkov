#include "http.hpp"
#include <charconv>
#include <iostream>
#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace {
int run(int argc, std::filesystem::path::value_type** argv) {
    // File and directory creation by SQLite and the HTTP adapter inherits this mask.
#ifndef _WIN32
    umask(0077);
#endif
    using namespace ss;
    try {
        const auto command = argc > 1 ? path_utf8(fs::path(argv[1])) : "";
        if (argc == 4 && command == "init") {
            Service::initialize(fs::path(argv[2]),fs::path(argv[3]));
            std::cout << "Хранилище инициализировано\n";
            return 0;
        }
        if (argc != 7 || command != "serve") {
            std::cerr << "securestorage init DATA MASTER_KEY\n"
                      << "securestorage serve DATA MASTER_KEY WEB PORT PUBLIC_ORIGIN\n";
            return 2;
        }
        auto data = fs::absolute(fs::path(argv[2]));
        auto key = fs::path(argv[3]);
        auto web = fs::path(argv[4]);
        unsigned port{};
        const auto raw = path_utf8(fs::path(argv[5]));
        auto [end,status] = std::from_chars(raw.data(),raw.data()+raw.size(),port);
        if (status != std::errc{} || end != raw.data()+raw.size() || port == 0 || port > 65535)
            throw Error(400,"Недопустимый порт");
        auto origin = path_utf8(fs::path(argv[6]));
        const bool local = origin == "http://127.0.0.1:"+std::to_string(port);
        if (!local && (!origin.starts_with("https://") || origin.size() <= 8 ||
                       origin.find_first_of("/?#@ \t\r\n",8) != origin.npos))
            throw Error(400,"Используйте HTTPS origin или точный локальный адрес для разработки");
        Service service(data,key);
        std::cout << "SecureStorage, порт " << port << std::endl;
        serve(service,data/"http-spool",web,static_cast<std::uint16_t>(port),origin,local);
        return 0;
    } catch (const Error& error) {
        std::cerr << error.what() << '\n';
    } catch (const fs::filesystem_error& error) {
        std::cerr << "Ошибка файловой системы: " << error.code().message() << '\n';
    } catch (const std::exception&) {
        std::cerr << "Не удалось запустить хранилище\n";
    }
    return 1;
}
}
#ifdef _WIN32
int wmain(int argc, wchar_t** argv) { return run(argc, argv); }
#else
int main(int argc, char** argv) { return run(argc, argv); }
#endif
