#pragma once
#include "types.hpp"
#include <cstdio>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>

// Обозначает ошибку файловой операции.
struct IoError : Error { using Error::Error; };

// Управляет открытым файлом и закрывает его автоматически.
class File {
    std::unique_ptr<std::FILE, decltype(&std::fclose)> file_{nullptr, std::fclose};
public:
    // Принимает открытый файл под управление.
    explicit File(std::FILE* file);

    // Передаёт открытый файл другому объекту.
    File(File&&) noexcept = default;

    // Принимает открытый файл при перемещающем присваивании.
    File& operator=(File&&) noexcept = default;

    // Создаёт новый файл.
    static File create(const std::filesystem::path&);

    // Открывает существующий файл для чтения.
    static File open(const std::filesystem::path&);

    // Создаёт временный файл, который удаляется автоматически.
    static File scratch(const std::filesystem::path&);

    // Читает данные и возвращает число прочитанных байт.
    std::size_t read(std::span<Byte>);

    // Читает ровно столько байт, сколько ожидает вызывающий код.
    void exact(std::span<Byte>);

    // Записывает переданный блок байт.
    void write(std::span<const Byte>);

    // Перемещает позицию чтения или записи.
    void seek(std::uint64_t);

    // Сбрасывает буферы файла на диск.
    void sync();

    // Закрывает файл с проверкой ошибок.
    void close();
};

// Создаёт закрытый каталог и проверяет его тип.
void private_directory(const std::filesystem::path&);

// Сохраняет изменения каталога там, где это требуется.
void sync_directory(const std::filesystem::path&);

// Переносит готовый файл на постоянное место без перезаписи.
void publish(const std::filesystem::path& stage, const std::filesystem::path& dest);

// Атомарно заменяет существующий файл.
void replace_file(const std::filesystem::path& stage, const std::filesystem::path& dest);

// Удаляет файл и сохраняет изменение каталога.
void erase_file(const std::filesystem::path&);

// Возвращает путь в кодировке UTF-8.
std::string path_utf8(const std::filesystem::path&);

// Разрешает работать с каталогом только одному процессу.
class ProcessLock {
    std::intptr_t handle_{};
public:
    // Захватывает блокировку каталога.
    explicit ProcessLock(const std::filesystem::path&);

    // Освобождает блокировку каталога.
    ~ProcessLock();

    // Запрещает копирование объекта.
    ProcessLock(const ProcessLock&) = delete;
    // Запрещает копирующее присваивание.
    ProcessLock& operator=(const ProcessLock&) = delete;
};
