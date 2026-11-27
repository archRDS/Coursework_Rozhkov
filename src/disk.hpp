#pragma once
#include "types.hpp"
#include <cstdio>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <span>

namespace ss {
namespace fs = std::filesystem;
struct IoError : Error { using Error::Error; };
class File {
    std::unique_ptr<std::FILE, decltype(&std::fclose)> file_{nullptr, std::fclose};
public:
    explicit File(std::FILE* file);
    File(File&&) noexcept = default;
    File& operator=(File&&) noexcept = default;
    static File create(const fs::path&);
    static File open(const fs::path&);
    static File scratch(const fs::path&);
    std::size_t read(std::span<Byte>);
    void exact(std::span<Byte>);
    void write(std::span<const Byte>);
    void seek(std::uint64_t);
    void sync();
    void close();
};
void private_directory(const fs::path&);
void sync_directory(const fs::path&);
void publish(const fs::path& stage, const fs::path& dest);
void replace_file(const fs::path& stage, const fs::path& dest);
void erase_file(const fs::path&);
std::string path_utf8(const fs::path&);
class ProcessLock {
    std::intptr_t handle_{};
public:
    explicit ProcessLock(const fs::path&);
    ~ProcessLock();
    ProcessLock(const ProcessLock&) = delete;
    ProcessLock& operator=(const ProcessLock&) = delete;
};
}
