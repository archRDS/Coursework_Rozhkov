#pragma once
#include "service.hpp"

// Настраивает HTTP-сервер и подключает маршруты.
void serve(Service&, const std::filesystem::path& spool, const std::filesystem::path& web, std::uint16_t port,
           std::string origin, bool local_http);
