#pragma once
#include "service.hpp"

namespace ss {
void serve(Service&, const fs::path& spool, const fs::path& web, std::uint16_t port,
           std::string origin, bool local_http);
}
