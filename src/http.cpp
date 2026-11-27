#include "http.hpp"
#include <drogon/drogon.h>
#include <trantor/utils/ConcurrentTaskQueue.h>
#include <algorithm>
#include <atomic>
#include <charconv>
#include <fstream>
#include <iostream>
#include <iterator>

namespace ss {
namespace {
namespace d = drogon;
using Request = d::HttpRequestPtr;
using Response = d::HttpResponsePtr;
using Callback = std::function<void(const Response&)>;
using Json = Json::Value;

Response json(const Json& value, int status = 200) {
    auto reply = d::HttpResponse::newHttpJsonResponse(value);
    reply->setStatusCode(static_cast<d::HttpStatusCode>(status));
    return reply;
}
Response error(int status, const char* what) {
    static std::atomic_uint64_t sequence{0};
    Json body;
    body["code"] = status;
    body["message"] = what;
    body["request_id"] = std::to_string(sequence.fetch_add(1,std::memory_order_relaxed)+1);
    return json(body,status);
}
Response no_content() {
    auto reply = d::HttpResponse::newHttpResponse();
    reply->setStatusCode(d::k204NoContent);
    return reply;
}
void headers(const Response& reply, bool hsts) {
    reply->addHeader("Cache-Control","no-store");
    reply->addHeader("X-Content-Type-Options","nosniff");
    reply->addHeader("X-Frame-Options","DENY");
    reply->addHeader("Referrer-Policy","no-referrer");
    reply->addHeader("Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'");
    if (hsts) reply->addHeader("Strict-Transport-Security","max-age=31536000");
}
Json object(const Request& req, std::initializer_list<std::string_view> keys) {
    if (req->body().size() > 4096) throw Error(413,"JSON превышает 4 КиБ");
    auto raw = req->getJsonObject();
    if (!raw || !raw->isObject()) throw Error(400,"Некорректный JSON");
    for (const auto& key : raw->getMemberNames())
        if (std::find(keys.begin(),keys.end(),key) == keys.end() || !(*raw)[key].isString())
            throw Error(400,"Неизвестное поле или неверный тип");
    return *raw;
}
std::string required(const Json& data, const char* key) {
    if (!data.isMember(key)) throw Error(400,"Не заполнено обязательное поле");
    return data[key].asString();
}
std::int64_t integer(std::string_view text, std::int64_t max) {
    if (text.empty()) return 0;
    std::int64_t value{};
    auto [end, status] = std::from_chars(text.data(), text.data()+text.size(), value);
    if (status != std::errc{} || end != text.data()+text.size() || value < 0 || value > max)
        throw Error(400,"Некорректный числовой параметр");
    return value;
}
Json json_record(const Record& r) {
    Json data;
    data["id"] = uuid(r.id); data["name"] = r.name; data["size"] = Json::UInt64(r.size);
    data["original_name"] = r.original_name;
    data["created_at"] = Json::Int64(r.created); data["checked_at"] = Json::Int64(r.checked);
    data["last_verified_at"] = Json::Int64(r.verified); data["status"] = r.integrity;
    return data;
}
Json json_check(const CheckRecord& r) {
    Json data;
    data["id"] = uuid(r.id); data["file"] = uuid(r.file); data["checked_at"] = Json::Int64(r.checked);
    data["status"] = r.result; data["note"] = r.note;
    return data;
}
template<class RecordType, class Convert>
Json page(const std::vector<RecordType>& records, std::int64_t offset, Convert convert) {
    Json result, items(::Json::arrayValue);
    for (const auto& r : records) items.append(convert(r));
    result["items"] = std::move(items);
    if (records.size() == 100) result["next_offset"] = Json::Int64(offset+100);
    return result;
}
std::string attachment(std::string_view raw) {
    std::string name = "attachment; filename=\"download.bin\"; filename*=UTF-8''";
    static constexpr char digits[] = "0123456789ABCDEF";
    for (unsigned char c : raw) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '.' || c == '-' || c == '_') name += static_cast<char>(c);
        else { name += '%'; name += digits[c>>4]; name += digits[c&15]; }
    }
    return name;
}
class Permits {
    std::shared_ptr<std::counting_semaphore<16>> available_;
public:
    explicit Permits(int n) : available_(std::make_shared<std::counting_semaphore<16>>(n)) {}
    std::shared_ptr<void> acquire() const {
        if (!available_->try_acquire()) throw Error(429,"Сервер занят, повторите запрос");
        auto semaphore = available_;
        return std::shared_ptr<void>(semaphore.get(),[semaphore](void*){ semaphore->release(); });
    }
};
Response file_response(File file, std::string name, std::shared_ptr<void> slot,
                       std::optional<std::uint64_t> size = std::nullopt) {
    struct State { std::optional<File> file; std::shared_ptr<void> permit; };
    auto state = std::make_shared<State>(State{std::move(file),std::move(slot)});
    auto reply = d::HttpResponse::newStreamResponse([state](char* buffer,std::size_t n) {
        if (!buffer || !state->file) {
            state->file.reset(); state->permit.reset(); return std::size_t{};
        }
        try { return state->file->read({reinterpret_cast<Byte*>(buffer),n}); }
        catch (...) { std::cerr << "Ошибка чтения проверенного временного файла\n"; return std::size_t{}; }
    }, "", d::CT_APPLICATION_OCTET_STREAM);
    reply->addHeader("Content-Disposition",attachment(name));
    if (size) reply->addHeader("Content-Length",std::to_string(*size));
    return reply;
}
std::string asset(const fs::path& file) {
    if (fs::file_size(file) > 128*1024) throw Error(500,"Слишком большой файл интерфейса");
    std::ifstream in(file,std::ios::binary);
    if (!in) throw Error(500,"Файл интерфейса не найден");
    return {std::istreambuf_iterator<char>(in),{}};
}
}

void serve(Service& service, const fs::path& spool, const fs::path& web, std::uint16_t port,
           std::string origin, bool local_http) {
    private_directory(spool);
    private_directory(spool.parent_path()/"empty-web-root");
    // Only the service process uses this directory. Clear cache left after an interrupted request.
    const auto cache = spool/"tmp";
    if (fs::is_symlink(fs::symlink_status(cache))) throw Error(500,"Недопустимый HTTP кеш");
    if (fs::exists(cache)) {
        for (const auto& bucket : fs::directory_iterator(cache)) {
            if (!fs::is_directory(bucket.symlink_status())) continue;
            for (const auto& item : fs::directory_iterator(bucket.path()))
                if (fs::is_regular_file(item.symlink_status())) erase_file(item.path());
        }
    }
    const auto session_name = local_http ? "ss_dev_session" : "__Host-session";
    auto session = [session_name](const Request& req) { return req->getCookie(session_name); };
    auto check_origin = [&](const Request& req) {
        if (req->getHeader("origin") != origin) throw Error(403,"Запрос с чужого адреса");
    };
    auto identity = [&](const Request& req, bool mutates = false) {
        const auto user = service.authenticate(session(req));
        if (mutates) {
            check_origin(req);
            const auto& sent = req->getHeader("x-csrf-token");
            if (sent.size() != 64 || !equal(sha256(sent),sha256(user.csrf)))
                throw Error(403,"Проверка CSRF не пройдена");
        }
        return user;
    };
    auto cookie = [&](const Response& reply, std::string token, int age) {
        d::Cookie item(session_name,std::move(token));
        item.setPath("/"); item.setHttpOnly(true); item.setSecure(!local_http);
        item.setSameSite(d::Cookie::SameSite::kLax); item.setMaxAge(age);
        reply->addCookie(std::move(item));
    };
    Permits queue(12), downloads(4);
    trantor::ConcurrentTaskQueue workers(4,"storage");
    auto& app = d::app();
    app.setThreadNum(2).setDocumentRoot(path_utf8(spool.parent_path()/"empty-web-root"))
        .setUploadPath(path_utf8(spool)).setClientMaxBodySize(101*MiB)
        .setClientMaxMemoryBodySize(65536).setMaxConnectionNum(24)
        .setIdleConnectionTimeout(45)
        // Drogon closes on reaching the limit, counting the first request too.
        .setPipeliningRequestsNumber(2)
        .setImplicitPageEnable(false).enableServerHeader(false)
        .addListener("127.0.0.1",port);
    app.registerBeginningAdvice([port] {
        std::cout << "HTTP готов на 127.0.0.1:" << port << std::endl;
    });
    auto submit = [&](const Request& req, Callback callback, auto task) {
        // Keep a copy of the callback until the task was actually enqueued.
        try {
            auto slot = queue.acquire();
            workers.runTaskInQueue([&,req,callback,task=std::move(task),slot=std::move(slot)] {
                Response reply;
                try {
                    const auto& encoding = req->getHeader("content-encoding");
                    if (!encoding.empty() && encoding != "identity") throw Error(415,"Сжатые запросы отключены");
                    reply = task();
                } catch (const Error& e) {
                    reply = error(e.status,e.what());
                } catch (...) {
                    std::cerr << "Необработанная ошибка приложения\n";
                    reply = error(500,"Внутренняя ошибка");
                }
                headers(reply,!local_http);
                callback(reply);
            });
        } catch (const Error& e) {
            auto reply = error(e.status,e.what());
            headers(reply,!local_http);
            callback(reply);
        }
    };
    auto route = [&](const std::string& path, d::HttpMethod method, auto action) {
        app.registerHandler(path,[&,action](const Request& req, Callback&& cb) {
            submit(req,std::move(cb),[action,req]{ return action(req); });
        },{method});
    };
    auto item_route = [&](const std::string& path, d::HttpMethod method, auto action) {
        app.registerHandler(path,[&,action](const Request& req, Callback&& cb, std::string id) {
            submit(req,std::move(cb),[action,req,id=std::move(id)]{ return action(req,parse_uuid(id)); });
        },{method});
    };
    auto static_route = [&](const std::string& url, const fs::path& file, d::ContentType type) {
        auto body = asset(file);
        route(url,d::Get,[body=std::move(body),type](const Request&) {
            auto r = d::HttpResponse::newHttpResponse();
            r->setContentTypeCode(type); r->setBody(body);
            return r;
        });
    };
    static_route("/",web/"index.html",d::CT_TEXT_HTML);
    static_route("/app.css",web/"app.css",d::CT_TEXT_CSS);
    static_route("/app.js",web/"app.js",d::CT_TEXT_JAVASCRIPT);
    route("/api/auth/register",d::Post,[&](const Request& req) {
        check_origin(req);
        auto data = object(req,{"login","password"});
        service.register_user(required(data,"login"),required(data,"password"));
        Json result; result["registered"] = true;
        return json(result,201);
    });
    route("/api/auth/login",d::Post,[&](const Request& req) {
        check_origin(req);
        auto data = object(req,{"login","password"});
        auto logged = service.login(required(data,"login"),required(data,"password"),session(req));
        Json result; result["login"] = logged.identity.login; result["csrf_token"] = logged.identity.csrf;
        auto reply = json(result);
        cookie(reply,std::move(logged.token),8*3600);
        return reply;
    });
    route("/api/auth/logout",d::Post,[&](const Request& req) {
        auto user = identity(req,true);
        service.logout(session(req),user.owner);
        auto reply = no_content();
        cookie(reply,"",0);
        return reply;
    });
    route("/api/me",d::Get,[&](const Request& req) {
        auto user = identity(req);
        Json result; result["login"] = user.login; result["csrf_token"] = user.csrf;
        return json(result);
    });
    route("/api/files",d::Get,[&](const Request& req) {
        auto user = identity(req);
        Listing f;
        f.name = req->getParameter("q"); f.integrity = req->getParameter("state");
        if (!req->getParameter("sort").empty()) f.sort = req->getParameter("sort");
        f.offset = integer(req->getParameter("offset"),1000);
        f.after = integer(req->getParameter("after"),INT64_MAX);
        f.before = integer(req->getParameter("before"),INT64_MAX);
        return json(page(service.list(user.owner,f),f.offset,json_record));
    });
    route("/api/files",d::Post,[&](const Request& req) {
        auto user = identity(req,true);
        d::MultiPartParser parser;
        if (parser.parse(req) != 0 || parser.getFiles().size() != 1 ||
            !parser.getParameters().empty()) throw Error(400,"Ожидается один файл multipart");
        const auto& file = parser.getFiles().front();
        return json(json_record(service.upload(user.owner,file.getFileName(),file.fileContent())),201);
    });
    item_route("/api/files/{1}/download",d::Get,[&](const Request& req,const Id& id) {
        auto user = identity(req);
        auto permit = downloads.acquire();
        auto result = service.download(user.owner,id);
        return file_response(std::move(result.file),std::move(result.name),std::move(permit),result.size);
    });
    item_route("/api/files/{1}/verify",d::Post,[&](const Request& req,const Id& id) {
        return json(json_record(service.verify(identity(req,true).owner,id)));
    });
    route("/api/files/verify-all",d::Post,[&](const Request& req) {
        return json(page(service.verify_all(identity(req,true).owner),0,json_record));
    });
    item_route("/api/files/{1}",d::Patch,[&](const Request& req,const Id& id) {
        auto user = identity(req,true);
        return json(json_record(service.rename(user.owner,id,required(object(req,{"name"}),"name"))));
    });
    item_route("/api/files/{1}",d::Delete,[&](const Request& req,const Id& id) {
        service.remove(identity(req,true).owner,id);
        return no_content();
    });
    route("/api/audit",d::Get,[&](const Request& req) {
        auto offset = integer(req->getParameter("offset"),10000);
        return json(page(service.audits(identity(req).owner,offset),offset,[](const Audit& a) {
            Json j; j["event"] = a.event; j["result"] = a.outcome;
            j["file"] = a.file; j["time"] = Json::Int64(a.time); return j;
        }));
    });
    route("/api/registry",d::Post,[&](const Request& req) {
        auto user = identity(req,true);
        auto j = object(req,{"file","note"});
        return json(json_check(service.archive(user.owner,parse_uuid(required(j,"file")),required(j,"note"))),201);
    });
    route("/api/registry",d::Get,[&](const Request& req) {
        auto user = identity(req);
        auto offset = integer(req->getParameter("offset"),1000);
        return json(page(service.checks(user.owner,req->getParameter("report")=="1",
                            req->getParameter("state"),req->getParameter("sort")!="oldest",
                            static_cast<std::size_t>(offset)),offset,json_check));
    });
    item_route("/api/registry/{1}",d::Get,[&](const Request& req,const Id& id) {
        return json(json_check(service.find_check(identity(req).owner,id)));
    });
    item_route("/api/registry/{1}",d::Patch,[&](const Request& req,const Id& id) {
        auto user = identity(req,true);
        service.edit_check(user.owner,id,required(object(req,{"note"}),"note"));
        return no_content();
    });
    item_route("/api/registry/{1}",d::Delete,[&](const Request& req,const Id& id) {
        service.edit_check(identity(req,true).owner,id,std::nullopt);
        return no_content();
    });
    route("/api/report",d::Post,[&](const Request& req) {
        auto user = identity(req,true);
        auto j = object(req,{"state"});
        Json result; result["count"] = Json::UInt64(service.make_report(user.owner,required(j,"state")));
        return json(result,201);
    });
    route("/api/report",d::Get,[&](const Request& req) {
        auto user = identity(req);
        auto permit = downloads.acquire();
        return file_response(service.report(user.owner),"integrity.ssrp",std::move(permit));
    });
    try { app.run(); }
    catch (...) { workers.stop(); throw; }
    workers.stop();
}
}
