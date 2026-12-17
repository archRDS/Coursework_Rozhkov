#include "http.hpp"
#include <drogon/drogon.h>
#include <trantor/utils/ConcurrentTaskQueue.h>
#include <algorithm>
#include <atomic>
#include <charconv>
#include <fstream>
#include <iostream>
#include <iterator>

using namespace std;

using Request = drogon::HttpRequestPtr;
using Response = drogon::HttpResponsePtr;
using Callback = function<void(const Response&)>;
using JsonValue = Json::Value;

// Создаёт HTTP-ответ с данными JSON.
static Response json(const JsonValue& value, int status = 200) {
    auto reply = drogon::HttpResponse::newHttpJsonResponse(value);
    reply->setStatusCode(static_cast<drogon::HttpStatusCode>(status));
    return reply;
}

// Создаёт ответ с ошибкой и номером запроса.
static Response error(int status, const char* what) {
    static atomic_uint64_t sequence{0};
    JsonValue body;
    body["code"] = status;
    body["message"] = what;
    body["request_id"] = to_string(sequence.fetch_add(1,memory_order_relaxed)+1);
    return json(body,status);
}

// Возвращает пустой ответ после успешного действия.
static Response no_content() {
    auto reply = drogon::HttpResponse::newHttpResponse();
    reply->setStatusCode(drogon::k204NoContent);
    return reply;
}

// Добавляет защитные HTTP-заголовки.
static void headers(const Response& reply, bool hsts) {
    reply->addHeader("Cache-Control","no-store");
    reply->addHeader("X-Content-Type-Options","nosniff");
    reply->addHeader("X-Frame-Options","DENY");
    reply->addHeader("Referrer-Policy","no-referrer");
    reply->addHeader("Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; "
        "form-action 'self'; frame-ancestors 'none'");
    if (hsts) reply->addHeader("Strict-Transport-Security","max-age=31536000");
}

// Проверяет размер и допустимые поля JSON.
static JsonValue object(const Request& req, initializer_list<string_view> keys) {
    if (req->body().size() > 4096) throw Error(413,"JSON превышает 4 КиБ");
    auto raw = req->getJsonObject();
    if (!raw || !raw->isObject()) throw Error(400,"Некорректный JSON");
    for (const auto& key : raw->getMemberNames())
        if (find(keys.begin(),keys.end(),key) == keys.end() || !(*raw)[key].isString())
            throw Error(400,"Неизвестное поле или неверный тип");
    return *raw;
}

// Читает обязательное поле JSON.
static string required(const JsonValue& data, const char* key) {
    if (!data.isMember(key)) throw Error(400,"Не заполнено обязательное поле");
    return data[key].asString();
}

// Проверяет и читает число из параметра запроса.
static int64_t integer(string_view text, int64_t max) {
    if (text.empty()) return 0;
    int64_t value{};
    auto [end, status] = from_chars(text.data(), text.data()+text.size(), value);
    if (status != errc{} || end != text.data()+text.size() || value < 0 || value > max)
        throw Error(400,"Некорректный числовой параметр");
    return value;
}

// Готовит данные о файле для интерфейса.
static JsonValue json_record(const Record& r) {
    JsonValue data;
    data["id"] = uuid(r.id); data["name"] = r.name; data["size"] = Json::UInt64(r.size);
    data["original_name"] = r.original_name;
    data["created_at"] = Json::Int64(r.created); data["checked_at"] = Json::Int64(r.checked);
    data["last_verified_at"] = Json::Int64(r.verified); data["status"] = r.integrity;
    return data;
}

// Готовит запись проверки для интерфейса.
static JsonValue json_check(const CheckRecord& r) {
    JsonValue data;
    data["id"] = uuid(r.id); data["file"] = uuid(r.file); data["checked_at"] = Json::Int64(r.checked);
    data["status"] = r.result; data["note"] = r.note;
    return data;
}
// Готовит страницу результатов и смещение следующей страницы.
template<class RecordType, class Convert>
static JsonValue page(const vector<RecordType>& records, int64_t offset, Convert convert) {
    JsonValue result, items(::Json::arrayValue);
    for (const auto& r : records) items.append(convert(r));
    result["items"] = move(items);
    if (records.size() == 100) result["next_offset"] = Json::Int64(offset+100);
    return result;
}

// Кодирует имя файла для заголовка скачивания.
static string attachment(string_view raw) {
    string name = "attachment; filename=\"download.bin\"; filename*=UTF-8''";
    static constexpr char digits[] = "0123456789ABCDEF";
    for (unsigned char c : raw) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '.' || c == '-' || c == '_') name += static_cast<char>(c);
        else { name += '%'; name += digits[c>>4]; name += digits[c&15]; }
    }
    return name;
}

// Ограничивает число активных задач или скачиваний.
class Permits {
    shared_ptr<counting_semaphore<16>> available_;
public:
    // Задаёт доступное число одновременных операций.
    explicit Permits(int n) : available_(make_shared<counting_semaphore<16>>(n)) {}

    // Занимает место до завершения операции.
    shared_ptr<void> acquire() const {
        if (!available_->try_acquire()) throw Error(429,"Сервер занят, повторите запрос");
        auto semaphore = available_;
        return shared_ptr<void>(semaphore.get(),[semaphore](void*){ semaphore->release(); });
    }
};

// Передаёт содержимое открытого файла по частям.
static Response file_response(File file, string name, shared_ptr<void> slot,
                       optional<uint64_t> size = nullopt) {
    // Хранит открытый файл и разрешение на время скачивания.
    struct State { optional<File> file; shared_ptr<void> permit; };
    auto state = make_shared<State>(State{move(file),move(slot)});
    auto reply = drogon::HttpResponse::newStreamResponse([state](char* buffer,size_t n) {
        if (!buffer || !state->file) {
            state->file.reset(); state->permit.reset(); return size_t{};
        }
        try { return state->file->read({reinterpret_cast<Byte*>(buffer),n}); }
        catch (...) { cerr << "Ошибка чтения проверенного временного файла\n"; return size_t{}; }
    }, "", drogon::CT_APPLICATION_OCTET_STREAM);
    reply->addHeader("Content-Disposition",attachment(name));
    if (size) reply->addHeader("Content-Length",to_string(*size));
    return reply;
}

// Читает файл интерфейса в пределах заданного размера.
static string asset(const filesystem::path& file, uintmax_t size_limit) {
    if (filesystem::file_size(file) > size_limit) throw Error(500,"Слишком большой файл интерфейса");
    ifstream in(file,ios::binary);
    if (!in) throw Error(500,"Файл интерфейса не найден");
    return {istreambuf_iterator<char>(in),{}};
}

// Настраивает HTTP-сервер и подключает маршруты.
void serve(Service& service, const filesystem::path& spool, const filesystem::path& web, uint16_t port,
           string origin, bool local_http) {
    private_directory(spool);
    private_directory(spool.parent_path()/"empty-web-root");
    // Only the service process uses this directory. Clear cache left after an interrupted request.
    const auto cache = spool/"tmp";
    if (filesystem::is_symlink(filesystem::symlink_status(cache))) throw Error(500,"Недопустимый HTTP кеш");
    if (filesystem::exists(cache)) {
        for (const auto& bucket : filesystem::directory_iterator(cache)) {
            if (!filesystem::is_directory(bucket.symlink_status())) continue;
            for (const auto& item : filesystem::directory_iterator(bucket.path()))
                if (filesystem::is_regular_file(item.symlink_status())) erase_file(item.path());
        }
    }
    const auto session_name = local_http ? "ss_dev_session" : "__Host-session";

    // Получает токен сессии из cookie.
    auto session = [session_name](const Request& req) { return req->getCookie(session_name); };

    // Сверяет адрес источника запроса.
    auto check_origin = [&](const Request& req) {
        if (req->getHeader("origin") != origin) throw Error(403,"Запрос с чужого адреса");
    };

    // Проверяет вход и CSRF при изменении данных.
    auto identity = [&](const Request& req, bool mutates = false) {
        const auto user = service.authenticate(session(req));
        if (mutates) {
            check_origin(req);
            const auto& sent = req->getHeader("x-csrf-token");
            if (sent.size() != 64 || !same_bytes(sha256(sent),sha256(user.csrf)))
                throw Error(403,"Проверка CSRF не пройдена");
        }
        return user;
    };

    // Устанавливает защищённые параметры cookie.
    auto cookie = [&](const Response& reply, string token, int age) {
        drogon::Cookie item(session_name,move(token));
        item.setPath("/"); item.setHttpOnly(true); item.setSecure(!local_http);
        item.setSameSite(drogon::Cookie::SameSite::kLax); item.setMaxAge(age);
        reply->addCookie(move(item));
    };
    Permits queue(12), downloads(4);
    trantor::ConcurrentTaskQueue workers(4,"storage");
    auto& app = drogon::app();
    app.setThreadNum(2).setDocumentRoot(path_utf8(spool.parent_path()/"empty-web-root"))
        .setUploadPath(path_utf8(spool)).setClientMaxBodySize(101*MiB)
        .setClientMaxMemoryBodySize(65536).setMaxConnectionNum(24)
        .setIdleConnectionTimeout(45)
        // Drogon closes on reaching the limit, counting the first request too.
        .setPipeliningRequestsNumber(2)
        .setImplicitPageEnable(false).enableServerHeader(false)
        .addListener("127.0.0.1",port);
    app.registerBeginningAdvice([port] {
        cout << "HTTP готов на 127.0.0.1:" << port << endl;
    });

    // Ставит запрос в очередь и обрабатывает ошибки.
    auto submit = [&](const Request& req, Callback callback, auto task) {
        // Keep a copy of the callback until the task was actually enqueued.
        try {
            auto slot = queue.acquire();
            workers.runTaskInQueue([&,req,callback,task=move(task),slot=move(slot)] {
                Response reply;
                try {
                    const auto& encoding = req->getHeader("content-encoding");
                    if (!encoding.empty() && encoding != "identity") throw Error(415,"Сжатые запросы отключены");
                    reply = task();
                } catch (const Error& e) {
                    reply = error(e.status,e.what());
                } catch (...) {
                    cerr << "Необработанная ошибка приложения\n";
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

    // Добавляет маршрут без идентификатора.
    auto route = [&](const string& path, drogon::HttpMethod method, auto action) {
        app.registerHandler(path,[&,action](const Request& req, Callback&& cb) {
            submit(req,move(cb),[action,req]{ return action(req); });
        },{method});
    };

    // Добавляет маршрут с проверкой UUID.
    auto item_route = [&](const string& path, drogon::HttpMethod method, auto action) {
        app.registerHandler(path,[&,action](const Request& req, Callback&& cb, string id) {
            submit(req,move(cb),[action,req,id=move(id)]{ return action(req,parse_uuid(id)); });
        },{method});
    };

    // Добавляет маршрут для файла интерфейса.
    auto static_route = [&](const string& url, const filesystem::path& file, drogon::ContentType type,
                            uintmax_t size_limit = 128*1024) {
        auto body = asset(file, size_limit);
        route(url,drogon::Get,[body=move(body),type](const Request&) {
            auto r = drogon::HttpResponse::newHttpResponse();
            r->setContentTypeCode(type); r->setBody(body);
            return r;
        });
    };
    static_route("/",web/"index.html",drogon::CT_TEXT_HTML);
    static_route("/app.css",web/"app.css",drogon::CT_TEXT_CSS);
    static_route("/app.js",web/"app.js",drogon::CT_TEXT_JAVASCRIPT);
    static_route("/report-pdf.js",web/"report-pdf.js",drogon::CT_TEXT_JAVASCRIPT);
    static_route("/vendor/jspdf.umd.min.js",web/"vendor/jspdf.umd.min.js",drogon::CT_TEXT_JAVASCRIPT,1024*1024);
    static_route("/vendor/NotoSans-Regular.ttf",web/"vendor/NotoSans-Regular.ttf",
                 drogon::CT_APPLICATION_OCTET_STREAM,1024*1024);

    // Создаёт учётную запись из данных формы.
    route("/api/auth/register",drogon::Post,[&](const Request& req) {
        check_origin(req);
        auto data = object(req,{"login","password","surname","given_name","patronymic"});
        const PersonName name{data.get("surname","").asString(),
                              data.get("given_name","").asString(),
                              data.get("patronymic","").asString()};
        service.register_user(required(data,"login"),required(data,"password"),name);
        JsonValue result; result["registered"] = true;
        return json(result,201);
    });

    // Выполняет вход и выдаёт cookie сессии.
    route("/api/auth/login",drogon::Post,[&](const Request& req) {
        check_origin(req);
        auto data = object(req,{"login","password"});
        auto logged = service.login(required(data,"login"),required(data,"password"),session(req));
        JsonValue result; result["login"] = logged.identity.login; result["csrf_token"] = logged.identity.csrf;
        auto reply = json(result);
        cookie(reply,move(logged.token),8*3600);
        return reply;
    });

    // Завершает текущую сессию.
    route("/api/auth/logout",drogon::Post,[&](const Request& req) {
        auto user = identity(req,true);
        service.logout(session(req),user.owner);
        auto reply = no_content();
        cookie(reply,"",0);
        return reply;
    });

    // Возвращает данные текущего пользователя.
    route("/api/me",drogon::Get,[&](const Request& req) {
        auto user = identity(req);
        JsonValue result; result["login"] = user.login; result["csrf_token"] = user.csrf;
        return json(result);
    });

    // Показывает файлы с учётом фильтров.
    route("/api/files",drogon::Get,[&](const Request& req) {
        auto user = identity(req);
        Listing f;
        f.name = req->getParameter("q"); f.integrity = req->getParameter("state");
        if (!req->getParameter("sort").empty()) f.sort = req->getParameter("sort");
        f.offset = integer(req->getParameter("offset"),1000);
        f.after = integer(req->getParameter("after"),INT64_MAX);
        f.before = integer(req->getParameter("before"),INT64_MAX);
        return json(page(service.list(user.owner,f),f.offset,json_record));
    });

    // Принимает файл из формы загрузки.
    route("/api/files",drogon::Post,[&](const Request& req) {
        auto user = identity(req,true);
        drogon::MultiPartParser parser;
        if (parser.parse(req) != 0 || parser.getFiles().size() != 1 ||
            !parser.getParameters().empty()) throw Error(400,"Ожидается один файл multipart");
        const auto& file = parser.getFiles().front();
        return json(json_record(service.upload(user.owner,file.getFileName(),file.fileContent())),201);
    });

    // Отдаёт проверенный файл для скачивания.
    item_route("/api/files/{1}/download",drogon::Get,[&](const Request& req,const Id& id) {
        auto user = identity(req);
        auto permit = downloads.acquire();
        auto result = service.download(user.owner,id);
        return file_response(move(result.file),move(result.name),move(permit),result.size);
    });

    // Запускает проверку одного файла.
    item_route("/api/files/{1}/verify",drogon::Post,[&](const Request& req,const Id& id) {
        return json(json_record(service.verify(identity(req,true).owner,id)));
    });

    // Запускает проверку списка файлов владельца.
    route("/api/files/verify-all",drogon::Post,[&](const Request& req) {
        return json(page(service.verify_all(identity(req,true).owner),0,json_record));
    });

    // Меняет отображаемое имя файла.
    item_route("/api/files/{1}",drogon::Patch,[&](const Request& req,const Id& id) {
        auto user = identity(req,true);
        return json(json_record(service.rename(user.owner,id,required(object(req,{"name"}),"name"))));
    });

    // Удаляет выбранный файл.
    item_route("/api/files/{1}",drogon::Delete,[&](const Request& req,const Id& id) {
        service.remove(identity(req,true).owner,id);
        return no_content();
    });

    // Показывает страницу журнала действий.
    route("/api/audit",drogon::Get,[&](const Request& req) {
        auto offset = integer(req->getParameter("offset"),10000);
        return json(page(service.audits(identity(req).owner,offset),offset,[](const Audit& a) {
            JsonValue j; j["event"] = a.event; j["result"] = a.outcome;
            j["file"] = a.file; j["time"] = Json::Int64(a.time); return j;
        }));
    });

    // Добавляет результат проверки в реестр.
    route("/api/registry",drogon::Post,[&](const Request& req) {
        auto user = identity(req,true);
        auto j = object(req,{"file","note"});
        return json(json_check(service.archive(user.owner,parse_uuid(required(j,"file")),required(j,"note"))),201);
    });

    // Показывает страницу реестра или отчёта.
    route("/api/registry",drogon::Get,[&](const Request& req) {
        auto user = identity(req);
        auto offset = integer(req->getParameter("offset"),1000);
        return json(page(service.checks(user.owner,req->getParameter("report")=="1",
                            req->getParameter("state"),req->getParameter("sort")!="oldest",
                            static_cast<size_t>(offset)),offset,json_check));
    });

    // Открывает одну запись реестра.
    item_route("/api/registry/{1}",drogon::Get,[&](const Request& req,const Id& id) {
        return json(json_check(service.find_check(identity(req).owner,id)));
    });

    // Обновляет примечание к проверке.
    item_route("/api/registry/{1}",drogon::Patch,[&](const Request& req,const Id& id) {
        auto user = identity(req,true);
        service.edit_check(user.owner,id,required(object(req,{"note"}),"note"));
        return no_content();
    });

    // Удаляет запись реестра.
    item_route("/api/registry/{1}",drogon::Delete,[&](const Request& req,const Id& id) {
        service.edit_check(identity(req,true).owner,id,nullopt);
        return no_content();
    });

    // Сохраняет бинарный отчёт по выбранному фильтру.
    route("/api/report",drogon::Post,[&](const Request& req) {
        auto user = identity(req,true);
        auto j = object(req,{"state"});
        JsonValue result; result["count"] = Json::UInt64(service.make_report(user.owner,required(j,"state")));
        return json(result,201);
    });

    // Отдаёт сохранённые записи для сборки PDF.
    route("/api/report/preview",drogon::Get,[&](const Request& req) {
        auto user = identity(req);
        JsonValue result, items(::Json::arrayValue);
        for (const auto& record : service.report_records(user.owner)) items.append(json_check(record));
        result["items"] = move(items);
        return json(result);
    });

    // Отдаёт бинарный отчёт для скачивания.
    route("/api/report",drogon::Get,[&](const Request& req) {
        auto user = identity(req);
        auto permit = downloads.acquire();
        return file_response(service.report(user.owner),"integrity.ssrp",move(permit));
    });
    try { app.run(); }
    catch (...) { workers.stop(); throw; }
    workers.stop();
}
