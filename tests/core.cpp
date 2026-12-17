#include "service.hpp"
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>
#ifndef _WIN32
#include <sys/stat.h>
#endif

using namespace std;

// Останавливает тест при несовпадении результата.
static void check(bool value, const char* problem) {
    if (!value) throw runtime_error(problem);
}

// Проверяет, что операция вернула ожидаемую ошибку.
template<class Test> static void expect_error(int status, Test test) {
    try { test(); }
    catch (const Error& e) {
        if (e.status == status) return;
        throw;
    }
    throw runtime_error("expected operation to fail");
}

// Меняет один байт в тестовом файле.
static void modify_byte(const filesystem::path& path, streamoff offset) {
    fstream file(path,ios::in|ios::out|ios::binary);
    file.seekg(offset);
    const int c = file.get();
    check(c != EOF,"missing byte");
    file.seekp(offset);
    file.put(static_cast<char>(c ^ 1));
    file.close();
    check(!file.fail(),"cannot modify fixture");
}

// Готовит отдельный каталог для тестовых данных.
struct Fixture {
    filesystem::path base = filesystem::temp_directory_path()/("securestorage-test-"+uuid(random_id()));

    // Создаёт временный каталог для теста.
    Fixture() { private_directory(base); }

    // Удаляет временные данные после теста.
    ~Fixture() {
        error_code ignored;
        filesystem::remove_all(base,ignored);
    }
};

// Проверяет основные сценарии ядра хранилища.
int main(int argc, char** argv) {
#ifndef _WIN32
    umask(0077);
#endif
    try {
        check(argc == 2,"query file path required");
        const auto* database = getenv("PGDATABASE");
        check(database && string_view(database).starts_with("ss_test_"),
              "Use an empty PostgreSQL test database prefixed with ss_test_");
        const auto queries = filesystem::path(argv[1]);
        Fixture fixture;
        const auto data = fixture.base/"data", key = fixture.base/"keys"/"master.key";
        const auto occupied = fixture.base/"occupied";
        private_directory(occupied);
        File::create(occupied/"existing.bin").close();
        expect_error(409,[&]{ Service::initialize(occupied,key,queries); });
        check(filesystem::exists(occupied/"existing.bin") && !filesystem::exists(key),"occupied directory preserved");
        Service::initialize(data,key,queries);
        Id record_id{}, owner{}, entry_id{};
        string password = "correct horse course";
        string content(140000,'\0');
        for (size_t i = 0; i < content.size(); ++i) content[i] = static_cast<char>(i % 253);
        {
            Service service(data,key,queries);
            service.register_user("Alice",password);
            service.register_user("Bob",password);
            expect_error(401,[&]{ service.login("alice","invalid password",""); });
            auto alice = service.login("alice",password,"");
            auto bob = service.login("bob",password,"");
            owner = alice.identity.owner;
            check(service.authenticate(alice.token).owner == owner,"session lookup");
            check(service.list(owner,{}).empty(),"initial database is empty");
            expect_error(400,[&]{ service.upload(owner,"../unsafe",content); });
            auto object = service.upload(owner,"sample.bin",content);
            record_id = object.id;
            auto empty = service.upload(owner,"empty.bin","");
            {
                auto z = service.download(owner,empty.id);
                Bytes<1> one{};
                check(z.file.read(one) == 0,"zero length round trip");
            }
            service.remove(owner,empty.id);
            const auto encrypted = data/"objects"/(uuid(record_id)+".enc");
            check(filesystem::file_size(encrypted) == content.size()+76,"binary format size");
            expect_error(404,[&]{ service.download(bob.identity.owner,record_id); });
            expect_error(404,[&]{ service.remove(bob.identity.owner,record_id); });
            {
                auto ready = service.download(owner,record_id);
                string found(content.size(),'\0');
                ready.file.exact({reinterpret_cast<Byte*>(found.data()),found.size()});
                check(found == content,"binary download");
            }
            const auto renamed = service.rename(owner,record_id,"renamed.bin");
            check(renamed.name == "renamed.bin" && renamed.original_name == "sample.bin","rename");
            Listing filter; filter.name = "named"; filter.integrity = "VERIFIED"; filter.sort = "name";
            check(service.list(owner,filter).size() == 1,"list filters");
            const auto entry = service.archive(owner,record_id,"контрольная проверка");
            entry_id = entry.id;
            check(service.find_check(owner,entry.id).result == "VERIFIED","registry search");
            expect_error(404,[&]{ service.find_check(bob.identity.owner,entry.id); });
            service.edit_check(owner,entry.id,"проверено повторно");
            check(service.make_report(owner,"VERIFIED")==1,"derived report written");
            check(service.checks(owner,true,"",true,0).front().note=="проверено повторно","derived report read");

            // Проверяет реакцию на повреждение и восстанавливает тестовый файл.
            const auto damaged = [&](streamoff offset) {
                modify_byte(encrypted,offset);
                check(service.verify(owner,record_id).integrity == "CORRUPTED","damage detection");
                expect_error(409,[&]{ service.download(owner,record_id); });
                modify_byte(encrypted,offset);
                check(service.verify(owner,record_id).integrity == "VERIFIED","restored fixture");
            };
            damaged(61); // Ciphertext.
            damaged(8);  // Authenticated owner field.
            damaged(static_cast<streamoff>(content.size()+75)); // Tag.
            check(!service.audits(owner,0).empty(),"audit events recorded");
            service.logout(alice.token,owner);
            expect_error(401,[&]{ service.authenticate(alice.token); });
        }
        {
            Service service(data,key,queries);
            check(service.verify_all(owner).front().integrity == "VERIFIED","persisted data");
            service.edit_check(owner,entry_id,nullopt);
            check(service.checks(owner,false,"",true,0).empty(),"registry record removed");
            check(service.checks(owner,true,"",true,0).size()==1,"derived report remains independent");
            service.remove(owner,record_id);
            check(service.list(owner,{}).empty(),"no file left in catalog");
        }
        cout << "Core scenarios passed\n";
        return 0;
    } catch (const exception& e) { cerr << e.what() << '\n'; return 1; }
}
