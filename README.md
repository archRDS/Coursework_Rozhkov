# Secure Storage

Secure Storage — веб-приложение для защищённого хранения файлов и проверки их целостности. Учебный проект по дисциплине «Программирование» НГТУ.

## Возможности

- Регистрация, вход и управление собственными файлами: загрузка, поиск, сортировка, переименование и удаление.
- Проверка целостности одного файла или группы файлов. Скачивание доступно после проверки.
- Бинарный реестр результатов проверок с поиском по идентификатору, редактированием примечаний и отбором записей в отдельный отчёт.
- Журнал действий пользователя.

Сервер написан на C++20 и использует Drogon. SQLite хранит учётные записи, сессии, метаданные файлов и журнал. Файлы хранятся в зашифрованном виде. OpenSSL используется для AES-256-GCM и SHA-256, libsodium — для Argon2id. Клиент состоит из HTML, CSS и JavaScript.

## Сборка на Windows

В терминале **MSYS2 UCRT64** установите зависимости и перейдите в каталог репозитория.

```bash
pacman -S --needed mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,pkgconf,drogon,openssl,sqlite,libsodium}

prefix=$(cygpath -m "$MINGW_PREFIX")
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DDrogon_DIR="$prefix/lib/cmake/Drogon-shared" \
  -DTrantor_DIR="$prefix/lib/cmake/Trantor-shared"
cmake --build build
ctest --test-dir build --output-on-failure
```

Запускайте собранный файл из терминала UCRT64, чтобы Windows нашла библиотеки из комплекта MSYS2.

## Сборка на Linux

Нужны компилятор с поддержкой C++20, CMake 3.20+, pkg-config, SQLite 3.37+, OpenSSL 3.0+, libsodium и Drogon 1.9 с заголовками и конфигурацией CMake. Если Drogon установлен в отдельный каталог, передайте его префикс через `-DCMAKE_PREFIX_PATH=/путь/к/установке`.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

## Первый запуск

Выполните команды из корня репозитория. В MSYS2 UCRT64 для явного указания имени программы добавьте `.exe` после `securestorage`.

```bash
mkdir -p ../securestorage-keys
./build/securestorage init data ../securestorage-keys/master.key
./build/securestorage serve data ../securestorage-keys/master.key web 8080 http://127.0.0.1:8080
```

Откройте [http://127.0.0.1:8080](http://127.0.0.1:8080), зарегистрируйтесь и загрузите тестовый файл. Для остановки нажмите `Ctrl+C`. При повторном запуске достаточно команды `serve`. Если порт занят, укажите свободный порт в обоих аргументах команды.

Для собранного комплекта Windows можно скопировать `scripts/start-local.cmd` в папку рядом с `securestorage.exe`, библиотеками DLL и каталогом `web`. Скрипт выбирает свободный порт и создаёт хранилище в `runtime` при первом запуске.

Сервер слушает `127.0.0.1`. Для сетевого запуска используйте обратный прокси с HTTPS и укажите публичный HTTPS origin без пути в последнем аргументе команды `serve`. Храните мастер-ключ отдельно от каталога данных. Для восстановления понадобятся резервная копия данных и соответствующий мастер-ключ.

## Структура репозитория

| Путь | Назначение |
| --- | --- |
| `src/` | Точка входа, HTTP-слой, прикладная логика, криптография и работа с хранилищами |
| `web/` | Файлы браузерного интерфейса |
| `scripts/start-local.cmd` | Запуск собранного комплекта Windows |
| `tests/core.cpp` | Проверка ядра через CTest |
| `CMakeLists.txt` | Сборка веб-приложения |

[Лицензия MIT](LICENSE).