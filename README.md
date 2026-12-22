# RU1 Build Agent

| Параметр                       | Значение                                                                        |
| ------------------------------ | ------------------------------------------------------------------------------- |
| Версия документа               | 1.3.0                                                                           |
| Создан (Москва)                | 2026-12-21T10:00:23+03:00                                                       |
| Последняя модификация (Москва) | 2026-12-21T22:36:22+03:00                                                       |
| Версия агента                  | 1.2.0                                                                           |
| Транспорт                      | MCP JSON-RPC 2.0 поверх HTTPS                                                   |
| Журнал правок                  | 1.3.0: App Platform :443, trusted reverse-proxy mode, CA client, 40 регрессий   |
| Связанные документы            | `RU1_MCP_агент_сборки_v1.0.md`, архитектура проекта v1.4, план реализации v1.5  |
| Статус                         | Локальные проверки пройдены; развёртывание на VPS и VPS→Immers SSH не проверены |

MCP-сервер для SSH-эквивалентных операций на одноразовых сборочных VM: выполнение ограниченного набора удалённых команд и передача файлов в обе стороны. Сервер написан на Python только со стандартной библиотекой и не предоставляет произвольный local shell на VPS.

## 1. Архитектура

```text
MCP client ── HTTPS 8443, Bearer + pinned certificate ──> VPS ru1-build-agent
                                                              │
                                                              ├── SSH: allowlisted commands
                                                              └── SCP: two-way file transfer
                                                                      │
                                                                      ▼
                                                               Build VM
```

Управление облачными ресурсами не входит в агент. Создание и удаление VM выполняются отдельно через Phone Bridge/OpenStack. Агент не получает Keystone-реквизиты и не заменяет Phone Bridge.

## 2. Состав репозитория

| Файл                        | Назначение                                                                  |
| --------------------------- | --------------------------------------------------------------------------- |
| `agent.py`                  | HTTPS MCP-сервер, Bearer-аутентификация, job/file/SSH/SCP-операции          |
| `client.py`                 | CLI-клиент с проверкой SHA-256 fingerprint TLS-сертификата                  |
| `docker_entrypoint.py`      | Env-секреты, временные PEM-файлы `0600`, очистка env и exec агента          |
| `Dockerfile`                | Непривилегированный контейнер с Python 3.12 и OpenSSH client                |
| `install.sh`                | Альтернативная установка на Debian/Ubuntu через systemd                     |
| `allowlist.conf`            | Anchored regex разрешённых команд на сборочной VM                           |
| `test_agent.py`             | Регрессии MCP, auth, file, allowlist и job lifecycle                        |
| `test_docker_entrypoint.py` | Регрессии env/PEM, прав доступа, порта и файлового fallback                 |
| `test_key_formats.py`       | Регрессии TLS PEM/DER/combined, PPK conversion и очистки ключей             |
| `test_client.py`            | Регрессии direct fingerprint pinning, CA и hostname verification            |
| `.env.example`              | Пример переменных без реальных секретов                                     |
| `.gitignore`                | Исключение `.env`, PEM, token, jobs и клиентского конфига из Git            |
| `.dockerignore`             | Исключение секретов и локальных данных из Docker build context              |
| `README.md`                 | Развёртывание, конфигурация, эксплуатация и границы безопасности            |

## 3. Требования

Для Docker-варианта:

- Docker Engine; bind mounts нужны только для постоянного job-хранилища и файлового fallback;
- открытый входящий порт `8443/tcp`;
- исходящий SSH от контейнера/VPS к сборочным VM;
- token и самоподписанная TLS-пара, переданные через secret environment variables либо защищённые файлы и не включённые в образ или Git.

Для systemd-варианта:

- Debian 12 или Ubuntu 24.04;
- root-доступ для однократного запуска установщика;
- `python3`, `openssl`, `openssh-client`, `putty-tools` — устанавливаются скриптом при необходимости.

Не запускайте одновременно Docker- и systemd-вариант на одном порту.

## 4. Запуск в Docker

### 4.1. Сборка образа

```bash
docker build -t ru1-build-agent:1.3.0 .
```

### 4.2. Основной вариант: секретные переменные окружения

| Переменная               | Обязательность | Содержимое                                                     |
| ------------------------ | -------------- | -------------------------------------------------------------- |
| `RU1_AGENT_TOKEN`        | Обязательна    | Bearer token, например результат `openssl rand -hex 32`        |
| `RU1_AGENT_CERT_PEM`     | Обязательна    | Полный PEM-сертификат или цепочка                              |
| `RU1_AGENT_KEY_PEM`      | Обязательна    | Полный PEM закрытого ключа                                     |
| `RU1_AGENT_PORT`         | Необязательна  | Порт агента; по умолчанию `8443`                               |
| `PORT`                   | Необязательна  | Fallback для платформ, задающих стандартный `PORT`             |
| `RU1_AGENT_BEHIND_PROXY` | Необязательна  | `true` для HTTP за доверенным TLS-прокси; по умолчанию `false` |

В режиме прямого TLS три секретные переменные должны задаваться вместе. TLS PEM принимается как многострочное значение, как строка с `\n`, а также как значение в одинарных или двойных кавычках. Для `RU1_AGENT_KEY_PEM` поддерживаются PKCS#8, традиционный RSA и EC PEM. DER и combined PEM поддерживаются агентом при файловом запуске. Пример без реальных секретов находится в `.env.example`.

Для локального Docker-запуска скопируйте пример в защищённый файл и заполните его вне Git:

```bash
cp .env.example .env
chmod 0600 .env
```

Файл `.env` исключён через `.gitignore` и `.dockerignore`. На управляемом хостинге вместо `.env` задайте значения в панели **secret environment variables**.

Подготовка постоянного job-хранилища на VPS необязательна. Без volume jobs остаются внутри контейнера и удаляются при его пересоздании. Для постоянного хранилища:

```bash
sudo install -d -m 0700 -o 10001 -g 10001 /srv/ru1-agent/jobs
```

Запуск с `.env`:

```bash
docker run -d \
  --name ru1-build-agent \
  --restart unless-stopped \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --env-file .env \
  -p 8443:8443 \
  -v /srv/ru1-agent/jobs:/var/lib/ru1-agent/jobs \
  ru1-build-agent:1.3.0
```

Если переменные уже экспортированы в защищённой shell-сессии, можно передать только их имена, не записывая значения в команду:

```bash
docker run -d \
  --name ru1-build-agent \
  --restart unless-stopped \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  -e RU1_AGENT_TOKEN \
  -e RU1_AGENT_CERT_PEM \
  -e RU1_AGENT_KEY_PEM \
  -e RU1_AGENT_PORT=8443 \
  -p 8443:8443 \
  ru1-build-agent:1.3.0
```

Entrypoint проверяет комплект переменных, создаёт отдельный каталог `/tmp/ru1-agent-*` с правами `0700` и файлы token/cert/key с правами `0600`. Затем удаляет секретные переменные, `RU1_AGENT_BEHIND_PROXY` и `PORT` из окружения и выполняет `exec` агента без shell. В прокси-режиме материализуется только token. Временные файлы необходимы, потому что `SSLContext.load_cert_chain()` принимает пути к PEM-файлам.

Это не скрывает значения от самой платформы хостинга: secret variables доступны через её защищённую конфигурацию, а в Docker также через `docker inspect`. Ограничьте доступ к панели и Docker API, не печатайте env в журналах и ротируйте секреты при раскрытии.

### 4.3. Timeweb App Platform: внешний HTTPS на порту 443

Для управляемого App Platform используется TLS termination на стороне платформы. Агент принимает HTTP только от доверенного обратного прокси; Bearer token остаётся обязательным.

```text
MCP client ── HTTPS 443, CA + hostname verification ──> App Platform proxy
                                                               │
                                                               └── HTTP ──> MCP agent :8443
```

В панели приложения задайте только:

```bash
RU1_AGENT_TOKEN=REPLACE_WITH_PROTECTED_TOKEN
RU1_AGENT_BEHIND_PROXY=true
RU1_AGENT_PORT=8443
```

Удалите `RU1_AGENT_CERT_PEM` и `RU1_AGENT_KEY_PEM`: в прокси-режиме они отклоняются как конфликтующие. `RU1_AGENT_PORT` имеет приоритет над платформенным `PORT`; значение должно совпадать с опубликованным портом приложения и `EXPOSE` образа.

Используйте внешний URL без `:8443`:

```text
https://APP_DOMAIN/mcp
```

Между App Platform и контейнером трафик идёт по HTTP внутри управляемого контура. Не публикуйте порт контейнера напрямую в этом режиме. Если требуется сквозной TLS с pinning самоподписанного сертификата, используйте прямой TCP-проброс и прежний режим direct TLS.

### 4.4. Fallback: файловое монтирование

Файловый режим сохранён для VPS, где секреты удобнее хранить на диске с правами `0600`:

```bash
sudo install -d -m 0700 /srv/ru1-agent/secrets /srv/ru1-agent/jobs

sudo sh -c 'openssl rand -hex 32 > /srv/ru1-agent/secrets/token'

sudo openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
  -subj "/CN=ru1-build-agent" \
  -keyout /srv/ru1-agent/secrets/agent-key.pem \
  -out /srv/ru1-agent/secrets/agent-cert.pem

sudo chown -R 10001:10001 /srv/ru1-agent
sudo chmod 0600 /srv/ru1-agent/secrets/token
sudo chmod 0600 /srv/ru1-agent/secrets/agent-key.pem
```

Запуск без env-секретов:

```bash
docker run -d \
  --name ru1-build-agent \
  --restart unless-stopped \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  -p 8443:8443 \
  -v /srv/ru1-agent/secrets:/run/ru1-agent:ro \
  -v /srv/ru1-agent/jobs:/var/lib/ru1-agent/jobs \
  ru1-build-agent:1.3.0
```

Если задана только часть env-секретов, entrypoint завершает работу с ошибкой и не переключается частично на файлы. Для файлового режима не задавайте `RU1_AGENT_TOKEN`, `RU1_AGENT_CERT_PEM` и `RU1_AGENT_KEY_PEM`.

### 4.5. Общая проверка и пути

```bash
docker ps --filter name=ru1-build-agent
docker logs --tail 30 ru1-build-agent
```

Если используется внешний firewall, разрешите входящий порт агента. Не публикуйте дополнительные порты SSH/SCP или внутренние каталоги заданий.

| Путь                      | Назначение                                             | Режим        |
| ------------------------- | ------------------------------------------------------ | ------------ |
| `/tmp/ru1-agent-*`        | Временные секреты из env, каталог `0700`, файлы `0600` | Read/write   |
| `/run/ru1-agent`          | Файловый fallback: token, сертификат и закрытый ключ   | Read-only    |
| `/var/lib/ru1-agent/jobs` | Изолированные job-каталоги                             | Read/write   |
| `/etc/ru1-agent`          | Allowlist из образа                                    | Read-only    |
| `/opt/ru1-agent/bin`      | Код агента и entrypoint                                | Read-only    |

## 5. Альтернатива: установка через systemd

Из корня репозитория на VPS:

```bash
sudo bash install.sh
```

Установщик создаёт системного пользователя `ru1agent`, каталоги `/opt/ru1-agent` и `/etc/ru1-agent`, token и TLS-сертификат, настраивает systemd unit `ru1-agent`, при активном UFW открывает `8443/tcp` и выполняет self-test `tools/list`.

В конце однократно выводятся `URL`, `TOKEN` и `FINGERPRINT`. Их следует передать клиенту защищённым файлом. Установщик не изменяет Phone Bridge relay, Nginx или Docker.

## 6. Получение параметров подключения

Для файлового Docker-варианта либо исходного PEM-файла:

```bash
sudo openssl x509 \
  -in /srv/ru1-agent/secrets/agent-cert.pem \
  -noout -fingerprint -sha256
```

Используются:

- URL: `https://VPS_IP:8443/mcp` для direct TLS либо `https://APP_DOMAIN/mcp` для App Platform;
- token: значение `RU1_AGENT_TOKEN`, содержимое `/srv/ru1-agent/secrets/token` либо `/etc/ru1-agent/token` для systemd;
- fingerprint: только для direct TLS, SHA-256 DER-сертификата в формате `AA:BB:...`.

Не передавайте token в URL, командной строке, Git, Docker image или общем журнале.

## 7. Конфигурация клиента

Для прямого TLS с самоподписанным сертификатом:

```json
{
  "url": "https://VPS_IP:8443/mcp",
  "token": "REPLACE_WITH_PROTECTED_TOKEN",
  "fingerprint_sha256": "AA:BB:CC:DD"
}
```

Для App Platform с внешним HTTPS на порту `443` fingerprint не указывается:

```json
{
  "url": "https://APP_DOMAIN/mcp",
  "token": "REPLACE_WITH_PROTECTED_TOKEN"
}
```

Установите права `0600`:

```bash
chmod 0600 /secure/path/mcp-agent.json
```

В репозитории уже предусмотрены `.gitignore` и `.dockerignore`. Основные исключения:

```gitignore
mcp-agent.json
*.pem
token
jobs/
__pycache__/
*.pyc
```

При наличии `fingerprint_sha256` клиент использует режим direct TLS: стандартная CA-проверка самоподписанного сертификата заменяется обязательной сверкой SHA-256 DER-сертификата, а mismatch немедленно завершает соединение. Без fingerprint применяются обычные CA и hostname verification; этот режим предназначен для управляемого HTTPS-сертификата App Platform.

## 8. Проверка MCP и передача файлов

Список инструментов:

```bash
python3 client.py --config /secure/path/mcp-agent.json tools
```

Создание задания:

```bash
python3 client.py --config /secure/path/mcp-agent.json call job_create '{}'
```

Команда возвращает `job_id`. Далее он обозначен как `JOB_ID`.

Проверка состояния и круговой обмен файлом:

```bash
python3 client.py --config /secure/path/mcp-agent.json \
  call job_status "{\"job_id\":\"$JOB_ID\"}"

python3 client.py --config /secure/path/mcp-agent.json \
  put "$JOB_ID" /secure/work/src.tar.gz src.tar.gz

python3 client.py --config /secure/path/mcp-agent.json \
  get "$JOB_ID" src.tar.gz /secure/work/src.returned.tar.gz
```

`file_put` обязательно проверяет SHA-256. Клиент повторно сверяет SHA-256 после `file_get`.

## 9. SSH и SCP

Перед SSH/SCP загрузите одноразовый закрытый ключ VM в job-каталог:

```bash
python3 client.py --config /secure/path/mcp-agent.json \
  put "$JOB_ID" /secure/path/vm-private-key vm-key
```

Поддерживаемые SSH-ключи:

| Формат ключа                        | Обработка агентом                                                   |
| ----------------------------------- | ------------------------------------------------------------------- |
| OpenSSH private key                 | Используется напрямую                                               |
| RSA/EC PEM                          | Используется напрямую, если поддерживается OpenSSH                  |
| PuTTY PPK v2/v3                     | Автоматически преобразуется через `puttygen` внутри job             |
| Зашифрованный PPK/OpenSSH key       | Требуется предварительный экспорт ключа для неинтерактивного SSH    |

Для PPK можно использовать тот же `file_put`: загрузите файл провайдера как `vm-key`, ручное преобразование на Windows не требуется. Агент создаёт внутренний каталог `.ppk-vm-key`, файл с правами `0600`, повторно использует его для SSH/SCP и удаляет вместе с job. Содержимое и stderr конвертера в журнал не записываются.

Выполнение разрешённой команды:

```bash
python3 client.py --config /secure/path/mcp-agent.json \
  call ssh_run "{\"job_id\":\"$JOB_ID\",\"host\":\"VM_IP\",\"user\":\"debian\",\"key_name\":\"vm-key\",\"command\":\"whoami\"}"
```

Передача файла на VM и обратно:

```bash
python3 client.py --config /secure/path/mcp-agent.json \
  call scp_put "{\"job_id\":\"$JOB_ID\",\"name\":\"src.tar.gz\",\"host\":\"VM_IP\",\"user\":\"debian\",\"key_name\":\"vm-key\",\"remote_path\":\"/home/debian/ru1-build/src.tar.gz\"}"

python3 client.py --config /secure/path/mcp-agent.json \
  call scp_get "{\"job_id\":\"$JOB_ID\",\"name\":\"result.apk\",\"host\":\"VM_IP\",\"user\":\"debian\",\"key_name\":\"vm-key\",\"remote_path\":\"/home/debian/ru1-build/result.apk\"}"
```

Ключ должен относиться только к текущему заданию. После выгрузки результатов удалите job через `job_cleanup`, а VM — через отдельный облачный контур с подтверждением HTTP 404 на GET server.

## 10. MCP-интерфейс

| Эндпоинт/метод    | Назначение                                             |
| ----------------- | ------------------------------------------------------ |
| `GET /health`     | Минимальный health response без аутентификации         |
| `POST /mcp`       | JSON-RPC 2.0; обязателен `Authorization: Bearer …`     |
| `initialize`      | Инициализация MCP и сведения о сервере                 |
| `tools/list`      | Список девяти инструментов и JSON Schema аргументов    |
| `tools/call`      | Вызов инструмента                                      |
| `notifications/*` | Уведомления без JSON-RPC response; HTTP 202            |

Инструменты:

| Tool          | Назначение                       | Основные ограничения                                      |
| ------------- | -------------------------------- | --------------------------------------------------------- |
| `job_create`  | Создать изолированный job        | Случайный hex ID, каталог `0700`                          |
| `job_status`  | Список файлов задания            | Только внутри jobs root                                   |
| `file_put`    | Загрузить файл в job             | Base64, обязательная SHA-256, до 64 МиБ                   |
| `file_get`    | Скачать файл из job              | Base64, размер и SHA-256 в ответе                         |
| `file_delete` | Удалить один файл                | Строгая проверка имени и job ID                           |
| `ssh_run`     | Выполнить команду на VM          | Полное совпадение с allowlist; timeout до 3600 секунд     |
| `scp_put`     | Передать job-файл на VM          | Абсолютный remote path; `..` запрещено                    |
| `scp_get`     | Получить файл с VM в job         | Размер и SHA-256 после успешного копирования              |
| `job_cleanup` | Удалить весь job-каталог         | Только каталог текущего агента внутри jobs root           |

Ошибки аргументов и операций возвращаются как результат инструмента с `isError: true`. Протокольные ошибки используют JSON-RPC `error`.

## 11. Allowlist удалённых команд

Каждая непустая строка `allowlist.conf`, не начинающаяся с `#`, компилируется как regex. Команда допускается только при `fullmatch`, поэтому добавление `;`, `&&`, перенаправления или дополнительных аргументов не обходит правило.

Текущий профиль разрешает ограниченную диагностику и Gradle-сборку в `/home/debian/ru1-build`, включая явно заданное удаление только этого рабочего каталога. Команды вроде `rm -rf /`, `cat /etc/shadow` и произвольный shell не разрешены.

При изменении allowlist:

1. Сохраняйте отдельную проверенную версию файла.
2. Используйте максимально узкий anchored regex.
3. Проверяйте компиляцию всех правил и негативные тесты.
4. Пересоберите Docker-образ либо обновите `/etc/ru1-agent/allowlist.conf` и перезапустите systemd-службу.

## 12. Жизненный цикл и очистка

После каждого задания:

```bash
python3 client.py --config /secure/path/mcp-agent.json \
  call job_cleanup "{\"job_id\":\"$JOB_ID\"}"
```

`job_cleanup` удаляет job-каталог вместе с исходным SSH-ключом, автоматически преобразованным PPK, переданными файлами и журналами. Остановка контейнера сама по себе не очищает bind-mounted jobs на VPS.

Удаление VM не выполняется этим агентом. Оно должно быть отдельной подтверждённой операцией OpenStack и считается завершённым только после HTTP 404 на GET server.

## 13. Тестирование

Локальные регрессии не требуют Docker и внешних сервисов. Тесты форматов создают временные ключи через `openssl` и `ssh-keygen`; реальный PPK roundtrip выполняется при наличии `puttygen`:

```bash
python3 -m unittest -v test_agent.py test_docker_entrypoint.py test_key_formats.py test_client.py
bash -n install.sh
```

Покрываются health, Bearer auth, initialize/tools, file roundtrip, SHA-256 mismatch, path traversal, command allowlist, host/user injection, missing key, cleanup, env/PEM normalization, права временных файлов, порт, файловый fallback, PKCS#8/RSA/EC PEM, DER, combined PEM, TLS mismatch, запрет SSH-ключей для TLS, реальный PPK roundtrip, HTTP behind proxy, конфликты режимов, direct fingerprint pinning, managed CA и hostname verification, включая отклонение недоверенного сертификата.

Для проверки контейнерного варианта на Docker-хосте:

```bash
docker build -t ru1-build-agent:test .
docker image inspect ru1-build-agent:test
```

Текущие подтверждённые результаты:

| Проверка                                             | Результат      |
| ---------------------------------------------------- | -------------- |
| Agent unit/regression tests                          | 13/13 PASS     |
| Docker entrypoint env/PEM/proxy tests                | 12/12 PASS     |
| TLS/SSH key format tests                             | 13/13 PASS     |
| Client direct pinning and managed CA tests           | 2/2 PASS       |
| **Итого регрессий**                                  | **40/40 PASS** |
| Real PPK v3 → OpenSSH roundtrip                      | PASS           |
| Converted PPK public key and original match          | PASS           |
| Env E2E: HTTPS + pinning + tools/list + job_create   | PASS           |
| Env cleanup and fingerprint mismatch rejection       | PASS           |
| Proxy E2E: HTTPS client → TLS proxy → HTTP agent     | PASS           |
| Proxy E2E: CA/hostname + MCP + file SHA-256          | PASS           |
| Синтаксис `install.sh`                               | PASS           |
| E2E TLS + pinning + MCP tools + file put/get         | PASS           |
| ASCII-only исходники                                 | PASS           |
| Статические проверки Dockerfile                      | PASS           |
| Фактические `docker build` и запуск контейнера       | NOT_RUN        |
| Новый релиз на App Platform и VPS→Immers SSH/SCP     | NOT_RUN        |

## 14. Форматы TLS и диагностика

| TLS-вход                              | Поддержка                                                               |
| ------------------------------------- | ----------------------------------------------------------------------- |
| X.509 certificate PEM                 | Загружается напрямую                                                    |
| PKCS#8 `PRIVATE KEY`                  | Загружается напрямую                                                    |
| RSA `RSA PRIVATE KEY`                 | Загружается напрямую                                                    |
| EC `EC PRIVATE KEY`                   | Загружается напрямую                                                    |
| DER certificate + DER private key     | Преобразуются через OpenSSL во временные PEM-файлы                      |
| Combined certificate + private key    | Поддерживается; отдельный `--key` не требуется                          |
| OpenSSH private key для TLS           | Отклоняется с сообщением `OPENSSH private key is for SSH, not TLS`      |
| PPK для TLS                           | Отклоняется с сообщением `PPK is an SSH key, not a TLS private key`     |
| Несовпадающие certificate/private key | Отклоняются с сообщением `TLS certificate and private key do not match` |

DER поддерживается при файловом запуске и требует `openssl`. Преобразованные TLS-файлы создаются в каталоге `0700`, получают права `0600` и удаляются сразу после загрузки TLS context.

Пример combined PEM без отдельного `--key`:

```bash
python3 agent.py --bind 0.0.0.0 --port 8443 --token-file /secure/token --jobs /secure/jobs --allowlist /secure/allowlist --cert /secure/combined.pem
```

Поддержка разных TLS-форматов не означает совместимость произвольного SSH-ключа с сертификатом: их публичные ключи должны совпадать. PPK автоматически преобразуется только для SSH Immers, но не для TLS MCP.

Файловый запуск за доверенным TLS-прокси без `--cert` и `--key`:

```bash
python3 agent.py --bind 0.0.0.0 --port 8443 --token-file /secure/token --jobs /secure/jobs --allowlist /secure/allowlist --http-behind-proxy
```

`--http-behind-proxy` несовместим с TLS-параметрами и `--insecure-local`. Пустой token отклоняется во всех режимах.

## 15. Безопасность и ограничения

- Нет произвольного local shell на VPS: локально формируются только argv `ssh` и `scp` без `shell=True`.
- Token сравнивается через `hmac.compare_digest`; Authorization, тела запросов и ключи не логируются.
- Имена файлов, job ID, host, user и remote path проверяются отдельными правилами.
- TLS DER conversion и PPK conversion вызываются через argv без shell; stdout/stderr конвертеров не записываются в журналы.
- Преобразованный PPK хранится только внутри текущего job с правами `0600` и удаляется `job_cleanup`.
- Docker-процесс работает от UID/GID `10001`; рекомендованы `--cap-drop ALL` и `no-new-privileges`.
- Env-entrypoint удаляет секретные переменные до `exec` агента, но не удаляет их из конфигурации контейнера или панели хостинга. Используйте secret variables и ограничивайте доступ к Docker API.
- Systemd-вариант использует `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict` и ограниченный `ReadWritePaths`.
- `--insecure-local` разрешён только с loopback bind и предназначен для локальных тестов. Не используйте его на VPS.
- `--http-behind-proxy` включается только при TLS termination на доверенном прокси. Участок прокси→контейнер использует HTTP; не публикуйте его напрямую и сохраняйте обязательный Bearer token.
- Без `fingerprint_sha256` клиент выполняет стандартные CA и hostname verification. С fingerprint сохраняется прежний direct-pinning режим.
- SSH применяет `StrictHostKeyChecking=accept-new`: первое подключение к новому хосту является trust-on-first-use. Не отключайте проверку host key полностью.
- Компрометация token даёт доступ к allowlisted SSH/SCP-операциям агента. Требуется ротация token и перезапуск службы/контейнера.
- Health endpoint подтверждает только работу HTTP-процесса, но не Bearer auth, SSH, SCP или готовность сборочной VM.

## 16. Удаление

Docker:

```bash
docker stop ru1-build-agent
docker rm ru1-build-agent
docker image rm ru1-build-agent:1.3.0
```

Секреты и jobs в `/srv/ru1-agent` удаляются только отдельной осознанной операцией после проверки, что задания завершены и результаты выгружены.

Systemd:

```bash
sudo systemctl disable --now ru1-agent
```

После этого отдельно удаляются unit, `/opt/ru1-agent`, `/etc/ru1-agent` и правило firewall. Не удаляйте незнакомые каталоги, VM, тома, сети или ресурсы Phone Bridge.
