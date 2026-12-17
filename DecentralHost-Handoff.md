# DecentralHost · Передача контекста между GPT и Codex

Обновлено 17 декабря 2026 года. Рабочая ветка [feat/multi-replica-foundation](https://github.com/Artkkon/Rust/tree/feat/multi-replica-foundation).

## Откуда продолжить

DH-301.5 — версия для испытания 17a5cdbe79baa5bdbca82f034bd90b9c5280afbe. Сборка и тесты подтверждены отдельно на Windows Relay и Ubuntu. На трёх машинах через VPN подтверждены раунды с Relay 5/5, 4/5 и отказ 3/5. Прямой маршрут, отказ при неверном слоте и переход на Relay после тайм-аута TCP также проверены. Проверка с ноутбуком через мобильную точку доступа завершена, клиентский сценарий d7a946b. Все пять исходов ожидаемые. На мобильном канале также проверены три отдельных вызова snapshot-inspect-auto. Все три дали ожидаемый результат. Серия DH-301.5 завершена в описанных условиях. Следующий предложенный шаг — на loopback добавить проверку тайм-аута после успешного прямого TCP-подключения с контролем отсутствия обращений к Relay. Не повторять физические раунды без изменения условий. Не добавлять восстановление через Relay без отдельного анализа авторизации. Адреса и расположение ключей хранить вне Git.

Прочитать [AGENTS.md](AGENTS.md) и [PROJECT_VISION.md](PROJECT_VISION.md), проверить фактическую ветку, HEAD, статус, origin и новые коммиты. SHA ниже относятся к проверенному коду. Более поздний HEAD может содержать обновления документа. Не дублировать уже принятые опыты без изменения условий. Рутинные тестовые задачи поручать локальной Qwen4 при доступности. Сверять результаты по реальным запускам.

## DH-301.5 · проверка разных внешних сетей

Сценарии d7a946b691c3352bbc67619a2cb8696d5373d7d9. Исходники Rust, Cargo.toml и Cargo.lock идентичны 17a5cdb. Для опыта достаточно обновить tools/observer_lan_round.py у клиента. [Инструкция](docs/observer-lan-preflight.md#разные-внешние-сети-при-сохранении-частной-vpn).

Новая локальная Qwen4 Abliterated UD Q8_K_XL (LM Studio) участвовала в планировании и предложила парную проверку недоступного порта. На временных станциях воспроизведено, что --snapshot при недоступном slot0 возвращает CONFIRMED 4/5 и код 0. Для проверки прямого канала добавлен отдельный --snapshot-direct. Как и --snapshot-gated, он требует ещё и slot0 Match. Без него результат INCOMPLETE и код 1. Проверка участия слота не устанавливает тип внешнего подключения.

На Windows 11 Pro (Python 3.14.7) и Ubuntu 26.04.1 LTS (Python 3.14.4) прошёл `python tools/observer_lab_smoke.py PATH_TO_BINARY --rounds` (на Ubuntu python3, копия сценариев сверена по SHA-256). На каждой системе 13 строк PASS, exit 0. Это loopback с бинарниками 17a5cdb. Повторный запуск Rust libtest для изменения Python не выполнялся.

### Физический результат с ноутбуком через телефон

17 декабря 2026 года владелец подтвердил подключение ноутбука через телефон с возвратом в ту же частную VPN. Остальные роли прежние. Тип внешнего подключения указан со слов владельца. Адреса провайдеров и физическую независимость маршрутов не проверяли. Rust 17a5cdb, клиентский сценарий d7a946b, Python 3.12.10 на ноутбуке. Вывод клиента предоставил владелец. На Ryzen и Ubuntu результаты наблюдал Codex.

| observer_lan_round.py BINARY BASE ADDR | Слот 0 | Кворум Rust | Код сценария |
| --- | --- | --- | --- |
| --snapshot-direct, observe-once готов | Match | CONFIRMED 5/5 | 0 |
| --snapshot-direct, одноразовый слушатель уже завершён | Unconfirmed | CONFIRMED 4/5 | 1, INCOMPLETE direct snapshot |
| --snapshot-gated | Match | CONFIRMED 5/5 | 0 |
| --snapshot-gated --offline 1 | Match | CONFIRMED 4/5 | 0 |
| --snapshot-gated --offline 1 4 | Match | INSUFFICIENT 3/5 | 1 |

Оба отказа ожидаемые. Ubuntu подписала один прямой и три переданных через Relay снимка версии 1, каждый процесс завершился с кодом 0. Relay допустил обе роли в трёх раундах, forwarded=3 failed=0, код 0. Хеш образца Ubuntu по окончании совпал с исходным. Лабораторные слушатели на Ryzen и Ubuntu завершились. Строгий прямой режим проверяет участие удалённого слота без изменения правил кворума. Автоматический выбор маршрута на мобильном подключении в эту серию не входил.

### Автоматический выбор маршрута через мобильный интернет

17 декабря 2026 года, отдельная серия после пяти проверок кворума. Владелец подтвердил подключение ноутбука через телефон и предоставил вывод PowerShell. Использовалась та же частная VPN. Codex наблюдал процессы Ubuntu и Ryzen. Запущены лабораторные бинарники 17a5cdbe79baa5bdbca82f034bd90b9c5280afbe. Код Rust, тесты Rust и файлы Cargo совпадали с HEAD fe1c2d2 перед опытом. Повторной сборки и запуска libtest для этого сетевого опыта не было.

Клиент Windows (slot5) трижды вызвал `snapshot-inspect-auto HOME SLOT DIRECT_ADDR RELAY_ADDR` с паузой две секунды. На Ubuntu запущены два последовательных `observe-once NODE0 DIRECT_ADDR` и отдельный `snapshot-join-gated NODE0 OBS_ADDR`. На Ryzen заранее запущен `relay-snapshot-gated OBS_BIND CLIENT_BIND 1 PUBLIC_DIR DIGEST 0`. Обе стороны были готовы к допуску до первого запроса.

| Запрос | Вывод клиента | Код клиента | Наблюдатель Ubuntu |
| --- | --- | --- | --- |
| 1 · slot0 | ROUTE DIRECT, VERIFIED snapshot slot0 v1 | 0 | SIGNED slot0, код 0 |
| 2 · slot1 при фактическом slot0 | ROUTE DIRECT, peer closed before complete frame, без перехода на Relay | 1 | AUTH_FAILED cryptographic verification, код 1 |
| 3 · slot0 после закрытия прямого порта | DIRECT UNAVAILABLE TimedOut, ROUTE GATED_RELAY, VERIFIED snapshot slot0 v1 | 0 | SIGNED slot0 через Relay, код 0 |

Relay допустил обе роли и переслал один снимок, forwarded=1 failed=0, код 0. Хеши обоих проверенных ответов совпали с хешем синтетического образца Ubuntu до и после опыта. Повторное чтение закреплённого состава на Ubuntu дало прежний результат. Лабораторные порты Ubuntu и Ryzen по завершении не слушали.

Проверен выбор пути при новом запросе после ошибки TCP dial. Ошибка аутентификации уже подключённого клиента окончательна. Перенос открытой сессии, обрыв мобильной сети посреди передачи и смена VPN не испытывались. Локальная Qwen4 Abliterated UD Q8_K_XL помогла составить критерии сверки. Основание результата — вывод участников. Сетевые адреса, ключи и полные журналы остаются вне Git.

## DH-301.5 · локальная проверка

Код d62d9a15c5d58fa33f99e0ce1b3b8cbe48e88b3b. Изменены Python-сценарии и документация. Rust и порог 4/5 прежние. На Windows 11 Pro, Ryzen, Python 3.14.7 и Cargo 1.100.1 прошли `cargo build --locked --offline --example dh_observer_lab`, `python tools/observer_lab_smoke.py target/debug/examples/dh_observer_lab.exe --rounds` и `git diff --check HEAD~ HEAD` (exit 0). Все 12 сообщений PASS межпроцессного сценария получены на loopback. Это отдельный прогон без нового libtest.

В испытании участвовали Ubuntu с node0, Windows с node1–5 и отдельный Windows Relay. У Relay найдены шесть публичных карточек, inspect успешен. Сверка с ранее доверенным ROSTER обязательна до запуска. На этапе подготовки обе машины ответили на ICMP через VPN с Relay. Ключ сервера Ubuntu сверен с консолью, временный вход с Relay выполнен. На ноутбуке служба sshd не найдена. Локальная сеть в этой проверке не ответила. Не публиковать сетевые параметры и отпечатки здесь.

На Ubuntu подтверждено наличие node0 и образца. Команда pinned-roster для node0 дала тот же digest, что inspect на Relay. На ноутбуке (Python 3.12.10) владелец выполнил сборку по инструкции для экспорта 17a5cdb и прислал вывод pinned-roster для node1–5. Все шесть закреплений и inspect Relay совпали. Для самого раунда достаточно исходящих подключений обеих станций к Relay, SSH на ноутбуке необязателен. Проверены оба порта Relay на VPN и прохождение подписанных снимков.

В `tools/observer_lan_round.py` режим `--snapshot-gated` передаёт клиентский порт Relay как gated-маршрут слота 0. Для успеха нужны CONFIRMED и именно slot0 Match. Проверены 5/5, 4/5, отказ при недоступном Relay даже с четырьмя локальными Match, отказ при --offline 0 и несовместимых флагах. Проверены также прежние смешанные раунды и отрицательные сценарии. Qwen4 предложила тестовые случаи, выполнение проверено через локальные процессы.

### Проверка уже закреплённых станций

В 17a5cdb добавлена команда `pinned-roster HOME`. Читает прежнее закрепление и выводит слот и хеш состава без повторного pin. Сценарий по предложению Qwen4 проверяет все слоты, повторное чтение, неизменность файла, отсутствие и повреждение данных на временных станциях.

- На Ryzen (Windows 11 Pro, Rust 1.100.1, Python 3.14.7) и мини-ПК (Ubuntu 26.04.1 LTS, Rust 1.93.1, Python 3.14.4) прошли `cargo build --locked --offline --example dh_observer_lab` и `cargo test --locked --offline --example dh_observer_lab`. На каждой машине одна группа, 23 passed, 0 failed, 0 ignored, exit 0.
- На Windows прошёл `python tools/observer_lab_smoke.py PATH_TO_BINARY` (2 строки PASS, exit 0). На Ubuntu прошёл `python3 tools/observer_lab_smoke.py target/debug/examples/dh_observer_lab --rounds` (13 строк PASS, exit 0). Это два локальных прогона.
- На Ubuntu Git отсутствовал. Передан экспорт исходников 17a5cdb через git archive, проверен SHA-256 архива после передачи. Для офлайн-сборки взяты ранее сохранённые зависимости vendor, прежние каталоги и ключи не менялись.

### DH-301.5 · три физические машины, 17 декабря

Ubuntu (slot0) → Ryzen (Relay с допуском) → ноутбук Windows (клиент slot5, локальные наблюдатели 1–4). Единая целевая ревизия 17a5cdbe79baa5bdbca82f034bd90b9c5280afbe. Результаты клиента передал владелец, результаты двух других процессов наблюдал Codex. Адреса и закрепления в Git не публикуются.

На Relay один запуск `relay-snapshot-gated OBS_BIND CLIENT_BIND 3 PUBLIC_DIR DIGEST 0`, forwarded=3 failed=0, exit 0. На Ubuntu три запуска `snapshot-join-gated NODE0 OBS_ADDR`, три SIGNED slot0 с одинаковым SHA-256 образца v1, exit 0 у каждого. На клиенте `python tools/observer_lan_round.py BINARY BASE CLIENT_ADDR --snapshot-gated` с вариантами ниже. Во всех трёх случаях slot0 Match.

| Пропуск | Итог | Код клиента |
| --- | --- | --- |
| Нет | CONFIRMED 5/5 | 0 |
| --offline 1 | CONFIRMED 4/5 | 0 |
| --offline 1 4 | INSUFFICIENT 3/5 | 1, ожидаемый отказ |

### DH-301.5 · прямой путь и автоматический выбор

Те же три машины, версия и состав. Ubuntu запускала `observe-once NODE0 DIRECT_ADDR` три раза, а также `snapshot-join-gated NODE0 OBS_ADDR` для отдельного раунда Relay. Для последнего запроса прямой слушатель уже завершился.

| Клиент на ноутбуке | Результат клиента | Ubuntu |
| --- | --- | --- |
| observer_lan_round.py BINARY BASE DIRECT_ADDR --snapshot | slot0 Match, CONFIRMED 5/5, exit 0 | SIGNED slot0, exit 0 |
| snapshot-inspect-auto NODE5 0 DIRECT_ADDR CLIENT_ADDR | ROUTE DIRECT, VERIFIED, exit 0 | SIGNED slot0, exit 0 |
| snapshot-inspect-auto NODE5 1 DIRECT_ADDR CLIENT_ADDR | ROUTE DIRECT, EOF до полного кадра, exit 1, без перехода на Relay | AUTH_FAILED, exit 1 |
| snapshot-inspect-auto NODE5 0 DIRECT_ADDR CLIENT_ADDR | DIRECT UNAVAILABLE TimedOut, ROUTE GATED_RELAY, VERIFIED, exit 0 | SIGNED slot0 через Relay, exit 0 |

В этой серии Relay был готов заранее, принял обе роли и передал ровно один снимок (forwarded=1 failed=0, exit 0). Все успешные наблюдения соответствовали одному SHA-256 образца v1. После опыта на Ubuntu повторно проверены неизменность хеша replica.lab и закрепление. Лабораторные порты Ubuntu и Ryzen больше не слушали.

Первоначальная серия проходила в одной частной VPN. Отдельная серия через телефон описана выше. Независимость операторов не подтверждена. Четыре наблюдателя и клиент размещались на одном ноутбуке. Проверки fork/newer выполнялись на loopback, без подмены файлов физических станций. Новый тест полномочий записи не проводился.

## Проверенные этапы

| Этап | Ревизия | Свидетельство |
| --- | --- | --- |
| DH-301.1 | 10076f86a6b21c9e2dbf572037fa2009d7579e45 | [Windows, 18/18](https://github.com/Artkkon/Rust/issues/19#issuecomment-7777828702) |
| DH-301.2 | fe07a625128802b6a296ebd50e1910439d405009 | [Windows, 20/20](https://github.com/Artkkon/Rust/issues/20#issuecomment-7777943463) |
| DH-301.3 | e64139da4af90228420980765aecf9500a6e9ee0 | Локальный отчёт Ryzen, одна группа 21/21, exit 0. В [#23](https://github.com/Artkkon/Rust/issues/23) отчёта при проверке не было |
| DH-301.4 | 942c8edd1f3466399f9aac04e11a36afbb27eda4 | Windows 11 Pro, Rust 1.100.1, одна группа 23/23, 0 failed, 0 ignored, exit 0 |
| DH-301.4, дополнительный тест | cc803040fcea70cb2bce5c77678a3b6f4866d4be | Python 3.14.7, отдельный reject_duplicate_before_dial прошёл, exit 0. Дубликат в последнем слоте отклонён до подключения |

Команда Rust — `cargo test --locked --offline --example dh_observer_lab`. Сборка `cargo build --locked --offline --example dh_observer_lab` прошла на 942c8ed. На той же исполняемой логике до коммита прошёл `python tools/observer_lab_smoke.py PATH_TO_BINARY --rounds` (exit 0). Два слота через разные Relay, три напрямую. Проверены 5/5, 4/5, отказ 3/5, veto при развилке и более новой версии слота 4, неизменность образцов. Это loopback на одном Ryzen. Полный cargo test проекта, CI и физические испытания этой версии не подтверждены.

## Границы и решения

[Инструкция лаборатории](docs/observer-lan-preflight.md) описывает подготовку и форматы команд. [Модель свежести](docs/replica-recovery-freshness-model.md) и [ADR CometBFT](docs/adr-cometbft-replica-control.md) отделяют наблюдения от полномочий записи и финальности.

- DH-291–294 ранее проверяли закрепление шести карточек, пять наблюдателей, отказ при неверном слоте, сравнение снимков и отдельное восстановление тестового образца. Не повторять init и pin для уже настроенных станций.
- DH-295–300 развивали Relay, допуск по ролям и выбор пути. Для одиночного снимка snapshot-inspect-auto допускает переход к gated Relay только при разрешённых ошибках прямого TCP dial. После соединения ошибка окончательна. Для режима только Relay использовать snapshot-inspect-gated.
- confirm-routed принимает пять явных позиций. Прямой адрес, gated@адрес или пропуск дефисом. Один свежий вызов и общее окно восемь секунд. Нужны четыре точных совпадения, проверенный конфликт имеет право veto. Старые confirm и repair остаются прямыми.
- Работать только с синтетическим replica.lab в контролируемой частной сети. Согласие не даёт прав на ремонт, не подтверждает независимость операторов и не доказывает BFT-финальность. Функции DHON, DIA, расчётов и TEE в этот этап не входят.

Фиксировать SHA, ОС, роли, команды без личных параметров, коды выхода клиента, наблюдателя и Relay, результаты каждого слота. Для проверки ошибок использовать временные образцы.
