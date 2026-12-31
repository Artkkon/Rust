// Stable keys shared by both preview workspaces. Values are [ru, en].
const messages = {
  "wanSuspend": ["Отключить связь QUIC", "Disconnect QUIC"],
  "wanMapping": ["Уточняем внешний адрес через STUN", "Checking the public endpoint with STUN"],
  "wanSetupRetry": ["Подготовка WAN не удалась. Повторяем", "WAN setup failed. Retrying"],
  "wanPortCheck": ["Проверяем новый UDP-порт", "Checking a new UDP port"],
  "wanNewPort": ["Связь подтверждена на новом порту", "Link verified on the new port"],
  "wanOriginalPort": ["Связь сохранена на прежнем порту", "Link verified on the original port"],
  "wanFixedPort": ["Связь подтверждена без смены порта", "Link verified without a port change"],
  "wanSuspendHint": ["Отключится только связь с выбранным соседом. Хостинг продолжит работу.", "Only the selected neighbour link will disconnect. Hosting will keep running."],
  "wanConfirmHint": ["Отключить QUIC до перезапуска узла? Файл контакта сохранится.", "Disconnect QUIC until the node restarts? The contact file will be kept."],
  "wanConfirm": ["Отключить", "Disconnect"],
  "wanCancel": ["Отмена", "Cancel"],
  "wanSuspending": ["Ждём подтверждения от узла…", "Waiting for the node to confirm…"],
  "wanSuspended": ["Отключено до перезапуска узла", "Disconnected until the node restarts"],
  "wanUnconfirmed": ["Узел не подтвердил отключение. Проверьте состояние связи.", "The node has not confirmed disconnection. Check the link status."],
  "limitsOpen": ["Проверить лимиты хоста", "Check host limits"],
  "limitsHint": ["Черновик готов. Выберите файл лимитов хоста в формате JSON до 64 КиБ.", "Draft ready. Choose a host limits JSON file up to 64 KiB."],
  "limitsChecking": ["Сравниваем с лимитами…", "Checking limits…"],
  "limitsFit": ["Заявка укладывается в указанные лимиты. Доступность хоста и аттестация не проверены.", "The draft fits the supplied limits. Host availability and attestation remain unchecked."],
  "limitsExceeded": ["{resource} — запрошено {requested}, лимит {limit}.", "{resource} — requested {requested}, limit {limit}."],
  "limitsInvalid": ["Проверьте поля и формат файла лимитов. Нужен JSON в UTF-8.", "Check the fields and format of the limits file. Use UTF-8 JSON."],
  "limitsLarge": ["Файл лимитов больше 64 КиБ.", "The limits file exceeds 64 KiB."],
  "limitsFailed": ["Проверка не выполнена. Выберите файл заново или проверьте его через check-manifest.", "Check unavailable. Choose the file again or use check-manifest."],
  "limitsPorts": ["Входящие порты", "Inbound ports"],
  "limitsVram": ["Видеопамять, МБ", "Video memory, MB"],
  "draftTitle": ["Манифест веб-приложения", "Web application manifest"],
  "draftId": ["ID приложения", "Application ID"],
  "draftProfile": ["Профиль приватности", "Privacy profile"],
  "draftSelect": ["Выберите профиль", "Choose a profile"],
  "draftPort": ["Входящий порт TCP", "Inbound TCP port"],
  "draftCpu": ["CPU, мCPU (1000 = 1 ядро)", "CPU, millicores (1000 = 1 core)"],
  "draftRam": ["Оперативная память, МБ", "Memory, MB"],
  "draftDisk": ["Диск, МБ", "Disk, MB"],
  "draftScope": ["Черновик без постоянного хранилища и исходящих соединений. Создание манифеста не запускает приложение и не проверяет доступность хоста или TEE.", "Draft with no persistent storage or outbound connections. Creating a manifest does not deploy the app or verify host availability or TEE support."],
  "draftBuild": ["Создать манифест", "Create manifest"],
  "draftSave": ["Скачать JSON", "Download JSON"],
  "draftBadId": ["Для ID используйте от 1 до 64 латинских букв, цифр, дефисов или подчёркиваний.", "Use 1–64 ASCII letters, numbers, hyphens or underscores for the ID."],
  "draftBadPort": ["Введите целый порт TCP от 1 до 65535.", "Enter a TCP port from 1 to 65535."],
  "draftBadResource": ["Для CPU, памяти и диска нужны целые числа от 1 до 4294967295.", "CPU, memory and disk must be whole numbers from 1 to 4294967295."],
  "draftDone": ["Черновик готов. Перед размещением проверьте его командой check-manifest с лимитами хоста.", "Draft ready. Run check-manifest against host limits before placement."],
  "replicaTitle": ["Готовность реплик", "Replica readiness"],
  "replicaSource": ["Снимок из CLI", "CLI snapshot"],
  "replicaVerified": ["Подтверждения при ротации ключей", "Key rotation receipts"],
  "replicaRequired": ["Порог", "Required"],
  "replicaMissing": ["Не хватает", "Still needed"],
  "replicaPaste": ["Вставьте или откройте JSON из команды", "Paste or open JSON from this command"],
  "replicaPlaceholder": ["Одна сводка JSON v1", "One JSON v1 summary"],
  "replicaShow": ["Показать сводку", "Show summary"],
  "replicaClear": ["Очистить", "Clear"],
  "replicaOpen": ["Открыть JSON", "Open JSON"],
  "replicaReading": ["Чтение файла…", "Reading file…"],
  "replicaLarge": ["Файл больше 1024 байт", "File exceeds 1024 bytes"],
  "replicaEncoding": ["Нужен файл в UTF-8", "Expected a UTF-8 file"],
  "replicaReadError": ["Не удалось прочитать файл", "Could not read the file"],
  "replicaHelp": ["Один файл UTF-8 до 1024 байт. Только сводка, без ключей и слов восстановления. Desktop не проверяет подписи и актуальность снимка.", "One UTF-8 file up to 1024 bytes. Use only a summary, never keys or recovery words. Desktop cannot verify signatures or snapshot freshness."],
  "replicaEmpty": ["Нет сводки", "No summary"],
  "replicaPending": ["Сводка не применена", "Summary pending"],
  "replicaReady": ["Порог достигнут", "Threshold met"],
  "replicaShort": ["Недостаточно подтверждений", "Below threshold"],
  "replicaError": ["Ошибка проверки в dh-owner", "dh-owner check failed"],
  "replicaInvalid": ["Нужна корректная сводка JSON v1", "Expected a valid JSON v1 summary"],
  "trend": ["Загрузка за последнюю минуту","Usage over the last minute"],
  "loadGPU": ["Загрузка GPU","GPU usage"],
  "tempGPU": ["Температура GPU","GPU temperature"],
  "powerGPU": ["Мощность GPU","GPU power draw"],
  "watts": ["{n} Вт","{n} W"],
  "drives": ["Дисковые тома","Disk volumes"],
  "unnamed": ["Том {n}","Volume {n}"],
  "budget": ["Оценка ресурсов для аренды","Hosting capacity estimate"],
  "share": ["Доля свободных ресурсов","Share of available resources"],
  "noteBudget": ["Расчёт обновляется по текущим показаниям. Диск — один том с наибольшим свободным местом. Узел ничего не резервирует.","Based on current readings and the volume with the most free space. No resources are reserved."],
  "historyNote": ["Шкала 0–100 %. Пропуски означают отсутствие данных.","Scale 0–100%. Gaps indicate missing readings."],
  "memoryUsed": ["Занято ОЗУ","RAM used"],
  "videoUsed": ["Занято VRAM","VRAM used"],
  "ramShort": ["ОЗУ","RAM"],
  "diskShort": ["Диск","Disk"],
  "videoShort": ["Видеопамять","VRAM"],
  "cpuShort": ["Потоки CPU","CPU threads"],
  "cpuBasis": ["Для CPU доля считается от всех логических потоков с округлением вниз.","The CPU share uses all logical threads, rounded down."],
  "workspace": [
    "УПРАВЛЕНИЕ УЗЛОМ",
    "NODE MANAGEMENT"
  ],
  "overview": [
    "Обзор узла",
    "Node overview"
  ],
  "nodeHint": [
    "В режиме предпросмотра запуск и остановка узла отключены.",
    "Starting and stopping the node is disabled in preview."
  ],
  "noData": [
    "Нет данных",
    "No data"
  ],
  "memory": [
    "Данные об ОЗУ недоступны",
    "Memory readings unavailable"
  ],
  "navOverview": [
    "Обзор",
    "Overview"
  ],
  "navResources": [
    "Ресурсы",
    "Resources"
  ],
  "navWorkloads": [
    "Приложения",
    "Applications"
  ],
  "navEarnings": [
    "Доходы",
    "Earnings"
  ],
  "navSecurity": [
    "Безопасность",
    "Security"
  ],
  "navNetwork": [
    "Сеть и пиры",
    "Network and peers"
  ],
  "navLogs": [
    "Журнал и диагностика",
    "Logs and diagnostics"
  ],
  "navSettings": [
    "Настройки",
    "Settings"
  ],
  "build": [
    "Desktop · 0.1.0",
    "Desktop · 0.1.0"
  ],
  "hostLabel": [
    "АРЕНДОДАТЕЛЬ / ЛОКАЛЬНЫЙ УЗЕЛ",
    "HOST / LOCAL NODE"
  ],
  "infrastructure": [
    "Состояние инфраструктуры",
    "Infrastructure status"
  ],
  "monitor": [
    "Показатели этого компьютера",
    "Live readings from this computer"
  ],
  "start": [
    "Запустить узел",
    "Start node"
  ],
  "cpu": [
    "ПРОЦЕССОР",
    "PROCESSOR"
  ],
  "cores": [
    "ядер",
    "cores"
  ],
  "threads": [
    "Логические потоки ОС",
    "Logical processors"
  ],
  "ram": [
    "ОПЕРАТИВНАЯ ПАМЯТЬ",
    "MEMORY"
  ],
  "free": [
    "Свободно",
    "Free"
  ],
  "disk": [
    "ДИСК",
    "DISK"
  ],
  "volume": [
    "Наиболее свободный том",
    "Volume with the most free space"
  ],
  "gpu": [
    "GPU / УСКОРИТЕЛЬ",
    "GPU / ACCELERATOR"
  ],
  "model": ["Модель процессора", "Processor model"],
  "usage": ["Загрузка CPU", "CPU usage"],
  "loadReading": ["Загрузка CPU · {value}", "CPU usage · {value}"],
  "vramTotal": ["Видеопамять всего", "Total VRAM"],
  "vramFree": ["Видеопамять доступно", "Available VRAM"],
  "gpuMissing": ["Нет данных NVIDIA", "No NVIDIA readings"],
  "gpuActive": ["Активен", "Active"],
  "gpuPartial": ["Только модель", "Model only"],
  "node": [
    "Управление узлом",
    "Node controls"
  ],
  "local": [
    "Локальный процесс DecentralHost",
    "Local DecentralHost process"
  ],
  "status": [
    "Состояние процесса",
    "Process status"
  ],
  "pid": [
    "Идентификатор процесса",
    "Process ID"
  ],
  "role": [
    "Сетевая роль",
    "Network role"
  ],
  "host": [
    "Арендодатель",
    "Host"
  ],
  "port": [
    "Порт P2P",
    "P2P port"
  ],
  "modules": [
    "Компоненты платформы",
    "Platform components"
  ],
  "integration": [
    "Состояние интеграции модулей",
    "Integration status"
  ],
  "telemetry": [
    "Локальная телеметрия",
    "Local telemetry"
  ],
  "active": [
    "Активна",
    "Active"
  ],
  "peers": [
    "P2P / сеть",
    "P2P network"
  ],
  "after": [
    "После запуска узла",
    "Requires a running node"
  ],
  "gpuMonitor": [
    "Мониторинг NVIDIA",
    "NVIDIA monitoring"
  ],
  "disconnected": [
    "Не подключён",
    "Unavailable"
  ],
  "tee": [
    "TEE аттестация",
    "TEE attestation"
  ],
  "unavailable": [
    "Проверка недоступна",
    "Verification unavailable"
  ],
  "limits": [
    "Статусы показывают реальные границы текущей интеграции, а не демонстрационные значения.",
    "Only connected components report live data."
  ],
  "resources": [
    "Ресурсы оборудования",
    "Hardware resources"
  ],
  "readings": [
    "Показатели считываются с локальной операционной системы.",
    "Readings from the local operating system."
  ],
  "logical": [
    "Логические CPU",
    "Logical processors"
  ],
  "total": [
    "ОЗУ всего",
    "Total memory"
  ],
  "available": [
    "ОЗУ доступно",
    "Available memory"
  ],
  "storage": [
    "Свободное место на диске",
    "Free disk space"
  ],
  "workloads": [
    "Размещённые приложения",
    "Hosted applications"
  ],
  "kinds": [
    "Управление сайтами, ботами, парсерами, сервисами и AI-нагрузками.",
    "Websites, bots, parsers, services and AI workloads."
  ],
  "manager": [
    "Управление приложениями недоступно",
    "Application management is unavailable"
  ],
  "queue": [
    "Менеджер приложений пока не подключён к Desktop.",
    "The workload manager is not connected to Desktop yet."
  ],
  "earnings": [
    "Доходы и начисления",
    "Earnings and charges"
  ],
  "receipts": [
    "Прозрачный учёт услуг, тарифов и подписанных квитанций.",
    "Services, rates and signed receipts."
  ],
  "billing": [
    "Расчёты пока недоступны",
    "Billing is unavailable"
  ],
  "payouts": [
    "Будут отображаться начисления, история выплат, комиссии, тарифы и проверяемые квитанции.",
    "Payouts, fees and receipts are not connected to Desktop yet."
  ],
  "security": [
    "Безопасность и доверие",
    "Security and trust"
  ],
  "identity": [
    "Идентичность узла, аппаратная аттестация и политики допуска.",
    "Node identity, hardware attestation and admission policies."
  ],
  "os": [
    "Операционная система",
    "Operating system"
  ],
  "hardware": [
    "Аппаратная TEE аттестация",
    "Hardware TEE attestation"
  ],
  "verifier": [
    "Проверяющий модуль не подключён",
    "Verifier unavailable"
  ],
  "admission": [
    "Политика допуска",
    "Admission policy"
  ],
  "preferred": [
    "Предпочтительный (по умолчанию)",
    "Preferred (default)"
  ],
  "trust": [
    "TPM / Secure Boot, AMD SEV-SNP и Intel TDX — разные сигналы доверия. Наличие TPM не будет выдаваться за подтверждение CPU TEE.",
    "TPM and Secure Boot do not establish CPU TEE attestation."
  ],
  "network": [
    "Сеть и пиры",
    "Network and peers"
  ],
  "connections": [
    "Подключения P2P, bootstrap-узлы и качество связи.",
    "P2P connections, bootstrap nodes and connection quality."
  ],
  "networkMonitor": [
    "Мониторинг сети недоступен",
    "Network monitoring is unavailable"
  ],
  "metrics": [
    "Список пиров и сетевые метрики появятся после подключения API узла.",
    "Peer details require a connection to the node API."
  ],
  "logs": [
    "Журнал и диагностика",
    "Logs and diagnostics"
  ],
  "lines": [
    "Последние 250 строк stdout/stderr процесса узла.",
    "Last 250 lines of node output."
  ],
  "journal": [
    "Журнал узла",
    "Node log"
  ],
  "file": [
    "Локальный файл журнала DecentralHost",
    "Local DecentralHost log file"
  ],
  "settings": [
    "Настройки узла",
    "Node settings"
  ],
  "parameters": [
    "Параметры локального хоста и защищённое управление тарифами.",
    "Local host settings and rates."
  ],
  "process": [
    "Параметры процесса",
    "Process settings"
  ],
  "p2p": [
    "P2P порт",
    "P2P port"
  ],
  "binary": [
    "При запуске Desktop ищет ядро в ресурсах приложения. Для другого файла задайте абсолютный путь в DECENTRALHOST_NODE_BIN.",
    "Desktop looks for the node in its bundled resources. To use another executable, set DECENTRALHOST_NODE_BIN to its absolute path."
  ],
  "service": [
    "Узел пока работает как дочерний процесс Desktop-приложения. Постоянная служба Windows / daemon Linux будет отдельным этапом.",
    "Desktop manages the node as a child process."
  ],
  "offer": [
    "Предложение этого хоста",
    "Host offer"
  ],
  "private": [
    "Изменения передаются узлу по приватному каналу stdin родительского процесса. Эти цены относятся только к этому хосту; комиссия протокола управляется отдельно.",
    "These rates apply only to this host. The protocol fee is separate."
  ],
  "storagePrice": [
    "Хранение за МБ",
    "Storage per MB"
  ],
  "trafficPrice": [
    "Трафик за МБ",
    "Traffic per MB"
  ],
  "ramPrice": [
    "ОЗУ за МБ",
    "RAM per MB"
  ],
  "vramPrice": [
    "VRAM за МБ",
    "VRAM per MB"
  ],
  "gpuPrice": [
    "GPU за секунду",
    "GPU per second"
  ],
  "publish": [
    "Опубликовать предложение хоста",
    "Publish host offer"
  ],
  "delivery": [
    "Передача команды не означает подтверждение всеми P2P-пирами. Результат применения и ответы узлов смотрите в журнале. Получатель связывает предложение с PeerId аутентифицированного отправителя; это не меняет цены принимающего хоста.",
    "Sending a command does not guarantee peer acceptance."
  ],
  "footer": [
    "DecentralHost · Desktop",
    "DecentralHost · Desktop"
  ],
  "tenant": [
    "Арендатор",
    "Tenant"
  ],
  "language": [
    "Язык",
    "Language"
  ],
  "tenantLabel": [
    "АРЕНДАТОР / ПЛАНИРОВАНИЕ",
    "TENANT / PLANNING"
  ],
  "plan": [
    "План размещения",
    "Deployment plan"
  ],
  "size": [
    "Размер одной копии, ГБ",
    "Size per copy, GB"
  ],
  "estimate": [
    "Рассчитать объём",
    "Calculate storage"
  ],
  "invalid": [
    "Введите целое число от 1 до 1 000 000.",
    "Enter a whole number from 1 to 1,000,000."
  ],
  "result": [
    "{size} ГБ × 5 копий = {total} ГБ",
    "{size} GB × 5 copies = {total} GB"
  ],
  "hint": [
    "Пять копий на пяти узлах. Расчёт не учитывает служебные данные.",
    "Five copies on five nodes. This estimate excludes overhead."
  ],
  "localOnly": [
    "Предпросмотр арендатора · Данные обрабатываются на устройстве. Размещение и оплата недоступны.",
    "Tenant preview · Data stays on this device. Deployment and payment are unavailable."
  ],
  "preview": [
    "Предпросмотр · Можно обновить показатели и сменить кабинет. Управление узлом и журнал отключены.",
    "Preview · Refresh readings or switch workspaces. Node controls and logs are disabled."
  ],
  "browser": [
    "Просмотр в браузере · Телеметрия и управление узлом недоступны.",
    "Browser preview · Telemetry and node controls are unavailable."
  ],
  "refresh": [
    "Обновить показатели",
    "Refresh readings"
  ],
  "refreshed": [
    "Показатели обновлены",
    "Readings refreshed"
  ],
  "offline": [
    "Данные недоступны",
    "Data unavailable"
  ],
  "readOnly": [
    "Только просмотр",
    "Read only"
  ],
  "journalOff": [
    "Чтение рабочего журнала отключено.",
    "Access to the node log is disabled."
  ],
  "publishOff": [
    "Публикация отключена.",
    "Publishing is disabled."
  ],
  "unchanged": [
    "Без изменений",
    "No change"
  ],
  "diskCapacity": [
    "{n} ГБ",
    "{n} GB"
  ],
  "units": [
    "ОЗУ измеряется в гибибайтах (1 ГиБ = 1 073 741 824 байта), диск — в гигабайтах (1 ГБ = 1 000 000 000 байт).",
    "Memory uses gibibytes (1 GiB = 1,073,741,824 bytes). Disk space uses gigabytes (1 GB = 1,000,000,000 bytes)."
  ],
  "memoryCapacity": [
    "{n} ГиБ",
    "{n} GiB"
  ],
  "memoryInfo": [
    "Доступно {free} из {total}",
    "{free} of {total} available"
  ],
  "updated": [
    "Обновлено в {time}",
    "Updated at {time}"
  ],
  "hostView": [
    "Кабинет арендодателя",
    "Host workspace"
  ],
  "tenantView": [
    "Кабинет арендатора",
    "Tenant workspace"
  ],
  "workspaceChoice": [
    "Кабинет",
    "Workspace"
  ]
};
