use crate::economy::{HostOffer, ProtocolEconomicPolicy};
use crate::runtime::build_demo_wasm_app;
use crate::telemetry::{NodeResources, ServiceReceipt};
use crate::workload::{ExecutionMode, PrivacyProfile, SealedWorkload, WorkloadCapabilities};
use std::fs;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiLang {
    Ru,
    En,
    Zh,
    Es,
    De,
    Fr,
    Pt,
    Hi,
}

impl UiLang {
    pub fn from_code(code: &str) -> Self {
        match code.trim().to_ascii_lowercase().as_str() {
            "en" => UiLang::En,
            "zh" => UiLang::Zh,
            "es" => UiLang::Es,
            "de" => UiLang::De,
            "fr" => UiLang::Fr,
            "pt" => UiLang::Pt,
            "hi" => UiLang::Hi,
            _ => UiLang::Ru,
        }
    }

    pub fn from_query(query: &str) -> Self {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == "lang" {
                    return Self::from_code(v);
                }
            }
        }
        UiLang::Ru
    }

    pub fn code(&self) -> &'static str {
        match self {
            UiLang::Ru => "ru",
            UiLang::En => "en",
            UiLang::Zh => "zh",
            UiLang::Es => "es",
            UiLang::De => "de",
            UiLang::Fr => "fr",
            UiLang::Pt => "pt",
            UiLang::Hi => "hi",
        }
    }

    pub fn all() -> &'static [(UiLang, &'static str)] {
        &[
            (UiLang::Ru, "🇷🇺 Русский (RU)"),
            (UiLang::En, "🌐 English (EN)"),
            (UiLang::Zh, "🇨🇳 中文 (ZH)"),
            (UiLang::Es, "🇪🇸 Español (ES)"),
            (UiLang::De, "🇩🇪 Deutsch (DE)"),
            (UiLang::Fr, "🇫🇷 Français (FR)"),
            (UiLang::Pt, "🇧🇷 Português (PT)"),
            (UiLang::Hi, "🇮🇳 हिन्दी (HI)"),
        ]
    }
}

struct I18nTexts {
    title: &'static str,
    lang_label: &'static str,
    tab_owner: &'static str,
    tab_host: &'static str,
    tab_tenant: &'static str,
    owner_h3: &'static str,
    c_turnover: &'static str,
    c_receipts: &'static str,
    c_owner_profit: &'static str,
    c_treasury: &'static str,
    l_fee: &'static str,
    l_stor: &'static str,
    l_bw: &'static str,
    l_ram: &'static str,
    l_vram: &'static str,
    l_gpu: &'static str,
    btn_save_rates: &'static str,
    host_h3: &'static str,
    c_cpu_ram: &'static str,
    c_disk: &'static str,
    c_gpu: &'static str,
    c_host_earn: &'static str,
    host_slots_txt: &'static str,
    tenant_h3: &'static str,
    tenant_sub: &'static str,
    c_modes: &'static str,
    c_db: &'static str,
    l_profile: &'static str,
    opt_web: &'static str,
    opt_bot: &'static str,
    opt_ai: &'static str,
    l_slot_tag: &'static str,
    l_req_ram: &'static str,
    l_req_vram: &'static str,
    l_replicas: &'static str,
    btn_deploy: &'static str,
    gpu_none: &'static str,
    unit_lbl: &'static str,
    cores_lbl: &'static str,
}

fn get_texts(lang: UiLang) -> I18nTexts {
    match lang {
        UiLang::Ru => I18nTexts {
            title: "DecentralHost — Децентрализованная платформа вычислений и хостинга",
            lang_label: "Язык:",
            tab_owner: "👑 Кабинет Владельца",
            tab_host: "🖥️ Кабинет Арендодателя",
            tab_tenant: "🚀 Кабинет Арендатора",
            owner_h3: "Управление экономикой и казной проекта",
            c_turnover: "Оборот сети",
            c_receipts: "квитанций",
            c_owner_profit: "Прибыль владельца",
            c_treasury: "Адрес казны",
            l_fee: "Комиссия владельца платформы (базисные пункты: 1000 = 10%, макс 5000 = 50%):",
            l_stor: "Цена за 1 МБ хранения (Storage):",
            l_bw: "Цена за 1 МБ трафика (Bandwidth):",
            l_ram: "Цена за 1 МБ RAM:",
            l_vram: "Цена за 1 МБ GPU VRAM (Нейросети):",
            l_gpu: "Цена за 1 сек. GPU-вычислений:",
            btn_save_rates: "Подписать и разослать новые тарифы",
            host_h3: "Мониторинг железа и доходность узла",
            c_cpu_ram: "CPU / RAM свободно",
            c_disk: "Диск свободно",
            c_gpu: "Видеокарта (AI / GPU)",
            c_host_earn: "Заработано хостом (чистыми)",
            host_slots_txt: "Активных зашифрованных слотов на диске (содержимое недоступно хосту — E2EE):",
            tenant_h3: "Конструктор деплоя приложений и нейросетей",
            tenant_sub: "Данные шифруются локально ключом арендатора перед отправкой в P2P-рой.",
            c_modes: "Режимы запуска",
            c_db: "Репликация БД",
            l_profile: "Профиль продукта:",
            opt_web: "Web-приложение / REST API (On-Demand HTTP)",
            opt_bot: "Telegram-бот / Парсер 24/7 + БД (Always-On Worker + Stateful DB)",
            opt_ai: "Нейросеть / LLM / ComfyUI (GPU VRAM + wasi-nn)",
            l_slot_tag: "Уникальный тег проекта (Epoch / App ID):",
            l_req_ram: "Требуемый лимит RAM (МБ):",
            l_req_vram: "Требуемый объём видеопамяти GPU VRAM (МБ, 0 если не нужна):",
            l_replicas: "Фактор репликации (количество независимых хостов):",
            btn_deploy: "Зашифровать и задеплоить в рой",
            gpu_none: "Не обнаружена (доступен CPU/Wasm режим)",
            unit_lbl: "ед.",
            cores_lbl: "ядер",
        },
        UiLang::En => I18nTexts {
            title: "DecentralHost — Decentralized Compute & Hosting Platform",
            lang_label: "Language:",
            tab_owner: "👑 Owner Dashboard",
            tab_host: "🖥️ Provider (Host) Dashboard",
            tab_tenant: "🚀 Tenant Dashboard",
            owner_h3: "Protocol Economics & Treasury Management",
            c_turnover: "Network Volume",
            c_receipts: "receipts",
            c_owner_profit: "Owner Protocol Fee",
            c_treasury: "Treasury Address",
            l_fee: "Platform owner fee (basis points: 1000 = 10%, max 5000 = 50%):",
            l_stor: "Storage price per 1 MB:",
            l_bw: "Bandwidth price per 1 MB:",
            l_ram: "RAM price per 1 MB:",
            l_vram: "GPU VRAM price per 1 MB (AI/ML):",
            l_gpu: "GPU compute price per second:",
            btn_save_rates: "Sign & Broadcast New Rates",
            host_h3: "Hardware Telemetry & Node Earnings",
            c_cpu_ram: "CPU / Available RAM",
            c_disk: "Available Disk",
            c_gpu: "GPU Accelerator (AI / ML)",
            c_host_earn: "Net Host Earnings",
            host_slots_txt: "Active blind encrypted slots on disk (zero-knowledge storage — E2EE):",
            tenant_h3: "Application & AI Workload Deployer",
            tenant_sub: "Payloads are encrypted locally with the tenant key before entering the P2P swarm.",
            c_modes: "Execution Modes",
            c_db: "Database Replication",
            l_profile: "Workload Profile:",
            opt_web: "Web App / REST API (On-Demand HTTP)",
            opt_bot: "24/7 Bot / Scraper + DB (Always-On Worker + Stateful DB)",
            opt_ai: "Neural Network / LLM / ComfyUI (GPU VRAM + wasi-nn)",
            l_slot_tag: "Project Tag (Epoch / App ID):",
            l_req_ram: "Required RAM Limit (MB):",
            l_req_vram: "Required GPU VRAM (MB, 0 for CPU-only):",
            l_replicas: "Replication Factor (independent hosts):",
            btn_deploy: "Encrypt & Deploy to Swarm",
            gpu_none: "Not detected (CPU/Wasm mode active)",
            unit_lbl: "pts",
            cores_lbl: "cores",
        },
        UiLang::Zh => I18nTexts {
            title: "DecentralHost — 去中心化算力与托管平台",
            lang_label: "语言:",
            tab_owner: "👑 平台所有者面板",
            tab_host: "🖥️ 算力提供者 (节点) 面板",
            tab_tenant: "🚀 租户部署面板",
            owner_h3: "协议经济与金库管理",
            c_turnover: "网络总交易额",
            c_receipts: "张凭证",
            c_owner_profit: "平台协议分成",
            c_treasury: "金库地址",
            l_fee: "平台抽成比例 (基点: 1000 = 10%, 最高 5000 = 50%):",
            l_stor: "每 MB 存储价格 (Storage):",
            l_bw: "每 MB 带宽价格 (Bandwidth):",
            l_ram: "每 MB 内存价格 (RAM):",
            l_vram: "每 MB 显存价格 (GPU VRAM / AI):",
            l_gpu: "每秒 GPU 算力价格:",
            btn_save_rates: "签名并全网广播新费率",
            host_h3: "硬件遥测与节点收益",
            c_cpu_ram: "CPU / 可用内存",
            c_disk: "可用磁盘空间",
            c_gpu: "GPU 显卡 (AI / 推理)",
            c_host_earn: "节点净收益",
            host_slots_txt: "磁盘上的盲加密槽位数量 (端到端加密 E2EE，节点无法解密):",
            tenant_h3: "应用与 AI 模型部署器",
            tenant_sub: "数据在进入 P2P 网络前均由租户密钥在本地完成端到端加密。",
            c_modes: "运行模式",
            c_db: "数据库复制",
            l_profile: "工作负载类型:",
            opt_web: "Web 应用 / REST API (按需 HTTP)",
            opt_bot: "24/7 机器人 / 爬虫 + 数据库 (常驻 Worker + Stateful DB)",
            opt_ai: "神经网络 / LLM / ComfyUI (GPU VRAM + wasi-nn)",
            l_slot_tag: "项目唯一标签 (Epoch / App ID):",
            l_req_ram: "所需内存限制 RAM (MB):",
            l_req_vram: "所需显存 GPU VRAM (MB，纯 CPU 填 0):",
            l_replicas: "副本因子 (独立托管节点数):",
            btn_deploy: "加密并部署到 P2P 网络",
            gpu_none: "未检测到显卡 (已启用 CPU/Wasm 模式)",
            unit_lbl: "积分",
            cores_lbl: "核",
        },
        UiLang::Es => I18nTexts {
            title: "DecentralHost — Plataforma Descentralizada de Cómputo y Hosting",
            lang_label: "Idioma:",
            tab_owner: "👑 Panel del Propietario",
            tab_host: "🖥️ Panel del Proveedor (Host)",
            tab_tenant: "🚀 Panel del Inquilino",
            owner_h3: "Economía del Protocolo y Tesorería",
            c_turnover: "Volumen de Red",
            c_receipts: "recibos",
            c_owner_profit: "Comisión del Propietario",
            c_treasury: "Dirección de Tesorería",
            l_fee: "Tarifa del propietario (puntos básicos: 1000 = 10%, máx 5000 = 50%):",
            l_stor: "Precio de almacenamiento por 1 MB:",
            l_bw: "Precio de ancho de banda por 1 MB:",
            l_ram: "Precio de RAM por 1 MB:",
            l_vram: "Precio de GPU VRAM por 1 MB (IA):",
            l_gpu: "Precio de cómputo GPU por segundo:",
            btn_save_rates: "Firmar y Difundir Nuevas Tarifas",
            host_h3: "Telemetría de Hardware e Ingresos del Nodo",
            c_cpu_ram: "CPU / RAM Disponible",
            c_disk: "Disco Disponible",
            c_gpu: "Acelerador GPU (IA / ML)",
            c_host_earn: "Ganancias Netas del Host",
            host_slots_txt: "Ranuras cifradas activas en disco (almacenamiento de conocimiento cero — E2EE):",
            tenant_h3: "Desplegador de Aplicaciones e IA",
            tenant_sub: "Los datos se cifran localmente con la clave del inquilino antes de enviarse al enjambre P2P.",
            c_modes: "Modos de Ejecución",
            c_db: "Replicación de BD",
            l_profile: "Perfil de Carga:",
            opt_web: "Aplicación Web / API REST (HTTP Bajo Demanda)",
            opt_bot: "Bot 24/7 / Scraper + BD (Worker Continuo + BD Replicada)",
            opt_ai: "Red Neuronal / LLM / ComfyUI (GPU VRAM + wasi-nn)",
            l_slot_tag: "Etiqueta del Proyecto (Epoch / App ID):",
            l_req_ram: "Límite de RAM Requerido (MB):",
            l_req_vram: "VRAM de GPU Requerida (MB, 0 para solo CPU):",
            l_replicas: "Factor de Replicación (nodos independientes):",
            btn_deploy: "Cifrar y Desplegar en la Red",
            gpu_none: "No detectada (modo CPU/Wasm activo)",
            unit_lbl: "uds.",
            cores_lbl: "núcleos",
        },
        UiLang::De => I18nTexts {
            title: "DecentralHost — Dezentrale Compute- & Hosting-Plattform",
            lang_label: "Sprache:",
            tab_owner: "👑 Eigentümer-Dashboard",
            tab_host: "🖥️ Anbieter-Dashboard (Host)",
            tab_tenant: "🚀 Mieter-Dashboard (Tenant)",
            owner_h3: "Protokoll-Ökonomie & Treasury-Verwaltung",
            c_turnover: "Netzwerkvolumen",
            c_receipts: "Belege",
            c_owner_profit: "Plattformgebühr",
            c_treasury: "Treasury-Adresse",
            l_fee: "Plattformgebühr (Basispunkte: 1000 = 10%, max. 5000 = 50%):",
            l_stor: "Speicherpreis pro 1 MB:",
            l_bw: "Bandbreitenpreis pro 1 MB:",
            l_ram: "RAM-Preis pro 1 MB:",
            l_vram: "GPU-VRAM-Preis pro 1 MB (KI):",
            l_gpu: "GPU-Rechenpreis pro Sekunde:",
            btn_save_rates: "Tarife Signieren & Veröffentlichen",
            host_h3: "Hardware-Telemetrie & Node-Einnahmen",
            c_cpu_ram: "CPU / Verfügbarer RAM",
            c_disk: "Freier Speicherplatz",
            c_gpu: "GPU-Beschleuniger (KI / ML)",
            c_host_earn: "Netto-Einnahmen des Hosts",
            host_slots_txt: "Aktive verschlüsselte Slots auf der Festplatte (Zero-Knowledge — E2EE):",
            tenant_h3: "App- & KI-Workload-Bereitstellung",
            tenant_sub: "Alle Daten werden vor dem Senden an den P2P-Schwarm lokal mit dem Mieterschlüssel verschlüsselt.",
            c_modes: "Ausführungsmodi",
            c_db: "Datenbank-Replikation",
            l_profile: "Workload-Profil:",
            opt_web: "Web-App / REST-API (On-Demand HTTP)",
            opt_bot: "24/7 Bot / Scraper + DB (Always-On Worker + Stateful DB)",
            opt_ai: "Neuronales Netz / LLM / ComfyUI (GPU VRAM + wasi-nn)",
            l_slot_tag: "Projekt-Tag (Epoch / App-ID):",
            l_req_ram: "Erforderliches RAM-Limit (MB):",
            l_req_vram: "Erforderlicher GPU-VRAM (MB, 0 für reine CPU):",
            l_replicas: "Replikationsfaktor (unabhängige Hosts):",
            btn_deploy: "Verschlüsseln & im Schwarm Bereitstellen",
            gpu_none: "Nicht erkannt (CPU/Wasm-Modus aktiv)",
            unit_lbl: "Einh.",
            cores_lbl: "Kerne",
        },
        UiLang::Fr => I18nTexts {
            title: "DecentralHost — Plateforme Décentralisée de Calcul et d'Hébergement",
            lang_label: "Langue :",
            tab_owner: "👑 Espace Propriétaire",
            tab_host: "🖥️ Espace Hébergeur (Host)",
            tab_tenant: "🚀 Espace Locataire (Tenant)",
            owner_h3: "Économie du Protocole et Trésorerie",
            c_turnover: "Volume du Réseau",
            c_receipts: "reçus",
            c_owner_profit: "Commission Propriétaire",
            c_treasury: "Adresse de Trésorerie",
            l_fee: "Commission du propriétaire (points de base : 1000 = 10%, max 5000 = 50%) :",
            l_stor: "Prix du stockage par 1 Mo :",
            l_bw: "Prix de la bande passante par 1 Mo :",
            l_ram: "Prix de la RAM par 1 Mo :",
            l_vram: "Prix de la VRAM GPU par 1 Mo (IA) :",
            l_gpu: "Prix du calcul GPU par seconde :",
            btn_save_rates: "Signer et Diffuser les Nouveaux Tarifs",
            host_h3: "Télémétrie Matérielle et Revenus du Nœud",
            c_cpu_ram: "CPU / RAM Disponible",
            c_disk: "Disque Disponible",
            c_gpu: "Accélérateur GPU (IA / ML)",
            c_host_earn: "Revenus Nets de l'Hébergeur",
            host_slots_txt: "Emplacements chiffrés actifs sur le disque (stockage zéro connaissance — E2EE) :",
            tenant_h3: "Déploiement d'Applications et d'IA",
            tenant_sub: "Les données sont chiffrées localement avec la clé du locataire avant l'envoi au réseau P2P.",
            c_modes: "Modes d'Exécution",
            c_db: "Réplication BDD",
            l_profile: "Profil de Charge :",
            opt_web: "Application Web / API REST (HTTP à la demande)",
            opt_bot: "Bot 24/7 / Scraper + BDD (Worker Continu + BDD Répliquée)",
            opt_ai: "Réseau Neuronal / LLM / ComfyUI (GPU VRAM + wasi-nn)",
            l_slot_tag: "Étiquette du Projet (Epoch / App ID) :",
            l_req_ram: "Limite RAM Requise (Mo) :",
            l_req_vram: "VRAM GPU Requise (Mo, 0 pour CPU seul) :",
            l_replicas: "Facteur de Réplication (hôtes indépendants) :",
            btn_deploy: "Chiffrer et Déployer sur le Réseau",
            gpu_none: "Non détecté (mode CPU/Wasm actif)",
            unit_lbl: "pts",
            cores_lbl: "cœurs",
        },
        UiLang::Pt => I18nTexts {
            title: "DecentralHost — Plataforma Descentralizada de Computação e Hospedagem",
            lang_label: "Idioma:",
            tab_owner: "👑 Painel do Proprietário",
            tab_host: "🖥️ Painel do Provedor (Host)",
            tab_tenant: "🚀 Painel do Inquilino (Tenant)",
            owner_h3: "Economia do Protocolo e Tesouraria",
            c_turnover: "Volume da Rede",
            c_receipts: "recibos",
            c_owner_profit: "Taxa do Proprietário",
            c_treasury: "Endereço da Tesouraria",
            l_fee: "Taxa da plataforma (pontos-base: 1000 = 10%, máx 5000 = 50%):",
            l_stor: "Preço de armazenamento por 1 MB:",
            l_bw: "Preço de banda por 1 MB:",
            l_ram: "Preço de RAM por 1 MB:",
            l_vram: "Preço de GPU VRAM por 1 MB (IA):",
            l_gpu: "Preço de computação GPU por segundo:",
            btn_save_rates: "Assinar e Transmitir Novas Tarifas",
            host_h3: "Telemetria de Hardware e Ganhos do Nó",
            c_cpu_ram: "CPU / RAM Disponível",
            c_disk: "Disco Disponível",
            c_gpu: "Acelerador GPU (IA / ML)",
            c_host_earn: "Ganhos Líquidos do Host",
            host_slots_txt: "Slots criptografados ativos no disco (armazenamento de conhecimento zero — E2EE):",
            tenant_h3: "Implantação de Aplicativos e IA",
            tenant_sub: "Os dados são criptografados localmente com a chave do inquilino antes de entrar na rede P2P.",
            c_modes: "Modos de Execução",
            c_db: "Replicação de BD",
            l_profile: "Perfil de Carga:",
            opt_web: "Aplicação Web / API REST (HTTP Sob Demanda)",
            opt_bot: "Bot 24/7 / Scraper + BD (Worker Contínuo + BD Replicado)",
            opt_ai: "Rede Neural / LLM / ComfyUI (GPU VRAM + wasi-nn)",
            l_slot_tag: "Tag do Projeto (Epoch / App ID):",
            l_req_ram: "Limite de RAM Exigido (MB):",
            l_req_vram: "VRAM de GPU Exigida (MB, 0 para apenas CPU):",
            l_replicas: "Fator de Replicação (hosts independentes):",
            btn_deploy: "Criptografar e Implantar na Rede",
            gpu_none: "Não detectada (modo CPU/Wasm ativo)",
            unit_lbl: "unid.",
            cores_lbl: "núcleos",
        },
        UiLang::Hi => I18nTexts {
            title: "DecentralHost — विकेंद्रीकृत कंप्यूट और होस्टिंग प्लेटफ़ॉर्म",
            lang_label: "भाषा:",
            tab_owner: "👑 मालिक डैशबोर्ड (Owner)",
            tab_host: "🖥️ होस्ट डैशबोर्ड (Provider)",
            tab_tenant: "🚀 किरायेदार डैशबोर्ड (Tenant)",
            owner_h3: "प्रोटोकॉल अर्थशास्त्र और कोषागार प्रबंधन",
            c_turnover: "नेटवर्क वॉल्यूम",
            c_receipts: "रसीदें",
            c_owner_profit: "प्लेटफ़ॉर्म शुल्क",
            c_treasury: "कोषागार पता",
            l_fee: "प्लेटफ़ॉर्म शुल्क (आधार अंक: 1000 = 10%, अधिकतम 5000 = 50%):",
            l_stor: "प्रति 1 MB स्टोरेज मूल्य:",
            l_bw: "प्रति 1 MB बैंडविड्थ मूल्य:",
            l_ram: "प्रति 1 MB RAM मूल्य:",
            l_vram: "प्रति 1 MB GPU VRAM मूल्य (AI):",
            l_gpu: "प्रति सेकंड GPU कंप्यूट मूल्य:",
            btn_save_rates: "नई दरों पर हस्ताक्षर करें और प्रसारित करें",
            host_h3: "हार्डवेयर टेलीमेट्री और नोड कमाई",
            c_cpu_ram: "CPU / उपलब्ध RAM",
            c_disk: "उपलब्ध डिस्क",
            c_gpu: "GPU एक्सेलेरेटर (AI / ML)",
            c_host_earn: "होस्ट की शुद्ध कमाई",
            host_slots_txt: "डिस्क पर सक्रिय एन्क्रिप्टेड स्लॉट (जीरो-नॉलेज स्टोरेज — E2EE):",
            tenant_h3: "ऐप और AI वर्कलोड डिप्लॉयर",
            tenant_sub: "P2P नेटवर्क में भेजने से पहले डेटा को किरायेदार की कुंजी से स्थानीय रूप से एन्क्रिप्ट किया जाता है।",
            c_modes: "निष्पादन मोड",
            c_db: "डेटाबेस प्रतिकृति",
            l_profile: "वर्कलोड प्रोफ़ाइल:",
            opt_web: "वेब ऐप / REST API (ऑन-डिमांड HTTP)",
            opt_bot: "24/7 बॉट / स्क्रैपर + DB (ऑलवेज-ऑन वर्कर)",
            opt_ai: "न्यूरल नेटवर्क / LLM / ComfyUI (GPU VRAM + wasi-nn)",
            l_slot_tag: "प्रोजेक्ट टैग (Epoch / App ID):",
            l_req_ram: "आवश्यक RAM सीमा (MB):",
            l_req_vram: "आवश्यक GPU VRAM (MB, केवल CPU के लिए 0):",
            l_replicas: "प्रतिकृति कारक (स्वतंत्र होस्ट की संख्या):",
            btn_deploy: "एन्क्रिप्ट करें और नेटवर्क पर डिप्लॉय करें",
            gpu_none: "कोई GPU नहीं मिला (CPU/Wasm मोड सक्रिय)",
            unit_lbl: "अंक",
            cores_lbl: "कोर",
        },
    }
}

pub fn summarize_ledger() -> (usize, u64, u64, u64) {
    let Ok(content) = fs::read_to_string("receipts.jsonl") else {
        return (0, 0, 0, 0);
    };
    let mut count = 0usize;
    let mut total = 0u64;
    let mut host = 0u64;
    let mut owner = 0u64;

    for line in content.lines() {
        if let Ok(r) = serde_json::from_str::<ServiceReceipt>(line) {
            count += 1;
            total += r.billing.total_cost;
            host += r.billing.host_payout;
            owner += r.billing.protocol_fee;
        }
    }
    (count, total, host, owner)
}

pub fn count_vault_slots() -> usize {
    fs::read_dir("vault_slots")
        .map(|entries| entries.flatten().count())
        .unwrap_or(0)
}

fn parse_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

pub fn apply_host_offer_query(
    query: &str,
    host_offer_state: &Arc<Mutex<HostOffer>>,
) -> Option<HostOffer> {
    let storage = parse_param(query, "storage").and_then(|v| v.parse().ok());
    let bw = parse_param(query, "bw").and_then(|v| v.parse().ok());
    let ram = parse_param(query, "ram").and_then(|v| v.parse().ok());
    let vram = parse_param(query, "vram").and_then(|v| v.parse().ok());
    let gpu_sec = parse_param(query, "gpu_sec").and_then(|v| v.parse().ok());

    if let Ok(mut offer) = host_offer_state.lock() {
        let cur_storage = storage.unwrap_or(offer.price_per_mb_storage);
        let cur_bw = bw.unwrap_or(offer.price_per_mb_bandwidth);
        let cur_ram = ram.unwrap_or(offer.price_per_mb_ram);
        let cur_vram = vram.unwrap_or(offer.price_per_mb_vram);
        let cur_gpu = gpu_sec.unwrap_or(offer.price_per_gpu_second);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if offer
            .update_prices(cur_storage, cur_bw, cur_ram, cur_vram, cur_gpu, now)
            .is_ok()
        {
            return Some(offer.clone());
        }
    }
    None
}

pub fn build_demo_workload_from_query(
    query: &str,
    encryption_key: Option<&crate::demo_keys::DemoWorkloadKey>,
) -> Result<SealedWorkload, String> {
    let demo_key = encryption_key.ok_or_else(|| "demo workload key is unavailable".to_string())?;
    let profile = parse_param(query, "profile").unwrap_or("web");
    let ram_mb: u32 = parse_param(query, "ram_mb")
        .and_then(|v| v.parse().ok())
        .unwrap_or(256);
    let vram_mb: u32 = parse_param(query, "vram_mb")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let replicas: u8 = parse_param(query, "replicas")
        .and_then(|v| v.parse().ok())
        .unwrap_or(2);
    let epoch_tag = parse_param(query, "slot_tag").unwrap_or("epoch-1");
    let privacy_profile = match parse_param(query, "privacy").unwrap_or("standard") {
        "standard" => PrivacyProfile::Standard,
        "preferred" => PrivacyProfile::Preferred,
        "confidential" => PrivacyProfile::Confidential,
        other => return Err(format!("Unknown privacy profile: {other}")),
    };

    let (caps, initial_db): (WorkloadCapabilities, Option<&[u8]>) = match profile {
        "bot" => (
            WorkloadCapabilities {
                execution_mode: ExecutionMode::AlwaysOnWorker,
                allow_inbound_http: true,
                allow_outbound_net: true,
                stateful_db: true,
                required_vram_mb: vram_mb,
            },
            Some(b"{\"status\":\"active\",\"items\":0}"),
        ),
        "ai" => (
            WorkloadCapabilities {
                execution_mode: ExecutionMode::AiInferenceJob {
                    engine: "wasi-nn / GGUF".to_string(),
                },
                allow_inbound_http: true,
                allow_outbound_net: false,
                stateful_db: false,
                required_vram_mb: vram_mb.max(2048),
            },
            None,
        ),
        _ => (
            WorkloadCapabilities {
                execution_mode: ExecutionMode::OnDemandHttp,
                allow_inbound_http: true,
                allow_outbound_net: false,
                stateful_db: false,
                required_vram_mb: vram_mb,
            },
            None,
        ),
    };

    let payload = build_demo_wasm_app();
    demo_key
        .seal_with_privacy_profile(
            epoch_tag.as_bytes(),
            caps,
            privacy_profile,
            replicas,
            &payload,
            initial_db,
            ram_mb,
        )
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod workload_key_tests {
    use super::build_demo_workload_from_query;

    #[test]
    fn dashboard_demo_workload_builder_requires_explicit_demo_key() {
        assert_eq!(
            build_demo_workload_from_query("profile=web", None).err(),
            Some("demo workload key is unavailable".to_string())
        );
    }
}

pub fn render_dashboard_html(
    host_offer_state: &Arc<Mutex<HostOffer>>,
    protocol_policy_state: &Arc<Mutex<ProtocolEconomicPolicy>>,
    lang: UiLang,
    notice: Option<&str>,
) -> String {
    let t = get_texts(lang);
    let hw = NodeResources::collect();
    let (receipts_count, total_vol, host_earned, owner_earned) = summarize_ledger();
    let slots_count = count_vault_slots();
    let host_offer = host_offer_state.lock().unwrap().clone();
    let protocol_policy = protocol_policy_state.lock().unwrap().clone();

    let gpu_text = match &hw.gpu {
        Some(g) => format!(
            "{} ({} / {} MB VRAM)",
            g.model, g.available_vram_mb, g.total_vram_mb
        ),
        None => t.gpu_none.to_string(),
    };

    let notice_html = match notice {
        Some(msg) => format!(
            r#"<div style="background:#065f46;border:1px solid #10b981;color:#ecfdf5;padding:12px 16px;border-radius:8px;margin-bottom:20px;max-width:900px;">✅ {}</div>"#,
            msg
        ),
        None => String::new(),
    };

    let mut lang_options = String::new();
    for (item_lang, label) in UiLang::all() {
        let selected = if *item_lang == lang { " selected" } else { "" };
        lang_options.push_str(&format!(
            r#"<option value="{}"{}>{}</option>"#,
            item_lang.code(),
            selected,
            label
        ));
    }

    format!(
        r#"<!DOCTYPE html>
<html lang="{lang_code}">
<head>
<meta charset="utf-8">
<title>{title}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
  .topbar {{ display: flex; justify-content: space-between; align-items: center; max-width: 950px; margin-bottom: 16px; gap: 16px; flex-wrap: wrap; }}
  .lang-box {{ display: flex; align-items: center; gap: 8px; background: #1e293b; padding: 6px 12px; border-radius: 8px; border: 1px solid #334155; }}
  .lang-box select {{ width: auto; margin: 0; padding: 4px 8px; background: #0f172a; color: #38bdf8; font-weight: 700; border: 1px solid #475569; border-radius: 6px; cursor: pointer; }}
  .tabs {{ display: flex; gap: 12px; margin-bottom: 24px; flex-wrap: wrap; }}
  .tab {{ padding: 10px 18px; border-radius: 8px; border: 1px solid #334155; background: #1e293b; color: #94a3b8; cursor: pointer; font-weight: 600; }}
  .tab.active {{ background: #2563eb; color: #fff; border-color: #3b82f6; }}
  .panel {{ display: none; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 24px; max-width: 900px; }}
  .panel.active {{ display: block; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 16px; margin-bottom: 20px; }}
  .card {{ background: #0f172a; padding: 16px; border-radius: 8px; border: 1px solid #334155; }}
  .val {{ font-size: 20px; font-weight: 700; color: #38bdf8; margin-top: 6px; }}
  label {{ display: block; margin-top: 12px; font-size: 14px; color: #cbd5e1; }}
  input, select {{ width: 100%; padding: 8px; margin-top: 4px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #fff; box-sizing: border-box; }}
  button.action {{ margin-top: 16px; padding: 10px 20px; background: #10b981; color: #064e3b; font-weight: 700; border: none; border-radius: 8px; cursor: pointer; }}
  .badge {{ display: inline-block; padding: 3px 8px; border-radius: 4px; background: #334155; font-size: 13px; font-weight: 700; }}
</style>
</head>
<body>
  <div class="topbar">
    <h2 style="margin:0;">{title}</h2>
    <div class="lang-box">
      <span style="font-size:13px;color:#94a3b8;">{lang_label}</span>
      <select onchange="window.location.href='/dashboard?lang=' + this.value">
        {lang_options}
      </select>
    </div>
  </div>

  {notice_html}

  <div class="tabs">
    <button class="tab active" onclick="showTab('owner', this)">{tab_owner}</button>
    <button class="tab" onclick="showTab('host', this)">{tab_host}</button>
    <button class="tab" onclick="showTab('tenant', this)">{tab_tenant}</button>
  </div>

  <div id="owner" class="panel active">
    <h3>{owner_h3} (Host offer v{ver})</h3>
    <div class="grid">
      <div class="card"><div>{c_turnover} ({c_receipts}: {rc})</div><div class="val">{tot} {unit_lbl}</div></div>
      <div class="card"><div>{c_owner_profit} ({fee_pct:.2}%)</div><div class="val">{own} {unit_lbl}</div></div>
      <div class="card"><div>{c_treasury}</div><div class="val" style="font-size:14px">{treasury}</div></div>
    </div>
    <div class="grid">
      <div class="card"><div>{l_fee}</div><div class="val">{fee_bps} bps</div></div>
      <div class="card"><div>{l_stor}</div><div class="val">{p_stor}</div></div>
      <div class="card"><div>{l_bw}</div><div class="val">{p_bw}</div></div>
      <div class="card"><div>{l_ram}</div><div class="val">{p_ram}</div></div>
      <div class="card"><div>{l_vram}</div><div class="val">{p_vram}</div></div>
      <div class="card"><div>{l_gpu}</div><div class="val">{p_gpu}</div></div>
    </div>
    <p>Host resource prices belong to this host offer. Protocol fee and treasury are configured separately by protocol governance.</p>
  </div>

  <div id="host" class="panel">
    <h3>{host_h3}</h3>
    <div class="grid">
      <div class="card"><div>{c_cpu_ram}</div><div class="val">{cores} {cores_lbl} | {ram_free}/{ram_tot} MB</div></div>
      <div class="card"><div>{c_disk}</div><div class="val">{disk} MB</div></div>
      <div class="card"><div>{c_gpu}</div><div class="val" style="font-size:15px">{gpu}</div></div>
      <div class="card"><div>{c_host_earn}</div><div class="val">{host_earn} {unit_lbl}</div></div>
    </div>
    <p>{host_slots_txt} <span class="badge">{slots}</span></p>
  </div>

  <div id="tenant" class="panel">
    <h3>{tenant_h3}</h3>
    <p>{tenant_sub}</p>
    <div class="grid">
      <div class="card"><div>{c_modes}</div><div class="val" style="font-size:15px">HTTP / Worker 24/7 / Cron / AI</div></div>
      <div class="card"><div>{c_db}</div><div class="val" style="font-size:15px">Encrypted State Sync (N≥2)</div></div>
    </div>
    <form method="GET" action="/api/deploy">
      <input type="hidden" name="lang" value="{lang_code}">
      <label>{l_profile}</label>
      <select name="profile">
        <option value="web">{opt_web}</option>
        <option value="bot">{opt_bot}</option>
        <option value="ai">{opt_ai}</option>
      </select>
      <label>Уровень приватности / Privacy level:</label>
      <select name="privacy">
        <option value="standard">Обычный — стандартные узлы / Standard</option>
        <option value="preferred">Повышенная приватность — предпочитать TEE / Prefer TEE</option>
        <option value="confidential">Максимальная приватность — только проверенный TEE / Require verified TEE</option>
      </select>
      <label>{l_slot_tag}</label>
      <input type="text" name="slot_tag" value="app-prod-1">
      <label>{l_req_ram}</label>
      <input type="number" name="ram_mb" value="256" min="32">
      <label>{l_req_vram}</label>
      <input type="number" name="vram_mb" value="0" min="0">
      <label>{l_replicas}</label>
      <input type="number" name="replicas" value="2" min="1" max="10">
      <button class="action" type="submit">{btn_deploy}</button>
    </form>
  </div>

<script>
function showTab(id, btn) {{
  document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById(id).classList.add('active');
  btn.classList.add('active');
}}
</script>
</body>
</html>"#,
        lang_code = lang.code(),
        title = t.title,
        lang_label = t.lang_label,
        lang_options = lang_options,
        notice_html = notice_html,
        tab_owner = t.tab_owner,
        tab_host = t.tab_host,
        tab_tenant = t.tab_tenant,
        owner_h3 = t.owner_h3,
        ver = host_offer.offer_version,
        c_turnover = t.c_turnover,
        c_receipts = t.c_receipts,
        rc = receipts_count,
        tot = total_vol,
        unit_lbl = t.unit_lbl,
        c_owner_profit = t.c_owner_profit,
        fee_pct = (protocol_policy.protocol_fee_bps as f64) / 100.0,
        own = owner_earned,
        c_treasury = t.c_treasury,
        treasury = protocol_policy.treasury_address,
        l_fee = t.l_fee,
        fee_bps = protocol_policy.protocol_fee_bps,
        l_stor = t.l_stor,
        p_stor = host_offer.price_per_mb_storage,
        l_bw = t.l_bw,
        p_bw = host_offer.price_per_mb_bandwidth,
        l_ram = t.l_ram,
        p_ram = host_offer.price_per_mb_ram,
        l_vram = t.l_vram,
        p_vram = host_offer.price_per_mb_vram,
        l_gpu = t.l_gpu,
        p_gpu = host_offer.price_per_gpu_second,
        host_h3 = t.host_h3,
        c_cpu_ram = t.c_cpu_ram,
        cores = hw.cpu_cores,
        cores_lbl = t.cores_lbl,
        ram_free = hw.available_ram_mb,
        ram_tot = hw.total_ram_mb,
        c_disk = t.c_disk,
        disk = hw.available_disk_mb,
        c_gpu = t.c_gpu,
        gpu = gpu_text,
        c_host_earn = t.c_host_earn,
        host_earn = host_earned,
        host_slots_txt = t.host_slots_txt,
        slots = slots_count,
        tenant_h3 = t.tenant_h3,
        tenant_sub = t.tenant_sub,
        c_modes = t.c_modes,
        c_db = t.c_db,
        l_profile = t.l_profile,
        opt_web = t.opt_web,
        opt_bot = t.opt_bot,
        opt_ai = t.opt_ai,
        l_slot_tag = t.l_slot_tag,
        l_req_ram = t.l_req_ram,
        l_req_vram = t.l_req_vram,
        l_replicas = t.l_replicas,
        btn_deploy = t.btn_deploy,
    )
}
