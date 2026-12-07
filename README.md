# SVPN

SVPN — это VPN-клиент и VPN-сервер в одном исполняемом файле. Клиент сам
запускает сервер на VPS по SSH на время сессии: на VPS не нужен демон,
systemd-сервис или отдельный конфиг.

## Как это работает

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 280}}}%%
flowchart TD
    app["🖥️ Приложение"] --> tun["TUN клиента<br/>10.77.0.2"]
    tun --> rules("📋 Sticky-правила —<br/>порядок как в конфиге,<br/>первое совпадение побеждает")
    rules -->|"имя из правила<br/>git.example.com"| vps1["🖥️ VPS-1 · NL<br/>🎯 закреплён правилом<br/>🕵️ выглядит как ssh"]
    rules -->|"страна из правила<br/>RU"| local2["🏠 via = local<br/>мимо VPN"]
    local2 --> home["🌍 виден домашний IP"]
    rules -->|"всё остальное"| fb["🎲 fallback_sticky:<br/>balance или sticky-asn —<br/>сети по весам VPS"]
    fb -->|"≈3/4 сетей"| vps1
    fb -->|"≈1/4 сетей"| vps2["🖥️ VPS-2 · DE<br/>🕵️ выглядит как mosh"]
    vps1 --> net1["🌍 виден IP VPS-1"]
    vps2 --> net2["🌍 виден IP VPS-2"]
    vps1 -.->|"VPS-1 недоступен —<br/>его группы едут на VPS-2,<br/>обратно не возвращаются"| vps2
    classDef rules fill:#f3e5f5,stroke:#8e24aa,stroke-width:2px,color:#4a148c
    classDef local fill:#e8f5e9,stroke:#43a047,color:#1b5e20
    classDef fb fill:#fff8e1,stroke:#f9a825,color:#5d4037
    classDef vpn fill:#e3f2fd,stroke:#1e88e5,color:#0d47a1
    classDef edge fill:#eceff1,stroke:#546e7a,color:#263238
    class rules rules
    class local2,home local
    class fb fb
    class vps1,vps2 vpn
    class net1,net2 edge
```

Три ветки схемы — это буквально конфиг: `sticky`-правила проверяются
сверху вниз, первое совпадение решает, куда идёт адрес. Замените домены,
страны и адреса на свои:

```hcl
sticky "work" {
  names = ["git.example.com", "ci.example.com"]
  via   = ["nl"]        # закреплено за одним VPS
  every = "5m"          # имена переразрешаются сами
}

sticky "ru" {
  countries = ["RU"]
  via       = local     # напрямую с этой машины: сайт видит домашний IP
}

sticky "home" {
  ips = ["192.168.0.0/24"]
  via       = local     # напрямую с этой машины: в домашнюю сеть
}

# третья ветка схемы — то, что не поймали правила:
fallback_sticky {
  strategy = "sticky-asn"   # или "balance": взвешенно по отдельным flow
  mode = "hashed"           # default; "balanced": число живых ASN / вес
}
```

Отказ VPS переносит его группы на следующий из `via` и не возвращает их
обратно при оживании — внешний IP не прыгает. `sticky-asn` закрепляет
каждую сеть назначения за одним VPS, чтобы сервис видел стабильный IP.
В `hashed` владелец хранится в RAM до отказа или рестарта; в `balanced`
привязка живёт до закрытия последнего flow, затем учитывается текущее число
активных ASN на каждом VPS. Открытые соединения между VPS не переносятся.
Трафик маскируется: клиент сам подбирает, под что притвориться на канале,
и переходит на TCP, если UDP заблокирован.

`via = local` работает в две стороны. Для адресов внешнего интернета это
выход мимо VPN: сайт видит ваш домашний IP. Для подключённой локальной сети
— прямой доступ к ней: адрес должен попасть в `sticky`-блок с `via = local`
(например, `ips = ["192.168.0.0/24"]`), и тогда интерфейс выбирается по
маршруту до самого адреса — самая длинная маска в таблице маршрутов
побеждает, TUN не участвует. Так `192.168.0.10` уйдёт через `br-lan`, а не
на VPN-exit. Подсеть, не указанная в таком блоке, считается обычным
трафиком и идёт по правилам выхода.

## Быстрый старт

Понадобится Linux-клиент и один Linux-VPS с root SSH. На клиенте нужны TUN,
`iproute2` и `nftables`. На VPS откройте SSH, TCP `41020` и UDP `60000–60009`.

### 1. Установите SVPN на клиент

```bash
VERSION=1.10.0
curl -fLO "https://github.com/vadv/svpn/releases/download/v${VERSION}/svpn-${VERSION}-linux-x86_64-gnu.tar.gz"
tar -xzf "svpn-${VERSION}-linux-x86_64-gnu.tar.gz"
sudo install -m 755 svpn /usr/local/bin/svpn
svpn --version
```

Для aarch64 возьмите архив `linux-aarch64-gnu`.

### 2. Проверьте SSH до VPS

```bash
ssh -i /полный/путь/к/ключу root@203.0.113.10
```

Если ключ защищён passphrase, загрузите его в `ssh-agent` заранее. Вместо root
можно использовать обычного пользователя с безпарольным `sudo -n`.

### 3. Подготовьте VPS

```bash
sudo svpn setup --server 203.0.113.10 --ssh-user root --ssh-identity /полный/путь/к/ключу
```

Команда скачает релиз SVPN прямо на VPS, установит бинарник и проверит
установку. Поддерживаются Debian/Ubuntu (apt) и Rocky/CentOS Stream (dnf) на
x86_64 и aarch64.

В auto выполняются встроенные `scripts/client-up`, `scripts/client-down`,
`scripts/server-up` и `scripts/server-down` из текущего бинарника. Точный
текст этих скриптов можно посмотреть до запуска:

```bash
svpn example client-up
svpn example client-down
svpn example server-up
svpn example server-down
```

Если нужно другое поведение, сохраните вывод, отредактируйте файл и укажите
путь к нему в конфиге — см. [ADVANCED.md](ADVANCED.md).

### 4. Запустите

```bash
sudo -E svpn --server 203.0.113.10 --ssh-user root --ssh-identity /полный/путь/к/ключу
```

Остановить — `Ctrl-C`. Для автозапуска через systemd см. [ADVANCED.md](ADVANCED.md).

### 5. Проверьте

```bash
curl -4 https://ifconfig.me   # должен показать IP вашего VPS
ping -c1 1.1.1.1
```

Если `ifconfig.me` показывает IP VPS, трафик идёт через туннель.

### Несколько VPS — не сложнее одного

Один блок `server` на каждый сервер, общие SSH-настройки сверху. Конфиг — HCL:

```hcl
# vpn.hcl
ssh {
  user     = "root"
  identity = "/полный/путь/к/ключу"
}

server "nl" {
  address = "203.0.113.10"
}

server "de" {
  address = "198.51.100.20"
}
```

```bash
sudo svpn setup --config vpn.hcl      # подготовить оба VPS
sudo -E svpn multi --config vpn.hcl   # запустить
```

`sticky`-правила с этими label'ами (`"nl"`, `"de"`) дописываются в тот же
конфиг — пример из схемы выше уже готов к вставке. Не пойманный блоками
трафик распределяется между серверами по весам (по умолчанию поровну);
отказ одного VPS переезжает на остальные. Подробности — в
[ADVANCED.md](ADVANCED.md).

## Базы Country и ASN — только для sticky-режимов

Для обычного VPN базы не нужны. Они нужны, чтобы закреплять выход по стране
или по ASN (sticky-блоки в ADVANCED). SVPN скачает и будет обновлять их сам —
включите `auto_job_update` в блоках баз и перезапустите:

```hcl
geo     { db = "/etc/svpn/asn.csv";     auto_job_update = true }
country { db = "/etc/svpn/country.csv"; auto_job_update = true }
```

Старт не ждёт базу: если её ещё нет, VPN поднимется в degraded-режиме
(fallback `balance`), job докачает файл в фоне и sticky-режим включится
вживую, без перезапуска. Ручная проверка: `svpn job run geo-update --config
vpn.hcl` (код выхода — коду job'а). Для своего зеркала или графика —
`svpn example job-geo-update` выводит этот же job-блок как отправную точку
(копируйте И выключите `auto_job_update`, иначе labels столкнутся).

Один раз руками (если job'ы не нужны):

```bash
sudo install -d -m 700 /etc/svpn
YEAR_MONTH=$(date -u +%Y-%m)

curl -fL "https://github.com/sapics/ip-location-db/releases/download/latest/server-country-ipv4.csv" -o /tmp/country.csv
sudo install -m 600 /tmp/country.csv /etc/svpn/country.csv

curl -fL "https://download.db-ip.com/free/dbip-asn-lite-${YEAR_MONTH}.csv.gz" -o /tmp/asn.csv.gz
gzip -dc /tmp/asn.csv.gz | sudo tee /etc/svpn/asn.csv >/dev/null
sudo chmod 600 /etc/svpn/country.csv /etc/svpn/asn.csv
```

Country DB (server-country из [ip-location-db](https://github.com/sapics/ip-location-db),
обновляется ежедневно) отвечает на вопрос «какая страна у адреса», ASN DB — «какая сеть».
Подключение режимов — в ADVANCED.

## Веб-морда

Первый экран отвечает на три вопроса: какой VPN-сервер или local exit перенёс трафик, какой сети назначения (ASN) он принадлежит и на какой IP приходится расход. Переключайте объём с запуска на скорость сейчас, сортируйте по приёму или отправке и нажимайте на имя, чтобы увидеть текущие потоки. Закрытые соединения остаются в итогах до перезапуска клиента; по умолчанию журнал на диск не пишется. Ниже — график трафика на любой диапазон, правила, состояние серверов и диагностика. Панель read-only, слушает только loopback и не загружает внешние ресурсы:

```bash
sudo -E svpn --server 203.0.113.10 --web-listen 127.0.0.1:8080
```

С конфигом адрес задаётся блоком `dashboard { listen = "127.0.0.1:8080" }`
в `vpn.hcl` и запуском `svpn multi --config vpn.hcl`: `--config` не
сочетается с клиентскими флагами. Подробности — в [ADVANCED.md](ADVANCED.md).

График Traffic показывает и последние пять минут, и историю. Блок
`stats { db = "/var/lib/svpn/stats.sqlite" }` (без конфига — флаг `--stats-db`)
включает запись того же трафика в SQLite на клиенте: минута хранится сутки,
час — неделю, день — месяц, около 2 МБ за месяц. Тот же график показывает её
по серверам, sticky-правилам и сетям назначения с названием организации — за
час, сутки, неделю, месяц, вчера или любой свой период. Ошибка базы не
касается VPN.

На роутере смотрите через SSH-туннель: `ssh -L 8080:127.0.0.1:8080 root@router` и откройте `http://127.0.0.1:8080/`.

У серверов виден настроенный `mimic` (или `Auto`), у назначения flow — страна и
ASN с фильтрами. Организации ASN браузер сам разбирает из CSV роутера: около
29 MiB при первом открытии, без словаря имён в памяти `svpn`. Есть кнопка `ASN names`
(после загрузки — `Reload`); после пяти минут скрытой вкладки полный браузерный
кеш освобождается. Без баз/совпадений показывается `Unknown`, без названия —
числовой `AS…`. Подробности и границы API — в [ADVANCED.md](ADVANCED.md).

## Что дальше

Всё, что сложнее пары серверов из quick start, описано в [ADVANCED.md](ADVANCED.md):

- `sticky`-блоки: закрепление выхода по DNS-именам, IP, ASN и странам;
- `via = local` — пускать избранные адреса мимо VPN и открывать доступ в
  локальную сеть;
- `fallback_sticky` — как пул обслуживает остальной трафик;
- `dns { mode = "exit" }` — разрешать DNS на выходе, через который пойдёт трафик;
- `telegram_proxy` — принимать подключения Telegram по MTProto с Fake TLS;
- `ikev2` — VPN-сервер для телефонов и компьютеров по IKEv2;
- базы Country и ASN и их фоновое автообновление (`auto_job_update`);
- hooks и переменные окружения;
- транспорт: mimic, TCP fallback, диапазон UDP-портов;
- systemd и проверка состояния;
- детали `svpn setup`: окружения, fallback, downgrade, статусы.

## Сборка

```bash
cargo build --release --target x86_64-unknown-linux-gnu
cargo test --workspace
```

Проверки перед pull request:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
uvx ruff@0.14.3 check
uvx ruff@0.14.3 format --check
python3 e2e/test_artifacts.py
python3 e2e/test_groups.py
python3 e2e/test_package.py
node --test e2e/test_dashboard.mjs
```

Полная карта проверок, сетевых групп и артефактов — [tests/README.md](tests/README.md).
E2E-группы запускаются по одной: `e2e/run.sh bootstrap`, `e2e/run.sh --matrix udp`.

## Дополнительно

- [ADVANCED.md](ADVANCED.md) — расширенные настройки.
- [CHANGELOG](CHANGELOG.md) — история версий.
- [English README](README.en.md).
- [tests/README.md](tests/README.md) — тесты, Docker Compose и артефакты E2E.
- `svpn --help` — справка по командам.
