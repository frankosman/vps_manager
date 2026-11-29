# План объединения: VPS Manager + route_to_hell

**Цель.** Один администратор на одном Mac управляет цепочкой «Mac → ingress → egress» из VPS Manager: ставит серверную часть на свои VPS, связывает их, держит туннель для Surge, редактирует правила и видит состояние в строке меню. Веб-портала и открытых портов управления на серверах нет: всё идёт по SSH ключами, которые VPS Manager уже хранит.

Состояние на 29.11.2026: `frankosman/vps_manager@67ef156` (v0.2.0, Swift 6, Citadel 0.12.1), `frankosman/route_to_hell@dd2d0f0` (Go, `rulesd` с веб-UI, правила domain/domain_suffix/ip_cidr, выходы direct/egress/proxy).

---

## 1. Итоговая архитектура

```mermaid
flowchart LR
  subgraph Mac
    Surge -->|SOCKS5 127.0.0.1:1080| Tunnel
    subgraph VPSM["VPS Manager"]
      Tunnel["TunnelService<br/>(отдельное SSH-соединение)"]
      Chain["Раздел «Цепочка»"] --> RC["RulesdClient"]
      Chain --> Dep["ChainDeployer"]
    end
  end
  Tunnel -->|"SSH direct-tcpip → 127.0.0.1:1080"| IM
  RC -->|"SSH exec: sudo -n rulesd … --json"| IR
  Dep -->|"SFTP + SSH exec"| IR
  subgraph Ingress
    IR["rulesd (CLI)"] -.управляет.-> IM["mihomo :1080"]
    IL["selfvpn-link@egress-1<br/>ssh -L 16154"]
  end
  IM -->|"правила → direct"| Net1[Internet]
  IM -->|"egress (группа fallback)"| IL
  IL -->|SSH| EM
  subgraph Egress
    ER["rulesd (CLI)"] -.управляет.-> EM["mihomo :1080"]
  end
  EM -->|direct| Net2[Internet]
  EM -->|proxy| P[HTTP/SOCKS-прокси]
```

**Разделение ответственности**

| Где | Что | Чего НЕ делает |
|---|---|---|
| `route_to_hell` → бинарь `rulesd` | Всё, что происходит на сервере: установка (пользователь, каталоги, юниты systemd), конфиг узла, правила, рендер mihomo, apply/откат/история, линки между узлами, статус. Интерфейс — CLI с JSON. | Не слушает сеть (веб-UI становится необязательным `rulesd serve`, потом удаляется). Не знает про Mac. |
| `vps_manager` | Оркестрация с Mac: скачивание и проверка бинарников, загрузка по SFTP, вызов `rulesd`, обмен ключами между узлами, туннель для Surge, UI правил, статус, оповещения. | Не генерирует конфиги mihomo и юниты, не пишет shell-сценарии для сервера сверх вызова `rulesd`. |

Принцип: **вся логика сервера в Go и покрыта Go-тестами**, Swift только вызывает `rulesd` и показывает результат. Так не нужно поддерживать две реализации одной логики.

---

## 2. Принятые решения

| # | Решение | Почему | Альтернатива, которую отклонили |
|---|---|---|---|
| D1 | Два репозитория, связанные контрактом JSON (`api: 1`) | Разные языки, сборки и ритм выпусков; `rulesd` пригоден и без приложения | Монорепозиторий: Go внутри Xcode-проекта усложняет CI и сборку |
| D2 | Управление через SSH exec + `rulesd … --json`, без HTTP на серверах | Авторизация = SSH-ключ, нет портов управления, нет CSRF/сессий | JSON API по HTTP через туннель: лишний демон, лишняя поверхность атаки |
| D3 | Бинарники `rulesd` и `mihomo` скачивает **Mac** с GitHub Releases, сверяет sha256 из манифеста в приложении и грузит по SFTP | Версии зафиксированы; серверу не нужен доступ к GitHub; mihomo (GPL-3.0) не встраивается в бандл MIT-приложения | Встроить в бандл: вопрос распространения GPL и +30 МБ на архитектуру. Качать на сервере: ingress может не видеть GitHub |
| D4 | Туннель для Surge — внутри приложения, **отдельное** SSH-соединение (не из `SSHConnectionPool`) | Единый статус, переподключение по сну/сети; `pool.forget()` (смена ключа, сброс host key) не должен рвать интернет | LaunchAgent с `/usr/bin/ssh`: переживает закрытие приложения, но вне контроля и статуса. Оставить как опцию (этап V9) |
| D5 | Правила меняются **целиком** (`rules replace` с проверкой ревизии), а не add/delete по номеру | Нет гонки «удалил не то правило»; редактор в приложении работает с локальной копией и показывает diff | Точечные команды по индексу |
| D6 | Источник правды для правил — сервер (`/etc/selfvpn/rules.yaml`); приложение хранит только кэш | Сервер работает и без Mac; история и откат на сервере | Хранить правила в SwiftData и пушить |
| D7 | Отдельный системный пользователь `selfvpn` для mihomo и линков; root нужен только для `rulesd install/apply` | Ограничить ущерб при уязвимости в mihomo | Всё от root |
| D8 | Ключ линка ingress→egress генерируется **на ingress** и никогда не покидает его; на egress ставится с `restrict,port-forwarding,permitopen="127.0.0.1:1080"` | Утечка ключа даёт только проброс к одному порту | Ключ генерирует Mac и раскладывает |
| D9 | Несколько egress = несколько линков + группа mihomo `fallback` на ingress | mihomo уже умеет health-check и переключение; мёртвый туннель выпадает из группы даже при живом процессе `ssh` | Своя логика переключения |

---

## 3. Серверная раскладка (создаёт `rulesd install`)

```
/usr/local/lib/selfvpn/
  releases/<rulesd-ver>_<mihomo-ver>/rulesd
  releases/<rulesd-ver>_<mihomo-ver>/mihomo
  current -> releases/<…>                # атомарное переключение симлинка
/usr/local/bin/rulesd -> /usr/local/lib/selfvpn/current/rulesd
/etc/selfvpn/                            # root:selfvpn 0750
  node.yaml        # роль, порты, выходы и группы (новое)
  rules.yaml       # правила
  env              # PROXY_URL, MIHOMO_SECRET — 0640 root:selfvpn
  mihomo.yaml      # рендер — 0640 root:selfvpn
  history/<ts>-<rev>.yaml   # последние 20 применённых наборов правил
/var/lib/selfvpn/                        # selfvpn:selfvpn 0700, рабочий каталог mihomo
  .ssh/link_ed25519{,.pub}               # ключ линка (только на ingress)
  .ssh/known_hosts                       # закреплённые host key egress
/etc/systemd/system/
  selfvpn-mihomo.service
  selfvpn-link@.service                  # шаблон: selfvpn-link@egress-1
/etc/selfvpn/links/<name>.env            # параметры линка для шаблона
```

На egress, если он принимает линки:
- пользователь `selfvpn-link` (без пароля, shell `/usr/sbin/nologin`);
- `~selfvpn-link/.ssh/authorized_keys` со строками `restrict,port-forwarding,permitopen="127.0.0.1:1080" ssh-ed25519 AAAA… link:<ingress-name>`.

**`selfvpn-mihomo.service`** (рендерится из шаблона внутри `rulesd`):
```ini
[Unit]
Description=selfvpn mihomo
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
User=selfvpn
Group=selfvpn
EnvironmentFile=/etc/selfvpn/env
ExecStart=/usr/local/lib/selfvpn/current/mihomo -d /var/lib/selfvpn -f /etc/selfvpn/mihomo.yaml
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/selfvpn
CapabilityBoundingSet=
AmbientCapabilities=

[Install]
WantedBy=multi-user.target
```

**`selfvpn-link@.service`**:
```ini
[Unit]
Description=selfvpn link %i
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=0

[Service]
User=selfvpn
EnvironmentFile=/etc/selfvpn/links/%i.env   # REMOTE_USER, REMOTE_HOST, REMOTE_PORT, LOCAL_PORT
ExecStart=/usr/bin/ssh -N -T \
  -i /var/lib/selfvpn/.ssh/link_ed25519 \
  -o UserKnownHostsFile=/var/lib/selfvpn/.ssh/known_hosts -o StrictHostKeyChecking=yes \
  -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
  -o BatchMode=yes -o IdentitiesOnly=yes \
  -L 127.0.0.1:${LOCAL_PORT}:127.0.0.1:1080 \
  -p ${REMOTE_PORT} ${REMOTE_USER}@${REMOTE_HOST}
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

---

## 4. Контракт `rulesd` CLI (api: 1)

Общие правила:
- запуск: `sudo -n /usr/local/bin/rulesd <команда> --json` (или без `sudo`, если пользователь root);
- успех: код выхода 0, в stdout один JSON-объект;
- ошибка: код выхода ≠ 0, в stdout `{"error":{"code":"<машинный_код>","message":"<по-русски>","detail":"…"}}`;
- коды ошибок: `not_installed`, `api_mismatch`, `validation`, `revision_conflict`, `mihomo_check_failed`, `reload_failed_rolled_back`, `reload_failed_down`, `link_unreachable`, `permission`, `internal`;
- большие входные данные передаются **файлом**: приложение кладёт его по SFTP в `/tmp/selfvpn-<uuid>.json` (0600), `rulesd` читает и удаляет. Не нужен stdin у Citadel и не упираемся в длину командной строки.

| Команда | Что делает | Ответ (сокращённо) |
|---|---|---|
| `version` | Версии и номер API. Работает без `sudo` и до `install`. | `{"rulesd":"0.3.0","api":1,"mihomo":"v1.19.x","installed":true,"role":"ingress"}` |
| `install --role R --release-dir D` | Идемпотентно: пользователи, каталоги, права, юниты, `daemon-reload`, симлинк `current` → `D`, `enable --now selfvpn-mihomo`. При ошибке возвращает прежний `current`. | `{"changed":["user","units","current"],"previous":"…","current":"…"}` |
| `uninstall [--purge]` | Останавливает и удаляет юниты; с `--purge` ещё каталоги и пользователей. | `{"removed":[…]}` |
| `node show` / `node set --file F` | Конфиг узла: роль, `socks_port`, список выходов и групп (раздел 5). | `{"revision":"…","node":{…}}` |
| `rules show` | Правила и default. | `{"revision":"sha256:…","default":"egress","rules":[…]}` |
| `rules replace --file F --if-revision REV` | Валидирует и атомарно заменяет набор целиком; если ревизия на сервере другая — `revision_conflict`. | `{"revision":"sha256:…"}` |
| `route HOST_OR_IP[:PORT]` | Какое правило сработает, какой выход, какой член группы сейчас выбран. Без применения. | `{"match":{"index":3,"rule":{…}},"outbound":"egress","resolved":"egress-1"}` |
| `diff` | Чем `rules.yaml` отличается от того, что сейчас в mihomo. | `{"pending":true,"added":[…],"removed":[…],"default_changed":false}` |
| `apply` | Рендер → `mihomo -t` → замена → `systemctl restart selfvpn-mihomo` → проверка, что порт слушает. При ошибке: откат и повторный reload. Запись в `history/`. | `{"applied":"sha256:…","history_id":"20261129T230501Z"}` |
| `history` / `rollback ID` | Последние 20 применений; откат = `rules replace` из истории + `apply`. | `{"items":[{"id":…,"revision":…,"at":…}]}` |
| `status` | `systemctl is-active` для mihomo и линков; порт 1080 слушает; через `external-controller` mihomo: группы, выбранный член, задержки. | `{"mihomo":{"active":true,"listening":true},"links":[{"name":"egress-1","active":true,"delay_ms":41}],"groups":[…],"pending":false}` |
| `doctor` | Проверки окружения: systemd, `ssh`, свободные порты, права, версия ядра, sftp. | `{"checks":[{"name":"…","status":"ok|warn|err","detail":"…"}]}` |
| `link keygen` (ingress) | Создаёт `link_ed25519`, если его нет; печатает публичный ключ. | `{"public_key":"ssh-ed25519 AAAA… link:ingress"}` |
| `link authorize --pubkey-file F --name N` (egress) | Создаёт `selfvpn-link` и добавляет ключ с ограничениями; повтор не дублирует строку. | `{"changed":true}` |
| `link add --name N --host H --port P --user U --local-port L --host-key-file F` (ingress) | Пишет `links/N.env`, добавляет host key в `known_hosts`, включает `selfvpn-link@N`, ждёт порт `L`, добавляет выход `N` в `node.yaml`. | `{"active":true,"local_port":16154}` |
| `link remove --name N` | Обратное действие на ingress; `link revoke --name N` на egress. | `{"changed":true}` |
| `serve` | Нынешний веб-UI. Только для отладки, не ставится юнитом. Удаляется на этапе R9. | — |

Совместимость: приложение вызывает `version` первым делом. Если `api` больше, чем знает приложение, режим только чтения и предложение обновить приложение. Если меньше — предложение обновить сервер.

---

## 5. Модель узла `node.yaml` (новое)

```yaml
role: ingress            # ingress | egress
socks_port: 1080         # вход mihomo на 127.0.0.1
outbounds:               # direct есть всегда, объявлять не нужно
  - name: egress-1
    type: socks5
    server: 127.0.0.1
    port: 16154          # локальный конец selfvpn-link@egress-1
  - name: egress-2
    type: socks5
    server: 127.0.0.1
    port: 16155
  - name: egress         # на это имя ссылаются правила и default
    type: fallback       # fallback | url-test | load-balance
    members: [egress-1, egress-2]
    check_url: https://www.gstatic.com/generate_204
    interval: 30
```

Для egress:
```yaml
role: egress
socks_port: 1080
outbounds:
  - name: proxy
    type: http           # http | https | socks5 — из схемы PROXY_URL
    from_env: PROXY_URL  # пароль не хранится в node.yaml
```

- Правила (`rules.yaml`) ссылаются на имена выходов. Валидатор проверяет, что имя существует в `node.yaml`, а не в зашитом списке, как сейчас (`allowedOutbounds`).
- Миграция: если `node.yaml` нет, `rulesd` создаёт его из нынешних флагов и переменных (`-role`, `-socks-port`, `-egress-socks`, `PROXY_URL`). Нынешние выходы `egress` и `proxy` сохраняют имена, поэтому старые `rules.yaml` остаются валидными.
- Попутно исправляется ошибка: тип прокси берётся из схемы URL, а не всегда `http`.

---

## 6. Этапы: route_to_hell

Каждый этап — отдельный PR с тестами. Объём: S — до дня, M — 1–3 дня, L — больше.

### R1. Каркас CLI и контракт · S
- `cmd/rulesd/main.go` → подкоманды на `flag.FlagSet` (без новых зависимостей); без подкоманды сохраняется нынешнее поведение `serve` с предупреждением.
- `internal/cli/`: вывод JSON, единый формат ошибок, коды выхода.
- Команды: `version`, `rules show`, `doctor` (минимум: роль, пути, права).
- `internal/cli/testdata/*.golden.json` — эталонные ответы. Они же потом используются в тестах Swift.
- **Готово, когда** `rulesd version --json` и `rules show --json` проходят golden-тесты, а `go vet` чистый.

### R2. `node.yaml` и выходы из конфига · M
- `internal/node/`: модель, валидация (уникальные имена, члены групп существуют, порты 1–65535, тип из списка), миграция из флагов и переменных.
- `internal/rules`: проверка выходов по `node.yaml`; `Outbounds(role)` уходит.
- `internal/render`: выходы `socks5`/`http`/`https` и группы `fallback`/`url-test`/`load-balance` (`proxy-groups` в mihomo); тип прокси по схеме `PROXY_URL`; `external-controller: 127.0.0.1:9090` с `secret` из `MIHOMO_SECRET`.
- `node show`, `node set --file`.
- **Готово, когда** рендер с двумя egress в группе `fallback` совпадает с эталоном, а `PROXY_URL=socks5://…` даёт `type: socks5`.

### R3. Правила целиком, ревизии, `route`, `diff` · M
- Ревизия = `sha256` канонического YAML.
- `rules replace --file --if-revision` с атомарной записью (уже есть `Save`).
- `route`: тот же порядок, что у mihomo (первое совпадение, `no-resolve` для CIDR); для групп спрашивает у mihomo через `external-controller`, какой член выбран.
- `diff`: сравнение `rules.yaml` с правилами, из которых отрендерен текущий `mihomo.yaml` (ревизия записывается комментарием в рендер).
- **Готово, когда** табличные тесты `route` проходят на суффиксах, точных доменах и CIDR v4/v6, а `revision_conflict` возвращается при чужом изменении.

### R4. `apply`, история, откат · S
- Логика из `internal/web/server.go` (`apply`, `writeAtomic`, откат с повторным reload) переезжает в `internal/apply/`; веб-UI вызывает её же.
- `history/` хранит последние 20 записей; `history`, `rollback`.
- После reload ждать до 5 с, пока порт `socks_port` начнёт слушать, иначе считать reload неудачным.
- **Готово, когда** существующие тесты отката перенесены, добавлены тесты истории и таймаута порта.

### R5. `install` / `uninstall` · L
- `internal/install/`: шаги, каждый идемпотентен и возвращает «изменил / не изменил»:
  1. проверки (`systemd`, `ssh`, root);
  2. `useradd --system --home /var/lib/selfvpn --shell /usr/sbin/nologin selfvpn`;
  3. каталоги и права из раздела 3;
  4. `env`: создать с `MIHOMO_SECRET` (32 случайных байта), если файла нет;
  5. `node.yaml` по роли, если файла нет;
  6. юниты из `embed`-шаблонов, `daemon-reload`;
  7. переключение `current` на `--release-dir` (симлинк через временное имя и `rename`);
  8. `apply` пустого или существующего набора, `enable --now selfvpn-mihomo`;
  9. при ошибке на шагах 7–8 — вернуть прежний `current` и перезапустить.
- Тесты: подставные `systemctl`/`useradd` в `PATH` и корень во временном каталоге (флаг `--root` только для тестов), как это сделано в vps_manager для `PasswordAuthHardening`.
- **Готово, когда** двойной запуск `install` даёт `changed: []` во второй раз, а ошибка на шаге 8 возвращает прежний `current`.

### R6. Линки · M
- `link keygen` (через `ssh-keygen -t ed25519 -N ''` от пользователя `selfvpn`), `link authorize`, `link revoke`, `link add`, `link remove`.
- Строка в `authorized_keys` строится только из проверенного публичного ключа (тип и base64), комментарий фиксированный, без пользовательского ввода.
- `link add` дописывает выход в `node.yaml` и при наличии двух и более линков предлагает группу (`--group egress`).
- `status`: линки (`is-active`, задержка через группу mihomo).
- **Готово, когда** интеграционный тест на двух контейнерах (или двух `sshd` на localhost) проходит путь «keygen → authorize → add → порт слушает → revoke → линк падает».

### R7. CI и выпуски · S
- GitHub Actions: `go vet`, `go test`, сборка `CGO_ENABLED=0` под `linux/amd64` и `linux/arm64` с `-trimpath -ldflags "-s -w -X main.version=…"`.
- На тег `v*`: Release с `rulesd_linux_amd64`, `rulesd_linux_arm64`, `SHA256SUMS`.
- Добавить `LICENSE` (сейчас его нет; vps_manager — MIT).
- **Готово, когда** тег `v0.3.0` публикует бинарники и `SHA256SUMS`.

### R8. Документация · S
- `README`: что такое `rulesd`, команды, раскладка, ручная установка без приложения.
- `docs/plan.md`: фазы «надёжность» и «портал» заменяются ссылкой на этот план.

### R9. Удаление веб-UI · S (после V7)
- Удалить `internal/web`, `serve`, HTMX, шаблон. Защиты Host/CSRF больше не нужны: нет HTTP.

---

## 7. Этапы: vps_manager

### V0. Прототип рисков · M (до всего остального)
Отдельная ветка, код можно выбросить. Проверить на настоящем Linux-сервере:
1. **SFTP-загрузка 30 МБ** через `SFTPClient.openFile` + `write` блоками по 256 КБ: скорость, прогресс, загрузка во временное имя и `rename`.
2. **Локальный SOCKS-проброс**: `ServerBootstrap` (swift-nio) на `127.0.0.1:1080`, на каждое входящее соединение — `createDirectTCPIPChannel(using: .init(targetHost: "127.0.0.1", targetPort: 1080, originatorAddress: …))` и склейка двух каналов (GlueHandler из примеров swift-nio). Проверить `curl -x socks5h://127.0.0.1:1080 https://example.com`, 50 параллельных загрузок, обрыв Wi-Fi, сон Mac.
3. **Падение на extended data.** В Citadel 0.12.1 в `DataToBufferCodec.channelRead` стоит `fatalError` на неожиданный тип данных. Убедиться, что на direct-tcpip extended data не приходит, или обернуть канал собственным кодеком, который это переживает.
- **Готово, когда** оба сценария работают час без утечек памяти и дескрипторов (Instruments), а по пункту 3 принято решение.
- Если пункт 2 не взлетает, туннель делается через `/usr/bin/ssh -N -L` под управлением приложения (`Process`) — запасной путь из D4.

### V1. Модели и миграция SwiftData · S
- Ввести `VersionedSchema` (сейчас его нет): `SchemaV1` — текущие модели, `SchemaV2` — плюс новые, `SchemaMigrationPlan` с лёгкой миграцией. Без этого добавление моделей рискует данными пользователя.
- Новые модели (`VPSManager/Models/Chain.swift`):
  ```swift
  @Model final class Chain {
      @Attribute(.unique) var id: UUID
      var name: String
      var localSocksPort: Int = 1080
      var tunnelEnabled: Bool = false
      var tunnelAutoStart: Bool = true
      var rulesdVersion: String      // какую версию ставить
      var mihomoVersion: String
      @Relationship(deleteRule: .cascade) var nodes: [ChainNode] = []
  }
  @Model final class ChainNode {
      @Attribute(.unique) var id: UUID
      var serverID: UUID             // ссылка на Server.id
      var role: String               // "ingress" | "egress"
      var order: Int                 // порядок egress в группе fallback
      var linkName: String?          // "egress-1" для egress
      var linkLocalPort: Int?        // 16154, 16155… на ingress
      var installedRelease: String?  // что сейчас стоит
      var lastSeenRevision: String?  // ревизия правил при последнем чтении
  }
  ```
- `PROXY_URL` хранится в Keychain (`KeychainStore`, отдельный сервис-ключ на цепочку) и попадает на egress только в `/etc/selfvpn/env`.
- **Готово, когда** миграция с базы v0.2.0 проходит в тесте без потери серверов и ключей.

### V2. Компоненты и загрузка · M
`VPSManager/Services/Chain/`:
- `ComponentManifest.swift`: в коде приложения закреплены версия, URL и sha256 для `rulesd` и `mihomo` под `amd64`/`arm64`. Обновление версий — обычным коммитом, как `Package.resolved`.
- `ComponentStore.swift`: скачивание в `~/Library/Application Support/VPSManager/components/<name>/<ver>/<arch>`, проверка sha256 (`CryptoKit.SHA256`), распаковка `.gz` для mihomo, кэш. Любое несовпадение — жёсткая ошибка без повтора с другого адреса.
- `RemoteUploader.swift`: SFTP через соединение из пула; загрузка во временное имя → `rename` → `chmod 0755`; прогресс в UI; повторная загрузка пропускается, если `sha256sum` на сервере совпадает.
- **Готово, когда** модульные тесты проходят на ошибочном sha256, повторной загрузке и обрыве посередине; интеграционный тест загружает файл на `LocalSSHD` (нужен `Subsystem sftp` в его конфиге).

### V3. RulesdClient · S
- `RulesdClient.swift`: типизированные методы над `pool.run(...)`: `version()`, `install(role:releaseDir:)`, `rulesShow()`, `rulesReplace(_:ifRevision:)`, `route(_:)`, `diff()`, `apply()`, `history()`, `rollback(_:)`, `status()`, `doctor()`, `link…`.
- Обёртка `ServiceCommands.asRoot` для `sudo -n`; аргументы через `shellQuote`.
- Декодирование `Codable` + разбор `{"error":…}` в `RulesdError` с русскими сообщениями из ответа.
- Проверка `api` при первом обращении (раздел 4, «Совместимость»).
- **Готово, когда** тесты декодирования проходят на golden-файлах из `route_to_hell/internal/cli/testdata` (копия в `VPSManagerTests/Fixtures/rulesd/`, версия api в имени каталога).

### V4. ChainDeployer · M
Шаги с прогрессом, отменой и понятной ошибкой на каждом:
1. `rulesd version` на каждом узле (если не установлен — это нормально);
2. `uname -m` → архитектура;
3. компоненты из `ComponentStore`;
4. загрузка в `/usr/local/lib/selfvpn/releases/<rel>/` (через `/tmp` и `sudo mv`, если пользователь не root);
5. `rulesd install --role … --release-dir …`;
6. на egress, если в цепочке есть прокси: записать `PROXY_URL` в `/etc/selfvpn/env` (временный файл 0600 по SFTP → `sudo install -m 0640 -o root -g selfvpn`);
7. линки: `link keygen` на ingress → `link authorize` на каждом egress → `link add` на ingress с host key egress из `Server.hostKey` (уже закреплён приложением) → ожидание `active`;
8. если egress больше одного, `node set` с группой `egress` (fallback, порядок из `ChainNode.order`);
9. `apply` на всех узлах, затем `status`.
- Обновление = тот же сценарий с новым `--release-dir`; откат = `install` с прежним каталогом.
- **Готово, когда** тест с подставным `rulesd` (скрипт, который отвечает golden-JSON) проверяет порядок вызовов и поведение при ошибке на шагах 5 и 7.

### V5. TunnelService · L
- Отдельное `SSHConnection` к ingress (не из пула, D4), те же ключ и закреплённый host key.
- Локальный слушатель **только** на `127.0.0.1:<localSocksPort>`; при занятом порте — понятная ошибка «порт 1080 занят процессом X» (`lsof -nP -iTCP:1080 -sTCP:LISTEN`).
- На каждое соединение — `direct-tcpip` к `127.0.0.1:<socks_port ingress>`, склейка каналов, полузакрытие, лимит одновременных каналов (например 256).
- Переподключение: `NWPathMonitor` (смена сети), `NSWorkspace.didWakeNotification` (сон), keepalive раз в 15 с (`pool.probe`-подобный exec), экспоненциальная пауза 1→30 с. Во время переподключения слушатель остаётся, новые соединения ждут до 10 с, потом закрываются (fail-closed: трафик не уходит мимо цепочки).
- Состояние: `stopped / connecting / up(latency) / degraded / down(error)`, счётчики активных соединений и байт.
- Пункт «Открывать VPS Manager при входе» через `SMAppService.mainApp`.
- **Готово, когда** интеграционный тест на `LocalSSHD` с `AllowTcpForwarding local` и локальным эхо-сервером проходит, а ручной сценарий «сон → пробуждение → Surge работает без действий» выполняется.

### V6. Интерфейс · L
`VPSManager/Views/Chain/`:
- **Боковая панель**: новый пункт `SidebarItem.chain(UUID)` и «Добавить цепочку».
- **`ChainWizard`**: выбрать ingress и egress из `Server` (только с подтверждённым host key), роли и порядок egress, `PROXY_URL` (необязательно), версии компонентов → запуск `ChainDeployer` с журналом шагов.
- **`ChainOverviewView`**: схема Mac → ingress → egress-1/egress-2 → прокси. У каждого звена статус, задержка, выбранный член группы, кнопки «Перезапустить» (через существующий `ServiceControl`) и «Логи» (`journalctl -u selfvpn-…`). Плашка «Не применено: N изменений».
- **`RulesEditorView`** (узел выбирается вкладкой ingress/egress):
  - таблица с перетаскиванием (порядок важен), редактирование на месте, добавление, удаление, поиск;
  - выпадающий список выходов берётся из `node show`, а не из кода;
  - проверка значения на лету теми же правилами, что в Go (нормализация `.ru` → `ru`, CIDR → сеть). Финальную проверку всё равно делает сервер;
  - «Куда пойдёт…»: поле ввода → `route`;
  - «Применить»: показать diff → `rules replace --if-revision` → `apply`. При `revision_conflict` перечитать и показать разницу;
  - «История»: список и «Откатить».
- **`ChainTunnelView`**: включить или выключить туннель, порт, подсказка для Surge (раздел 8) с кнопкой «Скопировать».
- Дизайн берётся из общей системы `Views/Common.swift`.
- **Готово, когда** снапшот-тесты (`DesignSnapshotTests`) покрывают новые экраны, а через UI можно с нуля поднять цепочку на двух чистых VPS.

### V7. Строка меню и оповещения · S
- `MenuBarLabel`: отдельный значок цепочки: норма / работает резервный egress / туннель лежит.
- `MenuBarContent`: строка «Цепочка: up 41 мс», переключатель туннеля.
- `AlertRule.Kind`: `chainTunnelDown`, `chainLinkDown`, `chainFallbackActive`, `chainPendingChanges` (по умолчанию выключено). Проверка через `status` в `MonitoringService` с тем же интервалом.
- **Готово, когда** падение линка на egress-1 даёт уведомление «Переключились на egress-2», а возврат — «egress-1 снова в строю».

### V8. Документация vps_manager · S
- `SERVER_REQUIREMENTS.md`: SFTP-подсистема, `systemd`, root или `sudo -n`, исходящий SSH с ingress на egress, свободные порты 1080 и 16154+.
- `THREAT_MODEL.md`, новые активы и угрозы:
  - `PROXY_URL` (Keychain, `/etc/selfvpn/env`);
  - ключи линков (живут на ingress, ограничены `permitopen`);
  - локальный SOCKS `127.0.0.1:1080`: **любой процесс пользователя может им пользоваться**, это принятый риск;
  - скачиваемые бинарники: защищены sha256 в манифесте, обновление манифеста = ревью коммита;
  - `rulesd` выполняется от root.
- `RECOVERY.md`: как остановить цепочку без приложения (`systemctl stop selfvpn-mihomo 'selfvpn-link@*'`), удалить (`rulesd uninstall --purge`), вручную откатить правила (`rulesd rollback`).
- `THIRD_PARTY_NOTICES.md`: mihomo (GPL-3.0) скачивается, а не распространяется в бандле; ссылка на исходники.
- `ARCHITECTURE.md`: в схему добавляются `ChainDeployer`, `RulesdClient`, `TunnelService`, `ComponentStore`.

### V9. Необязательно, после MVP
- Туннель как LaunchAgent (переживает закрытие приложения): `~/Library/LaunchAgents/com.feerichnii.VPSManager.tunnel.plist` с `/usr/bin/ssh -N -L …`, ключ из ssh-agent; приложение только ставит и проверяет.
- Второй транспорт для линков (Shadowsocks 2022 / Trojan / Hysteria2) как ещё один член группы `fallback`.
- Цепочки из трёх и более узлов: модель `ChainNode.order` это уже допускает.

---

## 8. Подсказка для Surge (показывает V6)

```ini
[Proxy]
Chain = socks5, 127.0.0.1, 1080

[Rule]
IP-CIDR,<IP ingress>/32,DIRECT,no-resolve   # иначе петля: SSH туннеля уйдёт в сам туннель
# … свои правила …
FINAL,Chain
```
Плюс выбор для UDP этой политики (`udp-policy-not-supported-behaviour`): `REJECT`, чтобы ничего не утекало, или `DIRECT`. Через SSH UDP не проходит.

---

## 9. Порядок работ и зависимости

```mermaid
flowchart LR
  V0[V0 прототип рисков] --> V5
  R1[R1 CLI] --> R2[R2 node.yaml] --> R3[R3 правила/route/diff] --> R4[R4 apply/история]
  R4 --> R5[R5 install] --> R6[R6 линки] --> R7[R7 CI/выпуски]
  R1 --> V3[V3 RulesdClient]
  V1[V1 модели] --> V2[V2 компоненты] --> V4[V4 ChainDeployer]
  R7 --> V2
  V3 --> V4 --> V6[V6 UI]
  V5[V5 туннель] --> V6 --> V7[V7 меню/оповещения] --> V8[V8 доки]
  V6 --> R9[R9 удалить веб-UI]
  R8[R8 доки]
```

| Веха | Состав | Что умеет пользователь |
|---|---|---|
| **M1 — серверная часть без приложения** | R1–R5, R7 | Руками: скачать `rulesd`, `rulesd install`, править правила через CLI |
| **M2 — риски закрыты** | V0, V1 | — (внутренняя веха) |
| **M3 — установка из приложения** | V2–V4, R6 | Поднять цепочку из двух VPS кнопкой, правила пока через терминал |
| **M4 — MVP** | V5, V6 (без истории), V7 | Туннель для Surge, редактор правил, статус в меню |
| **M5 — полировка** | история и откат в UI, R8, V8, R9 | Полная замена веб-портала |
| **M6 — надёжность** | несколько egress с fallback в мастере, V9 | Резервный egress, LaunchAgent |

V0 можно делать параллельно с R1–R4: он не зависит от серверной части.

---

## 10. Проверка цепочки (ручной сценарий приёмки M4)

1. Два чистых VPS (Ubuntu 24.04 и Debian 12; один amd64, один arm64), добавлены в VPS Manager, host key подтверждены.
2. Мастер «Цепочка» → ingress = A, egress = B → «Установить». Все шаги зелёные меньше чем за 2 минуты.
3. Туннель включён; в Surge политика `Chain` и правило `DIRECT` для IP ingress.
4. `curl -x socks5h://127.0.0.1:1080 https://ifconfig.me` → IP B.
5. Правило на ingress `domain_suffix ru → direct` → «Применить» → `.ru`-сайт, показывающий IP, видит IP A.
6. Правило на egress `domain_suffix example.com → proxy` → в логе mihomo на B `example.com:443 … using proxy`.
7. `sudo systemctl stop selfvpn-link@egress-1` на A → уведомление на Mac; через 3 с юнит поднялся сам.
8. Сон Mac на 10 минут → пробуждение → Surge работает без действий.
9. Закрыть VPS Manager → трафик через цепочку прекращается (fail-closed), а не идёт напрямую.
10. `rulesd uninstall --purge` на обоих → на серверах не осталось файлов из раздела 3.

---

## 11. Открытые вопросы (нужно решение владельца)

1. **Туннель при закрытом приложении.** MVP: интернет через цепочку есть, только пока приложение открыто (D4). Устраивает, или LaunchAgent из V9 нужен сразу?
2. **Веб-UI `rulesd`.** Удаляем полностью после M5 (R9) или оставляем `rulesd serve` как аварийный вход?
3. **Несколько egress в MVP.** Модель и рендер готовы с R2, а мастер с несколькими egress стоит в M6. Подвинуть в M4?
4. **Где создавать PR.** Работа идёт в форках `frankosman/*` с PR в `feerichnii/*`, как с route_to_hell?
5. **Поддерживаемые ОС серверов.** Предлагаю Debian 12+/Ubuntu 22.04+ (systemd, OpenSSH ≥ 8.9). Нужно ли что-то ещё (Alpine без systemd — нет)?
