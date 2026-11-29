# route_to_hell

Приложение с web UI для правил маршрутизации на ingress и egress. Один код, роль задаётся конфигом (`role: ingress` или `role: egress`).

```mermaid
flowchart LR
  Mac["Mac (Surge / браузер)"] -->|"SOCKS5 по ssh -L"| Ingress
  Ingress -->|"свои правила, например *.ru"| Inet1[Internet]
  Ingress -->|"остальное, SOCKS5 по ssh -L"| Egress
  Egress -->|"свои правила → proxy"| Proxy[HTTP-прокси]
  Egress -->|direct| Inet2[Internet]
```

## Зачем

Цепочка SSH с ответвлением на каждом узле: оператор сам задаёт, какой домен или сеть куда уходит. Набор правил не зашит — стартовый файл пустой.

## Решение

- Весь трафик — SOCKS5, без TUN: Surge на Mac (и/или браузер) → `127.0.0.1:1080` → `ssh -L` → mihomo на ingress → `ssh -L` → mihomo на egress. Клиенты передают в SOCKS5 имя хоста, поэтому правила по домену работают без прозрачного перехвата. Именно `-L` до mihomo, а не `ssh -D`: при `-D` соединения открывает sshd и правила не применяются.
- Data plane: mihomo (Clash Meta), правила по домену и CIDR. Outbound `direct` — в интернет с этого узла, `egress` — на следующий узел, `proxy` — HTTP-прокси из `PROXY_URL`. Sniffer с `override-destination` подставляет имя хоста, если клиент прислал голый IP.
- Control plane: сервис `rulesd` на Go, UI на HTMX, правила в `/etc/selfvpn/rules.yaml`.
- UI слушает только `127.0.0.1`, доступ с Mac через `ssh -L 8080:127.0.0.1:8080`.

Подробный план: [docs/plan.md](docs/plan.md).

## Статус

Фаза 0 (каркас): `rulesd` с дашбордом, правилами, проверкой `mihomo -t` и рендером конфига. Datapath на серверах не трогает.

Сделано:
- `internal/rules` — модель YAML (`domain`, `domain_suffix`, `ip_cidr`), валидация по роли, атомарная запись
- `internal/render` — рендер mihomo YAML: SOCKS5-вход на `127.0.0.1` для обеих ролей, правила `DOMAIN`/`DOMAIN-SUFFIX`/`IP-CIDR[6],…,no-resolve`, outbound `proxy` = HTTP с логином, `egress` = SOCKS5 для ingress
- `internal/web` — дашборд (health, правила, добавить/удалить, default, Apply с откатом), защита от CSRF и DNS rebinding
- `cmd/rulesd` — точка входа

Область: только VPN через цепочку SSH. Куда направлять трафик, задаётся правилами на узле (`direct`, `egress`, `proxy`). Стартовых правил нет.

Не сделано (следующие фазы):
- systemd-юниты для rulesd, mihomo и ssh-линков, переход ingress → egress на `ssh -L` до mihomo, `ru → direct` на ingress;
- надёжность: авто-рестарт всех звеньев, сквозная проба цепочки, fail-closed;
- портал: дашборд цепочки, проверка маршрута домена, живые соединения, история apply с откатом, auth;
- импорт `socks-cidrs.list`, снос TUN/tun2socks.

Подробно — [docs/plan.md](docs/plan.md).

Ограничение: через `ssh -L` проходит только TCP. QUIC откатывается на TCP, а UDP-звонки и игры через цепочку не идут.

## Запуск локально

```bash
go test ./...
PROXY_URL='http://USER:PASS@proxy.example:8080' \
  go run ./cmd/rulesd -role egress -rules ./rules.yaml -out ./mihomo.yaml \
  -core "$(which mihomo)"
# открыть http://127.0.0.1:8080
```

Флаги и env: `-role` (`SELFVPN_ROLE`), `-listen` (`RULESD_LISTEN`), `-rules` (`RULESD_RULES`), `-out` (`RULESD_OUT`), `-core` (`RULESD_CORE`), `-reload` (`RULESD_RELOAD_CMD`), `-socks-port` (`RULESD_SOCKS_PORT`, по умолчанию 1080), `-egress-socks` (`RULESD_EGRESS_SOCKS`). Прокси для outbound `proxy`: `PROXY_URL` или `SOCKS5_URL` (`scheme://user:pass@host:port`).

`./mihomo.yaml` после Apply содержит пароль прокси; он в `.gitignore`, но лучше держать `-out` вне каталога репозитория.

## Безопасность UI

- Non-loopback адрес без `RULESD_ALLOW_REMOTE=1` не стартует. Auth пока нет, поэтому внешний адрес не открывать.
- Защита от DNS rebinding: запросы с заголовком `Host`, отличным от `localhost` / `127.0.0.0/8` / `::1`, получают 403. Дополнительные имена: `RULESD_ALLOWED_HOSTS=a,b` (нужно только вместе с `RULESD_ALLOW_REMOTE=1`).
- Защита от CSRF: POST из браузера проходит только при `Sec-Fetch-Site: same-origin` (или `Origin`, совпадающем с `Host`). Иначе любой открытый сайт мог бы отправить форму на `http://127.0.0.1:8080/apply`, пока на Mac поднят `ssh -L`. curl и скрипты без этих заголовков проходят.
- Значения правил строго проверяются, потому что подставляются в правило mihomo через запятую: домены — только ASCII (`[a-z0-9_-]` и точки, кириллица — в punycode), `.ru` и `*.ru` нормализуются в `ru`; CIDR разбирается и приводится к виду сети.
- Если reload после Apply упал, прежний конфиг возвращается атомарно и reload запускается ещё раз; если упал и он, UI прямо говорит, что mihomo может быть остановлен.
