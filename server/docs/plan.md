---
name: Routing rules web UI
overview: Два одинаковых control-plane приложения (Ingress/Egress) с web UI правил, весь трафик — SOCKS5 по ssh -L, на каждой ноде mihomo решает по домену или CIDR куда отправить соединение.
todos:
  - id: phase0-rulesd
    content: "Каркас rulesd: YAML rules + web UI + systemd, bind 127.0.0.1"
    status: in_progress
  - id: phase1-egress
    content: "Egress: mihomo socks-port, правила → proxy или direct; ingress → egress через ssh -L до mihomo"
    status: pending
  - id: phase2-ingress
    content: "Ingress: mihomo socks-port, ru → direct, остальное → egress; Mac через ssh -L"
    status: pending
  - id: phase3-reliability
    content: "Надёжность: systemd/LaunchAgent с авто-рестартом, сквозная проба цепочки, fail-closed"
    status: pending
  - id: phase4-portal
    content: "Портал: дашборд цепочки, проверка маршрута домена, живые соединения, история apply с откатом, auth"
    status: pending
  - id: phase5-cleanup
    content: "Импорт socks-cidrs в ip_cidr-правила, снос TUN/tun2socks"
    status: pending
isProject: false
---

# План: Ingress/Egress с web UI правил

```mermaid
flowchart LR
  Surge[Surge на Mac] -->|SOCKS5 + домен| L1["Mac 127.0.0.1:1080 (ssh -L)"]
  Browser[Браузер] -->|SOCKS5 + домен| L1
  L1 -->|SSH| IM["ingress: mihomo socks 127.0.0.1:1080"]
  IM -->|"ru → DIRECT"| Inet1[Internet]
  IM -->|"остальное → egress"| L2["ingress 127.0.0.1:16154 (ssh -L)"]
  L2 -->|SSH| EM["egress: mihomo socks 127.0.0.1:1080"]
  EM -->|"правило → proxy, HTTP CONNECT по имени"| Proxy[HTTP-прокси]
  EM -->|"остальное → DIRECT"| Inet2[Internet]
```

Сейчас: relay гонит почти всё на egress через TUN; split на egress — **ipset + tun2socks по IP**. Он не умеет выбирать маршрут по имени хоста. Новый datapath — правила на каждом узле.

## Решение (зафиксировано)

- **Никакого TUN.** Весь клиентский трафик — SOCKS5: Surge на Mac (и/или браузер) → `ssh -L` → mihomo на ingress → `ssh -L` → mihomo на egress. Прозрачного перехвата (iptables REDIRECT/TPROXY, ipset) нет и не нужно.
- **Имя хоста доходит само.** Surge и браузер с удалённым резолвом передают в SOCKS5 домен (`ATYP=DOMAINNAME`), а не IP. Поэтому правила по домену работают как есть, и `CONNECT example.com:443` в прокси получается естественно.
- **Один бинарь / один стек**, роль задаётся конфигом: `ingress` | `egress`. Обе роли рендерят одинаковый вход — `socks-port` на `127.0.0.1`.
- **Data plane:** [mihomo](https://github.com/MetaCubeX/mihomo). Outbound `proxy` — HTTP-прокси из `PROXY_URL` (CONNECT с hostname). Sniffer с `override-destination` оставлен страховкой: если клиент пришлёт голый IP, mihomo подставит домен из SNI.
- **Стартовых правил нет.** Куда направлять трафик, задаёт оператор. Примеры ниже — иллюстрация, не поставка.
- **Control plane:** `rulesd` на Go, UI на HTMX, правила в `/etc/selfvpn/rules.yaml`. UI только редактирует правила и делает apply (рендер → `mihomo -t` → замена → reload с откатом).
- **UI bind:** только `127.0.0.1`, доступ с Mac через `ssh -L 8080:127.0.0.1:8080`. Сделано: проверка `Host` (DNS rebinding) и `Sec-Fetch-Site`/`Origin` (CSRF). Токен — позже.

## Модель правил

Типы совпадения:

| match | пример | рендер mihomo | когда срабатывает |
|---|---|---|---|
| `domain_suffix` | `example.com`, `ru` (`.ru`/`*.ru` нормализуются) | `DOMAIN-SUFFIX,example.com,…` | домен и все поддомены |
| `domain` | `api.example.com` | `DOMAIN,api.example.com,…` | ровно этот домен |
| `ip_cidr` | `203.0.113.0/24`, `2001:db8::/32`, `192.0.2.1` | `IP-CIDR[6],203.0.113.0/24,…,no-resolve` | соединение пришло **с IP** в этой сети |

- Правила проверяются сверху вниз, первое совпадение побеждает; в конце `MATCH,<default>`.
- `ip_cidr` рендерится с `no-resolve`: срабатывает на соединения, которые пришли с IP (приложения с зашитыми адресами), и **не** резолвит домены ради проверки. Иначе каждое соединение по домену, дошедшее до CIDR-правила, вызывало бы DNS-запрос. Следствие: CIDR-правилом нельзя поймать сайт, который клиент открывает по имени, — для этого есть `domain`/`domain_suffix`.
- `ip_cidr → proxy` отправит в прокси `CONNECT <ip>:443`. Если прокси ждёт имя хоста, для таких адресов используйте `domain` / `domain_suffix`.
- CIDR приводится к виду сети (`10.1.2.3/8` → `10.0.0.0/8`), голый IP — к `/32` или `/128`; дубликаты ловятся после нормализации.

**Ingress:** например `domain_suffix ru → direct`, default `egress`.
**Egress:** свои правила → `proxy` или `direct`, default `direct`.

Адрес прокси — `PROXY_URL` или `SOCKS5_URL` (`scheme://user:pass@host:port`). В mihomo outbound `proxy` рендерится как HTTP CONNECT.

## Туннели: `ssh -L` до mihomo, не `ssh -D`

`ssh -D` поднимает SOCKS **внутри sshd**: соединения в интернет открывает сам sshd, и mihomo с правилами вообще не участвует. На обоих плечах нужен проброс порта до SOCKS-входа mihomo:

```bash
# Mac → ingress (Surge и браузер смотрят в 127.0.0.1:1080 на Mac; 8080 — UI)
ssh -N -L 1080:127.0.0.1:1080 -L 8080:127.0.0.1:8080 ingress

# ingress → egress (rulesd -egress-socks 127.0.0.1:16154)
ssh -N -L 16154:127.0.0.1:1080 egress
```

Для долгой жизни: systemd-юнит (или `autossh`) с `Restart=always`, в ssh — `ServerAliveInterval 15`, `ServerAliveCountMax 3`, `ExitOnForwardFailure yes`. На ingress это `selfvpn-link-egress.service`; на Mac — LaunchAgent или Surge-независимый `autossh`.

## Настройки Surge

1. **Петля.** Surge перехватывает весь трафик, включая сам `ssh` до ingress. Первым правилом: `IP-CIDR,<IP ingress>/32,DIRECT,no-resolve` (или `PROCESS-NAME,ssh,DIRECT`), иначе туннель не поднимется.
2. **Домен, а не IP.** Политика с SOCKS должна получать имя хоста. В enhanced mode Surge использует fake-IP и отдаёт прокси домен. Проверка: в логе mihomo на ingress — `example.com:443`, а не адрес.
3. **UDP.** SSH-канал (`-L`/`-D`) несёт только TCP, а SOCKS5 UDP ASSOCIATE через него не пройти. Что это значит на практике:
   - **QUIC/HTTP3**: браузер откатывается на TCP. Работает, только чуть медленнее на старте.
   - **Звонки и видеосвязь** (WebRTC, FaceTime, Zoom/Teams/Meet по UDP, Discord voice): через туннель не пойдут. Часть приложений откатится на TCP, часть нет.
   - **Игры, VoIP, WireGuard/OpenVPN по UDP, mDNS/NTP**: не пойдут.
   - **DNS** — не проблема: имена резолвят узлы цепочки, клиент шлёт домен в SOCKS5.
   В Surge явно выбрать поведение для UDP этой политики (`udp-policy-not-supported-behaviour`): `REJECT` (приложение быстро откатится на TCP и ничего не утечёт — рекомендуется) или `DIRECT` (UDP уйдёт мимо туннеля с IP Mac, это утечка). Если UDP понадобится — нужен другой транспорт, например WireGuard или UDP-over-TCP, и это отдельная задача вне текущего плана.
4. **DNS.** С fake-IP и доменом в SOCKS резолв делают серверы: `ru` — ingress, остальное — egress.
5. **Браузер напрямую в SOCKS:** Firefox — «Proxy DNS when using SOCKS v5»; Chromium с `--proxy-server=socks5://127.0.0.1:1080` резолвит удалённо сам.

## Фазы

### Фаза 0 — каркас (сделано, кроме systemd)
- `rulesd`: правила (domain/domain_suffix/ip_cidr), валидация по роли, рендер mihomo, Apply с `mihomo -t` и откатом, дашборд health.
- Осталось: `deploy/selfvpn-rulesd.service` для обеих ролей.

### Фаза 1 — Egress: правила и прокси
1. На egress: mihomo + `deploy/selfvpn-mihomo.service` (`mihomo -d /etc/selfvpn -f /etc/selfvpn/mihomo.yaml`, `Restart=on-failure`). `rulesd -role egress -core /usr/local/bin/mihomo -reload 'systemctl restart selfvpn-mihomo'`.
2. На ingress: `ssh -L 16154:127.0.0.1:1080 egress` **вместо** нынешнего способа (если сейчас там `ssh -D` — заменить).
3. Временно, до фазы 2: Mac → `ssh -L 1080:127.0.0.1:16154 ingress` — прямо в egress mihomo. Surge → SOCKS `127.0.0.1:1080`.
4. Проверка:
   - домен с outbound `proxy`: в логе mihomo `example.com:443 … using proxy`, в прокси уходит `CONNECT example.com:443`;
   - `curl -x socks5h://127.0.0.1:1080 https://ifconfig.me` — IP egress (default `direct`);
   - домен с outbound `direct` выходит с IP egress.
5. Rollback: на Mac вернуть прежний SOCKS-туннель; на ingress — прежний линк на egress.

### Фаза 2 — Ingress: `ru → direct`
1. На ingress: mihomo + rulesd `-role ingress -egress-socks 127.0.0.1:16154`.
2. Mac → `ssh -L 1080:127.0.0.1:1080 ingress` (теперь в ingress mihomo).
3. Проверка: `curl -x socks5h://127.0.0.1:1080 https://ifconfig.me` — IP egress; домен из правила `ru → direct` выходит с IP ingress; правило `→ proxy` по-прежнему уходит в прокси.

### Фаза 3 — надёжность
Цель: цепочка сама поднимается после падения любого звена и перезагрузки узла.
- **Супервизор — systemd** (на Mac — LaunchAgent с `KeepAlive`). Юниты: `selfvpn-rulesd`, `selfvpn-mihomo`, `selfvpn-link-egress` (ssh -L). У всех `Restart=always`, `RestartSec=2`, `StartLimitIntervalSec=0` (никогда не сдаваться), `After=network-online.target`.
- **SSH-линки:** `ServerAliveInterval 15`, `ServerAliveCountMax 3`, `ExitOnForwardFailure yes`, `TCPKeepAlive`; отдельный ключ только под проброс портов (`restrict,port-forwarding,permitopen="127.0.0.1:1080"` в `authorized_keys`).
- **Зависший туннель:** процесс `ssh` жив, канал мёртв — systemd этого не видит. `rulesd` раз в N секунд шлёт синтетический запрос через всю цепочку (SOCKS на локальный mihomo → следующий узел → внешняя проба); при нескольких провалах подряд перезапускает нужное звено (`systemctl restart selfvpn-link-egress`) и пишет событие в журнал.
- **Fail-closed:** при падении egress соединения к нему просто обрываются, а не уходят напрямую с IP ingress. `ru → direct` продолжает работать.
- **Откат конфига** при неудачном apply — уже есть.
- Проверка: убить `ssh`, убить `mihomo`, заблокировать сеть на 30 с, перезагрузить узел — цепочка возвращается сама, а событие видно в портале.

### Фаза 4 — портал
- **Дашборд цепочки:** состояние каждого звена (линк, задержка, mihomo, прокси), последний apply, ошибки, время последнего рестарта.
- **Правила:** порядок, редактирование и проверка «куда пойдёт домен X» без применения (прогон через тот же рендер).
- **Живые соединения и логи** из mihomo `external-controller: 127.0.0.1:9090` (с `secret`): домен → правило → outbound.
- **История применений** с откатом в один клик.
- **Auth:** вход по токену или паролю (сейчас защита только привязкой к loopback и проверками `Host`/`Origin`).

### Фаза 5 — уборка
- Импорт `socks-cidrs.list` в `ip_cidr`-правила (кнопка/команда `rulesd import`), чтобы ничего не потерять при сносе tun2socks.
- Снести TUN-линк и tun2socks, когда весь трафик идёт через SOCKS и проверен.

## Открытые вопросы
- Sniffer с `override-destination` для соединений, пришедших с IP: после подмены на домен из SNI проверить на реальном mihomo, что `ip_cidr`-правила для такого соединения всё ещё срабатывают (а не только доменные). Если нет — выключать подмену для CIDR-сценариев через `sniffer.skip-domain` или отказаться от `parse-pure-ip`.
- Обобщение на N узлов: модель «узел + правила + outbound» не привязана к двум ролям. Третий узел или ещё одно ответвление — позже, без переделки.

## Область продукта

Только VPN через цепочку SSH с ответвлениями трафика на разных узлах. Набор правил пустой: оператор задаёт, что куда. MTProto-прокси в область не входит.

## Что сознательно не делаем
- Отдельный MTProto-прокси.
- Прозрачный перехват (TUN, iptables REDIRECT/TPROXY, ipset).
- Публичный UI на 0.0.0.0 без auth.
- Разные приложения на ingress и egress — один код, разные роли.

## Критерий успеха
Правило из UI применяется без ручного редактирования конфига: домен из правила уходит в выбранный outbound (`direct`, `egress` или `proxy`), остальное — в default. TUN/tun2socks больше не нужны.
