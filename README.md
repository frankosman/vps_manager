# VPS Manager

Нативное macOS-приложение (SwiftUI) для управления несколькими VPS:

- добавление сервера по паролю с автоматической установкой SSH-ключа (дальше вход только по ключу);
- менеджер SSH-ключей (приватные ключи хранятся в Keychain);
- чтение того, что уже есть в macOS (только чтение): ключи из `~/.ssh` с отпечатками и импортом, ключи ssh-agent, `known_hosts` (серверы с уже известным ключом не требуют подтверждения), хосты из `~/.ssh/config` в мастере добавления сервера, passphrase из связки ключей macOS (`ssh-add --apple-use-keychain`);
- интерактивный терминал с логированием сессий;
- сниппеты команд и запуск на нескольких серверах;
- мониторинг (CPU, RAM, диск, сеть, uptime, Docker, systemd) с уведомлениями macOS, пока приложение запущено.

## Цепочка Mac → ingress → egress (серверная часть)

В каталоге [`server/`](server/) лежит `rulesd` (Go) — бывший проект route_to_hell. Он ставится на VPS и управляет mihomo: правила по домену и CIDR, выходы `direct` / `egress` / `proxy`, связи между узлами по `ssh -L`, применение с проверкой и откатом. Приложение вызывает его по SSH (`sudo -n rulesd … --json`), веб-интерфейса на серверах нет.

`rulesd` собирается вместе с приложением (`make server`, нужен Go) и встраивается в бандл, поэтому версии сервера и приложения всегда совпадают. План работ: [docs/INTEGRATION_PLAN.md](docs/INTEGRATION_PLAN.md).

## Стек

SwiftUI + SwiftData, [Citadel](https://github.com/orlandos-nl/Citadel) (SSH), [SwiftTerm](https://github.com/migueldeicaza/SwiftTerm) (терминал), Swift Charts.
Требуется macOS 15+ и Xcode 16+.

## Сборка

```sh
brew install xcodegen go
make build   # xcodegen generate + xcodebuild
make test
make run
```

`VPSManager.xcodeproj` генерируется из `project.yml` и в git не хранится.

## Документация

- [Модель угроз](docs/THREAT_MODEL.md), [архитектура](docs/ARCHITECTURE.md), [требования к серверу](docs/SERVER_REQUIREMENTS.md), [восстановление доступа](docs/RECOVERY.md), [журнал изменений](CHANGELOG.md).
- Лицензия: [MIT](LICENSE). Сторонние компоненты: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Замечания

- Приложение не sandboxed (личное использование): читает `~/.ssh`, держит долгие SSH-соединения.
- Приватные ключи лежат в Keychain (login). Сборка подписывается ad-hoc, поэтому после каждой пересборки macOS может заново спросить доступ к элементам Keychain.
- **Логи содержат вывод терминала и команд**, включая эхо введённых команд, и лежат в `~/Library/Application Support/VPSManager/logs` в открытом виде (каталоги `0700`, файлы `0600`, исключены из Time Machine). Секреты известных форматов маскируются, но это эвристика, а не гарантия. В «Настройках» (⌘,) можно выключить логи, задать срок хранения и лимит размера на сервер; логирование можно выключить для отдельного сервера или поставить на паузу в терминале, например перед вводом пароля.
- Мониторинг рассчитан на Linux-серверы (`/proc`, `df`, опционально `docker` и `systemctl`).
