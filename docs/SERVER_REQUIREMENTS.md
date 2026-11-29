# Требования к серверу

## Обязательно

- Linux (мониторинг рассчитан на `/proc`; на других системах подключение и терминал работают, метрики — нет).
- OpenSSH-сервер с входом по ключу (`PubkeyAuthentication yes`).
- Современные алгоритмы: `curve25519-sha256` или ECDH, `ssh-ed25519` или ECDSA для ключа хоста, `aes128/256-gcm` или `chacha20-poly1305`. Для старых серверов включите «Режим совместимости» в настройках сервера (понижает безопасность, см. [THREAT_MODEL.md](THREAT_MODEL.md)).
- POSIX-оболочка `sh` и утилиты `cat`, `grep`, `awk`, `head`, `df`.

## Типы SSH-ключей

Ed25519 поддерживается полностью. RSA работает только в режиме совместимости (SHA-1 `ssh-rsa`). Ключи ECDSA в формате OpenSSH — см. CHANGELOG.

## Для дополнительных возможностей

| Возможность | Что нужно |
|---|---|
| Docker | команда `docker` и права на сокет (группа `docker`) или `sudo -n` без пароля |
| Службы systemd | `systemctl`; управление службами — root или `sudo -n` |
| Журналы | `journalctl`; чтение без sudo доступно участникам групп `adm` или `systemd-journal` |
| Отключение входа по паролю | root или `sudo -n` без пароля, `sshd`, доступный в `PATH` или `/usr/sbin/sshd`, `systemctl reload ssh/sshd` или `service ssh/sshd reload`, `sshd -T` |
| Установка ключа | запись в `~/.ssh/authorized_keys` |

## Для цепочки (раздел «Цепочка»)

| Что | Зачем |
|---|---|
| Linux x86_64 или aarch64 с systemd | `rulesd` ставит юниты `selfvpn-mihomo` и `selfvpn-link@` |
| root или `sudo -n` без пароля | `rulesd install`, `apply`, `link …` выполняются от root |
| Подсистема `sftp` в `sshd_config` | загрузка `rulesd` и `mihomo`, передача правил, ключей и `PROXY_URL` |
| `gunzip`, `sha256sum`, `ssh`, `ssh-keygen` | распаковка mihomo, проверка загрузки, связь ingress → egress |
| Исходящий SSH с ingress на egress (порт sshd egress) | связь `selfvpn-link@<имя>` |
| `AllowTcpForwarding` не `no` на ingress и egress | туннель Mac → ingress и связь ingress → egress идут через `direct-tcpip` |
| Свободные порты `127.0.0.1:1080`, `9090` и `16100+` | SOCKS-вход mihomo, его контроллер, локальные концы связей |
| Исполняемый `$HOME` пользователя SSH | файлы загружаются в `~/.cache/vpsmanager-upload/<uuid>` (0700) и оттуда один раз запускается `rulesd install`; `/tmp` часто смонтирован `noexec` |

## Что меняет приложение на сервере

- `~/.ssh/authorized_keys` — добавление и удаление ключей, установленных из приложения.
- По явному подтверждению: `/etc/ssh/sshd_config` или `/etc/ssh/sshd_config.d/00-vpsmanager.conf`; резервные копии `/etc/ssh/sshd_config.vpsmanager-*.bak` (хранятся последние 3). Порядок восстановления: [RECOVERY.md](RECOVERY.md).
- Цепочка (только по кнопке «Установить / обновить»): всё делает `rulesd` — `/usr/local/lib/selfvpn/`, `/usr/local/bin/rulesd`, `/etc/selfvpn/` (0750 root:selfvpn), `/var/lib/selfvpn/`, юниты `selfvpn-mihomo.service` и `selfvpn-link@.service`, системные пользователи `selfvpn` и (на egress) `selfvpn-link` с ключом, ограниченным `restrict,port-forwarding,permitopen="127.0.0.1:1080"`. Временный каталог загрузки удаляется после установки. Полное удаление: «Ещё → Удалить серверную часть с узлов» (`rulesd uninstall --purge`).
- Остальное — только чтение.
