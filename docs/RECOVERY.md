# Восстановление доступа

## Если после отключения входа по паролю пропал доступ

Приложение само проверяет вход по ключу отдельным соединением и при неудаче возвращает конфигурацию. Если вы всё же потеряли доступ (например, оборвалась связь посреди операции), используйте консоль хостинга (VNC/serial/«rescue»-режим) и войдите под root.

### Резервные копии

Перед изменением создаётся `/etc/ssh/sshd_config.vpsmanager-ГГГГММДДЧЧММСС.bak`. Если drop-in файл `00-vpsmanager.conf` уже был (после прошлого запуска), его прежняя версия сохраняется рядом как `/etc/ssh/sshd_config.vpsmanager-dropin-ГГГГММДДЧЧММСС.bak` — не внутри `sshd_config.d/`, чтобы sshd её не подхватил. Хранятся по три последние копии каждого вида. Посмотреть:

```sh
ls -1 /etc/ssh/sshd_config.vpsmanager-*.bak
```

### Вариант 1. Drop-in файл (современные дистрибутивы)

Если в `sshd_config` есть строка `Include /etc/ssh/sshd_config.d/*.conf`, приложение пишет один файл, `00-vpsmanager.conf`. Если до запуска его не было, удалите его:

```sh
rm -f /etc/ssh/sshd_config.d/00-vpsmanager.conf
sshd -t && systemctl reload ssh || systemctl reload sshd
```

Если он был (есть копия `…vpsmanager-dropin-….bak`), верните прежнюю версию:

```sh
cp -p /etc/ssh/sshd_config.vpsmanager-dropin-ВЫБРАННЫЙ.bak /etc/ssh/sshd_config.d/00-vpsmanager.conf
sshd -t && systemctl reload ssh || systemctl reload sshd
```

### Вариант 2. Правка основного файла

```sh
cp -p /etc/ssh/sshd_config.vpsmanager-ВЫБРАННЫЙ.bak /etc/ssh/sshd_config
sshd -t && systemctl reload ssh || systemctl reload sshd
```

Вместо `systemctl` на старых системах используйте `service ssh reload` или `service sshd reload`.

### Проверка

```sh
sshd -T -C user=ИМЯ,host=localhost,addr=127.0.0.1 | grep -Ei 'passwordauthentication|kbdinteractive|permitrootlogin'
```

Показываются действующие значения с учётом drop-in файлов и блоков `Match`.

## Если сервер сообщает о смене ключа хоста

Приложение откажется подключаться и покажет ошибку. Если сервер переустанавливали, откройте настройки сервера и нажмите «Сбросить host key…», затем подтвердите новый отпечаток после сверки его другим способом (например, в консоли хостинга: `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`). Если сервер не менялся, это может быть подмена: не подтверждайте.

## Если Keychain потерял ключ

Приватные ключи хранятся только в Keychain. Если ключ потерян, зайдите на сервер другим способом (консоль хостинга, другой ключ), сгенерируйте новый ключ в приложении и установите его.

## Если приложение не запускается или данные повреждены

Данные лежат в `~/Library/Application Support/` (SwiftData, `VPSManager/logs`). Закройте приложение и переименуйте папку с данными, чтобы начать с чистого состояния. Ключи в Keychain останутся, их можно будет выбрать заново.
