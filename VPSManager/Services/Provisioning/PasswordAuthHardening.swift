import Foundation

/// Disables SSH password login on the server safely:
/// backup (the last 3 are kept), `sshd -t` validation, a check of the *effective* configuration
/// (drop-ins, `Match` blocks), reload, a probe login on a separate connection and automatic rollback.
enum PasswordAuthHardening {
    struct Options: Equatable, Sendable {
        /// Also writes `PermitRootLogin prohibit-password` (root may still log in with a key).
        var prohibitRootPassword = false
    }

    /// Where sshd keeps its configuration. Overridden only by tests.
    struct Paths: Equatable, Sendable {
        var config = "/etc/ssh/sshd_config"
        var dropInDirectory = "/etc/ssh/sshd_config.d"
    }

    enum Failure: LocalizedError, Equatable {
        case needsPrivileges
        case configInvalid(String)
        case reloadFailed(String)
        /// `passwordWasDisabled`: before this run the effective value already was `no` (an earlier hardening).
        case effectiveNotDisabled(String, passwordWasDisabled: Bool)
        case lockedOutRestored(passwordWasDisabled: Bool)
        case lockedOut
        case unexpected(String)

        var errorDescription: String? {
            switch self {
            case .needsPrivileges:
                "Для изменения sshd_config нужен root или sudo без пароля. Вход по паролю не отключён."
            case .configInvalid(let output):
                "Проверка sshd -t не прошла, конфигурация восстановлена. \(output)"
            case .reloadFailed(let output):
                "Не удалось перезагрузить sshd, конфигурация восстановлена. \(output)"
            case .effectiveNotDisabled(let detail, let wasDisabled):
                "Настройка не действует: другой файл конфигурации или блок Match переопределяет её (\(detail.trimmingCharacters(in: .whitespaces))). Изменения откатены, конфигурация возвращена к прежнему состоянию: \(Self.previousState(wasDisabled)). Проверьте `sshd -T` на сервере."
            case .lockedOutRestored(let wasDisabled):
                "После изменения вход по ключу не прошёл проверку, поэтому конфигурация автоматически возвращена из резервной копии: \(Self.previousState(wasDisabled))."
            case .lockedOut:
                "После изменения вход по ключу перестал работать, а автоматически вернуть конфигурацию не удалось! Проверьте доступ через консоль хостинга. Резервные копии: sshd_config.vpsmanager-*.bak (docs/RECOVERY.md)."
            case .unexpected(let output):
                "Не удалось отключить вход по паролю: \(output)"
            }
        }

        private static func previousState(_ passwordWasDisabled: Bool) -> String {
            passwordWasDisabled
                ? "вход по паролю, как и до запуска, отключён"
                : "вход по паролю, как и до запуска, включён"
        }
    }

    /// Keeps this many `sshd_config.vpsmanager-<time>.bak` (and as many `…-dropin-<time>.bak`) files.
    static let backupsToKeep = 3

    /// Raw script body (before being wrapped into `sh -c`).
    ///
    /// Rollback restores exactly what was there before: the main file from its backup, and in drop-in mode the
    /// previous `00-vpsmanager.conf` from its own backup (an earlier successful run). Only a drop-in that did not
    /// exist before is removed. Backups live next to `sshd_config`, never inside the drop-in directory.
    static func scriptBody(options: Options = Options(), paths: Paths = Paths()) -> String {
        #"""
        set -e
        if [ "$(id -u)" -eq 0 ]; then
          SUDO=""
        elif sudo -n true 2>/dev/null; then
          SUDO="sudo -n"
        else
          echo "NEED_PRIVILEGES" >&2
          exit 20
        fi
        CFG=\#(shellQuote(paths.config))
        DROPDIR=\#(shellQuote(paths.dropInDirectory))
        DROPIN="$DROPDIR/00-vpsmanager.conf"
        STAMP="$(date +%Y%m%d%H%M%S)"
        BACKUP="$CFG.vpsmanager-$STAMP.bak"
        DROPIN_BACKUP=none
        SSHD="$(command -v sshd || true)"
        [ -n "$SSHD" ] || SSHD=/usr/sbin/sshd
        WANT_ROOT=\#(options.prohibitRootPassword ? 1 : 0)
        ME="$(id -un)"
        # What sshd would really apply to this user, after drop-ins and Match blocks.
        effective() { $SUDO "$SSHD" -T -C "user=$ME,host=localhost,addr=127.0.0.1" 2>/dev/null || $SUDO "$SSHD" -T 2>/dev/null || true; }
        value_in() { printf '%s\n' "$1" | awk -v k="$2" 'tolower($1)==k {print tolower($2); exit}'; }
        BEFORE="$(effective)"
        PREV_PA="$(value_in "$BEFORE" passwordauthentication)"
        $SUDO cp -p "$CFG" "$BACKUP"
        MODE=main
        if [ -d "$DROPDIR" ] && grep -qiE "^[[:space:]]*Include[[:space:]].*$(basename "$DROPDIR")" "$CFG"; then MODE=dropin; fi
        if [ "$MODE" = dropin ] && [ -f "$DROPIN" ]; then
          DROPIN_BACKUP="$CFG.vpsmanager-dropin-$STAMP.bak"
          $SUDO cp -p "$DROPIN" "$DROPIN_BACKUP"
        fi
        restore() {
          if [ "$MODE" = dropin ]; then
            if [ "$DROPIN_BACKUP" != none ]; then $SUDO cp -p "$DROPIN_BACKUP" "$DROPIN"; else $SUDO rm -f "$DROPIN"; fi
          else
            $SUDO cp -p "$BACKUP" "$CFG"
          fi
        }
        reload_sshd() {
          $SUDO systemctl reload ssh 2>/dev/null || $SUDO systemctl reload sshd 2>/dev/null || $SUDO service ssh reload 2>/dev/null || $SUDO service sshd reload 2>/dev/null
        }
        # KbdInteractiveAuthentication is what PAM password prompts use. ChallengeResponseAuthentication is only
        # written where this sshd still knows the old name (newer versions treat it as a deprecated alias).
        KNOWN="$($SUDO "$SSHD" -T 2>/dev/null || true)"
        DIRECTIVES="PasswordAuthentication no
        KbdInteractiveAuthentication no"
        if printf '%s\n' "$KNOWN" | grep -qi '^challengeresponseauthentication'; then
          DIRECTIVES="$DIRECTIVES
        ChallengeResponseAuthentication no"
        fi
        if [ "$WANT_ROOT" = 1 ]; then
          DIRECTIVES="$DIRECTIVES
        PermitRootLogin prohibit-password"
        fi
        if [ "$MODE" = dropin ]; then
          # sshd takes the first value it sees; 00-* is read before 50-cloud-init.conf and friends.
          printf '%s\n' "$DIRECTIVES" | $SUDO tee "$DROPIN" >/dev/null
        else
          T="$(mktemp)"
          { printf '%s\n' "$DIRECTIVES"; cat "$CFG"; } > "$T"
          $SUDO cp "$T" "$CFG"
          rm -f "$T"
        fi
        if ! OUT="$($SUDO "$SSHD" -t 2>&1)"; then
          restore
          echo "SSHD_TEST_FAILED: $OUT" >&2
          exit 21
        fi
        EFF="$(effective)"
        PA="$(value_in "$EFF" passwordauthentication)"
        KI="$(value_in "$EFF" kbdinteractiveauthentication)"
        PRL="$(value_in "$EFF" permitrootlogin)"
        BAD=""
        [ "$PA" = no ] || BAD="passwordauthentication=${PA:-unknown}"
        if [ -n "$KI" ] && [ "$KI" != no ]; then BAD="$BAD kbdinteractiveauthentication=$KI"; fi
        if [ "$WANT_ROOT" = 1 ]; then
          case "$PRL" in
            prohibit-password|without-password|forced-commands-only|no) ;;
            *) BAD="$BAD permitrootlogin=${PRL:-unknown}" ;;
          esac
        fi
        if [ -n "$BAD" ]; then
          restore
          echo "EFFECTIVE_NOT_DISABLED:$BAD" >&2
          echo "PREVIOUS_PASSWORDAUTHENTICATION=${PREV_PA:-unknown}" >&2
          exit 23
        fi
        if ! reload_sshd; then
          restore
          reload_sshd || true
          echo "RELOAD_FAILED" >&2
          exit 22
        fi
        ls -1 "$CFG".vpsmanager-[0-9]*.bak 2>/dev/null | sort -r | tail -n +\#(backupsToKeep + 1) | while IFS= read -r OLD; do $SUDO rm -f "$OLD"; done || true
        ls -1 "$CFG".vpsmanager-dropin-*.bak 2>/dev/null | sort -r | tail -n +\#(backupsToKeep + 1) | while IFS= read -r OLD; do $SUDO rm -f "$OLD"; done || true
        echo "OK passwordauthentication=$PA kbdinteractiveauthentication=${KI:-n/a} permitrootlogin=${PRL:-n/a} backup=$BACKUP mode=$MODE dropin_backup=$DROPIN_BACKUP previous_passwordauthentication=${PREV_PA:-unknown}"
        """#
    }

    static func script(options: Options = Options(), paths: Paths = Paths()) -> String {
        shellScript(scriptBody(options: options, paths: paths))
    }

    /// Restores the state recorded by a successful run (used when the follow-up login fails).
    /// `dropinBackup`: the previous `00-vpsmanager.conf` saved by the run, or nil/"none" if there was none.
    static func restoreScript(backup: String, mode: String, dropinBackup: String? = nil, paths: Paths = Paths()) -> String? {
        func isOwnBackup(_ path: String, kind: String) -> Bool {
            path.hasPrefix(paths.config + ".vpsmanager-" + kind) && path.hasSuffix(".bak")
                && path.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || "/._-".contains($0)) })
        }
        let previousDropIn = dropinBackup == "none" ? nil : dropinBackup
        guard isOwnBackup(backup, kind: ""), !backup.hasPrefix(paths.config + ".vpsmanager-dropin-"),
              mode == "dropin" || mode == "main" else { return nil }
        if let previousDropIn {
            guard mode == "dropin", isOwnBackup(previousDropIn, kind: "dropin-") else { return nil }
        }
        let dropIn = shellQuote(paths.dropInDirectory + "/00-vpsmanager.conf")
        let dropInRestore = previousDropIn.map { "$SUDO cp -p \(shellQuote($0)) \(dropIn)" } ?? "$SUDO rm -f \(dropIn)"
        let body = #"""
        set -e
        if [ "$(id -u)" -eq 0 ]; then SUDO=""; else SUDO="sudo -n"; fi
        if [ \#(shellQuote(mode)) = dropin ]; then
          \#(dropInRestore)
        else
          $SUDO cp -p \#(shellQuote(backup)) \#(shellQuote(paths.config))
        fi
        $SUDO systemctl reload ssh 2>/dev/null || $SUDO systemctl reload sshd 2>/dev/null || $SUDO service ssh reload 2>/dev/null || $SUDO service sshd reload 2>/dev/null
        echo RESTORED
        """#
        return shellScript(body)
    }

    struct Report: Equatable, Sendable {
        var summary: String
        var backup: String?
        var mode: String?
        /// Saved copy of an existing `00-vpsmanager.conf` ("none" when there was none).
        var dropinBackup: String?
        /// Effective `passwordauthentication` before the run.
        var previousPasswordAuthentication: String?
    }

    private static func field(_ key: String, in line: some StringProtocol) -> String? {
        line.split(whereSeparator: \.isWhitespace)
            .first { $0.hasPrefix(key + "=") }
            .map { String($0.dropFirst(key.count + 1)) }
    }

    static func parseReport(_ stdout: String) -> Report {
        let line = stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return Report(
            summary: line,
            backup: field("backup", in: line),
            mode: field("mode", in: line),
            dropinBackup: field("dropin_backup", in: line),
            previousPasswordAuthentication: field("previous_passwordauthentication", in: line)
        )
    }

    /// Parses the stderr of a run that stopped with exit code 23.
    static func parseEffectiveFailure(_ output: String) -> Failure {
        var detail = ""
        var wasDisabled = false
        for line in output.split(whereSeparator: \.isNewline) {
            if line.hasPrefix("EFFECTIVE_NOT_DISABLED:") {
                detail = String(line.dropFirst("EFFECTIVE_NOT_DISABLED:".count))
            } else if let previous = field("PREVIOUS_PASSWORDAUTHENTICATION", in: line) {
                wasDisabled = previous == "no"
            }
        }
        return .effectiveNotDisabled(detail, passwordWasDisabled: wasDisabled)
    }

    /// Runs the hardening, then proves key login still works on a *separate* connection while the original
    /// one stays open. If the probe fails, the configuration is restored through the original connection.
    static func disable(
        on server: ServerConfig,
        using pool: SSHConnectionPool,
        options: Options = Options(),
        paths: Paths = Paths()
    ) async throws -> String {
        let result = try await pool.run(script(options: options, paths: paths), on: server, timeout: 60)
        guard result.succeeded else {
            let output = (result.stderr + result.stdout).trimmingCharacters(in: .whitespacesAndNewlines)
            switch result.exitCode {
            case 20: throw Failure.needsPrivileges
            case 21: throw Failure.configInvalid(output)
            case 22: throw Failure.reloadFailed(output)
            case 23: throw parseEffectiveFailure(result.stderr)
            default: throw Failure.unexpected(output)
            }
        }
        let report = parseReport(result.stdout)

        var probeWorks = false
        for attempt in 0..<3 where !probeWorks {
            if attempt > 0 { try? await Task.sleep(for: .seconds(1)) }
            probeWorks = (try? await pool.probe(server)) == true
        }
        if !probeWorks {
            guard let backup = report.backup, let mode = report.mode,
                  let restore = restoreScript(backup: backup, mode: mode, dropinBackup: report.dropinBackup, paths: paths),
                  let restored = try? await pool.run(restore, on: server, timeout: 30),
                  restored.succeeded else {
                throw Failure.lockedOut
            }
            throw Failure.lockedOutRestored(passwordWasDisabled: report.previousPasswordAuthentication == "no")
        }
        return report.summary
    }
}
