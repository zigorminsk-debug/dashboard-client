package admin

import (
	"crypto/sha256"
	"encoding/hex"
)

// installAgentScript — копия installer/linux/install-agent.sh (генерируется
// вручную из файла; тест TestInstallAgentScriptInSync не даёт им разойтись).
// Отдаётся панели только как SHA-256 (agentInfo.linuxScriptSha256, server.go):
// команда «Агент для Linux» проверяет скачанный с GitHub релиза скрипт этой
// суммой перед запуском. Сам скрипт выполняет на цели главный агент
// (install_ssh.go) и команда ручной установки.

const installAgentScript = `#!/bin/bash
# install-agent.sh — установка Zentrix CSL Agent на Linux-сервер (systemd).
#
# Скачивает архив релиза, сверяет SHA-256 с SHA256SUMS.txt и ставит службу.
# Источник: релиз GitHub или главный агент (--asset-prefix
# /api/v1/release/asset/ + --fp: сертификат главного агента сверяется с
# отпечатком ДО скачивания — перехват исключён). Аргументы подставляет
# панель (вкладка «Агент мониторинга» → «Агент для Linux»).
#
# Параметры:
#   --server URL        адрес Zentrix CSL / главного агента (обяз.)
#   --key КЛЮЧ          ключ клиента (обяз.)
#   --fp ОТПЕЧАТОК      SHA-256 TLS сертификата сервера
#   --name ИМЯ          имя в списке агентов
#   --from URL          база скачивания (обяз.)
#   --asset-prefix PFX  путь к файлам у базы ("" для GitHub)
#   --file ШАБЛОН       имя архива с {arch} (обяз.)
#   --sums-name ИМЯ     имя файла сумм (по умолчанию SHA256SUMS.txt)
#   --no-install        распаковать и проверить, службу не ставить (отладка)
set -eu

SERVER=""; KEY=""; FP=""; NAME=""; FROM=""; PREFIX=""; FILE=""; SUMSNAME="SHA256SUMS.txt"; NOINSTALL=""
while [ $# -gt 0 ]; do
	case "$1" in
		--server) SERVER="$2"; shift 2 ;;
		--key) KEY="$2"; shift 2 ;;
		--fp) FP="$2"; shift 2 ;;
		--name) NAME="$2"; shift 2 ;;
		--from) FROM="$2"; shift 2 ;;
		--asset-prefix) PREFIX="$2"; shift 2 ;;
		--file) FILE="$2"; shift 2 ;;
		--sums-name) SUMSNAME="$2"; shift 2 ;;
		--no-install) NOINSTALL=1; shift ;;
		*) echo "Ошибка: неизвестный аргумент $1"; exit 1 ;;
	esac
done
if [ -z "$SERVER" ] || [ -z "$KEY" ] || [ -z "$FROM" ] || [ -z "$FILE" ]; then
	echo "Ошибка: нужны --server, --key, --from и --file (аргументы подставляет панель)"; exit 1
fi
if [ "$(id -u)" != "0" ]; then
	echo "Ошибка: запустите от root (sudo)"; exit 1
fi
command -v sha256sum >/dev/null 2>&1 || { echo "Ошибка: нужен sha256sum (coreutils)"; exit 1; }
command -v tar >/dev/null 2>&1 || { echo "Ошибка: нужен tar"; exit 1; }

case "$(uname -m)" in
	x86_64|amd64) ARCH=amd64 ;;
	aarch64|arm64) ARCH=arm64 ;;
	*) echo "Ошибка: архитектура $(uname -m) не поддерживается (amd64/arm64)"; exit 1 ;;
esac
FILE=${FILE/\{arch\}/$ARCH}
echo "Архитектура: $ARCH, архив: $FILE"

FROM=${FROM%/}
PREFIX=${PREFIX%/}
case "$PREFIX" in "") ;; /*) ;; *) PREFIX="/$PREFIX" ;; esac
# полный адрес файла релиза: база (GitHub или главный агент) + префикс + имя
baseURL() { echo "$FROM$PREFIX/$1"; }
# главный агент: сертификат сверяется с отпечатком до загрузки (self-signed)
# — при проверенном сертификате самоподписанный всё равно не проходит, у
# curl добавляется -k, у wget --no-check-certificate
INSECURE=""
if [ -n "$PREFIX" ] && [ -n "$FP" ]; then
	command -v openssl >/dev/null 2>&1 || { echo "Ошибка: нужен openssl для проверки сертификата главного агента"; exit 1; }
	HOSTPORT=${FROM#https://}; HOSTPORT=${HOSTPORT%%/*}
	HOSTONLY=${HOSTPORT%%:*}
	got=$(echo | openssl s_client -connect "$HOSTPORT" -servername "$HOSTONLY" 2>/dev/null \
		| openssl x509 -fingerprint -sha256 -noout 2>/dev/null | cut -d= -f2 | tr -d ':' | tr '[:upper:]' '[:lower:]') || got=""
	want=$(echo "$FP" | tr -d ':' | tr '[:upper:]' '[:lower:]')
	[ "$got" = "$want" ] || { echo "Ошибка: сертификат главного агента не совпал с отпечатком ($got вместо $want) — соединение перехвачено?"; exit 1; }
	INSECURE=1
fi
# curl или wget: минимальные Rocky/RHEL-образы могут не нести curl или иметь
# урезанный curl — пробуем curl, при любой его ошибке wget, иначе понятная
# ошибка (Rocky-совместимость)
fetch() { # fetch URL DEST
	local st=1
	if command -v curl >/dev/null 2>&1; then
		if [ -n "$INSECURE" ]; then curl -kfsSL "$1" -o "$2" && st=0 || st=$?
		else curl -fsSL "$1" -o "$2" && st=0 || st=$?; fi
	fi
	if [ "$st" != 0 ] && command -v wget >/dev/null 2>&1; then
		if [ -n "$INSECURE" ]; then wget -q --no-check-certificate -O "$2" "$1" && st=0 || st=$?
		else wget -q -O "$2" "$1" && st=0 || st=$?; fi
	fi
	[ "$st" = 0 ] || { echo "Ошибка: не удалось скачать $1 — нужен работающий curl или wget (dnf install curl)"; exit 1; }
}

TMP=$(mktemp -d /tmp/nm-install.XXXXXX)
trap 'rm -rf "$TMP"' EXIT

echo "Скачиваю $SUMSNAME…"
fetch "$(baseURL "$SUMSNAME")" "$TMP/$SUMSNAME"
echo "Скачиваю $FILE…"
fetch "$(baseURL "$FILE")" "$TMP/$FILE"

sum=$(grep -E "^[0-9a-f]{64}[[:space:]]+\*?$FILE\$" "$TMP/$SUMSNAME" | awk '{print $1}') || sum=""
[ -n "$sum" ] || { echo "Ошибка: $FILE нет в $SUMSNAME — версия архива и релиза не совпадают?"; exit 1; }
echo "$sum  $TMP/$FILE" | sha256sum -c - >/dev/null || { echo "Ошибка: контрольная сумма $FILE не совпала с SHA256SUMS.txt"; exit 1; }
echo "Контрольная сумма архива верна."

tar xzf "$TMP/$FILE" -C "$TMP"
[ -f "$TMP/NetMonitorAgent" ] || { echo "Ошибка: в архиве нет NetMonitorAgent"; exit 1; }
[ -f "$TMP/install.sh" ] || { echo "Ошибка: в архиве нет install.sh"; exit 1; }

if [ -n "$NOINSTALL" ]; then
	echo "Тестовый режим (--no-install): архив проверен и распакован в $TMP"
	ls -la "$TMP"
	exit 0
fi

echo "Устанавливаю службу…"
# install.sh ищет ./NetMonitorAgent рядом с собой — запускаем из каталога распаковки
( cd "$TMP" && bash ./install.sh --server "$SERVER" --key "$KEY" ${FP:+--fp "$FP"} ${NAME:+--name "$NAME"} )

echo "Проверяю связь…"
/usr/local/bin/NetMonitorAgent check || true
`
// linuxScriptSHA256: the SHA-256 of install-agent.sh of the release (the copy
// above) for the generated install command.
func linuxScriptSHA256() string {
	h := sha256.Sum256([]byte(installAgentScript))
	return hex.EncodeToString(h[:])
}
