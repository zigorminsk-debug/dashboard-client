#!/bin/bash
# Zentrix CSL Agent для Linux — установка службы systemd (Rocky Linux 9.2 и др.)
#
#   sudo ./install.sh --server АДРЕС --key КЛЮЧ [--name ИМЯ] [--interval 60]
#
# АДРЕС — адрес Zentrix CSL администратора (например https://26.10.20.30:8766),
# КЛЮЧ — из карточки клиента в Zentrix CSL («Агент» → ключ установки).
# Бинарник NetMonitorAgent должен лежать рядом с install.sh (как в архиве релиза).
set -e

if [ "$(id -u)" != "0" ]; then
  echo "Запустите от root: sudo ./install.sh --server ... --key ..." >&2
  exit 1
fi
if [ ! -f ./NetMonitorAgent ]; then
  echo "Рядом с install.sh нет ./NetMonitorAgent — распакуйте архив релиза целиком" >&2
  exit 1
fi

install -m 0755 NetMonitorAgent /usr/local/bin/NetMonitorAgent
/usr/local/bin/NetMonitorAgent install "$@"

echo
echo "Служба установлена. Журнал: journalctl -u netmonitor-agent -f"
echo "Изменить настройки:  NetMonitorAgent config --server ... --key ..."
echo "Удалить:             sudo /usr/local/bin/NetMonitorAgent uninstall"
