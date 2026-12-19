# Zentrix CSL — заметки для разработчика (и для следующего агента)

Этот файл описывает устройство проекта, договорённости и **текущее состояние плана работ**, чтобы любой
разработчик или ИИ-агент мог продолжить работу без истории переписки. Обновляйте раздел «Состояние работ»
после каждого этапа.

## Правила проекта (от владельца)

- Windows-программа на Go, **только стандартная библиотека** (никаких внешних модулей, proxy.golang.org
  недоступен в среде разработки). Интерфейс — HTML/JS без фреймворков, встроен в exe (`embed`).
- Установщики `setup.exe` (Inno Setup) и все сборки — в GitHub Actions; релизы нумеруются `1.0.N`
  автоматически после слияния в `main`, описание релиза — из сообщений коммитов (пишите их по-русски,
  строки `- …` в теле становятся подпунктами).
- **Каждое изменение возможностей описывать в `README.md`** и во встроенном руководстве
  (`internal/admin/web/guide.js`, меню «Руководство»).
- PR сливается **только по явной просьбе владельца** («сливай»). Описание PR — по-русски.
- Язык интерфейса, журналов, сообщений Telegram — русский.

## Сборка и проверки

```bash
go build ./...
go fmt ./... && go vet ./... && GOOS=windows go vet ./...
go test ./...
# интерфейс на Linux (без трея и WinAPI):
go run ./cmd/netmonitor --dev --listen 0.0.0.0:8765 --data ./.tmp
node --check internal/admin/web/*.js
```

**Имена файлов релиза (с 1.0.13)** содержат версию: `ZentrixCSL-Setup-1.0.13.exe`, `NetMonitorAgent-1.0.13.exe`…
(шаг «Номер версии в названиях файлов» в build.yml; Inno `OutputBaseFilename=…-{#AppVersion}`). **С 1.0.19 копий
без номера в релизе нет** (владелец: «собирай только те, что с версией»); шаг «Описание релиза» падает, если в
dist есть .exe без `-$VERSION`. `updater.Release.Asset` сначала ищет `VersionedName(name, версия релиза)`, затем
старое имя (для старых релизов); `Download` берёт контрольную сумму по фактическому имени. Ссылки
`releases/latest/download/<имя без версии>` не работают — не используйте их. Команды установки агента:
`agentSetupURL(latest)` → `releases/download/v<ver>/NetMonitorAgent-Setup-<ver>.exe`, где ver — версия Zentrix CSL,
а для dev- и тестовых сборок ветки (0.0.0-dev, 1.0.N.RUN) — последний релиз из проверки обновлений.

API без `--dev` требует заголовок `X-ZentrixCSL: 1` (CSRF) для POST.
Интерфейс встроен в exe — после правки `web/*` пересоберите программу.

## Архитектура

```
cmd/netmonitor          программа администратора (трей + веб-интерфейс 127.0.0.1:8765)
cmd/netmonitor-agent    агент (служба Windows)
internal/admin          всё серверное: мониторинг, тревоги, хранилище, HTTP API, web/
internal/agent          агент: сбор данных, отправка, LAN-проверки, Zabbix-опрос, failover
internal/report         формат Report (агент → сервер) и Reply (сервер → агент), каталог служб AppKind
internal/zabbix         клиент пассивного Zabbix-агента (ZBXD), Collect → report.Report
internal/hw             оборудование серверов: ESXi (vSphere SOAP), Redfish (iDRAC/iLO/XCC), SSH (storcli/ssacli/mdadm)
internal/probe          ping/TCP/HTTP-проверки
internal/winapi         Win32: трей, toast, звук, ICMP, DPAPI (на других ОС — заглушки winapi_other.go)
internal/updater        автообновление с GitHub Releases
internal/vpn            поиск VPN-адаптеров
internal/sshc           встроенный SSH-клиент (роутеры)
internal/snmp           клиент SNMP v2c (и snmp.Fake для тестов и демо)
internal/devmon         ИБП и принтеры по SNMP (UPS-MIB, Printer-MIB)
internal/jsonlimit      проверка формы недоверенного JSON до разбора (A-25)
internal/pwhash         хеши паролей PBKDF2-HMAC-SHA256 (вход в консоль агента, 1.0.45, A-32; ключ копий базы)
internal/assets         значки и звуки тревог, рисуются при запуске
internal/version        версия сборки (-ldflags)
tools/verifysig         проверка подписи релиза в CI («Проверка релиза», release-check.yml)
tools/genicon           генерация значков
```

### internal/admin — ключевые файлы

| Файл | Что внутри |
|---|---|
| `app.go` | структура `App`, `New`/`newAppStruct`, `Run` (режим сервера и рабочего места), `monitorLoop` |
| `store.go` | `Settings`, `Client`, `Host`, загрузка/сохранение `data.json` (секреты под DPAPI), журнал `events.jsonl` |
| `server.go` | HTTP: `startGUI`, `apiRouter` (все `/api/*`), `stateJSON`, `agentHandler` (порт 8766), `handleAgentReport` |
| `agents.go` | `AgentRec`, `handleReport` (приём отчёта, ответ `report.Reply`), `analyzeLocked` (тревоги по отчёту) |
| `alerts.go` | `raiseLocked`/`resolveLocked`, `notifyLocked` (toast, звук, Telegram), `alertLoop`, трей |
| `incidents.go` | журнал инцидентов, продолжение инцидента после перезапуска (`resumable`) |
| `remote.go` | сервер и рабочие места: `remoteHandler` (порт 8766, ключи, роли full/view), `remoteConn`, `remoteLoop`, `/api/local/*` |
| `consoleusers.go` | учётные записи консоли главных агентов (1.0.45, A-32): `Settings.ConsoleUsers` (хеши, в интерфейс не уходят), `/api/console-users`, `consoleAuthReplyLocked` — список главному агенту по ревизии, только при TLS |
| `failover.go` | **резервный сервер, часть основного сервера**: план кандидатов, `/api/failover/{hello,replica,return}`, слияние данных резерва |
| `standby.go` | **резервный сервер, часть рабочего места**: копия данных, слушатель 8766, выборы, запуск копии сервера, возврат |
| `isp.go` | качество интернета клиентов: приём измерений агента (`recordNetLocked`), статистика (`ispStatsLocked`), `/api/isp`, печатный `/api/isp/report`, `/api/forecasts`, Telegram `/isp` `/disks` |
| `security.go` | безопасность: `analyzeSecurityLocked` (тревоги по `Report.Security`), `SecState` в `AgentRec.Sec` (образец администраторов, курсоры событий, журнал 30 дней), `secViewLocked`, `/api/security`, Telegram `/security`, строка сводки |
| `zabbix.go` | Zabbix: виртуальные `AgentRec` по узлам с `Host.Zabbix`, опрос с этого ПК, `/api/zabbix/test` |
| `lan.go` | устройства сети клиента, проверки «через агента» (`probesForLocked`), Zabbix через агента |
| `diag.go` | автодиагностика сбоя |
| `telegram.go` | бот: сообщения, кнопки, команды |
| `watchdog.go`, `loops.go` | контроль работы, heartbeat, ежедневная сводка, агенты-сторожа |
| `relay.go` | главный агент (1.0.29+): `POST agents/{id}/relay`, доверие заголовкам `X-ZentrixCSL-Relay*` только от назначенного главного агента с его адреса, группировка, тревоги, адрес для команд по подсети (`relayAddrOrder`), профиль сети Public |
| `install.go` | установка агента через главного агента (1.0.31, пакетом с 1.0.40): `POST /api/lan/<client>/install`, учётные данные только в памяти ожидающей команды (A-19, A-28) |
| `blacklist.go` | чёрный список для MikroTik: адресный список `BL`, комментарий `Zentrix CSL ГГГГ-ММ-ДД` (A-21) |
| `seclog.go`, `threats.go` | журнал безопасности сервера и фильтры шума (A-22); аномалии и раннее выявление вредоносных программ (A-23) |
| `diskrules.go`, `watchsel.go` | свои пороги места дисков и хранилищ (1.0.41); «Что мониторить» |
| `exceptions.go` | страница «🔕 Исключения» (1.0.43), snooze / untake тревог |
| `agentlimits.go`, `exehash.go`, `rejected.go` | лимиты отчёта агента (A-25), сверка exe агента с подписанным `SHA256SUMS.txt` (A-13), отклонённые отчёты |
| `update.go` | проверка релизов каждые 30 минут, `Reply.AgentLatest` для быстрого автообновления агентов (1.0.38) |
| `oncall.go`, `deadlines.go`, `devices.go`, `inventory.go` | дежурства и эскалация, «Сроки», ИБП и принтеры, инвентаризация |
| `backups.go`, `services.go`, `routers.go`, `snmp.go`, `certs.go`, `monthly.go`, `transfer.go`, `databackup.go` | соответствующие функции |

Блокировки: `App.mu` (RWMutex) защищает почти всё состояние; функции с суффиксом `Locked` вызываются
под ним. В `standby.go` порядок блокировок: `foWorkstation.mu` → `App.mu` (никогда наоборот).

### internal/agent — ключевые файлы

| Файл | Что внутри |
|---|---|
| `agent.go` | `Run()` — цикл службы: сбор, отправка, ответ `Reply`, команды, `selfUpdate` (замена exe через `updater.ReplaceExecutable`; выход с кодом 3, SCM перезапускает службу) |
| `config.go`, `datadir.go` | `Config` (`RelayPort > 0` — главный агент), папка `%ProgramData%\NetMonitorAgent` (`Dir()`), закрытие её прав (A-12) |
| `relay.go`, `relay_windows.go` | главный агент: TLS-слушатель 8767 в сети клиента (только `lanPeer`, ≤ 500 агентов), пересылка отчётов и файлов релиза, правило брандмауэра, профили сетей |
| `install.go`, `install_windows.go` | установка агента на компьютеры сети через ADMIN$ + WMI (по 3 одновременно, пакет) |
| `console.go`, `console.html`, `console_bridge.go` | локальная консоль (1.0.43, A-31): отдельный процесс администратора на 127.0.0.1, обмен со службой через файлы `console-*` в папке агента |
| `consoleauth.go` | вход в консоль главного агента (1.0.45, A-32): `console-users.json` (логины + хеши из `Reply.ConsoleAuth`, только по https с отпечатком), сеанс 30 мин, пауза после 5 ошибок |
| `shortcuts.go`, `shortcuts_windows.go` | ярлыки консоли (1.0.44): служба раз в минуту кладёт их в **личные** меню «Пуск» (и рабочий стол на главном агенте) вошедших членов группы «Администраторы»; `shortcuts.json` — созданные |
| `commands.go`, `commands_windows.go`, `psquote.go`, `textenc.go` | белый список команд, `runPowerShell` / `runHidden`, `psQuote` (A-08), `fixEncoding` (CP866/CP1251 → UTF-8) |
| `security*.go`, `threat*.go`, `seclog.go` | безопасность сервера, поведение (майнеры, шифровальщики, боты), локальный журнал безопасности |
| `linkstate.go`, `explain.go`, `lanscan.go` | состояние связи для `status`/`check`, понятные ошибки, сканирование сети |

### Веб-интерфейс `internal/admin/web`

Скрипты подключаются в `index.html` по порядку: `app.js` (ядро, `views.*`, `api()`, `route()`),
`sea.js` (`Sea` — подводный фон радара, до radar.js), `radar.js`, `remote.js` (режимы сервер/рабочее место/браузер, перенос данных), `failover.js`
(карточка «Резервный сервер», баннер), `oncall.js`, `deadlines.js`, `devices.js`, `security.js` (меню «🛡 Безопасность»),
`ux.js` (1.0.43: сортировка таблиц, поиск Ctrl+K, клавиши, «Пока вас не было», полоса несохранённых изменений),
`guide.js` (`views.guide`, руководство; всегда последний). Права пользователя в интерфейсе проверяйте через
`canEditServer()` (remote.js). Встроенных обработчиков `onclick` нет (CSP, A-03): кнопки — `data-ui`, тест `TestNoInlineScripts`. Новый раздел меню:
`<a href="#/имя" data-r="имя">` в `index.html` + `views.имя = { mount(arg) {…}, refresh() {…} }`.
Поздние скрипты переопределяют функции ядра через присваивание (`renderShell = function …`).

### Резервный сервер (failover) — как устроено

1. Рабочее место (`Settings.Role == "client"`, `App.rc`) запускает `foWorkstation.loop` (тик 5 с):
   проба основного сервера (`whoami`) каждые 10 с; `hello` раз в минуту (адреса, порт, готовность,
   доступность узлов клиентов) → ответ `foHelloReply` (план, свой номер, `Key` для опроса соседей,
   `Targets` для проверки узлов, `AfterSec`); копия данных (`replicaPayload`, gzip JSON) раз в 5 минут
   → `standby/replica.bin` под DPAPI; план — `standby/plan.bin`.
2. С копией рабочее место слушает порт агентов с **сертификатом сервера** (`foWorkstation.handler`):
   `/api/failover/ping` (агенты), `/api/failover/peer` (соседи, заголовок `X-NM-Key`), остальное — 503
   или, когда резерв активен, `sb.agentHandler()`.
3. Сервер (`computePlanLocked`) оценивает: `foScore` = 70·доля агентов (из `Report.CandResults`) +
   30·доля узлов; кандидат — роль full, `CanStandby`, свежий hello и копия, открыт порт. Агентам в
   `Reply.Failover` уходит до 3 URL резервов (адрес, до которого достучался именно этот агент),
   в `Reply.Candidates` — что проверять.
4. Выборы (`electStep`): тишина ≥ `AfterSec` → опрос соседей; есть резерв — переключиться (`switchTo`,
   `App.curRC`); сосед видит сервер — ничего не делать; иначе ждать `(rank-1)·30 с`, проверить узлы и
   `becomeStandby`: `newStandbyApp` создаёт второй `App` (headless, `standby != nil`, данные в
   `standby/server`) и запускает его циклы `runStandby`. `App.conn()` возвращает текущий сервер
   рабочего места (основной или резерв) — через него идут прокси интерфейса и `remoteLoop`.
5. На резерве: `standbyForbidden` (настройки/клиенты только чтение), отсрочка «агент не на связи»
   (`foAgentGrace`), продолжение открытых инцидентов без уведомлений (`Alert.resumed`).
6. Возврат (`standbyStep` → `beginReturn` → через `foReturnDelay` `finishReturn`): агентам `GoPrimary`,
   затем `buildHandback` → POST `/api/failover/return` → `mergeHandback` на основном сервере.
   Два резерва одновременно: худший по очереди передаёт данные лучшему.
7. Агент (`internal/agent/failover.go`): `failover.send` — после 3 ошибок подряд на резерв, раз в 5 минут
   пробует основной; `candChecker` раз в 10 минут проверяет кандидатов (`/api/failover/ping` с
   закреплённым отпечатком). Список резервов хранится в `config.json` (`failover`).

Тесты: `internal/admin/failover_test.go` (`TestFailoverEndToEnd` — полный цикл: копия → падение
сервера → выбор → отчёт агента на резерв → возврат и слияние), `internal/agent/failover_test.go`.

### Качество интернета (ISP) и прогнозы — как устроено

- Агент: `internal/agent/netmeter.go`. Каждые 15 с идут параллельные TCP-соединения с `NetTargets`.
  - Поминутные агрегаты `report.NetMinute` и обрывы `report.NetOutage` (2+ пустых замера подряд) копятся до
    успешной отправки: `attach` перед отправкой, `delivered` после успеха. Хранится до 2 суток.
  - Текущий обрыв пересылается, пока не закончится.
  - Адрес без ответа больше часа (`netAliveFor`) в потери не входит.
  - Если ничего не ответило за 5 минут после старта, ставится `Blocked`.
- Сервер (`isp.go`):
  - минуты записываются в историю `agent:<id>:net:{up,ms,loss,jit}` со своим временем (сдвиг часов агента
    учитывается по `CollectedAt`);
  - обрывы хранятся в `AgentRec.NetOutages` (400 дней, до 1000 записей);
  - `AgentRec.Net` (`NetNow`) — последнее состояние и окно 15 минут для тревоги `agent:<id>:isploss`
    (в `analyzeLocked`, гистерезис — половина порога).
  - Минуты не хранятся в `agents.json`: `r.Net` заменяется на короткий вариант.
- Статистика за период — по часовым точкам (до 40 дней) или дневным, среднее взвешивается по `N`.
  - `Since` — начало измерений, если агент новый.
  - Покрытие (`Coverage`) считается от `Since`.
  - Оценка ставится, когда измерено не меньше 30 минут.
- Без агента — `ispHostFor` (роутер или первый узел с прямой проверкой), обрывы берутся из инцидентов этого узла.
- Прогнозы: `forecastsLocked` (диски — из `AgentRec.Forecasts`, базы — `linSlope` по дневным точкам за 60 дней).
- Ограничение: история, записанная резервным сервером, при возврате основному не передаётся (передаются
  только инциденты, журнал и агенты, в том числе их обрывы).

### Безопасность (пункт 9) — как устроено

- Агент: `internal/agent/security.go` (`secMonitor`, общий код), `security_windows.go` (скрипт `psSecurity`,
  PowerShell 2.0), `security_parse.go` (разбор вывода — тестируется на Linux), `security_other.go` (заглушки).
  - `Loop`: раз в минуту `check` (контрольные файлы, раз в 5 минут — поиск записок/расширений `scanRansom`),
    раз в 5 минут `collectSecurityOS` (журнал безопасности, группы, теневые копии, RDP, список общих папок).
  - Сработавший контрольный файл будит цикл отчётов (`sec.Wake`) — тревога приходит за секунды.
  - Состояние контрольных файлов — `%ProgramData%\NetMonitorAgent\canary.json`. Имя файла содержит имя
    компьютера (DFS-репликация). Повторное создание — через 30 минут, с удалением остатков.
  - Настройки от сервера: `Reply.SecuritySet/Security` (`Off`, `CanaryOff`).
- Сервер (`security.go`), вызывается из `analyzeLocked` перед `resolvePrefixLocked`:
  - `Report.Security` переносится в `AgentRec.Sec.Last` (в `agents.json` не дублируется);
  - не одноразовые тревоги: `agent:<id>:brute`, `agent:<id>:ransom` (закрываются сами); отчёт без данных
    безопасности (перезапуск агента) 20 минут сохраняет их;
  - одноразовые: `breach:<ip>:<user>`, `newadmin:<имя>` (общий ключ для события 4732 и сравнения групп — одно
    уведомление), `newuser:`, `logclear:`, `avthreat:`, `lockouts:`, `canary:`, `shadows:`;
  - события обрабатываются один раз по курсорам `EventCursor` (журнал Windows) и `CanaryCursor` (приманки) —
    раздельно, потому что приманки приходят сразу, а журнал раз в 5 минут; `LogonCursor` — успешные входы;
  - первый отчёт — образец: события за прошлые сутки только записываются в журнал (кроме приманок);
  - `secAttackKind`: `attack` / `stale` (локальный адрес, только тип 3, ≤2 учётных записей) / ниже порога.
- При возврате резервного сервера (`mergeHandback`) образец, курсоры и журнал `Sec` объединяются.
- Новые устройства: `lan.go`, условие `c.LanAlerts || (SecLanAll && !isRandomMAC)`.

### Радар: агент и сервер — одна точка

`agentSummary.HostID` (`agentHostLocked`, server.go) — узел клиента, который является тем же компьютером, что
и агент. Сравниваются адрес, VPN-адрес и Radmin-адрес узла с адресами агента (`Report.IPs`, `RadminIP`, `VPNs`),
затем имя компьютера (адрес = имя или имя.домен, либо название узла), а для старых отчётов без адресов —
`RemoteAddr`. Роутеры не сопоставляются: агент за NAT приходит с адреса роутера. У Zabbix-записей уже есть
`HostID`. radar.js не рисует такого агента отдельно (`g.on`): у узла есть `nd.ag` (рамка, строка во
всплывающей подсказке, жёлтый цвет, если агент не на связи, Shift+щелчок открывает страницу агента).

### Hyper-V — как устроено

Агент: `hyperVInstalled()` (реестр `Services\vmms`) → `psHyperV` (hyperv_windows.go, PowerShell, строки
`SECTION<TAB>k=v`: SVC, BASIC, HOST, VM, NIC, DISK, SNAP, ERR, END) → `parseHyperV` (hyperv.go, тест
TestParseHyperV) → `report.HyperV` в составе «тяжёлых» данных (раз в HeavyMin, 5 мин). Без модуля Hyper-V —
режим BASIC через WMI `Msvm_ComputerSystem` (только имя, состояние, health). ID ВМ — GUID в верхнем регистре
(совпадает у Get-VM и WMI). Сервер: admin/hyperv.go — `analyzeHyperVLocked` (вызывается из analyzeLocked),
`AgentRec.VMExpect` (ВМ, замеченные работающими), `POST /api/agents/<id>/vm-off`, `vmsText` (/vms),
`agentSummary.VMs/VMsUp`. UI: app.js `hvCard`/`hvDetail`/`bindHV`, раскрытые строки в `hvOpen`. Тесты
TestHyperVAlerts, TestVMsText.

### Zabbix — как устроено

Узел с `Host.Zabbix` превращается в виртуальный `AgentRec` (`Source: "zabbix"`, ID = `zabbixRecID`),
поэтому работают страница «Агенты», анализ и тревоги `agent:<id>:…`. Опрашивает этот ПК (`runZabbix`)
или агент клиента (`Probe.Zabbix` → `ProbeResult.Zabbix`) для узлов «через агента». Удалённые команды и
диагностика для таких записей отключены. Сканирование сети отмечает открытый 10050 (`LanDevice.Zabbix`).

### Оборудование и RAID (ESXi, iDRAC/iLO) — как устроено

- `internal/hw.Collect(ctx, Target)` → `report.Hardware` (контроллеры, массивы, диски, датчики, хранилища, ВМ).
  Источники: `esxi.go` — vSphere SOAP (`RetrieveServiceContent` → `Login` → `RetrievePropertiesEx`, RAID из
  `runtime.healthSystemRuntime` — нужен CIM-провайдер производителя, иначе `Notes` с подсказкой); `redfish.go` —
  `/redfish/v1/Systems/*/Storage`, `Chassis/*/Thermal|Power`; `ssh.go` — storcli/perccli JSON, ssacli, mdadm.
  Статусы: ok / warning / critical / unknown (`Worse`). Неверный пароль → `ErrAuth`; сертификат не совпал с
  `Target.Pin` → `*PinError` (TOFU, SHA-256 TLS или отпечаток SSH).
- Сервер (`admin/hardware.go`): узел с `Host.HW` (типы узлов `esxi`/`bmc`) → виртуальный `AgentRec`
  (`Source: "hardware"`, ID = `hwRecID`), хранилища — как диски `[ds]`. Опрос с этого ПК (`runHW`, раз в
  `HWEvery` мин, после ошибки входа — не чаще 30 мин) или агентом клиента для узлов «через агента»
  (`Probe.HW` → `ProbeResult.HW`; пароль уходит в пробе **только при AgentTLS**, агент сам отбрасывает `HW` без
  https+отпечатка). Тревоги `agent:<id>:raid:*` (предупреждения — отдельные ключи `raid:*w:`, т. к. тревога не
  понижает важность), `hwsensor:`, `temp:hw:`, `snapshot:` (снимки старше 7 дней); категории в `watchsel.go`.
- Связь ВМ ↔ хост: `Report.HardwareUUID` агента сравнивается с BIOS UUID ВМ из ESXi в обоих порядках байтов
  (`uuidForms`), `vmHostLocked` → «Работает на …» (`agentSummary.RunsOn`, `vmHost` в карточке агента).
- Поиск в сети: `hw.Discover` (без логина: `RetrieveServiceContent` на /sdk, корень `/redfish/v1/`) из
  `agent/lanscan.go` → `LanDevice.HW/HWProduct` → вкладка «Устройства», «Подключить RAID» = `POST /api/lan/{c}/hw`
  {key, name, login, password} (`TestLanHardware`). Без закреплённого TLS агент оставляет пробу без пароля и
  отвечает `ErrHWInsecure` (не стучится на устройство). Смена сертификата — сразу тревога `agent:<id>:hwpin`.
  Месячный отчёт — `reportHW`. Записи оборудования не попадают в «Безопасность» (`isVirtual`).
  Инструкция для пользователя — docs/RAID.md (держать в согласии с guide.js «raid»).
- API: `POST /api/hw/test`, `POST /api/agents/{id}/hw-resetpin`. UI: `hwAgentPage`, `hwHTML`, `hwBadge`.
  Тесты: hw_test.go, admin/hardware_test.go, agent TestProberHW. Для ручной проверки удобно поднять поддельный
  ESXi из `esxiProps` в hw_test.go на `httptest` TLS-сервере.

## Подводные камни

- Секреты в `data.json` шифруются DPAPI и привязаны к пользователю Windows; в копии для резерва они
  передаются открытым текстом внутри TLS с закреплённым сертификатом и снова шифруются на рабочем месте.
- Порт 8766 общий для агентов, рабочих мест и браузера; на рабочем месте его занимает слушатель резерва.
- Тесты, меняющие глобальные переменные (`tgAPI`, `foAllowLoopback`), не запускать параллельно.
- В `app.js` есть повторяющиеся куски — при автоматической правке проверяйте число совпадений.
- Скриншоты в песочнице: `@sparticuz/chromium@131` + `puppeteer-core@23`; эмодзи и стрелки «→» в
  headless не рисуются — это особенность песочницы. Если chromium недоступен — jsdom (нет `fetch`, его надо
  подставить; заглушить `requestAnimationFrame`, `scrollIntoView`).
- **Самообновление агента заменяет только exe** — установщик не запускается. Всё, что создаёт установщик (ярлыки,
  права, правила), на обновлённых агентах должна обеспечивать сама служба (пример — `shortcuts.go`, 1.0.44).
- PowerShell: путь в кавычках запускается только через `& "…"`; команды — одной строкой; для PowerShell 2
  `SecurityProtocol=3072`. Вывод на старых Windows приходит в CP866 — `fixEncoding`; в CP866 нет «ёлочек», поэтому
  в тестовых строках для PowerShell используйте обычные кавычки.
- `installer/*.iss` — CRLF и BOM; править скриптом с сохранением переводов строк.
- Релизы: REST-список отдаёт свежие черновики с задержкой — проверяйте через GraphQL. Workflow релиза берётся из
  коммита метки. После публикации всегда проверять, что нет дубля черновика.
- `raiseLocked` не понижает уровень тревоги: чтобы понизить, сначала `resolveLocked(key, msg, true)`.

## Состояние работ (обновлять!)

Выпущено: v1.0.1 … v1.0.11 (подробности по версиям ниже). В 1.0.8 вошли:
- [x] Zabbix-агенты (опрос с ПК и через агента, интерфейс, обнаружение при сканировании сети).
- [x] Резервный сервер: этап 1 (копия данных, «Стать сервером»), этап 2 (выбор по каналу, переключение
      агентов и рабочих мест), этап 3 (возврат и слияние данных).
- [x] Встроенное руководство (меню «Руководство»), README, этот файл.

Ветка после 1.0.8 (будет 1.0.9):
- [x] Пункт 4 плана (Telegram-бот) проверен: кнопки «Проверить снова», команды `/status`, `/client`, `/mute` были
      сделаны раньше.
- [x] Пункт 6: качество интернета у клиентов (агент 1.0.9+), отчёт для провайдера, тревога о потерях, обрывы в
      сводке, `/isp`; общий прогноз дисков и роста баз, `/disks`.

Выпущено v1.0.9 (пункт 6). В 1.0.10 вошло:
- [x] Пункт 9 (вне очереди, по просьбе владельца): безопасность — подбор паролей RDP/сеть, успешный вход после
      подбора, новые администраторы и учётные записи, шифровальщики (приманки, записки, расширения, теневые
      копии), очистка журналов, угрозы Defender, новые устройства для всех клиентов; карточка агента,
      «Отчёты» → «Безопасность серверов», `/security`, сводка, настройки, руководство.
- [ ] Проверить на реальном Windows: вывод `psSecurity` (особенно русская локаль `auditpol`, AD-группы на
      контроллере домена), создание приманок в общих папках, время работы скрипта на нагруженном DC.

Выпущено v1.0.10 (пункт 9). В 1.0.11 вошло:
- [x] Радар: агент на сервере из списка узлов рисуется одной точкой с сервером (раньше IP 26.x был в двух местах).

Выпущено v1.0.18. Ветка после 1.0.18 (будет 1.0.19):
- [x] Владелец (скриншот 10 файлов релиза): «впредь собирай только те, что с версией». build.yml больше не
      копирует файлы без номера и проверяет это; `agentSetupURL/agentSetupName(latest)` — dev/тестовые сборки
      ссылаются на последний релиз (раньше — на `latest/download/NetMonitorAgent-Setup.exe`, которого теперь нет);
      README (таблица «Скачать», пример команды). Установки ≤1.0.12 больше не обновятся автоматически.
- [x] Владелец (скриншот установщика агента, код 3 «Нет связи с Zentrix CSL (26.25.51.117)», «всё пингуется», хвост
      сообщения «??????», «не увидел окно выбора мониторинга служб»):
      - «??????»: в `CheckMessage` строка `Tail := #13#10#13#10 + 'Служба…'` — выражение, начинающееся с `#13#10`,
        Pascal Script компилирует как AnsiString в кодовой странице машины сборки (CI — 1252) → кириллица
        терялась. Теперь Tail — обычный литерал, переводы строк добавляются к уже Unicode-строке `Result`.
        **Правило: в agent.iss/setup.iss строковое выражение не должно начинаться с `#13#10`.**
      - Точная причина: `check` пишет `%ProgramData%\NetMonitorAgent\check.txt` (в ANSI-кодировке системы,
        `winapi.ToANSI`), установщик показывает её строкой «Точная причина: …» (таймаут / отказ / нет маршрута).
        Для кода 3 добавлено: ping ≠ TCP-порт, `Test-NetConnection АДРЕС -Port 8766`.
      - Брандмауэр (вероятная причина «пингуется, но код 3»): правило «Zentrix CSL Agents» было с
        `program="<путь exe>"` — не работало, если Zentrix CSL запущен из другого файла (portable
        ZentrixCSL-1.0.N.exe). И сеть Radmin VPN — «неопознанная» (общий профиль): при первом запуске Windows
        создаёт для ZentrixCSL.exe БЛОКИРУЮЩЕЕ правило для общих сетей, а блок важнее разрешения. Теперь
        `firewallArgs`: удаляет входящие правила этого exe (`delete rule name=all dir=in program=…`), затем
        добавляет правило только по порту, `profile=any`.
      - «Что мониторить» в установщике: страницы `ChecksPage` (группы, ID = `checkCats`, тест
        `TestInstallerCheckIDs`) и `SvcPage` (службы с автозапуском из WMI, остановленные сверху) →
        `install --checks-off … --svc-off …` → `Config.InitChecks{At,Off,SvcOff}` → `Report.InitChecks` с каждым
        отчётом → handleReport применяет один раз на `At` (`AgentRec.InitChecksAt`), запись в журнал,
        из сохранённого отчёта поле убирается. Тихая установка страниц не показывает.
- [x] Владелец: «кнопка Выгрузить хосты не работает». `/api/state` отдавал `"hosts": null` у клиента без узлов
      (только агенты) — `exportDialog` (remote.js) читал `c.hosts.length` и падал до открытия окна. Теперь
      `clientView.Hosts` всегда `[]` (тест `TestStateClientWithoutHosts`), в remote.js — `(c.hosts || [])`.
- [x] Пункт 8 плана (календарь сроков) — сделан в 1.0.20, раздел «Сроки».

Выпущено v1.0.17. Ветка после 1.0.17 (будет 1.0.18):
- [x] Владелец: «будут серверы с одинаковым именем и внутренним IP — привязывай агента к чему-то всегда
      уникальному». Было: id записи агента = sha1(scope|имя) в handleReport → одинаковые имена сливались.
      Сделано:
      `internal/winapi/smbios.go` — `ParseSMBIOSUUID` (таблица RSMB, тип 1, little-endian для SMBIOS ≥ 2.6),
      `ValidHardwareUUID` (отсекает 0/F/известные заглушки); `SystemUUID()` — Windows:
      `GetSystemFirmwareTable('RSMB')`, прочие ОС: `/sys/class/dmi/id/product_uuid`.
      `internal/agent/identity.go` — `Identity{MachineID, HardwareUUID, MachineGuid, InstanceID}`,
      MachineID = hex(sha256("nm1|"+UPPER(uuid)+"|"+lower(MachineGuid)+"|"+InstanceID))[:32]; имя НЕ входит.
      InstanceID — 16 случайных байт, HKLM `SOFTWARE\NetMonitor Agent`\InstanceID + `<Dir>/instance.id`
      (тесты: `instanceInRegistry=false`). `EnsureIdentity()` (создаёт номер), `PeekIdentity()` (для `status`,
      без записи), `ResetInstance()`. Отчёт: `Report.MachineID` (machineId), `HardwareUUID` (hwUuid);
      ответ: `Reply.ResetID` → агент вызывает ResetInstance и сразу шлёт отчёт.
      `internal/admin/agentid.go` — `agentIDLocked(scope, host, remote, r, now) (id, reset)`: запись с
      id `shortHash("mid|"+mid)` или любая с этим MachineID → иначе перенимается старая запись
      `shortHash(scope|host)` без MachineID и без Source → иначе новая. Старый агент, чью запись уже занял
      другой MachineID, → `shortHash("old|"+scope+"|"+host)`. `notePeer`: «пиры» записи различаются по
      host+времени загрузки (±2 мин, живут 15 мин); дубль = не первый пир с ≥3 отчётами при живом первом.
      С MachineID — не-владельцу `ResetID`, отчёт не сохраняется; без MachineID — отдельная запись
      `shortHash("dup|"+scope+"|"+host+"|"+remote)`. Перезагрузка (одна смена boot time) — не клон.
      `AgentRec.MachineID/DupAt/DupInfo`, `agentSummary.Dup` (DupAt < 1 ч) → app.js: значок
      «⚠ два компьютера», плашка на странице агента, «UUID платы»/«ID агента» в карточке «Система».
      Тесты: agentid_test.go, identity_test.go, smbios_test.go.
- [x] Владелец (по тревоге rt_client 169195 падений): «лучше при установке клиента сразу из предлагаемого списка
      чекбоксами выбирать, что мониторить». Сделано — `internal/admin/watchsel.go` (НЕ путать с checks.go —
      это проверки узлов): `checkCats` (группы: disks, smart, load, services, apps, events, backups, av,
      security, hyperv, isp, offline → префиксы вида тревоги после `agent:<id>:`; первая подходящая группа
      побеждает, `evt:svc-crash:` → services раньше `evt:` → events). Фильтр — в `raiseLocked`
      (`alertOffLocked`), плюс `dropOffAlertsLocked` в конце analyzeLocked. Выбор: `AgentRec.ChecksSet/
      ChecksOff/SvcOff`; пока ChecksSet=false действуют `Client.ChecksOff` (форма клиента, `data-chkcat`).
      Службы: `svcIgnoreListLocked` = Settings.IgnoredServices + `Client.IgnoreServices` + SvcOff (имя и
      отображаемое имя — в 7034 цитируется отображаемое) подставляется в `s.IgnoredServices` в начале
      analyzeLocked. Список для окна — `svcChoicesLocked` (Report.AutoSvcs + StoppedSvcs + Apps + падения
      из событий + SvcOff). Агент 1.0.18: PS выдаёт `ASVC` (все службы с автозапуском, одним запросом WMI;
      остановленные из них идут и в StoppedSvcs) → `Report.AutoSvcs` (autoServices), keepHeavy их сохраняет.
      API: `POST /api/agents/{id}/checks {checksOff, svcOff, sameClient}` → applyChecksLocked (закрывает
      отключённые тревоги и сразу пересчитывает analyzeLocked); GET agents/{id} отдаёт checkCats/checksOff/
      svcChoices, /api/state — checkCats; agentSummary.ChecksTodo (новый агент < 3 суток без выбора). UI:
      app.js `watchModal`, плашка и кнопка «⚙ Что мониторить» на странице агента, значок в списке, блок в форме
      клиента; css `.wm-cats/.wm-list`. Тесты: watchsel_test.go.
- [x] Хвост 1.0.17: `cmd.WaitDelay = 5 s` для PowerShell (collect_windows.go) и команд (commands_windows.go).
- [ ] Проверить на реальном железе/ВМ, что UUID читается, и что дубль SRV-DC01 у владельца разошёлся.
- [x] Хвост: запуск `check` создаёт запись с Partial=true, если полного отчёта так и не было. 1.0.20: `summarizeAgent`
      показывает Partial только у агента на связи; тревога «не выходит на связь» у такой записи объясняет, что пришёл
      только проверочный отчёт, и называет службу «Zentrix CSL Agent» и `%ProgramData%\NetMonitorAgent\agent.log`
      (`TestOnlyCheckReport`).
- [x] Пункт 8 плана (календарь сроков) — сделан в 1.0.20, раздел «Сроки».

Выпущено v1.0.16. Ветка после 1.0.16 (будет 1.0.17):
- [x] Владелец: «15 версия, разворачиваю агента на новом сервере, а он не появляется в списке агентов». Сервер
      заносит в список любой дошедший отчёт (или в «Отклонённые» при неверном ключе/JSON) — значит, отчёт не
      доходил. Возможные причины без следов на сервере: адрес в команде установки = первый VPN-адрес ПК
      (Radmin 26.x при пустом PublicAddress, `agentInfoLocked`), а новый сервер не в этой VPN; брандмауэр;
      отпечаток другого сервера (TLS-ошибки агентского порта шли в io.Discard); первый отчёт ждал тяжёлого
      сбора (PowerShell 120 с + Hyper-V 150 с). Сделано:
      `internal/agent/explain.go` — `ExplainSendError(err, server)` → код (LinkOK=0, NotSet=2, Unreachable=3,
      DNS=4, Cert=5, Key=6, Protocol=7, Other=8) и подсказка; используется в agent.log, `status` (link.json
      `hint`), `test` и новой команде **`check`** (быстрый частичный отчёт без сохранения конфига —
      `Config.DryRun()`, код выхода = код причины). `installer/agent.iss`: `CurStepChanged(ssPostInstall)` (не
      в тихом режиме) запускает `check` с параметрами мастера и показывает `CheckMessage(code)`.
      Частичный первый отчёт: `Report.Partial`, `Collector.CollectLight`; в `Run` — пока `LinkState.EverOK`
      пуст (ни одной доставки за всё время; для ≤1.0.16 берётся прежний LastOK), отчёты лёгкие, после первой
      доставки — сразу полный (`quick`). Сервер: `keepHeavy` в handleReport сохраняет тяжёлые поля прошлого
      отчёта для частичного (тревоги не закрываются); `agentSummary.Partial` → значок «сбор данных…».
      `tlsErrLog` (ErrorLog агентского порта) ловит «bad certificate» → `noteRejectedLocked(ip, "", "",
      rejectCert)`. `agentInfo.addresses` (`agentAddresses`: внешний, VPN, локальные) → выбор адреса в
      `installGuide` (app.js: agentAddrs/agentAddrChosen/installCmds, localStorage `nm.agentAddr`), блок
      «Агент не появляется в списке?». Тесты: explain_test.go, agentlink_test.go.
- [ ] Узнать у владельца, что показал `check`/установщик на новом сервере, и закрыть вопрос.

Выпущено v1.0.15. Ветка после 1.0.15 (вошло в 1.0.16):
- [x] Владелец: «звук радара сделай погромче, на максимуме еле слышно». В `Sonar` (radar.js) master → компрессор
      (DynamicsCompressor) → limiter → выход; `GAIN_MAX = 2.4`, громкость пинга/эха поднята, по умолчанию 0.7.
      Замер в headless: было peak 0.20 / rms 0.029 на максимуме, стало peak ~1.0 (ограничено) / rms 0.24.
- [x] Пункт 7 плана: эскалация и график дежурств. Всё в `internal/admin/oncall.go`, настройки —
      `Settings.OnCall` (`OnCallCfg`: staff {id,name,tgChat,phone,off}, rotation []id, period week|day, start
      YYYY-MM-DD — первая смена rotation[0], handover HH:MM, overrides {staffId,from,to,note}, escOn,
      escWarnings, escL2Min=15, escL3Min=30, escBackup, escGroup). `shiftAt(t)` — подмена важнее графика (режет
      базовую смену), до handover дежурит предыдущий. `fixOnCall` (в fixSettings) чистит id и старые подмены
      (>30 дней). Эскалация: `Alert.Esc` (уровень) и `Alert.EscChats`; `escalateLocked` (defer после
      уведомления в raise) — уровень 1 сразу дежурному; `escalationTickLocked` в alertLoop (15 с) — уровни 2/3
      по времени `al.Since`; `escNotifyLocked` — сообщение «взял/подтвердил/восстановлено» всем EscChats кроме
      групп (из resolve, Ack, TakeAlert). `handoverLocked` — объявление о смене (onCallID в App). Telegram:
      polling работает и при EscOn без TelegramEnabled; `tgAllowed` пускает staffChats; `/oncall`, `/дежурю`
      (`takeShift` — подмена до конца базовой смены), `/id`; «🛡 Дежурит» в statusText. API GET/POST
      `/api/oncall` → {cfg, days[28], upcoming[6], backup, telegram, commands}; `/api/state.onCall` =
      {name,phone,until,esc}. Обычное сохранение настроек не трогает OnCall (apiSaveSettings берёт старый).
      UI: `web/oncall.js` (views.oncall, меню «Дежурства»), значок `#oncall-badge`. Роль «только просмотр»
      не может менять график (remoteForbidden). Тесты: oncall_test.go (ротация, уровни, ack/off, /дежурю,
      /oncall); фейковый Telegram в diag_test.go пишет отправленные сообщения в `tgSent` (`tgTake`).
- [ ] Проверить у владельца с реальными личными чатами Telegram; громкость сонара в реальном браузере.

Выпущено v1.0.14. Ветка после 1.0.14 (вошло в 1.0.15):
- [x] Звук сонара на радаре (просьба владельца «как на радарах подводных лодок», отдельной кнопкой):
      radar.js, модуль `Sonar` внутри `Radar` — Web Audio без файлов: общий master-gain (громкость
      `radar.vol`), «вода» — ConvolverNode с затухающим шумом 2.6 с. `Sonar.ping()` при смене оборота в
      `frame()`, `Sonar.echo(n)` в `sweepHits` (задержка 0.05+0.35·r, громкость падает с r, панорама sin(ang);
      тон по состоянию; лимит ~12 эхо/с для «up»). Кнопка «🔊 Сонар» (клавиша S), ползунок, «▶ Проба»;
      `muted()` = `st.quiet || st.soundOff`. AudioContext будится по pointerdown (политика автозапуска).
      Старый «🔈 Звук» (бип только по недоступным) заменён.

Выпущено v1.0.13. В 1.0.14 вошло:
- [x] Владелец поставил 1.0.13 на сервер и агент: узел «СМ HV agent» (сервер, «через агента», «любой агент
      клиента», 10.0.1.1, за Kerio) пишет «у клиента нет агента». Т.е. у клиента нет ни одной AgentRec —
      агент шлёт отчёты как «не назначен» (общий ключ) / под другим клиентом, либо не шлёт вовсе.
      `agentfix.go`: `agentFixLocked` ищет агента на связи вне клиента (адрес узла среди IPs/Radmin/VPN агента —
      3, имя — 2, та же /24 для неназначенных — 1, единственный неназначенный — 0; чужой клиент — только ≥2;
      удалённый клиент = не назначен) → `HostStatus.AgentFix {id,name,client,to,why}` + понятный текст; иначе
      список неназначенных, отклонённые отчёты (`rejectedListLocked`) или совет `status`. В app.js
      `agentFixBtn` (плитка узла и окно «Подробнее»), глобальный click-обработчик → `agents/<id>/assign`.
      Вкладка «Агент мониторинга»: таблица «Неназначенные агенты на связи». Тест `TestAgentFixSuggestsUnassignedAgent`.
- [x] Владелец: «IP агента в локальной сети указал, но не вижу список хостов в сети» — ожидал, что IP агента
      у узла привязывает агента. `autoAssignLocked` (agentfix.go, вызывается в `handleReport`, если клиента нет):
      агент без клиента (общий ключ / удалённый клиент) привязывается к клиенту, у не-роутерного узла которого
      Address/VPNIP/RadminIP совпадает с адресом агента; неоднозначно (несколько клиентов) — нет. Ручной выбор
      «— не назначен —» ставит `AgentRec.NoAutoAssign`. `lanView.AgentHint/AgentFix` — причина и кнопка на
      вкладке «Устройства». Тест `TestAutoAssignByHostAddress`.
- [ ] Узнать у владельца, что показала карточка после обновления, и закрыть вопрос.

Выпущено v1.0.12. Ветка после 1.0.12 (будет 1.0.13):
- [x] Номер версии в названиях файлов релиза (просьба владельца, чтобы не путаться); копии без номера для старых копий.
- [x] Hyper-V (просьба владельца): ВМ на сервере с агентом — сбор, карточка на странице агента, тревоги, `/vms`,
      значок «ВМ n/m» в списке агентов, настройка `hvSnapDays`, руководство (раздел hyperv).
- [x] Жалоба владельца «поставил агента 1.0.12 и он перестал выходить на связь» (узел за Kerio, «агент SRV-HV01
      не на связи»). Причина в коде агента не найдена (diff 1.0.11→1.0.12 в агенте: только `update-agent` +
      `ErrRestart`/os.Exit(3) с recovery actions службы, логи сканирования). Добавлена диагностика:
      `rejected.go` — сервер помнит отклонённые отчёты (неверный ключ, битый JSON) 24 ч, показывает их на
      странице «Агенты» (`agentInfo.rejected`), пишет событие раз в час на адрес; `sameHostElsewhereLocked` —
      причина в «агент … не на связи» на карточке узла, если тот же hostname шлёт отчёты под другим ключом
      (запись «не назначен» или другой клиент: id агента = sha1(клиент|hostname)); агент пишет `link.json`
      после каждой отправки, `NetMonitorAgent.exe status` показывает «Связь»/«Ошибка». Тест `TestRejectedReports`.
- [ ] Получить от владельца `status`/agent.log с SRV-HV01 и устранить реальную причину.
- [ ] Проверить на реальном Hyper-V: вывод `psHyperV` (особенно KVP-данные гостя, `Get-VMReplication`,
      проходные физические диски), время работы скрипта на хосте с десятками ВМ.

Выпущено v1.0.11. В 1.0.12 вошло:
- [x] Ошибка: агент с общим ключом, привязанный к клиенту вручную («Агенты» → клиент), не получал настроек
      клиента (`handleReport` искал клиента только по ключу) — не сканировал сеть, не проверял устройства
      «через агента», бэкапы и службы. Теперь клиент берётся из `rec.ClientID`. Тест `TestAssignedAgentScansNetwork`.
- [x] Вкладка «Устройства»: в «Ожидании первого сканирования» список агентов клиента (связь, версия,
      «слишком старая») — `lanView.AgentInfo`. Агент пишет в agent.log итог сканирования или «нет сетей».
- [x] Команда агенту `update-agent` (агент 1.0.12+): сразу `selfUpdate()`, результат отправляется, затем
      `ErrRestart`. Кнопка на странице агента, «Обновить все агенты» (`POST /api/agents/update-all`, цель —
      версия Zentrix CSL). Для агентов < 1.0.12 сервер отвечает понятной ошибкой (`agentCanUpdateCmd`).
- [x] Подсказки (`title`) на всех кнопках «Удалённых действий»; окно перезапуска службы со списком служб из
      отчёта (`agentServiceList`: apps + stoppedServices). Глобальный `mouseover` в app.js ставит `title` с полным
      текстом любому обрезанному элементу (scrollWidth > clientWidth; инлайн и прокручиваемые пропускаются).
- [x] `History.QueryRes` округлял средние до 0.01 — доступность за час 0.9839 становилась 0.98 (отчёт ISP
      занижал доступность, `TestISPRecordStatsAndAlert` падал в зависимости от времени запуска). Теперь 4 знака.

Проверить на реальных Windows-компьютерах: брандмауэр порта 8766 на рабочем месте, переключение агентов
на резерв через VPN, уведомления и звук на резерве, возврат после включения основного сервера.

План улучшений владельца (делать по порядку):
1–3, 5 — сделано (тревога «я жив», автодиагностика, проверка бэкапов, службы/журнал/rphost).
4, 6 — сделано (Telegram-бот, качество интернета и прогнозы).
9 — сделано вне очереди (безопасность, 1.0.10).
7 — сделано (эскалация и график дежурств, 1.0.16).
8 — сделано (раздел «Сроки», 1.0.20).
10 — сделано (ИБП, SNMP-принтеры, инвентаризация, 1.0.21; RAID — 1.0.20).
**Аудит безопасности — следующий, вне очереди** (по просьбе владельца): план — `docs/SECURITY-AUDIT.md`.
9. Безопасность: перебор паролей RDP, признаки шифровальщика, новые администраторы, неизвестные MAC.
10. Оборудование: ИБП, SNMP-принтеры, инвентаризация (RAID — сделано в 1.0.20).
11. Клиенты: заявки, страница статуса, учёт времени, SLA.
12. Уведомления: Viber, e-mail, звонки, журнал действий, кнопки AnyDesk/RustDesk.
13. Обслуживание: скрипты PowerShell, обновления Windows, недельный дайджест.
14. Интерфейс: Ctrl+K, режим ТВ, светлая тема, экспорт в Excel, шаблоны, иконки вместо эмодзи.
15. Надёжность релизов: автотест установщика, откат, бета-канал.

Выпущено v1.0.19. Ветка после 1.0.19 (будет 1.0.20):
- [x] Владелец: «мониторинг RAID-дисков ESXi через агентов… реализуй все механизмы». Пакет `internal/hw`
      (ESXi vSphere API, Redfish, SSH), узлы «Хост VMware ESXi» / «iDRAC / iLO», опрос с ПК или агентом клиента
      (только по TLS), страница сервера на «Агенты», тревоги «Здоровье дисков», «Работает на …» у ВМ, раздел
      руководства «RAID и диски серверов». Подробности — «Оборудование и RAID — как устроено».
- [ ] Проверить на реальных ESXi (с CIM-провайдером Dell/HPE и без), iDRAC 9, iLO 5; формат имён элементов
      `healthSystemRuntime` у разных производителей (разбор в `addStorageEl`).
- [x] Пункт 8 плана: раздел «Сроки» (`deadlines.go`, `web/deadlines.js`). `Client.Deadlines []Deadline` (вид, название,
      дата YYYY-MM-DD, повтор month/quarter/year, `WarnDays`, заметка); правится только через `/api/deadlines`
      (сохранение формы клиента сохраняет старый список). Тревоги `deadline:<клиент>:<id>:<этап>` по этапам
      `deadlineStages` (настройки сертификатов или свой WarnDays → 14 → крит.), пересчёт раз в 10 мин из
      `runExpiryChecks` и сразу после изменений; удалённые и продлённые закрываются молча. Календарь
      (`calendarLocked`) = ручные сроки + `a.expiry` (сертификаты, домены). «Продлено» без даты у повторяющегося
      срока — `addMonths` с прижатием к концу месяца (31.01 → 28.02). Выгрузка `.ics` (RFC 5545: складывание строк
      по 75 байт, VALARM за N дней, RRULE), `/сроки [дней]`, строка в ежедневной сводке, счётчик в меню
      (`state.deadlines` — просрочено + критично). Тесты: `TestDaysUntil`, `TestDeadlineStages`, `TestDeadlinesAPI`.
- [ ] Идея: срок лицензии ESXi (LicenseManager в vSphere API, особенно Evaluation 60 дней) — автоматически в «Сроки».

Выпущено v1.0.20. Ветка после 1.0.20 (будет 1.0.21):
- [x] Пункт 10 плана: ИБП и принтеры. Пакеты `internal/snmp` (клиент SNMP v2c и `snmp.Fake` для тестов и демо,
      вынесен из admin) и `internal/devmon` (APC PowerNet-MIB в приоритете, UPS-MIB RFC 1628, Printer-MIB RFC 3805;
      `Collect`, `Identify`, образцы `SampleUPS`/`SamplePrinter`). Узлы `ups`/`printer` с `SNMP=true` опрашиваются
      раз в минуту: напрямую (`runDevSNMP`) или агентом (`Probe.SNMP` → `ProbeResult.UPS/Printer/SNMPErr`,
      `applyDevLocked`). Состояние — `HostStatus.Dev`. Тревоги `dev:<узел>:ups:*` / `dev:<узел>:prn:*` /
      `dev:<узел>:nodata` (30 мин без SNMP при живом ping); ошибки принтера ждут `printerAlertAfter` (замятие 15 мин,
      бумага 30 мин). При ошибке опроса последние данные и тревоги остаются. История: `ups:<id>:load|charge`,
      `prn:<id>:pages` (страницы за месяц в отчёте).
- [x] ИБП по USB на сервере агента: `Report.UPS` (Win32_Battery + GetSystemPowerStatus), тревоги
      `agent:<id>:ups:*`, группа `ups` в `checkCats` и на странице установщика (CheckID[10], всего 13 групп).
- [x] Сканирование сети агентом: `LanDevice.SNMP/SNMPProduct` (`devmon.Identify`, community public, 800 мс);
      «＋ В мониторинг» сразу ставит тип и включает SNMP.
- [x] «Инвентаризация» (`inventory.go`, `web/devices.js`): `GET /api/inventory?client=&lan=1` и
      `/api/inventory.csv` (UTF-8 BOM, «;», `csvCell` экранирует формулы `= + - @`). Раздел «ИБП и принтеры» в
      месячном отчёте, настройка `PrinterLowPct`, кнопка «Напомнить о замене батареи» (`dlEdit(..., preset)`).
      Тесты: `TestUPSDirectAlerts`, `TestPrinterViaAgent`, `TestAgentUSBUPS`, `TestPrinterStateAndCSVSafety`.
- [ ] Проверить на реальных APC (NMC2/NMC3), Eaton Network-M2, Ippon, принтерах HP/Kyocera/Canon и USB-ИБП
      (что отдаёт Win32_Battery у Back-UPS / Ippon Back Basic).
- [x] Аудит безопасности по плану `docs/SECURITY-AUDIT.md`: этапы 0–4 выполнены (1.0.22–1.0.34), итог — в
      `docs/SECURITY-FINDINGS.md`; этап 5 (закрепление) идёт постоянно: каждая новая функция получает раздел A-xx.

Выпущено v1.0.21. Ветка после 1.0.21 (будет 1.0.22): аудит безопасности, этапы 0–2 (журнал — `docs/SECURITY-FINDINGS.md`).
- [x] Этап 0–1: `go vet`, `go test -race` (гонка в тестовом Zabbix-агенте → `fakeAgent.set`); `govulncheck` недоступен
      офлайн — Go 1.20 разобран вручную (A-02).
- [x] A-05: роль «просмотр» не получает `agentKey`, `globalKey`, `snmpCommunity` (`stateJSONFor`, `agentInfoForLocked`,
      `apiGetClient`). Охранный тест `TestViewerSeesNoSecrets` перебирает 23 GET-эндпоинта — новые добавлять туда.
- [x] A-06: `mayAdopt` — запись агента, установленного с ключом клиента, по MachineID продолжает только тот же ключ.
- [x] A-07: `action` выполняется на компьютере пользователя: на рабочем месте `apiActionWorkstation` берёт
      `GET /api/actiontarget/<узел>` и запускает RDP/Winbox локально; сервер отказывает удалённым; `winboxPath`
      не меняется удалённо; `webURL` — только http(s); `oneLine` в `.rdp`.
- [x] A-08: `agent.psQuote` (типографские кавычки PowerShell). A-09: лимиты чтения ответов. A-10: `fpShort`.
- [x] A-03 частично: `securityHeaders` (nosniff, Referrer-Policy). Дальше — CSP после замены 23 inline `onclick`.
- [x] A-01 — сделано в ветке 1.0.23 (см. ниже).
- [x] Этап 2 (остаток) — 1.0.28 и 1.0.34. Этап 3 (фаззинг в CI) — 1.0.28. Этап 4 — 1.0.34 (см. ниже).

Выпущено v1.0.22. Ветка после 1.0.22 (будет 1.0.23): подпись обновлений (A-01), `docs/RELEASE-SIGNING.md`.
- [x] `internal/updater/sign.go`: Ed25519 по `"netmonitor-release-v1\n<версия>\n" + SHA256SUMS.txt`, файл
      `SHA256SUMS.txt.sig` (`netmonitor-sig-v1 <id> <base64>`, по строке на ключ). `Checksum` проверяет подпись, если
      `TrustedKeys` (встроенный `trusted_keys.txt`) не пуст. Пока он пуст — переход, подпись не требуется.
- [x] Офлайн-подпись (выбор администратора: ключ у него, подпись вручную): `ZentrixCSL.exe -sign-keygen <папка>`
      (не перезаписывает), `-sign SHA256SUMS.txt [-sign-key]` или перетаскивание файла на exe; ключ ищется рядом с
      файлом и в корне D:…Z:. Результат — MessageBox (GUI-сборка без консоли).
- [x] CI: при непустом `trusted_keys.txt` релиз создаётся `--draft`; номер версии учитывает черновики (у них ещё нет тега).
- [x] Администратор создал ключ, открытая часть встроена (ветка после 1.0.23).

Выпущено v1.0.23. Ветка после 1.0.23 (будет 1.0.24): ключ подписи встроен.
- [x] `trusted_keys.txt`: ключ администратора `a469f2266572`; `TestBuiltInKeys` закрепляет ID встроенных ключей
      (при плановой смене ключа обновить тест).
- [x] 1.0.24 выходит черновиком: подписать `SHA256SUMS.txt`, загрузить `.sig`, опубликовать.
- [x] Обновление по подписи подтверждено на практике: все опубликованные релизы с 1.0.29 по 1.0.43 подписаны, агенты
      и Zentrix CSL обновляются по ним («Проверка релиза»: подпись `a469f2266572`, суммы совпадают). Случай «без `.sig`» на живой
      копии не воспроизводился.

Ветка после 1.0.24 (будет 1.0.25): права папки агента (A-12), сверка файла агента (A-13).
- [x] `internal/winapi/acl*.go`: `FileSDDL`, `LockDir`, `LockDirTree` (владелец Administrators, защищённый DACL
      SYSTEM + Administrators), `IsReparsePoint`, `IsLocalAdmin` (`NetUserGetLocalGroups`, `LG_INCLUDE_INDIRECT`),
      разбор SDDL (`SDDLLocked`, `SDDLOwner`, `TrustedOwner`) — кроссплатформенный и покрыт `TestSDDL`.
- [x] `internal/agent/datadir.go`: `SecureDataDir` при запуске службы / `run` / `install` / `config` — закрыть папку,
      убрать ссылки и подпапки, переименовать файлы обычных пользователей в `*.foreign-<время>`, сбросить права;
      итог в журнал и 7 дней в отчёт (`dataDir`, состояние в `datadir.json`). Вызовы Windows подменяются в тестах (`acl`).
- [x] `writeNew`: временные файлы конфигурации и состояния только создаются заново (`O_EXCL`).
- [x] Установщик агента: `[Dirs]` + `icacls /inheritance:r /grant:r SYSTEM, Administrators` до `install`.
- [x] Отчёт: `exeSha256`; сервер (`admin/exehash.go`) сверяет с `updater.OfficialHashes(версия)` (подписанный
      `SHA256SUMS.txt`, кеш по версиям, повтор через 30 мин, черновики и тестовые сборки не проверяются),
      оповещения `agent:<id>:exehash` (критическое) и `agent:<id>:datadir`.
- [ ] Проверить на реальном сервере: `icacls` после обновления, «Отказано в доступе» обычному пользователю,
      `NetMonitorAgent.exe status` без прав администратора.
- [x] Закрыто: в GitHub сейчас нет релизов 1.0.22–1.0.28 (остались только метки); все опубликованные релизы
      с 1.0.29 подписаны.
- [x] Одноимённые серверы разных клиентов с общим ключом (сообщение администратора: в «Устройствах» одного клиента
      появились устройства другого): `namesakeInLocked`/`sameComputer` (другой MachineID и UUID платы, запись моложе
      7 дней) — `autoAssignLocked` не привязывает, `agentFixLocked` не предлагает, `sameHostElsewhereLocked` пишет
      «другой компьютер»; значок «⚠ одноимённый» (`agentSummary.Namesake`) и предупреждение на вкладке «Устройства».
      `LanDevice.SeenBy` — агенты, нашедшие устройство; `agentLeftClientLocked` при переназначении агента убирает его
      устройства у прежнего клиента, старые (без `SeenBy`) — `Orphan` + `pruneLanOrphansLocked` через 3 ч.
      Тест `TestNamesakeServerOfAnotherClient`.
- [x] Остатки чужой сети в «Устройствах» (у НВВ — сеть 192.168.0.x Технограда): `LanState.AgentNets` — сети каждого
      агента клиента; устройства вне сетей всех агентов, не виденные 3 ч, удаляются (`pruneLanOrphansLocked`, только
      когда сети известны у всех агентов клиента). Тест `TestForeignNetworkLeftoversPruned`.
- [x] Радар: «🐟 Подводный мир» (`Sea` в radar.js, клавиша W, `radar.sea`) — фон с морем и подлодкой, кольцо сонара
      от подлодки на каждом обороте луча.
- [x] 1.0.26: красочный риф (просьба владельца «как в реальном мире»). Дно, рифы и кораллы рисуются один раз в
      отдельный canvas (`paintBed`, пересборка при смене размера), в кадре — только вода, лучи, рыбы, черепаха,
      манта, медузы и подлодка. Надпись «CSL.BY» рисуется после `ctx.restore()`, то есть вне `scale(dir,1)`,
      поэтому при развороте подлодки она не зеркалится.
- [x] 1.0.27: водолазы, драки, затонувший корабль, «кино»-море (просьба владельца). `Sea` вынесен в отдельный
      `web/sea.js` (IIFE, глобальный `Sea`; подключается в index.html **перед** radar.js). API: `draw(ctx, now, view)`
      с view `{W,H,DPR,cx,cy,R,acc,huds}` (huds — прямоугольники HUD, чтобы туда не заплывали драки), `ping()`,
      `hitShip/hover/click(mx,my)`, `enter()/leave()/exploring()`, `zoom()` (0..1 с плавным переходом). radar.js
      по `zoom()` уменьшает радар через `miniT()` вниз по центру, скрывает подписи и показывает подсказку; щелчок по
      мини-радару (`inMini`) или Esc → `Sea.leave()`. Новое падение узла (`lastDown`) тоже вызывает `leave()`.
      - Слои: дальний / средний (дюна, корабль) / ближний риф. Вода с лучами и каустики рисуются в кэш-canvas
        в половинном разрешении (`waterC` перерисовывается раз в 90 мс, `causC` — раз в 70 мс). Каустики — бесшовная
        искажённая диаграмма Вороного. Тёмная спинка у рыб — по контуру тела (`body()`), а не `source-atop`
        прямоугольником (иначе вокруг рыб видны квадраты).
      - Водолазы: конечный автомат `st` (swim / fight / inship / gone / ref) и `act` (wander, hunt, face, photo,
        rest, inspect, ship, follow, sulk, victory…). Действия выбираются по весам характера. Драка — цепочка
        приёмов, каждый раз выбираемых случайно с весами от характера, сил и злости (circle, lunge, kick, grapple,
        mask, hose, shove, chase, tumble, silt, taunt). Драки начинаются где угодно, кроме режима исследования:
        там только в кадре. Затем бой сам смещается из-под экрана радара и HUD.
      - Корабль: `SPOTS` — 7 находок в координатах корпуса (`shipWorld`). Камера `cam` ограничена краями сцены.
      - Профилирование в napi-canvas: таймеры по функциям врут из-за ленивой отрисовки, мерить надо отключением
        частей и `getImageData(0,0,1,1)` для сброса. Полный кадр ≈ 36 мс в napi-canvas (старое море — 28,6 мс).
- [x] 1.0.27: обзор без пустот и группировка агентов (просьба владельца). `masonry()` (app.js): `.clients.masonry`
      с `grid-auto-rows: 1px; row-gap: 0`, каждой плитке `grid-row-end: span <высота+14>`. Пересчёт после каждой
      отрисовки обзора и через ResizeObserver при смене ширины сетки. `#view.wide` (без max-width 1600) для dash
      и agents (route()). Агенты: `agentSummary.parent/parentVia` вычисляет `groupAgentsLocked` (server.go) в
      /api/state и в карточке клиента. Записи Source≠"" идут под агентом из `Via` (по имени в том же клиенте),
      иначе под агентом, чья ВМ работает на этом оборудовании (`RunsOn`), иначе под главным агентом клиента
      (больше всего via-записей → на связи → по имени). Настоящие агенты всегда на верхнем уровне. `agentTable`
      рисует main / kid строки (kid скрыт классом `ag-hid`). Раскрытые группы хранятся в `AG_OPEN` и localStorage
      `agOpen`. Тест `TestAgentsGroupedByMain`.
- [x] 1.0.27: разработчик в программе (просьба владельца: данные с csl.by, все контакты кликабельны). `DEV` и
      `devCard()` в app.js: карточка «Разработчик» в «О программе» (`#/about/dev` прокручивает к ней), ссылка
      `.dev-foot` внизу меню (index.html). Раздел руководства `dev`, раздел README «Разработчик». Ссылки: `tel:`,
      `mailto:`, сайт, Яндекс.Карты, услуги; копирование через общий `[data-copy]`. В установщиках (agent.iss и
      netmonitor.iss): AppPublisher, AppPublisherURL, AppContact, AppSupportPhone, AppSupportURL,
      VersionInfoCompany. AppId не менялся, поэтому обновление поверх старой установки работает как раньше.

Выпущено v1.0.27. Ветка после 1.0.27 (будет 1.0.28): аудит безопасности — A-04 (`internal/sshc`), фаззинг (этап 3).
- [x] A-04: разбор `internal/sshc`, вывод — в `SECURITY-FINDINGS.md`. Strict KEX (A-17): `kexStrictC/S`,
      `transport.strictKex` (посторонние сообщения во время первого обмена — ошибка; `skipped` — счётчик IGNORE/DEBUG
      до KEXINIT), обнуление `outSeq`/`inSeq` после NEWKEYS. `readLine` (1024 байта, 50 строк до версии) и баннер 8 КБ
      (A-16). `collect(local, remote, idle)` пропускает чужие каналы. RSA ≤ 8192 бит, padding ≥ 4, имя кривой ECDSA.
      Тестовый сервер: `Strict`, `NoiseInKex`, `Hostile`.
- [x] A-14: `zabbix.decode` — заявленный размер сжатого ответа ≤ `maxValue` (16 МБ), распаковка не больше
      заявленного. `decodeReplica` — `LimitReader` 2 ГБ.
- [x] A-15: `hw.parseXML` — `maxXMLDepth` 256, текст через `xnode.buf`.
- [x] Экранирование в интерфейсе проверено (всё через `esc`/`textContent`), замечаний нет.
- [x] Этап 3: фаззеры `internal/sshc/fuzz_test.go` (4), `snmp/fuzz_test.go`, `zabbix/fuzz_test.go`,
      `hw/xml_fuzz_test.go`, `admin/csv_fuzz_test.go`. Запуск: `go test ./internal/<пакет> -run '^$' -fuzz '^FuzzX$'
      -fuzztime 60s -fuzzminimizetime 100x`. Без `-fuzzminimizetime` счётчик `execs` надолго замирает на «0/sec»:
      так фаззер минимизирует новые входы (до 60 с на каждый), это не зависание. В CI — задание `fuzz`
      («Фаззинг разборщиков», ubuntu, по 10 с на цель, релиз не блокирует). Новые фаззеры добавлять в его список.
- [x] Этап 2 (остаток), этап 3 (остаток), этап 4 — сделано в 1.0.34 (см. ниже).

Опубликованы v1.0.29, 1.0.31–1.0.36, 1.0.38–1.0.40, 1.0.43 — все подписаны ключом `a469f2266572` («Проверка
релиза»: подпись верна, суммы совпадают). Номера 1.0.28, 1.0.30, 1.0.37, 1.0.41, 1.0.42 не публиковались: их
изменения вошли в следующий опубликованный релиз. Коротко по изменениям (подробно — описания PR #28–#44,
README, `docs/SECURITY-FINDINGS.md`):
- [x] 1.0.28 (PR #28, вошло в 1.0.29): аудит SSH-клиента (A-04, A-16, A-17 — strict KEX), A-14 (zip-бомба Zabbix),
      A-15 (XML vSphere), фаззинг в CI.
- [x] 1.0.29 (PR #29): щелчок по проблеме ведёт к узлу или серверу; **главный агент** (`relay.go` в агенте и в
      admin; порт 8767, TLS со своим сертификатом, только адреса сети клиента; обновления через главного агента —
      `updater.LatestVia`; A-18).
- [x] 1.0.30 (PR #30, вошло в 1.0.31): главный агент с общим ключом; вкладка клиента «Агент мониторинга» с командами
      через главного агента.
- [x] 1.0.31 (PR #31): удалённая установка агента через главного агента — ADMIN$ + WMI, логин один раз, только в
      памяти (A-19).
- [x] 1.0.32 (PR #32): готовые команды работают в PowerShell (`& "…"`), установка одной строкой с главного агента.
- [x] 1.0.33 (PR #33): «Проверка релиза» (`release-check.yml`, A-20 — закрытый ключ был приложен к 1.0.32 на ~2,5 мин,
      удалён; риск принят, ключ не меняется по решению владельца), номер версии с учётом черновиков (GraphQL),
      чёрный список для MikroTik (A-21), журнал безопасности и фильтры шума (A-22), раннее выявление майнеров,
      шифровальщиков, DDoS-ботов и аномалии (A-23).
- [x] 1.0.34 (PR #34): перенос данных и восстановление копии не меняют настройки этого компьютера (A-24), CSP (A-03),
      тесты на проникновение — 10 сценариев (A-25 — «раздувание» отчёта без ключа, A-26 — Telegram по чату, A-27 —
      перенаправления агента), фаззинг — 12 целей. **Аудит завершён.**
- [x] 1.0.35 (PR #35): установка/перенастройка агента одной командой; отдельное меню «🛡 Безопасность».
- [x] 1.0.36 (PR #36): адресный список MikroTik `BL` (владелец); «🔕 Не отслеживать» резервную копию.
- [x] 1.0.38 (PR #37, #38): радар — только основные серверы (главные агенты и агенты, отправляющие сами), цвет по
      худшей проблеме за сервером; `fixEncoding` (CP866/CP1251); Zentrix CSL проверяет релизы каждые 30 мин, агент
      по `Reply.AgentLatest` обновляется сразу (работает и при запрещённых командах).
- [x] 1.0.39 (PR #39): комментарий записи `BL` — только `Zentrix CSL ГГГГ-ММ-ДД` (дата внесения).
- [x] 1.0.40 (PR #40): пакетная установка агентов на выбранные компьютеры (≤ 50, по 3 одновременно; A-28).
- [x] 1.0.41 (PR #41, вошло в 1.0.43): свои пороги места диска/хранилища, исправлено «Что мониторить» для ESXi/iDRAC, адрес главного
      агента по подсети клиента, предупреждение о профиле сети Public с командой netsh (A-29).
- [x] 1.0.42 (PR #42, вошло в 1.0.43): подтверждённая авария красит точку радара жёлтым.
- [x] 1.0.43 (PR #43): пакеты интерфейса A–D (единая схема проблем, страница «Тревоги» с фильтрами и групповыми
      действиями, «Отложить», «Снять с себя», настройки с оглавлением и поиском, «🔕 Исключения», Ctrl+K, клавиши,
      «Пока вас не было»), **сортировка во всех таблицах** (A-30); **локальная консоль на главном агенте**
      `NetMonitorAgent.exe console` (A-31).

Ветка после 1.0.43 (выходит как 1.0.44, PR #44 слит, черновик ждёт подписи владельца):
- [x] Ярлыки локальной консоли после автообновления: их создаёт служба (`shortcuts.go`), а не установщик (секция
      `[Icons]` удалена — самообновление установщик не запускает). **Только администраторам** (требование владельца):
      личные меню «Пуск» на каждом агенте и рабочий стол на главном, вошедшим членам локальной группы «Администраторы»
      (в том числе через доменные группы, `winapi.IsLocalAdmin`). Опрос раз в минуту по `HKEY_USERS`, пути из
      «User Shell Folders» с переменными самого пользователя; каждому один раз (`shortcuts.json`), удалённый вручную не
      возвращается; убирается при выходе из администраторов, с рабочего стола — когда агент перестал быть главным;
      `uninstall` убирает всё; общий ярлык установщика 1.0.43 удаляется. Тесты `TestSyncShortcuts`, `TestExpandUserPath`.
- [ ] Подписать и опубликовать черновик v1.0.44 (владелец), затем проверить «Проверку релиза».

Ветка после 1.0.44 (выходит как 1.0.45):
- [x] **Вход в консоль главных агентов по логину и паролю** (A-32). Решения владельца: вдобавок к UAC; пока
      учётных записей нет — без входа; один список для всех клиентов, можно ограничить клиентами. Учётные записи
      создаются, удаляются и получают новый пароль **только в Zentrix CSL** («Безопасность» → «Вход в консоль главных
      агентов», `consoleusers.go`, `security.js`). Zentrix CSL хранит хеш (`internal/pwhash`, 210 000 итераций),
      главный агент получает логины и хеши в `Reply.ConsoleAuth`, когда его `Report.ConsoleAuthRev` устарела, и
      хранит в `console-users.json` — вход работает без связи. Без TLS список не передаётся и не удаляется. В консоли
      (`consoleauth.go`, `console.html`): `/api/auth`, `/api/login`, `/api/logout`, остальное без входа — 401
      `{"login":true}`; сеанс 30 минут (фоновое обновление с `X-ZentrixCSL-Poll` не продлевает), пауза 30 с → 16 мин
      после 5 ошибок, смена хеша завершает сеанс; события подписаны «логин (ДОМЕН\\пользователь)». Состояние на агентах —
      `consoleSync` в сводке агента и таблица на карточке. Тесты `TestConsoleUsers`, `TestConsoleLogin`,
      `TestApplyConsoleAuth`, `TestConsoleAuthTrusted`, `TestKeyVectors`, `TestHashVerify`, `TestViewerSeesNoSecrets`.
- [ ] Проверить на реальном главном агенте: форма входа после UAC, вход без связи с Zentrix CSL, смена пароля
      завершает открытый сеанс, удаление последней учётной записи снимает вход.
- [x] 1.0.46: владелец не нашёл карточку (была пятой на длинной странице). Теперь она вторая сверху на «Безопасности»,
      вверху страницы кнопка «🔑 Вход в консоль агентов» (`#/security/console` прокручивает к карточке; `data-ui="cucard"`),
      пункт в поиске Ctrl+K и подсказка в настройках «Подключение агентов».

Ветка после 1.0.46 (выходит как 1.0.47):
- [x] **Полная картина агента в консоли главного агента** (A-33): щелчок по имени компьютера на вкладке «Агенты
      сети» открывает панель справа (`openPeer`/`peerHTML` в `console.html`, `GET /api/peer?ip=`). Служба хранит
      последний отчёт каждого агента сети (`relay.full`, `noteDetail`, частичный отчёт обновляет только живые
      значения — `mergePeerReport`, урезание — `trimPeerReport`) и пишет `console-peers.json`, пока открыта консоль.
- [x] **Кто вошёл в систему** (`winapi/wts*.go`, `Report.Sessions`/`SessionsOK`, `report.UserSession`): в консоли —
      👤 под именем, столбец «Пользователь» (сортируется), таблица в панели, имя в подтверждении перезагрузки; в
      Zentrix CSL — карточка «👤 Кто сейчас вошёл в систему» на странице агента и строка под именем в списках
      (`agentSummary.Users`, `sessionUsers`). Тесты `TestParseWTSInfo`, `TestTidySessions`, `TestPeerDetail`,
      `TestSessionUsers`.
- [x] **Установка при закрытом WMI**: после 0x800706BA — временная служба через удалённый диспетчер служб по SMB
      (`runSvc`, `winapi.RemoteRunOnce`, `RemoteServiceState`), этап `start-svc`. Подсказка брандмауэра —
      `Enable-NetFirewallRule -Name WMI-WINMGMT-In-TCP,WMI-RPCSS-In-TCP,WMI-ASYNC-In-TCP`. Тест `TestInstallerSCMFallback`.
- [ ] Проверить на реальной сети: установка на компьютер с закрытым WMI (192.168.0.23), пользователи RDP и консоли
      на сервере с несколькими сеансами, панель агента в консоли.
- [x] v1.0.47 подписан владельцем и опубликован, «Проверка релиза» прошла.

Ветка после 1.0.47 (выходит как 1.0.48):
- [x] Поиск Ctrl+K находит компьютер по вошедшему пользователю (`searchIndex`, `agentSummary.Users`).
- [x] Консоль: в карточке «Этот компьютер» на «Обзоре» — кто вошёл в систему на самом главном агенте (`state().sessions`).
- [x] Установка через диспетчер служб: `StartService` с 1067 (cmd завершился сразу после `start`) тоже считается
      запуском — дальше всё равно проверяется, что установщик работал и служба агента появилась.
- [x] Теневые копии без ложных тревог (A-36): агент сообщает возраст копий (`shadowAges/shadowsOld/shadowNewest`);
      критично только вместе с признаками шифровальщика (`shadowSignsLocked`), давние копии — предупреждение,
      временные копии бэкапа — запись в журнале; «теневые копии больше не создаются» через 26 ч; удаление одной копии
      по GUID не считается командой шифровальщика (`shadowOwnRe`); volsnap 33 (ротация) убран из правил журнала.
- [x] Рабочие компьютеры без тревоги «агент не выходит на связь» (`pcrole.go`): тип авто (Windows Server или главный
      агент — сервер) или вручную (`AgentRec.Kind`, «⚙ Что мониторить» → «Тип компьютера», `POST agents/<id>/kind`);
      выключенный — серый «выключен»; дольше `pcStaleDays` (30) — «давно не на связи» в «Инвентаризации»
      (плитка-фильтр, CSV), списках и сводке Telegram.
- [x] Фон радара — «живой аквариум» (`web/sea.js`, картинки `web/sea/`, раздаются с `/sea/…`): фотографический риф
      и 8 видов рыб-фотографий (клоун, хирурги, императорский, бабочка, рыба-ангел и др.) с рысканьем, сменой
      глубины и «дыханием» стай; лучи, каустики на песке, «морской снег». Без картинок (offline) — прежний
      рисованный риф. Водолазы больше не дерутся: раз в 90–150 с в свободной полосе рядом с радаром (со стороны,
      противоположной кораблю, не уже 160 px) начинается «операция» — двое минёров закладывают заряд, прячутся
      за камни, команда «csl.by» снимает его под перестрелку гарпунами из-за укрытий (попадание — отбросить и
      ронять ружьё, без крови), финал — «✔ ОБЕЗВРЕЖЕНО» и салют; леттербокс, субтитры, замедление ключевых
      кадров (в 2 раза), таймер заряда в верхней строке кадра.
- [x] Сообщение пользователям на экран (пункт 5 плана; `agent/message*.go`, `admin/message.go`,
      `winapi/wtsmsg_*.go`): команда «msg» в белом списке (`allowedCommands`), аргумент «<сек>|<текст>»
      (0 — ждать «ОК», по умолчанию 300 с), текст ≤1000 знаков, управляющие символы сняты (разбор свой на обеих
      сторонах); показ — WTSSendMessageW в каждый сеанс вошедшего пользователя (активные, отключённые RDP),
      bWait=FALSE, окно поверх окон; результат в журнале команд. Точки входа: страница агента «💬 Сообщение
      пользователям», карточка клиента «💬 Сообщение» (`POST /api/clients/<id>/msg` — по команде каждому агенту
      с CommandsEnabled), локальная консоль — «💬 Сообщение пользователям» на «Обзоре» (`POST /api/message`)
      и «Показать сообщение…» в панели агента сети (console-cmd «msg»). Роль «view» — 403. Запись A-37 в
      SECURITY-FINDINGS. Тесты `TestParseMsgArg`, `TestSanitizeMsgText`, `TestMsgCommand`.
- [x] История входов (пункт 4 плана; `agent/logons*.go`, `admin/logons.go`): агент раз в 15 мин читает журнал
      Security (4624, LogonType 2 — консоль и 10 — RDP; машинные учётки, ANONYMOUS, DWM-/UMFD- отброшены,
      фильтр и в скрипте, и в парсере); кольцо 2000 записей за 90 дней в `logons.json`, непереданное уходит с
      отчётами и чистится после приёма (как события консоли); на сервере слияние по ключу
      (время|пользователь|тип|адрес) — повтор после сбоя дублей не создаёт (`AgentRec.Logons`,
      `mergeLogonsLocked`). Страница агента — карточка «👥 История входов» с поиском в месте (последние 500,
      `apiGetAgent` режет историю до 500), Ctrl+K — по уникальным пользователям последних двух недель
      (`agentSummary.LogonUsers`). Тесты `TestParseLogonsOutput`, `TestMergeLogons`, `TestLogonMonitor`,
      `TestLogonsMergeServer`, `TestLogonsReportAndSearch`.
- [x] «Инвентаризация»: отчёт по клиенту с печатью и почтой (`inventory_report.go`, `mail.go`): в шапке таблицы
      кнопка «📄 Отчёт» — печатный HTML (`GET /api/inventory/report?client=`, тот же стиль, что план
      модернизации): сводные цифры, активные проблемы клиента, срочные работы из плана модернизации, программы/
      активация/обновления каждого компьютера, сроки (лицензии и договоры, сертификаты и домены, батареи ИБП),
      оборудование по группам; на странице «Печать / сохранить в PDF» (print.js) и «Отправить по почте»
      (`POST /api/inventory/email?client=&to=`) — письмо собирается на сервере: HTML-отчёт в теле + CSV во вложении;
      адрес — поле на странице, иначе «Получатели по умолчанию», иначе контакты клиента. SMTP — Настройки →
      «Почта (SMTP)» (`mailHost/mailPort/mailUser/mailPass/mailFrom/mailTo`, порт 465 — TLS, 587 — STARTTLS,
      пароль не отдаётся рабочему месту «только просмотр», как токен Telegram), «Отправить тестовое письмо» —
      `POST /api/test/mail`. CSV отчёта и «⤓ Excel (CSV)» собираются одной функцией `inventoryCSV`.
      Тесты `TestSplitMailTo`, `TestMailMessage`, `TestInventoryReport`, `TestInventoryEmail`,
      `TestInventoryCSVSingleSource`.
- [x] Позвать администратора (пункт 6 плана; `agent/assist*.go`, `agent/assist.html`, `winapi/shot_windows.go`,
      `admin/calls.go`): общий ярлык «Позвать администратора» на общем рабочем столе и в общем меню «Пуск»
      (создаёт служба агента, раз — `syncShortcuts`, ключи «common|assist-*» в shortcuts.json, удалённый не
      восстанавливается, снимается «uninstall»); ярлык запускает `NetMonitorAgent.exe assist` (без прав
      администратора): снимок экрана через GDI (все мониторы, уменьшение до 1600 px, JPEG до 440 КБ), передача
      службе под nonce, страница заявки в браузере. Служба слушает 127.0.0.1:12787–12796 (первый свободный):
      `GET /ping` (запускач ищет), `GET /` (страница, CSP), `GET /info?n=`, `POST /stage` (снимок ≤600 КБ base64,
      ≤8 в памяти, 15 мин), `POST /call` (текст ≤500 знаков, антиспам 3 мин, очередь `assist.json` ≤10 заявок /
      1,5 МБ снимков) → `Report.Calls` + будка `as.Wake` (отчёт сразу). Сервер (`assistCallsLocked`): тревога
      warning «Позвать администратора: …» + инцидент + журнал, дедуп по «агент/nonce» (`callSeen`), снимок в
      памяти `callShots` (7 дней, не в резервной копии), `IgnorePause` — заявка видна при обслуживании клиента;
      напоминание в Telegram через 15 мин без реакции (`callRemindLocked` в alertLoop, поле `RemindAt`); кнопки
      карточки тревоги: «💬 Ответить на экране» (msgModalClient) и «✅ Выполнено» (`POST /api/calls/close`),
      снимок — `GET /api/agents/<id>/calls/<nonce>/shot`. Запись A-38 в SECURITY-FINDINGS. Тесты
      `TestAssistStageAndCall`, `TestAssistTextAndCooldown`, `TestAssistStageLimits`, `TestAssistQueueTrim`,
      `TestAssistServeHTTP`, `TestAssistLoopBind`, `TestAssistRunAssistNoService`, `TestAssistSanitize`,
      `TestAssistShotOK`, `TestAssistCalls`, `TestAssistCallsPauseAndShot`, `TestAssistCallReminder`.
- [x] Учёт времени и акт (пункт 7 плана; `admin/works.go`, `web/works.js`): журнал работ по клиенту
      (`Client.Works []WorkEntry` — дата YYYY-MM-DD, минуты 1…1440, описание ≤500 знаков с очисткой,
      источник manual/incident/call, RefID, Created/Updated; `Client.Rate` — ставка за час, поле
      «Редактировать» → «Ставка за час (для акта, необязательно)», при сохранении клиента из формы журнал
      сохраняется, как Deadlines). API `POST /api/works` `{clientId, work}` (add/update, view → 403),
      `DELETE /api/works/{client}/{id}`, `GET /api/works/report?client=&month=YYYY-MM` — печатный акт
      (шаблон actTmpl: «АКТ выполненных работ за <месяц>», дата и город от руки, исполнитель —
      `Settings.OrgName` (Настройки → «Учёт времени и акт»), заказчик — юрлицо, договор, таблица по датам
      с источником, часы по строке «1,5», итог «N ч M мин», при ставке — «Итого к оплате: часы × ставка
      руб.»), `POST /api/works/email?client=&month=&to=` — акт письмом (получатели: to → MailTo → контакты;
      print.js кнопка «nm-mail» теперь читает `data-mail-url`/`data-month`). Вкладка «Учёт времени»
      карточки клиента (`worksTab`: месяц ‹›, итог, таблица, «＋ Добавить работу», «🧾 Акт за месяц»);
      кнопка «⏱» на карточке тревоги с инцидентом (`worksFromAlert`: дата сегодня, минуты = длительность
      сбоя с округлением вверх до 15, «Устранение: …» / «Заявка пользователя: …» из названия). Записи
      пишутся в журнал Zentrix CSL. Тесты `TestWorksAPI`, `TestWorksKeepOnClientSave`, `TestWorksReport`,
      `TestWorksEmail`, `TestWorkHelpers`; jsdom: вкладка, фильтр месяца, модальное окно, подстановка
      из тревоги, права view.
- [x] Внешнее сканирование портов (пункт 8 плана; `admin/portscan.go`): Zentrix CSL сам проверяет, какие
      типовые порты офиса видны из интернета — TCP-connect к `Client.ExternalIP` («Редактировать» →
      «Внешний IP офиса») на фиксированный список 27 портов (`extPortList`: службы Windows — 135, 139, 445,
      3389…, MikroTik — 8291/8728, СУБД — 1433/3306/5432/6379, FTP/Telnet/SSH, VNC 5900, SIP, почта; опасные
      помечены `Danger`), таймаут 2 с (`extScanTimeout`), 8 соединений параллельно (`extScanWorkers`),
      ответ за таймаут не пришёл = «фильтруется» (`Filtered`), результат сортируется по порту
      (`scanExtPorts`). Адрес чистится `extTargetClean` (срезает схему/путь/порт; иначе только
      буквы/цифры/точки/дефисы, ≤255); приватные/петлевые адреса — `Inside`, Radmin 26.x и 100.64/10 —
      `VPN` (`extIPClass`). Ручная проверка — `POST /api/portscan {id}` (синхронно), последний результат —
      `GET /api/portscan?client=` (плюс `extscan` в `apiClient`), хранится в `dataFile.ExtPorts`
      (`extPorts`, попадает в резервную копию). `applyExtScanLocked` пишет журнал («Проверка внешних
      портов: …» / «Автопроверка…») только когда набор открытых портов изменился или проверка была ручной;
      при открытых опасных портах — тревога «предупреждение» `extports:<id>` («<имя>: службы видны из
- [x] Проверки домена (пункт 9 плана; `admin/certs.go` — уже были в коде до составления плана,
      проверены и дополнены тестом планировщика): `checkDomain` — срок регистрации домена по RDAP
      (`rdap.org`), при неудаче — WHOIS: серверы зон .by/.бел/.ru/.su/.рф/.com/.net/.org/.kz/.ua/.eu,
      затем IANA-бутстрап и перенаправление thin-реестров (.com/.net к серверу регистратора); разбор
      ответа — 15 форматов дат, «paid-till» и другие поля, имя регистратора, «домен не найден».
      `checkCert` — TLS-соединение с SNI (для IP — без SNI), срок, издатель, предупреждения
      («выдан на другое имя», «самоподписанный», «цепочка не проверена»). Планировщик `expiryLoop` /
      `runExpiryChecks`: сертификаты раз в `CertCheckHours` (по умолчанию 12 ч), домены раз в 24 ч,
      ошибки перепроверяются раньше (30 мин / 3 ч); убранные цели чистятся вместе со своими тревогами;
      в режиме обслуживания клиента тревоги не поднимаются (проверка выполняется). Тревоги — ступени
      `certStages` («предупреждение» за `CertWarnDays` и 14 дней, «сбой» за `CertCritDays` и после
      истечения), смена ступени закрывает предыдущую беззвучно; сертификаты и домены попадают в
      «Сроки»/календарь сами (`CalendarItem.Auto`). Настройки: Настройки → «SSL-сертификаты и домены»;
      цели — в редактировании клиента. Тесты `TestCertCheck`, `TestCertStagesAndAlerts`,
      `TestParseWhoisAndRDAP`, `TestRunExpiryChecks` (подменный RDAP-сервер: первая проверка, тревога
      порога, чистка убранных целей).
      П.9 закрывается этой записью; остаётся п.10 — сертификаты из хранилищ Windows (см. ниже).
- [x] Сертификаты в хранилищах Windows → «Сроки» (пункт 10 плана; `agent/collect*.go`,
      `admin/certs.go`): агент (1.0.50) в тяжёлой части сбора перечисляет сертификаты с закрытым
      ключом из `Cert:\LocalMachine\My` и `Cert:\LocalMachine\WebHosting` (PS 2.0-совместимый блок
      `Get-ChildItem`; хранилище RDP пропущено — Windows сам продлевает свой сертификат; без ключа —
      мимо) и присылает их в отчёте (`report.StoreCert`: store, thumb — SHA1-отпечаток как
      стабильный ID, полные DN subject/issuer, NotAfter, self; секция CERT, парсер
      `parseStoreCert` в collect.go). Сервер в `runExpiryChecks` кладёт их в `a.expiry`
      (`cert|<client>|store:<thumb>`): Target «CN (компьютер)», Issuer — CN, Source "store",
      DaysLeft по NotAfter; сетевая проверка не выполняется, статус обновляется из отчёта. Они
      автоматически попадают в карточку «Сертификаты и домены» и календарь «Сроки»
      (`CalendarItem.Auto`, пометка «хранилище Windows» в expiryCard) и в те же ступени тревог
      (`expiryAlertLocked`: 30/14 — предупреждение, CertCritDays/истёк — сбой); переиздали —
      тревога закрылась, исчез из отчёта (убрали или агент отвалился) — чистка убирает статус и
      закрывает тревогу; в режиме обслуживания тревоги не поднимаются, но статусы живут.
      Тесты `TestStoreCertsToExpiry` (статус, тревога, календарь, чистка, paused), `TestCertCN`,
      `TestParseStoreCert` (агентский парсер).
- [x] Автодействия по правилам (пункт 11 плана; `admin/rules.go`): правило — условие (подстрока в ключе
      или названии тревоги без регистра, минимальная важность ''/warning/critical, клиент или все) +
      действие — команда из безопасного подмножества `ruleCommands` (service-restart/start/stop, clean-temp,
      flush-dns, refresh, sw-scan, wu-scan, msg, av-update, threat-heal; перезагрузка, update-agent,
      install-agent, wu-install запрещены). Механика: `rulesAlertFiredLocked` вызывается из `raiseLocked` при создании новой активной
      тревоги и при эскалации warning→critical (resumed-тревоги после перезапуска сервера не срабатывают);
      адресат — агент тревоги, иначе самый свежий агент клиента с `CommandsEnabled` (`ruleAgentLocked`),
      нет такого — запись «нет агента с удалёнными командами»; сработавшее правило пишет журнал
      «Автодействие: …» и в Telegram (`go a.sendTelegram`). Перезарядка `CooldownMin` (0 — 30, до 1440) —
      попытка любой исход обновляет LastFired. Хранение `dataFile.Rules` (`rules`), сохраняется периодическим
      saver. API `apiRules`: GET список, POST `{rule}` add/update (`ruleValidate`: имя ≤100, match ≤120,
      действие из списка, имя службы `cmdServiceRe`, msg ≤400, клиент существует), POST
      `/rules/{id}/toggle`, DELETE `/rules/{id}`; view → 403. UI — Настройки → «🤖 Автодействия по правилам»
      (`rulesBlock`/`ruleEdit`/`ruleRow`, каталог RULE_ACTIONS в app.js). Тесты `TestRuleFires` (срабатывание,
      перезарядка, эскалация, несовпадение, выключенное), `TestRuleNoAgent` (нет команд, paused),
      `TestRuleValidateAndAPI` (валидация, CRUD, view 403). Рабочее место «только просмотр» видит правила
      без кнопок изменения (ruleRow принимает флаг прав).
- [x] Лицензия ESXi → «Сроки» (пункт 12 плана; `hw/esxi.go`, `admin/hardware.go`, `admin/certs.go`):
      `collectESXi` делает отдельный запрос RetrieveProperties к LicenseManager (`<all>true</all>` —
      лицензии и evaluation; ошибки не мешают основному сбору), `parseESXiLicenses` разбирает
      `LicenseManagerLicenseInfo` (имя из labels ProductName, иначе nameKey) и `LicenseEvaluationInfo`
      (пробный режим; дата в прошлом пропускается — сервер уже лицензирован или остановлен) →
      `report.Hardware.Licenses []HWLicense` (Name, Key, Eval, Expires). `applyHWLocked` зовёт
      `esxiLicenseMergeLocked`: пробный режим → `a.expiry` kind "esxi" (`esxi|<client>|<agent>`,
      Target — имя узла, Source "esxi"), попадает в карточку «Сертификаты и домены» (🔑 ESXi в
      expiryCard) и календарь «Сроки» (`KindName` «Пробная лицензия ESXi»), ступени тревог — те же
      (`expiryAlertLocked`, what «Пробная лицензия ESXi <узел>»); дата сменилась — тревога
      пересчитана, запись исчезла из отчёта — чистка в `runExpiryChecks` (keep по Hardware.Licenses
      hardware-агентов) убирает её и закрывает тревогу; в режиме обслуживания тревоги не поднимаются.
      Постоянные лицензии — без срока, только в карточке оборудования (hwAgentPage «Лицензии: …»).
      Тесты `TestESXiLicense` (подменный LicenseManager: ключ с ProductName, evaluation, прошедшая
      дата; без licenseManager сбор продолжается), `TestEsxiLicenseToExpiry` (merge, тревога,
      календарь, чистка, paused).
- [x] Внешнее сканирование портов (пункт 8 плана; `admin/portscan.go`): Zentrix CSL сам проверяет, какие
      клиента с самым старым результатом (старше 7 дней, `extScanEvery`; paused и клиенты без внешнего IP
      пропускаются). Карточка «🔓 Внешние порты» (`extPortsCard` в app.js, под «Сертификатами и доменами»):
      бейджи открытых портов (красные — опасные, жёлтые — прочие, серые — «фильтруется»), когда проверено,
      сколько заняло, какой адрес, предупреждения для Inside/VPN, кнопка «🔓 Проверить сейчас» (до ~30 с,
      перепривязывается после обновления карточки). Тесты `TestExtTargetClean`, `TestScanExtPorts`,
      `TestApplyExtScan`, `TestPortScanAPI`, `TestExtPortsAutoCheck`; jsdom-проверка карточки.

- [x] Переключатель удалённых команд (1.0.49): Настройки → «Подключение агентов» →
      **«Разрешать удалённые команды на агентах»** (`Settings.AgentCommands`, по умолчанию включено) —
      общий выключатель вместо галочек на каждом компьютере. Сервер присылает его каждому агенту в
      ответе на отчёт (`Reply.CommandsSet` + `Reply.AllowCommands`, agents.go рядом с RelaySet), агент
      применяет к своей конфигурации и сохраняет её (`Config.applyCommandsSet` в agent.go: только по
      TLS, только при изменении, затем quick-отчёт с новым `CommandsEnabled`; в журнале агента запись
      «Удалённые команды разрешены/запрещены»). Старые агенты поле игнорируют. Работает и через главного
      агента (ответ сервера пересылается без изменений). Подсказка в install.go («главном агенте …
      запрещены удалённые команды») теперь указывает на этот переключатель. Тесты `TestApplyCommandsSet`
      (агент: TLS/http, изменение, no-op), `TestReplyCommandsSet` (сервер: флаг в ответе, вкл/выкл).

- [x] Тултип тревог на карточке клиента + локальные SSL-сертификаты (1.0.50).
      Строка тревог «⚠ … (+N)» на карточке клиента при наведении показывает все активные тревоги клиента
      построчно (единый `title`-атрибут, рисует браузер; в названии алерта «служба неожиданно завершилась»
      уже есть имена служб из события 7031/7034 — `eventTitle` в services.go). Настройки →
      «SSL-сертификаты и домены» → **«Не отслеживать SSL-сертификаты локальных серверов»**
      (`Settings.CertLocalOff`, по умолчанию выключено): `certIsLocal` (certs.go) считает локальным
      одиночное имя без точки (`Server-1C`), внутренний домен (*.local, *.lan, *.intra, *.internal, *.corp,
      *.home, *.localdomain) и приватный IP (через `isPrivateHost`, включая Radmin VPN/CGNAT); с включённой
      галочкой такие цели пропускаются в подборке cert-задач, а сертификаты хранилищ Windows с локальным CN —
      в `storeCerts`; старые записи и тревоги по ним снимаются сами чисткой в начале `runExpiryChecks`
      (проверять «сейчас» не нужно). Тесты `TestCertIsLocal`, `TestCertLocalOff` (чистка цели, записи
      хранилища, тревоги; публичные остаются); jsdom-проверка тултипа (3 тревоги построчно).

- [x] Диагностика недоступного компьютера при удалённой установке (1.0.50): `probeSMB` (install_windows.go)
      перед входом по SMB проверяет TCP 445 (и 139 — NetBIOS для старых машин), при закрытых портах —
      ping (winapi.Ping, без прав администратора), и `probeSMBVerdict` (install.go, пробы подставляются
      в тестах) называет точную причину вместо объединённого «недоступен по сети или закрыт порт 445»:
      «не отвечает на ping — выключен или недоступен» (ping + сегмент/маршрутизация) или «отвечает на
      ping, но закрыт порт 445» (Общий доступ к файлам и принтерам, правило брандмауэра для текущего
      профиля сети, служба «Сервер», антивирус). Если имя не разрешилось — проба пропускается, Windows
      может разрешить его для SMB; сетевые коды WNet по-прежнему обрабатывает `smbError`. Тест
      `TestProbeSMBVerdict` (445/139 открыты, неразрешённое имя, ping fail/ok).

- [x] Имя службы в алерте «служба неожиданно завершилась» даже без кавычек (1.0.50). Часть русских Windows
      печатает сообщение SCM 7031/7034 без кавычек («Служба Spooler неожиданно завершилась»), а извлекал
      имя только `quotedRe` — в названии алерта (и в подсказке строки тревог на карточке клиента) имени не
      было, две падающие службы выглядели одинаково. `svcNameFromMessage` (services.go): quotedRe →
      «Служба X неожиданно завершилась/завершена/прервана/прекратилась/прекращена» → «The X service
      terminated unexpectedly»; используется в `eventTitle`, фильтре `IgnoredServices` при разборе событий,
      списке падений служб («Что мониторить», watchsel.go) и `alertOfIgnoredService`.
      `retitleSvcCrashLocked` (вызов в начале `analyzeEventRulesLocked`, до проверки `EventRulesOff`)
      при каждом отчёте добавляет имя в названия уже поднятых алертов — из сохранённого текста последнего
      события; идемпотентно (по суффиксу голого названия правила «служба неожиданно завершилась»),
      обновляет и связанный инцидент. Тесты `TestSvcNameFromMessage` (6 вариантов сообщений + eventTitle),
      `TestRetitleSvcCrash` (ретайтл, идемпотентность, алерт с именем не трогается).
- [x] RDP-пакет (1.0.51): агент в полном отчёте присылает статус удалённого рабочего стола
      (`Report.RDP {Enabled, NLA, Port}`; collect_windows.go: реестр `Terminal Server`
      `fDenyTSConnections` + `RDP-Tcp` `UserAuthentication`/`PortNumber`, через heavyData в collect.go).
      Тревога «RDP без NLA» (agents.go, raise `rdp-nla`, предупреждение) — когда RDP включён, а NLA
      выключен; снимается сама при включении NLA; RDP выключен — тревоги нет. Команды `rdp-on`
      (fDenyTSConnections=0 + `Enable-NetFirewallRule RemoteDesktop-UserMode-In-TCP/-UDP`, имя правила
      не зависит от языка) и `rdp-nla-on` (UserAuthentication=1) — allowedCommands, выполняются в
      commands_windows.go через runPowerShell; в ruleCommands (автодействия) сознательно не добавлены.
      UI: строка «RDP» в «Системе» страницы агента (`rdpKv` в app.js), кнопки «🖥 Включить RDP» /
      «🔑 Включить NLA в RDP» в «Удалённых действиях» — только когда из отчёта видно проблему; заголовки
      в CMD_TITLES. Тест `TestRdpNlaAlert` (тревога, снятие, нет при выключенном RDP, allowedCommands);
      jsdom-проверка rdpKv и кнопок.
- [x] Антивирус-пакет (Defender) (1.0.51). Сбор уже был (`Report.Antivirus`, `O 'AV'` в collect_windows.go).
      Команды `av-on` (Set-MpPreference -DisableRealtimeMonitoring $false + Start-Service WinDefend;
      отказ при политике/Tamper Protection виден в выводе, exit 1), `av-update` (Update-MpSignature,
      таймаут 10 мин), `av-scan` (MpCmdRun -Scan -ScanType 1 через Start-Process — фон: команды
      выполняются синхронно в цикле отчёта, синхронный скан задерживал бы отчёт). Все — allowedCommands;
      в ruleCommands добавлен только `av-update` (автодействие «базы устарели → обновить»). Новая тревога
      `av-sig` «базы антивируса устарели» (agents.go): защита включена, возраст баз > `Settings.AVSigAgeDays`
      (по умолчанию 14, 0 — не проверять, normalize 0–365); у тревоги «антивирус выключен» подсказка с
      кнопкой «🛡 Включить защиту». UI: кнопки в «Удалённых действиях» (av-on — только при выключенной
      защите, av-update/av-scan — при наличии Defender в отчёте), настройка avSigAgeDays в «Порогах
      серверов», CMD_TITLES + RULE_ACTIONS + скрытие поля arg для av-update. Тест `TestAvSigAlert`
      (порог, снятие, 0 — выключено, av off — только «антивирус выключен», allowedCommands/ruleCommands);
      jsdom-проверка кнопок и списков.

- [x] Графики: ось подрезается к данным (1.0.51). Проблема со скриншота: выбран «Неделя», а история
      копится полтора дня — 5/6 ширины каждого графика пустые, страница «малоинформативна». `tsChart`
      (app.js): если с какой-то стороны данные покрывают меньше 80% запрошенного окна (d.from/d.to),
      ось подрезается к фактическому диапазону с плечом 6%; под графиком заметка «Данные за период есть
      с … по … — пустая часть оси не рисуется» (`fmtFullTick`). Порог 20% — чтобы ось не «дышала» при
      обычном пропуске точек в конце; подрезка не влияет на разбиение линий по разрывам и на хостовые
      графики (w:520) — та же функция. jsdom-проверка: подрезка+заметка, полное покрытие — без изменений,
      малый хвост — без подрезки.

- [x] Wake-on-LAN (1.0.51). MAC уже собирается сканированием (`LanDevice.MAC`, ARP) и хранится в описи.
      Команда `wol` (allowedCommands; в ruleCommands не добавлена) — commands.go, кроссплатформенно:
      `normalizeMAC` (AA:BB…/AA-BB…/AABB…, `wolMACRe`) + `wolSend` — magic-пакет (6×FF+16×MAC) в
      направленный broadcast каждой IPv4-подсети всех поднятых интерфейсов и в 255.255.255.255, порты
      9 и 7; вывод — сколько адресов получил пакет. API `POST /api/lan/{id}/wol {key}` (lan.go): MAC
      обязателен, агент — из `SeenBy` (онлайн `agentStale`, CommandsEnabled, Source==""), команда через
      `queueCommandLocked`; ошибки объясняются (нет MAC / нет агента на связи). UI: кнопка «⏻ WOL» у
      устройств с MAC, bind `data-lan-wol`. Тесты `TestNormalizeMAC` (5 форматов + неверные),
      `TestLanWol` (успех → команда агенту, нет MAC, нет устройства, агент не в связи, команды запрещены).

- [x] Интерфейс: длинные списки свёрнуты по умолчанию (1.0.51). Единый хелпер `moreBlock(rows, what,
      limit)` (app.js): первые limit строк на виду, остальные — в `<details class="more-rows">` со
      счётчиком «ещё N (всего M)»; короткие списки (≤ limit+2) не трогаются. CSS в app.css (▸/▾, muted,
      без маркера). Применено: службы и базы MS SQL на странице агента (8), «Последние команды» (4),
      устройства локальной сети (12), журнал событий (50), журнал инцидентов (15), журнал безопасности
      (50), учёт времени (20); внутри «Важные события» — «… и ещё N за сутки» после 10 записей.
      Опись программ и список обновлений Windows уже были свёрнуты (details); списки-рабочие поверхности
      (агенты, устройства клиента, сессии, история входов с поиском) не сворачивались сознательно.
      jsdom-проверка: короткий — без details, длинный — 8 на виду + счётчик, все точки применения.
      Профессиональные таблицы (1.0.51, CSS app.css): шапка закреплена при прокрутке (`th { position:
      sticky; top: 0 }` с непрозрачным фоном и линией-тенью; в мобильной раскладке `.tw.stack` и при
      печати — статично), подсветка строки под курсором (`tr:hover > td`, кроме раскрашенных
      `.lan-new`), табличные цифры (`font-variant-numeric: tabular-nums` — показания ЦП/ОЗУ/дисков и
      даты выровнены по разрядам).
- [x] Интерфейс по скриншотам 1.0.51 — «портянки и пустые графики» (app.js):
  - **«История нагрузки и дисков»** — по умолчанию вместо пяти диаграмм на весь экран строка-сводка
        («Сейчас: ЦП … · ОЗУ … · свободно на …»); графики открываются кнопкой «📈 Показать графики»,
        выбор запоминается в localStorage (`agChartsOpen`), периоды — как раньше. Загрузка истории
        идёт только при открытом состоянии.
  - **«Поведение сервера»** — таблица аномалий показывает только показатели с данными и отклонения;
        карточки «нет данных / изучаю» убраны в `<details>` «показатели без данных (ещё изучаются):
        N» (secBehaviour).
  - **«Критические события и ошибки за 24 часа»** — одинаковые события (журнал + источник + ID)
        группируются: `evGroups` печатает событие один раз с бейджем «×N» (время последнего — в
        строке); длинный список сворачивается через `moreBlock` (12 на виду).
  - **Красные абзацы «агент не на связи»** на карточке клиента (hrow/ntile) — на виду одна строка
        до «Причина:», полный текст с советом и командами — в `<details>` «причина полностью и что
        делать» (`errFold`).
  - **Кнопки исправления в тревогах и плитке «Безопасность»**: `alertFix(a)` — для активных тревог
        `rdp-nla` → «🔑 Включить NLA», `av` → «🛡 Включить защиту», `av-sig` → «⬇ Обновить базы»
        (только агент на TLS с разрешёнными командами); обработчик `data-afix` в `bindAlerts`. Та же
        кнопка «🔑 Включить NLA» в kv-строке RDP плитки «Безопасность» (видна при `canEditServer()`,
        биндится в `bindSecLog`). Команды уже были разрешены на сервере (PR #54).
      jsdom-проверки (ui2/mech): сводка без графиков, кнопка открывает и запоминает, группировка
      ×N, таблица только с данными, кнопки тревог/плитки, сворачивание причины.
- [x] Механика обновления экрана (1.0.51): опрос каждые 3 с пересобирал весь `#view` через
      `innerHTML` — раскрытые списки схлопывались, а восстановление прокрутки брало позицию,
      снятую до пересборки (при докрутке во время обновления экран «отскакивал» вверх). Теперь:
      `setHTML(box, html)` записывает DOM, только если разметка изменилась (у `#view` — `setView`),
      при реальной пересборке открытые `<details>` переоткрываются по позиционному ключу (`openKey`),
      место прокрутки хранится непрерывно (`watchScroll` → `scrollInfo`: блок у верхней кромки +
      отступ) и после пересборки возвращается именно оно (`restoreAnchor`, с фолбэком на родителя и
      «заморозкой» обработчика на 150 мс); `refreshKeep(view)` — общий путь для poll и кнопок
      страницы агента. Записи `#view`/`#live`/`#cl-live` во всех страницах переведены на эти
      хелперы; при навигации якорь сбрасывается (`route`). jsdom: неизменённый html не пересобирает
      DOM, открытые списки переживают пересборку, докрутка во время «await» не откатывается.
      Кандидаты-блоки для якоря кэшируются на одну отрисовку (`S.viewVer`, сброс в `setHTML`) —
      обработчик прокрутки больше не сканирует DOM на каждый кадр, сам скролл не подтормаживает.
- [x] Пинг выключен — значит, выключен (1.0.55): `probe.Run` и `checkHost` больше не подменяют
      выключенный пинг принудительным (раньше узел без пинга, портов и HTTP всё равно пинговался,
      и узлы с закрытым ICMP падали с «превышен интервал ожидания», хотя пинг отключён в настройках).
      Узел без единой проверки считается доступным; редактор узла предупреждает об этом
      («пинг выключен и других проверок нет — узел будет считаться доступным без проверки»).
      Тест `TestRunPingDisabled` (probe).
- [x] «Проверять через …» другим агентом этого клиента (1.0.55): узел «через агента» закреплён за
      агентом, который не на связи (например, рабочая станция PC02 выключена на ночь), а другой
      агент ЭТОГО клиента (главный сервер SRV-1C) на связи — на плитке узла и в «Подробнее»
      появляется кнопка «🔁 Проверять через SRV-1C», текст ошибки подсказывает её. Сuggestion
      (`st.agentAlt`, `agentAltLocked`) показывается и когда закреплённый агент пропал по имени.
      Кнопка — `POST /api/hosts/<id>/agent` (`apiHostAgent`): закрепляет выбранного агента за узлом
      (пустой agentId снимает закрепление — проверяет любой агент клиента) и сбрасывает состояние
      для немедленной проверки; возврат — в настройках узла, «Какой агент проверяет».
      Тесты `TestAgentAltSuggestedAndSwitched`, `TestAgentAltPinnedNameMissing`.
- [x] Исправления к правкам 1.0.53 (проверено владельцем: «так и не реализовано»): в `agentSummary`
      (`/api/state`) не было поля `commandsEnabled` — кнопки починки в тревогах (`alertFix`) не
      рендерились ни на одной сборке; строка-сводка «Истории нагрузки и дисков» читала ЦП/ОЗУ/диск у
      записи агента, а не у сводки страницы (`d.summary`) — показывала «ЦП undefined%».
- [x] Критическое: семь файлов интерфейса с 1.0.53 не выполнялись из-за синтаксической ошибки
      (`setView(` без закрывающей скобки — побочный эффект правки 1.0.53): пустые вкладки
      «Узлы и состояние» (плитки узлов рисует `devices.js` → `devBadge`), «Устройства»,
      «Безопасность», «Программы», «Исключения», «Сроки», «Дежурства», «Руководство». Скобки
      восстановлены; защита от повтора — тест `TestWebJSSyntax` (internal/admin/webjs_test.go):
      `node --check` каждого `web/*.js` (без node в системе — пропуск), поймал искусственно
      воспроизведённый баг. Проверка целой страницы клиента в jsdom (все скрипты + данные):
      вкладка рендерится, «🔁 Проверять через SRV-1C» и «🔑 Включить NLA» на месте, ошибок нет.
- [x] Баннер «устаревшая вкладка» (1.0.57): панель — SPA и не перезагружает свой код сама, а «О
      программе» показывает версию сервера (из /api/state), поэтому вкладка со старым app.js
      внешне неотличима от обновлённой — владелец на подписанной сборке видел старое поведение
      и считал, что «правки не реализованы». Теперь сервер отдаёт index.html с версией в query
      у /app.js (`/app.js?v=<версия>`, CSP-безопасно, без inline), app.js сверяет её с версией
      сервера при каждой отрисовке и вешает баннер «Интерфейс этой вкладки (…) устарел:
      сервер уже (…) — нажмите Ctrl+F5». Проверено jsdom: вкладка 1.0.53 на сервере 1.0.56 —
      баннер есть; вкладка = серверу — баннера нет. Тест TestIndexHasUIBuildTag. Прогон
      интерфейса на «враждебных» данных (zabbix/hw/relay/дубль-агенты, зависимые узлы, узлы
      paused/disabled, клиент без узлов, заявки, ИБП/принтеры/ESXi в локальной сети) — все
      страницы и вкладки клиента без ошибок.
- [x] Панель переживает пропадание связи (1.0.58): запросы API получили таймаут (10 с для опроса
      состояния, 20 с по умолчанию) — зависший запрос (пропала сеть/VPN) больше не оставляет
      страницу на «Загрузка...» навсегда; пилюля связи краснеет только после двух неудачных
      опросов подряд (один потерянный пакет не мигает), в подсказке пилюли — последняя ошибка
      и длительность сбоя, при восстановлении — всплывающее уведомление; упавшая страница
      показывает «⟳ Повторить» (route ловит ошибки mount), страницы клиента и агента
      дообновляются сами после восстановления связи. До этого зависший GET /api/clients/<id>
      держал «Загрузка...» вечно, а красная пилюля мигала от каждого одиночного потерянного
      пакета — внешне это выглядело как «программа постоянно падает».
      Попутно: обёртка api в remote.js (режим рабочего места) не прокидывала
      четвёртый аргумент — таймауты доезжали бы только до app.js; найдено
      jsdom-харнессом (T1), исправлено. Харнесс /tmp/crawl4.mjs: таймаут api,
      гистерезис пилюли, «Повторить», баннер + регресс 21 маршрут / 7 вкладок.
- [x] Страница агента падала «kv is not defined» (1.0.59): rdpKv — строка «RDP»
      в блоке «Система» — вызвала несуществующий помощник kv (в app.js kv везде
      локальный, у rdpKv своего не было). Поле RDP появилось в отчёте агента в
      1.0.51, так что с обновлением агентов страницы агентов перестали
      открываться — а панель до 1.0.58 молча показывала «Загрузка...», владелец
      видел это как «агенты сломались». В 1.0.58 карточка «Не удалось открыть
      страницу: kv is not defined» впервые показала настоящую ошибку. Фикс —
      свой kv внутри rdpKv (как в соседних функциях; без esc — значение содержит
      разметку NLA-предупреждения). Харнесс усилен: карточка сбоя на любом из
      21 маршрутов / 7 вкладок = провал (T6), прямой вызов rdpKv и проверка
      строки RDP на странице агента (T7); на копии без фикса T6/T7 проваливаются
      ровно на «kv is not defined» (/tmp/crawl5.mjs). Попутно дополнены данные
      харнесса до реальной формы отчёта агента (freePct/label/fs дисков,
      topProcs) — их отсутствие было артефактом прогона, не багом UI.
- [x] Рабочие места после обновления сервера (1.0.60): интерфейс рабочего места
      отдаёт ЕЁ СОБСТВЕННЫЙ exe (guiHandler на 127.0.0.1 с ?v= своей версии), а
      баннер «устаревшая вкладка» сравнивал тег с версией СЕРВЕРА (приходит через
      прокси в /api/state) — версии обновляются независимо, и на каждом рабочем
      месте с версией, отличной от сервера, баннер «Ctrl+F5» висел вечно и не
      убирался никак. Теперь staleUI сравнивает тег с версией того exe, который
      отдал страницу (S.local.version; на сервере — st.version). Добавлено:
      баннер «программа рабочего места (X) старее сервера (Y) — обновите» вместо
      бессмысленного Ctrl+F5; «О программе» на рабочем месте показывает обе
      версии («Программа на этом компьютере: X · сервер: Y»); браузерные
      рабочие места (remoteHandler) тоже получают index.html с ?v= — баннер
      работает и у них. Это объясняет «на сервере заработало, а на рабочих
      местах нет»: старый exe рабочего места = старый UI без таймаутов/бANNER —
      вечная «Загрузка...»; лечение — обновить ZentrixCSL.exe на рабочих местах
      (ZentrixCSL-Setup-1.0.59.exe или автообновление). Харнесс /tmp/crawl6.mjs:
      T8 (нет ложного Ctrl+F5, есть «старее сервера»), T9 (Ctrl+F5 против версии
      своего exe), T10 (без ?v= баннера нет), T11 («О программе»: обе версии).
- [x] Ошибка отрисовки страницы больше не «нет связи» (1.0.61): poll ловил ЛЮБУЮ
      ошибку одним catch — сбой renderLive на данных клиента считался потерей
      связи (failN+, красная пилюля, «Нет связи с сервером: …»), а текст ошибки
      проглатывался: владелец видел пустую страницу клиента + красную пилюлю при
      живом сервере. Теперь сеть и отрисовка разделены: failN/setConn инкрементируются
      только сбоем GET /api/state; ошибка refreshKeep — тост «Ошибка страницы
      «view»: текст» (уникальный на пару view+сообщение) + console.error, пилюля
      не трогается. Это же даёт диагностику: по тексту тоста владелец может
      прислать реальную причину пустой страницы. Харнесс /tmp/crawl7.mjs (33
      теста): T12 — падение refresh при живой сети: пилюля зелёная, тост с
      текстом, без дублей; T13 — реальная пропажа сети при этом всё ещё красит
      пилюлю и восстанавливает.
- [x] Кнопки красного баннера мертвы при втором баннере (1.0.62): renderShell
      вставлял крит-баннер и навешивал обработчик «Подтвердить все», а ЗАТЕМ
      добавлял баннер «устаревшая вкладка»/«рабочее место старее сервера»
      переприсвоением b.innerHTML = баннер + b.innerHTML — чтение innerHTML
      сериализует DOM без JS-свойств, повторная присвоение пересобирает
      элементы, и onclick ack-all терялся (навешанный на старый элемент).
      Владелец на рабочем месте 1.0.60 (сервер 1.0.61): баннер «старее
      сервера» + красный баннер с мёртвыми кнопками. Фикс: все баннеры
      собираются в одну строку, одна присвоение (при неизменной разметке DOM
      не трогается вовсе), обработчик навешивается после финальной вставки.
      «Подробнее» — обычная ссылка, не умирала; красный баннер остаётся сверху,
      пока сбои не подтверждены — это нормальное поведение. Харнесс
      /tmp/crawl8.mjs (36 тестов): T14 — два баннера: обработчик жив, клик
      «Подтвердить все» открывает подтверждение, «Подробнее» ведёт на Тревоги,
      повторная отрисовка не теряет обработчик; на коде до фикса T14 падает
      ровно на «обработчик жив».
- [x] «Обновления» на рабочем месте показывали состояние СЕРВЕРА (1.0.63):
      карточка читала st.update из /api/state, а «Проверить сейчас»/«⬆ Установить»
      проксировались на сервер — на рабочем месте с exe 1.0.61 писалось
      «Установлена последняя версия 1.0.62», и кнопка «Установить» обновляла
      СЕРВЕР, а не этот компьютер. При этом рабочее место обновляет свой exe
      само: updateLoop запускается и в режиме рабочего места (app.go). Теперь:
      apiLocal отдаёт local/update (GET — своё UpdateInfo, POST update/check,
      update/install — проверка и установка ЭТОГО компьютера), LOCAL_EP
      перенаправляет update/check и update/install на локальные эндпоинты,
      «О программе» на рабочем месте показывает «Обновления — этот компьютер
      (рабочее место)» со своей версией и строкой «Сервер: … — обновляется
      отдельно». Харнесс /tmp/crawl9.mjs (42 теста): T15 — карточка
      «этот компьютер», «Установлена» = версия своего exe, «Установить» уходит
      на local/update/install, а не на сервер.
- [x] Тосты обновления называли версию СЕРВЕРА (1.0.64): на рабочем месте
      «Проверить сейчас» писало «Обновлений нет: установлена последняя версия
      1.0.63» с версией сервера (S.st.version), а не своего exe; тост кнопки
      «⬆ Установить» («Загрузка обновления…») не говорил, что обновится этот
      компьютер. Теперь checkUpdateNow берёт own = версию СВОЕГО компьютера
      (S.local?.version в режиме рабочего места, иначе сервера), тост установки
      — «Загрузка обновления этого компьютера…», над `const ver` в views.about —
      комментарий, чей это номер. Харнесс /tmp/crawl10.mjs (47 тестов, T1–T16):
      T16 — на exe БЕЗ local/update (старый сервер-прокси) карточка остаётся
      честной («Установлена» = свой exe, видна причина HTTP 404, НЕТ лжи
      «установлена последняя»), «Проверить сейчас» при недоступном
      local/update/check тостит «Не удалось проверить обновления: HTTP 404»,
      а не «Обновлений нет». Урок: замыкание app.js держит исходный toast —
      тост в харнессе читать из DOM (.toast), перехват w.toast не работает.
- [x] Вкладка «Help me please» — заявки «позвать администратора» вне общего
      списка (1.0.65): владелец (скриншот агента SRV-1C): заявка
      пользователя попадает в общий список «Тревоги» и теряется среди проверок.
      Теперь: в «Тревогах» (страница, счётчик меню, плитки «Обзора», чипы,
      «Недавно устранённые», «Подтвердить все» — и серверный Ack("")) заявок нет;
      они на отдельной вкладке «🆘 Help me please» (#/helpme, счётчик меню
      «новых / всего», красный при новых): группировка по организациям
      (свежая организация сверху, внутри активные раньше закрытых), телефоны
      организации в шапке группы, карточки заявок со «✅ Выполнено» и
      «💬 Ответить на экране» как раньше. Телефон пользователя: на странице
      заявки (assist.html) обязательное поле («Укажите телефон…»), ввод
      нормализуется к международному формату (report.NormalizePhone: местные
      9 цифр 291234567 и межгород 80… → +375 29 123-45-67, полный +375… как
      есть, другие страны только с «+»; нераспознанный — отказ, заявка не
      занимает cooldown и очередь); телефон в Alert.CallPhone, в карточке —
      ссылка tel: + копирование, в Telegram (заявка и напоминание через 15 мин) —
      строка «📞 Телефон пользователя». Свой звуковой сигнал: assets.CallSound
      («динь-дон» 988→659 Гц, отличный от сирены/двойного гудка/восстановления):
      сервер играет при поступлении заявки (notifyLocked), рабочее место — при
      синхронизации state (remote.go), оба — даже в тихие часы (человек нажал
      кнопку — пропустить нельзя; al.Silent для заявок не ставится) и независимо
      от «Звук для предупреждений», но при включённом общем «Звуковой сигнал при
      сбое»; проверка сигнала — Настройки → «Уведомления и звук» → «▶ Заявка»
      (test/sound kind "call" и на сервере, и локально на рм). Инцидент заявка
      по-прежнему создаёт (комментарии, учёт времени работают). Харнесс
      /tmp/crawl11.mjs (35 проверок, T17): заявки не в «Тревогах», счётчики
      меню и плиток честные, группировка по организациям, tel-ссылка и
      копирование телефона, фильтры вкладки, «Заявок нет», счётчик после poll.
- [x] «💬 Сообщение пользователям» отвечало «not found» (1.0.66): владелец
      (скриншот окна «Сообщение пользователям „Ромашка"», красный тост
      «not found»): обработчик `apiClientMessage` (message.go, 1.0.48) существовал
      и тестировался, но МАРШРУТ `POST /api/clients/<id>/msg` в роутере
      (server.go) никогда не был зарегистрирован — кнопка «💬 Сообщение» на
      карточке клиента и «💬 Ответить на экране» в заявке всегда получали 404.
      Добавлен `case len(seg) == 3 && seg[0] == "clients" && seg[2] == "msg"`.
      Урок: точка входа без маршрута не ловится тестами обработчика — маршрут
      надо проверять через apiRouter (тест TestClientMsgRoute).
- [x] Пауза сигналов после обновления (1.0.66): владелец — «при обновлении
      программы и агентов отключение сигналов и уведомлений на время, пока не
      появится связь с теми, кто был на связи до обновления, но не более 5
      минут». Обновление кладёт мониторинг на десятки секунд — сыпались
      уведомления и звуки по проблемам, которых нет. Теперь (grace.go):
      InstallUpdate перед перезапуском пишет снимок «кто был на связи»
      (update-grace.json: агенты с LastSeen ≤ 2×AgentInterval+1 мин), новый
      процесс глушит уведомления (трей, звук, Telegram, эскалация, повтор
      сирены) для НОВЫХ тревог, пока все агенты снимка не отчитаются, но не
      дольше updateGraceMax (5 мин; снимок старее 10 мин не глушит вовсе).
      Сами тревоги поднимаются как обычно — панель и журнал честны. Заявки
      «позвать администратора» не глушатся никогда. Команда «⬆ Обновить»
      агенту ставит персональную паузу AgentRec.UpdateGrace (≤5 мин):
      checkAgentsOfflineLocked не поднимает «агент не выходит на связь»,
      отчёт агента снимает паузу. На рабочем месте (remoteLoop): уведомления
      «Нет связи с сервером» и звук — только когда сервера нет НЕПРЕРЫВНО
      remoteLossNotifyAfter (5 мин; раньше трей падал через ~12 с и звук
      через ~1 мин при каждом перезапуске сервера); «Связь с сервером
      восстановлена» и красная пилюля — как раньше. Тесты TestUpdateGraceLifecycle,
      TestAgentUpdateGrace.
- [x] Вкладка после обновления программы перезагружается сама (1.0.66):
      владелец — «при обновлении опять та же ошибка, которая ушла после
      переустановки» — это баннер 1.0.57 «Интерфейс этой вкладки устарел,
      нажмите Ctrl+F5»: после каждого обновления все открытые вкладки ждали
      Ctrl+F5 вручную. Теперь renderShell при staleUI (код вкладки старее
      запущенной программы) перезагружает вкладку сам: ОДИН раз на версию
      (sessionStorage «nm-ui-reload» — если новая страница снова устарела,
      зацикливания нет, остаётся баннер), и только без несохранённых правок
      (S.dirty). Харнесс /tmp/crawl12.mjs (8 проверок, T18): один reload на
      версию, страж не даёт цикла, свежая вкладка не перезагружается, при
      правках остаётся баннер, после сохранения правок перезагрузка работает.
- [x] Плашки «Сообщение пользователям» — только на серверах (1.0.67): владелец —
      «на эти плашки выводи только сервера». `apiClientMessage` (message.go) шлёт
      команду «msg» только агентам, которые не `agentIsPC` (pcrole.go: тип
      «сервер» вручную или Windows Server автоматически); если серверов нет —
      «нет серверов с агентом, которым можно показать сообщение (плашки выводятся
      только на серверы)». `apiAgentCommand` (actions.go) отклоняет «msg» для ПК
      с тем же объяснением. Тексты окон и подсказки в app.js обновлены.
      Тест `TestMsgAdminSignature` (подпись + ПК-фильтр).
- [x] Окно сообщения приходит «от администратора» (1.0.67): владелец — «Ответ
      должен быть от администратора, а не от netmonitor». Заголовок окна
      WTSSendMessage — «Сообщение администратора · <клиент>» (имя клиента из
      `Reply.Client` → `agent.SetMsgClient`, message_windows.go; без клиента —
      просто «Сообщение администратора»). В конец текста сервер дописывает, кто
      именно отправил: X-NM-User (рабочее место администратора, remote.go) →
      «— администратор <имя>» (apiClientMessage и apiAgentCommand); при отправке
      с самого сервера подписи нет. Тест `TestMsgAdminSignature`.
- [x] Пауза сигналов при обновлении без снимка (1.0.67): владелец — «после
      обновления на время установки уведомления не отключились». Снимок
      update-grace.json пишет только «⬆ Обновить» из самой программы
      (InstallUpdate, 1.0.66); установка вручную через Setup-установщик (и
      обновление с версии раньше 1.0.66) снимка не оставляла. Теперь при
      первом запуске новой версии (Settings.LastVersion ≠ текущей —
      `startupGrace` в New, grace.go) включается та же пауза: до связи со
      всеми, кто был на связи при прошлом запуске, но не дольше 5 минут;
      рабочим местам пауза не нужна (данные сервера). LastVersion пишется при
      каждом запуске. Тест `TestStartupGrace`.
- [x] «💬 На экран» на тревоге (1.0.69): владелец спросил «где писать
      клиенту?» — на тревоге кнопка 💬 оказалась комментарием для журнала
      работ, а написать пользователю компьютера было негде. Теперь на каждой
      активной тревоге с агентом кнопка «💬 На экран»: окно «Сообщение
      администратора» пользователю этого компьютера (за компьютером и в RDP;
      с 1.0.68 — и на рабочих машинах). Кнопка 💬 подписана «пользователю не
      показывается». Подпись цели тревоги честная: рабочий компьютер —
      «компьютер «PC02»», не «сервер» (alertTarget по `agent.pc`).
      «Что проверить» для ПК — свои шаги (ux.js RUNBOOKS: 4-й элемент —
      шаги для ПК, если агент — ПК): диск — Загрузки/корзина/%TEMP% и
      «💬 На экран» пользователю, без SQL и ESXi. Харнест /tmp/crawl22.mjs
      (T22, 13 проверок).
- [x] Клиентская Windows — всегда рабочий компьютер (1.0.68): владелец —
      «сделай определение по установленной системе: Windows 7, 10, 11 не могут
      быть сервером». pcrole.go `clientWinRe` (windows xp|vista|7|8|8.1|10|11)
      → `agentIsPC` = true, что бы ни было выбрано в «Тип компьютера» и даже
      если агент главный для своей сети (RelayPort) — из-за этого плашки
      «Сообщение пользователям» раньше уходили на ПК. Голое «Windows» без
      версии (старые тесты) ведёт себя по-старому — решает тип вручную.
      Рассылка из карточки клиента по-прежнему только на серверы.
      Тесты `TestWorkstationOffline`, `TestMsgAdminSignature`.
- [x] Уведомления пользователям PC — по решению администратора (1.0.68):
      владелец — «добавь возможность отправлять уведомления на PC для
      пользователей». Со страницы агента «💬 Сообщение пользователям» уходит
      на любой компьютер, включая рабочие машины (окно «Сообщение
      администратора», подпись администратора — как раньше); блокировка ПК
      из 1.0.67 снята.
- [x] «Есть проблема с PC» на карточке клиента (1.0.68): владелец — «не нужно
      его пихать на главный экран; при наведении на строку — список, где и что
      случилось, с переходом к проблемному PC». app.js `clientCard`: PC-узлы
      (kind pc) и PC-агенты больше не рисуются строками — их проблемы и
      тревоги складываются в одну строку «есть проблема с PC» (с числом) с
      выпадающим списком при наведении (имя ПК + «что случилось»: нет связи,
      ЦП/ОЗУ/диск, текст тревоги; повторные — «(+N)»), клик — на страницу
      проблемного PC. Строка ⚠ остаётся только для серверных тревог.
      Харнест /tmp/crawl21.mjs (T21, 15 проверок).
- [x] Подводный мир: день и ночь (1.0.67): владелец — «смена дня и ночи — ночь
      от заката до рассвета». sea.js `daylight()` по часам компьютера: ночь
      21:30…06:30, плавные сумерки шириной 1.5 ч с тёплым оттенком на закате и
      рассвете; цвет воды, яркость лучей (ночью «лунные» — слабее и холоднее),
      ночная вуаль с «лунным» столбом света (`nightOverlay`), экран сонара
      темнеет вместе с морем (`Sea.night()`, radar.js).
- [x] Подводный мир: звуки океана (1.0.67): владелец — «звуки океана — пение
      китов и тому подобное». radar.js Sonar: непрерывный прибой — фильтрованный
      «коричневый» шум с двумя медленными LFO «дыхания»; китовые стоны раз в
      16–42 с — синус с долгим глиссандо (вверх или вниз) + приглушённая октава,
      панорама случайная, через общий реверб «воды». Тот же выключатель звука и
      те же тихие часы, что у сонара; при mute уровень океана плавно → 0.
      Харнест /tmp/crawl20.mjs (11 проверок, T20).
- [x] Подводный мир: больше сцен нападения на дата-центр CSL (1.0.67): владелец —
      «больше сцен нападения на подводный дата-центр под названием CSL». sea.js
      `startOp` выбирает вид по весам: `plant` — классика (заряд → бой →
      обезвреживание/унос), `ambush` — перехватчик на линии (бой начинается
      сразу, таймер 📡), `siege` — попытка вскрыть капсулу резаком (таймер 🔧,
      искры резака), `hunt` — засада на одиночного водолаза (дуэль). Подписи
      таймера — `op.lbl` (💣/📡/🔧). Харнест /tmp/crawl19.mjs (15 проверок, T19):
      4 вида сцен, фазы доходят до конца.
- [x] Подводный мир: подлодка — перископ, подход и отход (1.0.67): владелец —
      «не только туда-обратно — всплывать на перископ для обзора местности,
      приближаться и удаляться». sea.js `subUpd` — конечный автомат: `cruise`
      (проход вдоль дна; масштаб периодически меняется — подходит к камере и
      отходит), `rise` (всплытие на перископную глубину), `scope` (7–11 с у
      поверхности: мачта выдвигается, головка медленно осматривает местность,
      кольца сонара), `dive`. Прожектор — только в круизе.
- [x] Подводный мир: водолазы погибают (1.0.67): владелец — «при нападении и
      стрельбе водолазы должны погибать». sea.js `knock`: второй гарпун
      смертелен для ОБЕИХ команд (`kill` — ружьё тонет, тело опускается на песок
      и лежит до конца сцены, крови нет). Сапёр выбыл — эстафету берёт следующий
      водолаз CSL.BY (фаза `dash`); заряд, который никто не успел обезвредить,
      взрывается у капсулы (обшивка выдерживает). Субтитры сообщают о гибели.


План владельца «Делай всё по порядку» (12 пунктов, 2026-12-04) — **выполнен полностью**: пункты 1–6 — в
релизах 1.0.44–1.0.49, пункты 7–12 — в PR #50 (1.0.50, коммиты 6c12cf9, 5244be9, 622b4f3, d37b3ce, e8a92aa).
Осталась только проверка владельцем на реальной Windows (см. ниже).
- [x] 1. **Устаревшие ОС и план модернизации** (`modernize.go`): срок поддержки Windows по сборке и редакции
      (`osLifecycle`, таблицы `win10Vers`, `win11Vers`, `win10LTSC`, `win11LTSC`, `serverVers` — даты Microsoft
      Lifecycle на декабрь 2026; новые версии дописывать туда), совместимость процессора с Windows 11 (`win11CPU`,
      эвристика по номеру модели), диски (S.M.A.R.T., износ, наработка HDD), память, прогноз места.
      `GET /api/modernize`, печатный план `GET /api/modernize/report?client=` (через `/print.js`), карточка в
      «Отчётах», строка «Поддержка ОС» на странице агента (`osLife` в `apiGetAgent`), поиск Ctrl+K.
      Тесты `TestOSLifecycle`, `TestWin11CPU`, `TestCPUShortDiskSize`, `TestModernizePlan`.
- [x] 2. **Обновления Windows**: агент (`winupdate.go`, `winupdate_windows.go`) раз в 6 ч — COM
      `Microsoft.Update.Session` (не установлено, безопасности, последняя установка по истории, WSUS, ошибка с
      расшифровкой кода); задание `wu-install` (`at=<unix>;reboot=0|1;warn=N`) хранится в `winupdate.json`,
      установка без драйверов и без запросов к пользователю, перезагрузка `shutdown /r /t` с предупреждением;
      после перезапуска агента «running» → ошибка, «rebooting» → выполнено; пропуск дольше 6 ч → «missed».
      Сервер (`admin/winupdate.go`): тревоги `wu` (WUDays, 0 — 45, 1000 — выкл.), `wuerr`, `wujob:<id>`, журнал по
      состояниям задания (`WUJobSeen`), группа «updates» в «Что мониторить» (и в `agent.iss`), удержание тревоги
      «не на связи» до часа после перезагрузки (`wuRebooting`), `GET /api/winupdates`, `POST /api/winupdates/install`
      (несколько агентов, `scan`, `cancel`), ближайшее окно обслуживания (`nextWindowStart`). Интерфейс — `web/updates.js`
      (карточка агента, окно установки, карточка «Отчётов»). Тесты `TestParseWUScan`, `TestParseWUArg`,
      `TestWUJob*`, `TestWUScanKeepsListOnError`, `TestWURunningInterrupted`, `TestWinUpdate*`, `TestNextWindowStart`.
- [x] 3. **Инвентаризация программ, запрещённые программы, активация** (`agent/software*.go`,
  `admin/software.go`, `web/software.js`):
  - агент раз в 6 ч (первый раз через 4 мин, команда `sw-scan`) снимает реестр Uninstall (HKLM 64/32 и HKU
    загруженных профилей; без SystemComponent, ParentKeyName и обновлений), активацию из `SoftwareLicensingProduct`
    и `OfficeSoftwareProtectionProduct` и имена запущенных процессов; результат хранится в `software.json`;
  - список уходит, только когда `SoftwareInv.Sum` не совпадает с `Reply.SoftwareSum`; без списка сервер берёт его
    из сохранённого отчёта (`keepSoftware`);
  - запреты: `Settings.SWBanned` + `Client.SWBanned` − `Client.SWAllowed`, подстрока имени программы или процесса
    без пробелов; тревоги `swban`, `act:windows`, `act:office` (группа `software` в `checkCats` и в установщике);
  - страница `#/software[/<запрос>]` (кнопка «📦 Программы» в «Инвентаризации», навигация подсвечивает
    «Инвентаризацию»), `/api/software`, `/api/software.csv`, карточка «📦 Программы» на странице агента, карточка
    «📦 Программы» в редактировании клиента, исключения клиента в «🔕 Исключениях», строка «📦 Найти программу
    «…»» в Ctrl+K;
  - тесты `TestParseSWScan`, `TestSWMonitorAttachAck`, `TestSoftwareBannedAndActivation`, `TestSoftwareAPI`,
    `TestSWLists`; jsdom: карточка, страница и поиск, экранирование.
- [x] 4. История входов. - [x] 5. Сообщение пользователям. - [x] 6. Кнопка «Позвать администратора».
- [x] 7. Учёт времени и акт (см. ниже). - [x] 8. Внешнее сканирование портов (см. ниже).
- [x] 9. Проверки домена (см. ниже). - [x] 10. Сертификаты в хранилищах Windows → «Сроки» (см. ниже).
- [x] 11. Автодействия по правилам (см. ниже). - [x] 12. Лицензия ESXi → «Сроки» (см. ниже).

- [ ] Проверить на реальном главном агенте: ярлыки у администратора (меню «Пуск» и рабочий стол, в том числе
      перенаправленный в OneDrive), их нет у обычного пользователя, общий ярлык 1.0.43 исчез; записи в agent.log.

Не проверено на настоящей Windows (в песочнице только Linux, вызовы Windows подменены в тестах): правило брандмауэра
и работа главного агента как службы, установка через ADMIN$ + WMI в реальной сети, локальная консоль (UAC, браузер),
создание ярлыков. Пункты «проверить у владельца» выше по-прежнему открыты.

Идеи на будущее (владелец не заказывал):
- [ ] Срок лицензии ESXi (vSphere LicenseManager, особенно Evaluation 60 дней) — автоматически в «Сроки».

## Горячие исправления (2026-12-06)

- [x] help.go не собирался (1.0.67, merge #73): в `helpApplyReportLocked`
      осталось `!hs.AbortBy` — `AbortBy` строка («user»/«»), оператор `!` на
      ней не определён; CI (vet/тесты/фаззинг) падал сразу после merge,
      релиз не собирался. Исправлено на `hs.AbortBy == ""` (семантика та же:
      первый отчёт о прерывании от пользователя ставит метку, повторные не
      перезаписывают). gofmt. Полные build/vet/test всех пакетов — ok.
