package report

import "time"

// Контроль локальной сети (1.0.309): новые устройства, попытки доступа к
// общим папкам и подбор паролей к ресурсам сети изнутри. Включается в
// Zentrix CSL для выбранных организаций (раздел «Контроль сети»).
//
//   - Агенты Windows (полная версия) организации читают журнал Security:
//     доступ к выбранным общим папкам (5140), отказы в доступе к ним (5145,
//     «Аудит отказа»), неудачные сетевые входы (4625), неудачная
//     предварительная проверка Kerberos на контроллерах домена (4771),
//     блокировки учётных записей (4740) и очистку журнала (1102). События
//     группируются по часу (кто, откуда, куда) и уходят с отчётом
//     (Report.NetGuard), пока Zentrix CSL их не примет.
//   - Zentrix CSL добавляет события сети (новое устройство, адрес перешёл к
//     другому устройству, новая или удалённая общая папка), поднимает
//     тревоги и передаёт всё «хранящему» агенту — главному агенту сети
//     (Reply.NetGuardStore). Тот пишет журнал по дням в
//     %ProgramData%\NetMonitorAgent\netguard и хранит 90–365 дней.
//   - Отчёт для расследования строится по запросу: Zentrix CSL присылает
//     условия (Reply.NetGuardQuery), хранящий агент отбирает события за период
//     со сводками и отвечает Report.NetGuardData.

// NetGuard event kinds.
const (
	NGShareAccess = "share-access" // подключение к общей папке (5140)
	NGShareDeny   = "share-deny"   // отказ в доступе к общей папке или файлу в ней (5145, отказ)
	NGLogonFail   = "logon-fail"   // неудачный сетевой вход (4625 тип 3/8/10) или Kerberos (4771)
	NGLockout     = "lockout"      // учётная запись заблокирована (4740)
	NGLogCleared  = "log-cleared"  // журнал безопасности очищен (1102)
	NGDeviceNew   = "device-new"   // новое устройство в сети (сканирование, Zentrix CSL)
	NGDeviceMAC   = "device-mac"   // адрес IP перешёл к другому устройству (другой MAC)
	NGShareNew    = "share-new"    // на сервере появилась общая папка
	NGShareGone   = "share-gone"   // общая папка удалена
)

// NetGuardKeepMin / NetGuardKeepMax: срок хранения журнала на хранящем агенте.
const (
	NetGuardKeepMin = 90
	NetGuardKeepMax = 365
)

// NetGuardEvent — событие журнала контроля сети. Одинаковые события одного
// часа (вид, кто, откуда, куда) агент складывает в одно с Count.
type NetGuardEvent struct {
	ID    string    `json:"id"`
	T     time.Time `json:"t"`              // первое событие
	Last  time.Time `json:"last,omitempty"` // последнее (если их несколько)
	Count int       `json:"n,omitempty"`    // сколько одинаковых (0 = 1)
	Kind  string    `json:"k"`
	Sev   string    `json:"sev,omitempty"`   // info | warning | critical (ставит Zentrix CSL)
	Host  string    `json:"host,omitempty"`  // компьютер, где произошло (сервер с папкой)
	Agent string    `json:"agent,omitempty"` // ID агента в Zentrix CSL
	User  string    `json:"user,omitempty"`  // учётная запись
	IP    string    `json:"ip,omitempty"`    // откуда (адрес в сети)
	WS    string    `json:"ws,omitempty"`    // имя компьютера, откуда (если известно)
	Share string    `json:"share,omitempty"` // общая папка
	Path  string    `json:"path,omitempty"`  // файл или папка внутри неё
	MAC   string    `json:"mac,omitempty"`
	Text  string    `json:"text,omitempty"` // пояснение (причина отказа, производитель…)
}

// N — число событий (Count, минимум 1).
func (e NetGuardEvent) N() int {
	if e.Count < 1 {
		return 1
	}
	return e.Count
}

// NetGuardCfg — настройка контроля для агента (Reply.NetGuard; nil — выключен).
type NetGuardCfg struct {
	On bool `json:"on"`
	// Shares: общие папки ЭТОГО компьютера под контролем доступа (имена).
	Shares []string `json:"shares,omitempty"`
	// Audit: агент сам включает нужный аудит Windows (доступ к общим папкам,
	// отказ в подробном доступе к ним, неудачные входы). false — политика
	// задаётся групповой политикой домена, агент её не трогает.
	Audit bool `json:"audit,omitempty"`
}

// NetGuardShare — общая папка: своя (Local) или найденная в сети.
type NetGuardShare struct {
	Host   string `json:"host"`           // имя компьютера или адрес
	IP     string `json:"ip,omitempty"`   // адрес (найденные в сети)
	Name   string `json:"name"`           // имя папки
	Path   string `json:"path,omitempty"` // путь на диске (только свои)
	Remark string `json:"remark,omitempty"`
	Local  bool   `json:"local,omitempty"`
}

// NetGuardReport — данные контроля с отчётом агента.
type NetGuardReport struct {
	Events  []NetGuardEvent `json:"events,omitempty"`
	Dropped int             `json:"dropped,omitempty"` // не поместилось в очередь агента (потеряно)
	// Shares: общие папки этого компьютера (при каждом чтении журнала).
	Shares   []NetGuardShare `json:"shares,omitempty"`
	SharesAt time.Time       `json:"sharesAt,omitempty"`
	// Audit: состояние аудита Windows — подкатегория → настройка, как её
	// печатает auditpol (на языке системы).
	Audit  map[string]string `json:"audit,omitempty"`
	ReadAt time.Time         `json:"readAt,omitempty"` // последнее чтение журнала
	Err    string            `json:"err,omitempty"`
}

// NetGuardStoreReq — события для записи в журнал хранящего агента.
// Повторяется с тем же ID, пока агент не подтвердит запись.
type NetGuardStoreReq struct {
	ID    string          `json:"id"`
	Keep  int             `json:"keep"` // дней хранения
	Items []NetGuardEvent `json:"items,omitempty"`
}

// NetGuardStoreState — состояние журнала на хранящем агенте.
type NetGuardStoreState struct {
	Ack    string    `json:"ack,omitempty"` // ID последней записанной пачки
	Days   int       `json:"days"`          // файлов (дней) в журнале
	Size   int64     `json:"size"`          // байт
	Oldest string    `json:"oldest,omitempty"`
	Keep   int       `json:"keep,omitempty"`
	Path   string    `json:"path,omitempty"`
	At     time.Time `json:"at"`
	Err    string    `json:"err,omitempty"`
}

// NetGuardQuery — условия отчёта (Reply.NetGuardQuery).
type NetGuardQuery struct {
	ID    string    `json:"id"`
	From  time.Time `json:"from"`
	To    time.Time `json:"to"`
	Q     string    `json:"q,omitempty"` // поиск по всем полям
	Kind  string    `json:"kind,omitempty"`
	User  string    `json:"user,omitempty"`
	IP    string    `json:"ip,omitempty"`
	Share string    `json:"share,omitempty"`
	Host  string    `json:"host,omitempty"`
	Max   int       `json:"max,omitempty"` // событий в ответе, новые первыми
}

// NetGuardTop — строка сводки «кто / откуда / куда».
type NetGuardTop struct {
	Key  string         `json:"key"`
	N    int            `json:"n"`
	K    map[string]int `json:"k,omitempty"` // по видам
	Last time.Time      `json:"last"`
}

// NetGuardData — ответ на запрос отчёта.
type NetGuardData struct {
	ID        string                    `json:"id"`
	From      time.Time                 `json:"from"`
	To        time.Time                 `json:"to"`
	Total     int                       `json:"total"`  // событий (с учётом Count)
	Matched   int                       `json:"rows"`   // записей под условия
	Items     []NetGuardEvent           `json:"items"`  // новые первыми, не больше Max
	Truncated bool                      `json:"trunc"`  // записей больше, чем Items
	Kinds     map[string]int            `json:"kinds"`  // вид → событий
	ByDay     map[string]map[string]int `json:"byDay"`  // ГГГГ-ММ-ДД → вид → событий
	ByHour    [24]int                   `json:"byHour"` // час суток (время сервера)
	Users     []NetGuardTop             `json:"users,omitempty"`
	IPs       []NetGuardTop             `json:"ips,omitempty"`
	Shares    []NetGuardTop             `json:"shares,omitempty"`
	Hosts     []NetGuardTop             `json:"hosts,omitempty"`
	Store     *NetGuardStoreState       `json:"store,omitempty"`
	Err       string                    `json:"err,omitempty"`
}

// NetGuardScanReq — «опросить общие папки»: свои (всегда) и компьютеров
// сети (Hosts — адреса с открытым портом 445 по последнему сканированию).
type NetGuardScanReq struct {
	ID    string   `json:"id"`
	Hosts []string `json:"hosts,omitempty"`
}

// NetGuardScan — ответ на опрос общих папок.
type NetGuardScan struct {
	ID     string          `json:"id"`
	Shares []NetGuardShare `json:"shares"`
	Errors []string        `json:"errors,omitempty"` // «10.0.0.5: доступ запрещён»
}
