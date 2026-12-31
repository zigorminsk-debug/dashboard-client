package report

import "time"

// Hardware is the state of a physical server read from outside the
// operating system (1.0.20, package hw): VMware ESXi (vSphere API), a BMC
// over Redfish (iDRAC, iLO, XCC, Supermicro) or SSH with the RAID utilities
// of the vendor (storcli / perccli / ssacli, mdadm). A Windows VM does not
// see the physical disks behind the RAID controller of its host — this does.
//
// Status of every element: "ok", "warning", "critical" or "unknown".
type Hardware struct {
	Source  string `json:"source"`            // esxi | redfish | ssh
	Product string `json:"product,omitempty"` // «VMware ESXi 7.0.3 build-…», «iDRAC 9 6.10», «storcli 007.2310»
	Host    string `json:"host,omitempty"`    // host name reported by the device
	Vendor  string `json:"vendor,omitempty"`
	Model   string `json:"model,omitempty"`
	Serial  string `json:"serial,omitempty"`
	// Overall: the device's own summary (ESXi overallStatus, Redfish
	// Status.HealthRollup).
	Overall     string         `json:"overall,omitempty"`
	Controllers []HWController `json:"controllers,omitempty"`
	Volumes     []HWVolume     `json:"volumes,omitempty"`
	Disks       []HWDisk       `json:"disks,omitempty"`
	Sensors     []HWSensor     `json:"sensors,omitempty"`
	Datastores  []HWDatastore  `json:"datastores,omitempty"`
	VMs         []HWVM         `json:"vms,omitempty"`
	// Процессоры и их распределение на ВМ (ESXi, 1.0.178): физический запас
	// (сокеты/ядра/потоки, такт) и потребление хоста сейчас (summary.quickStats);
	// по ВМ — назначенные vCPU (config.hardware) и их потребление. Поля
	// omitempty: источники без этого (Redfish, SSH) шлют отчёт как раньше.
	CPUModel      string `json:"cpuModel,omitempty"`
	CPUSockets    int    `json:"cpuSockets,omitempty"`
	CPUCores      int    `json:"cpuCores,omitempty"`
	CPUThreads    int    `json:"cpuThreads,omitempty"`
	CPUMhz        int    `json:"cpuMhz,omitempty"`        // такт одного ядра, МГц
	CPUReserveMhz int    `json:"cpuReserveMhz,omitempty"` // запас: Σ (ядра × такт)
	CPUUsageMHz   int    `json:"cpuUsageMhz,omitempty"`   // потребление хоста сейчас, МГц
	// Память и физические сетевые карты (ESXi/vCenter, 1.0.212): установлено
	// и занято сейчас (summary.hardware.memorySize, quickStats.
	// overallMemoryUsage), карты — config.network.pnic (Speed 0 = линка нет).
	MemoryMB      int         `json:"memoryMB,omitempty"`
	MemoryUsageMB int         `json:"memoryUsageMB,omitempty"`
	Nics          []HWNic     `json:"nics,omitempty"`
	Licenses      []HWLicense `json:"licenses,omitempty"`
	// Материнская плата, BIOS, шасси и модули памяти (1.0.285). ESXi:
	// hardware.biosInfo, IPMI FRU («esxcli hardware ipmi fru list»), CIM
	// OMC_Card / OMC_PhysicalMemory; Redfish: BiosVersion, Chassis, Memory.
	// У vCenter с несколькими хостами не заполняется (как Vendor / Model).
	Board *HWBoard `json:"board,omitempty"`
	DIMMs []HWDimm `json:"dimms,omitempty"`
	// Events — журнал оборудования BMC (iDRAC SEL, iLO IML): предупреждения
	// и аварии за 7 дней (Redfish, 1.0.273; ESXi FetchSystemEventLog —
	// 1.0.275); EventsRead — журнал прочитан.
	Events     []HWEvent `json:"events,omitempty"`
	EventsRead bool      `json:"eventsRead,omitempty"`
	// Notes explain missing data («ESXi does not report the RAID: no CIM
	// provider of the vendor …»).
	Notes []string `json:"notes,omitempty"`
	// Pin: the TLS certificate fingerprint (SHA-256, hex) or the SSH host
	// key seen — remembered on the first poll, then required.
	Pin         string    `json:"pin,omitempty"`
	CollectedAt time.Time `json:"collectedAt"`
}

// HWBoard — материнская плата, BIOS и шасси (1.0.285). Заглушки
// производителя («To be filled by O.E.M.», «Default string», «0123456789»,
// «Super Server» у Supermicro) в поля не попадают: модель системы с
// заглушкой убирается из Hardware.Model, а исходный текст остаётся в
// StubModel / StubSerial, чтобы показать «не заполнено производителем».
// SerialFromBoard — Hardware.Serial взят с платы (серийник системы —
// заглушка или пуст).
type HWBoard struct {
	Vendor          string   `json:"vendor,omitempty"`
	Model           string   `json:"model,omitempty"` // X12DPi-NT6, 0PHYDR …
	Serial          string   `json:"serial,omitempty"`
	Part            string   `json:"part,omitempty"`    // партномер
	Version         string   `json:"version,omitempty"` // ревизия
	Product         string   `json:"product,omitempty"` // модель системы по IPMI FRU
	BIOSVendor      string   `json:"biosVendor,omitempty"`
	BIOSVersion     string   `json:"biosVersion,omitempty"`
	BIOSDate        string   `json:"biosDate,omitempty"` // ГГГГ-ММ-ДД
	ChassisModel    string   `json:"chassisModel,omitempty"`
	ChassisSerial   string   `json:"chassisSerial,omitempty"`
	AssetTag        string   `json:"assetTag,omitempty"`
	UUID            string   `json:"uuid,omitempty"`
	StubModel       string   `json:"stubModel,omitempty"`
	StubSerial      string   `json:"stubSerial,omitempty"`
	SerialFromBoard bool     `json:"serialFromBoard,omitempty"`
	Sources         []string `json:"sources,omitempty"` // «vSphere», «IPMI FRU», «CIM», «Redfish»
}

// ModelOrBoard — модель системы, а если она не заполнена производителем —
// «плата <модель платы>» (1.0.285): для инвентаризации и заказов.
func (h *Hardware) ModelOrBoard() string {
	if h == nil {
		return ""
	}
	if h.Model == "" && h.Board != nil && h.Board.Model != "" {
		return "плата " + h.Board.Model
	}
	return h.Model
}

// HWDimm — модуль памяти (1.0.285): CIM OMC_PhysicalMemory (ESXi) или
// Redfish Memory. Status — «ok», «warning», «critical» или «unknown».
type HWDimm struct {
	Slot     string `json:"slot"`
	SizeMB   int    `json:"sizeMB,omitempty"`
	Type     string `json:"type,omitempty"` // DDR4, DDR5 …
	SpeedMHz int    `json:"speedMHz,omitempty"`
	Vendor   string `json:"vendor,omitempty"`
	Part     string `json:"part,omitempty"`
	Serial   string `json:"serial,omitempty"`
	Status   string `json:"status,omitempty"`
}

// HWNic is a physical network interface of a host (ESXi config.network.pnic).
type HWNic struct {
	Host   string `json:"host,omitempty"` // хост (vCenter с несколькими хостами)
	Device string `json:"device"`         // vmnic0 …
	MAC    string `json:"mac,omitempty"`
	Speed  int    `json:"speed,omitempty"` // Мбит/с; 0 — линка нет
}

// HWController is a RAID / storage controller (with its cache battery).
type HWController struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Model    string `json:"model,omitempty"`
	Firmware string `json:"firmware,omitempty"`
	Status   string `json:"status"`
	State    string `json:"state,omitempty"`
	// Battery: the cache battery / capacitor (BBU, CacheVault, Smart
	// Storage Battery); empty = not reported.
	Battery       string `json:"battery,omitempty"`
	BatteryStatus string `json:"batteryStatus,omitempty"`
	// Подробности батареи / конденсатора кэша (storcli / perccli
	// «/cX/bbu show all», «/cX/cv show all», 1.0.272); нули и пустые
	// строки — контроллер этого не сообщил.
	// BatChargePct — заряд BBU (Relative State of Charge) или ёмкость
	// конденсатора CacheVault (Capacitance), %; BatHealthPct — полная
	// ёмкость BBU от проектной (Full Charge / Design Capacity), %, — износ;
	// BatReplace — контроллер требует замену (Replacement required, Pack
	// is about to fail, Battery Pack Missing); BatLearn — калибровка (learn
	// cycle): «идёт», «таймаут» или «ошибка: …»; BatNextLearn — следующая
	// калибровка; BatTempC — температура батареи.
	BatChargePct int    `json:"batChargePct,omitempty"`
	BatHealthPct int    `json:"batHealthPct,omitempty"`
	BatReplace   bool   `json:"batReplace,omitempty"`
	BatLearn     string `json:"batLearn,omitempty"`
	BatNextLearn string `json:"batNextLearn,omitempty"`
	BatTempC     int    `json:"batTempC,omitempty"`
	// WriteThrough — логические диски этого контроллера, которые сейчас
	// пишут без кэша (WT в текущей политике storcli «Cache»), хотя батарея
	// кэша есть: обычно контроллер сам отключил кэш записи из-за батареи.
	WriteThrough []string `json:"writeThrough,omitempty"`
	// Фоновые проверки контроллера (storcli / perccli «show patrolread»,
	// «show cc», 1.0.273); Tasks — данные прочитаны. Patrol Read читает
	// все диски и заранее переназначает плохие сектора, Consistency Check
	// сверяет чётность / зеркало массива. Mode — Auto / Manual / Disabled
	// (CC — Concurrent / Sequential / Disabled), State — Active / Stopped /
	// Paused, Iter — сколько проходов выполнено (сервер следит за ростом),
	// Next — следующий запуск, DelayH — период, часов.
	Tasks        bool   `json:"tasks,omitempty"`
	PatrolMode   string `json:"patrolMode,omitempty"`
	PatrolState  string `json:"patrolState,omitempty"`
	PatrolIter   int    `json:"patrolIter,omitempty"`
	PatrolNext   string `json:"patrolNext,omitempty"`
	PatrolDelayH int    `json:"patrolDelayH,omitempty"`
	CCMode       string `json:"ccMode,omitempty"`
	CCState      string `json:"ccState,omitempty"`
	CCIter       int    `json:"ccIter,omitempty"`
	CCNext       string `json:"ccNext,omitempty"`
	CCDelayH     int    `json:"ccDelayH,omitempty"`
	// Blind — RAID-контроллер виден (ESXi: config.storageDevice.
	// hostBusAdapter), а состояние его массивов и дисков не получено ни
	// одним способом (1.0.275): отказ диска останется незамеченным. Status
	// такого контроллера — «unknown», в State — что поставить.
	Blind bool `json:"blind,omitempty"`
}

// HWEvent — запись журнала оборудования BMC (iDRAC SEL, iLO IML / IEL;
// Redfish LogServices, 1.0.273): только «Warning» и «Critical» за 7 дней,
// новые первыми.
type HWEvent struct {
	ID       string    `json:"id,omitempty"`
	Time     time.Time `json:"time"`
	Severity string    `json:"severity"` // warning | critical
	Message  string    `json:"message"`
	Sensor   string    `json:"sensor,omitempty"` // SensorType / MessageId
	Log      string    `json:"log,omitempty"`    // SEL, IML…
}

// HWVolume is a logical drive (RAID array).
type HWVolume struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	RAID   string `json:"raid,omitempty"` // RAID1, RAID5, RAID10 …
	Size   uint64 `json:"size,omitempty"` // bytes
	Status string `json:"status"`
	State  string `json:"state,omitempty"` // Optimal, Degraded, Rebuilding …
}

// HWDisk is a physical drive.
type HWDisk struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Slot     string `json:"slot,omitempty"`
	Model    string `json:"model,omitempty"`
	Serial   string `json:"serial,omitempty"`
	Size     uint64 `json:"size,omitempty"`
	Media    string `json:"media,omitempty"` // HDD | SSD
	Status   string `json:"status"`
	State    string `json:"state,omitempty"` // Online, Failed, Rebuilding, Hot spare …
	LifeLeft int    `json:"lifeLeft"`        // SSD resource left, %; -1 = unknown
	// Predicted: the drive itself predicts a failure (S.M.A.R.T. trip,
	// «Predictive Failure»).
	Predicted bool `json:"predicted,omitempty"`
	TempC     int  `json:"tempC,omitempty"`
	// Счётчики ошибок диска в RAID-контроллере (storcli / perccli, 1.0.271):
	// ErrCounts — счётчики прочитаны (без него нули — «нет данных»).
	// MediaErrors — ошибки носителя (нечитаемые сектора), OtherErrors —
	// прочие (сбросы, интерфейс), PredCount — срабатывания Predictive
	// Failure. Сервер следит за их ростом (disktrend.go).
	ErrCounts   bool  `json:"errCounts,omitempty"`
	MediaErrors int64 `json:"mediaErr,omitempty"`
	OtherErrors int64 `json:"otherErr,omitempty"`
	PredCount   int64 `json:"predCount,omitempty"`
}

// HWSensor is a temperature, fan, power supply, memory or CPU element.
type HWSensor struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"` // temperature | fan | power | voltage | memory | cpu | other
	Value  string `json:"value,omitempty"`
	Status string `json:"status"`
	// Role уточняет назначение датчика, если источник его сообщает
	// (Redfish, 1.0.272): «inlet» — температура воздуха на входе сервера
	// (PhysicalContext Intake / Room), «psu» — блок питания,
	// «redundancy» — резервирование блоков питания (Power.Redundancy).
	// Пусто — сервер определяет по названию датчика.
	Role string `json:"role,omitempty"`
}

// HWDatastore is a VMware datastore (also turned into a disk of the report:
// free space alerts and the fill forecast work for it as for a volume).
type HWDatastore struct {
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"`
	Capacity uint64 `json:"capacity"`
	Free     uint64 `json:"free"`
	OK       bool   `json:"ok"` // accessible
}

// HWVM is a virtual machine on the ESXi host. UUID is the BIOS UUID — the
// same value the Zentrix CSL agent inside the VM reports as HardwareUUID, so
// the VM is linked to its agent.
type HWVM struct {
	Name     string    `json:"name"`
	UUID     string    `json:"uuid,omitempty"`
	Power    string    `json:"power,omitempty"` // poweredOn | poweredOff | suspended
	Host     string    `json:"host,omitempty"`  // ESXi host (vCenter)
	Snapshot time.Time `json:"snapshot,omitempty"`
	// Snapshot: the time of the oldest snapshot (old snapshots grow and fill
	// the datastore).
	// Распределение процессоров (ESXi, 1.0.178): сколько vCPU назначено ВМ
	// (config.hardware.numCPU), сколько она потребляет сейчас
	// (summary.quickStats.overallCpuUsage, МГц) и назначено ОЗУ (МБ).
	VCPU        int `json:"vcpu,omitempty"`
	CPUUsageMHz int `json:"cpuMhz,omitempty"`
	MemMB       int `json:"memMB,omitempty"`
	// Снимки (1.0.179): Consolidate — ESXi просит консолидацию (удаление
	// снимка не слилось в основной диск — «зависшие» снимки: диск ВМ
	// тормозит, при нехватке места ВМ остановится), Snaps — снимки поимённо
	// (до 10, от корневых к вложенным).
	Consolidate bool     `json:"consolidate,omitempty"`
	Snaps       []HWSnap `json:"snaps,omitempty"`
	// Давление памяти хоста на ВМ (1.0.183): balloon и swap — МБ, которые
	// ESXi отобрал у ВМ (ballooning) или выгрузил в файл подкачки хоста:
	// внутри Windows память «в норме», а хост уже душит ВМ — главный
	// признак «Windows тормозит, ресурсы вроде назначены».
	BalloonMB int `json:"balloonMB,omitempty"`
	SwapMB    int `json:"swapMB,omitempty"`
	// Память ВМ на хосте (1.0.299) — как CPUUsageMHz для процессора:
	// HostMemMB — сколько физической памяти хоста ВМ занимает сейчас
	// (summary.quickStats.hostMemoryUsage, «Consumed»), GuestMemMB —
	// активная память гостя по оценке ESXi (guestMemoryUsage, «Active»),
	// HostRAMMB — установленная память хоста, на котором работает ВМ (у
	// vCenter с несколькими хостами — её хоста, а не сумма).
	HostMemMB  int `json:"hostMemMB,omitempty"`
	GuestMemMB int `json:"guestMemMB,omitempty"`
	HostRAMMB  int `json:"hostRamMB,omitempty"`
	// GuestIP — адрес гостевой ОС по VMware Tools (guest.ipAddress, 1.0.303);
	// без Tools — пусто, панель берёт адрес у агента внутри ВМ.
	GuestIP string `json:"guestIp,omitempty"`
}

// HWSnap is a snapshot of an ESXi VM by name (1.0.179).
type HWSnap struct {
	Name    string    `json:"name"`
	Created time.Time `json:"created"`
}

// HWProbe asks the agent to poll the hardware of a device in the local
// network (agents 1.0.20+). It carries the login, so the server sends it
// only to agents connected over TLS.
type HWProbe struct {
	Kind     string `json:"kind"` // esxi | redfish | ssh
	Address  string `json:"address"`
	Port     int    `json:"port,omitempty"`
	User     string `json:"user"`
	Password string `json:"password"`
	Pin      string `json:"pin,omitempty"`
	Every    int    `json:"every,omitempty"` // seconds between polls
}

// HWLicense — лицензия ESXi/vCenter из vSphere LicenseManager: постоянный ключ
// (Eval=false, срока нет) или пробный режим с датой окончания (Eval=true,
// обычно 60 дней с установки).
type HWLicense struct {
	Name    string    `json:"name,omitempty"`
	Key     string    `json:"key,omitempty"`
	Eval    bool      `json:"eval,omitempty"`
	Expires time.Time `json:"expires,omitempty"`
}
