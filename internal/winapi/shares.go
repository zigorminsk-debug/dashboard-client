package winapi

import "fmt"

// Share — общая папка компьютера (NetShareEnum: уровень 2 с путём, без прав — уровень 1).
type Share struct {
	Name   string
	Remark string
	Path   string // локальный путь (только при правах администратора на компьютере)
	Type   uint32 // STYPE_*: 0 — диск, 1 — принтер, 3 — IPC; 0x80000000 — служебная (C$, IPC$)
}

// Share types (lmshare.h).
const (
	ShareDisk    = 0
	SharePrinter = 1
	ShareIPC     = 3
	ShareSpecial = 0x80000000
)

// ShareError — код NET_API_STATUS / Win32 ошибки опроса общих папок.
type ShareError struct{ Code uint32 }

func (e *ShareError) Error() string {
	switch e.Code {
	case 5:
		return "доступ запрещён (нет прав на список общих папок)"
	case 53:
		return "сетевой путь не найден"
	case 1219:
		return "конфликт учётных данных с уже открытым подключением"
	case 1326:
		return "неверное имя пользователя или пароль"
	case 2114:
		return "служба «Сервер» не запущена"
	}
	return fmt.Sprintf("ошибка %d", e.Code)
}

// UserShare: обычная папка с файлами — не служебная (C$, ADMIN$, IPC$) и не
// принтер.
func (s Share) UserShare() bool {
	return s.Type&ShareSpecial == 0 && s.Type&0xff == ShareDisk
}
