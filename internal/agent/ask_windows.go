//go:build windows

package agent

// Запрос согласия на удалённое управление (1.0.73): администратор просит
// доступ, агент показывает окно «Да / Нет» в сеансе вошедшего пользователя
// (WTSSendMessage, тот же механизм, что у «Сообщение пользователю», но с
// кнопками и захватом ответа). Выполняется только текст — на компьютере
// ничего не запускается. Ответ — «Да» из любого активного сеанса (консоль
// или RDP); «Нет», закрытие окна или таймаут — отказ.

import (
	"github.com/zigorminsk-debug/dashboard-client/internal/winapi"
)

// askTimeout: сколько секунд ждать ответа (окно закрывается само).
const askTimeout = 120

// askUsersAccess shows the Yes/No consent box in every active session.
// Returns (answered, yes): answered — хоть один сеанс дал явный ответ
// («Да» или «Нет»), yes — явное «Да». Отдельные ошибки сеансов (заблокирован,
// отключён) не мешают другим сеансам; если показать некому — answered=false.
func askUsersAccess(text string) (answered, yes bool, session uint32, user string) {
	ss, ok := winapi.Sessions()
	if !ok {
		return false, false, 0, ""
	}
	for _, s := range ss {
		if s.State != "active" {
			continue // отключённый сеанс не нажмёт кнопку
		}
		y, ans, err := winapi.AskMessage(s.ID, msgTitle(), text, askTimeout)
		if err != nil {
			continue
		}
		if y {
			return true, true, s.ID, s.User // bind consent to the session that answered
		}
		if ans {
			answered = true // явное «Нет» фиксируем, но продолжаем не нужно:
			return true, false, s.ID, s.User
		}
	}
	return false, false, 0, ""
}
