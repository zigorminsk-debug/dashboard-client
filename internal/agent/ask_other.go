//go:build !windows

package agent

// Запрос согласия на удалённое управление (1.0.73) — не-Windows реализация:
// показать вопрос некому (сборка для тестов). Согласие никогда не даётся.

func askUsersAccess(text string) (answered, yes bool, session uint32, user string) {
	return false, false, 0, ""
}
