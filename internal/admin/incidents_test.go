package admin

import "testing"

// TestStripBrokenPsdiag — испорченные старым агентом строки «◆» вычищаются
// из инцидентов при загрузке; нормальные (новый агент) и путь скрипта —
// остаются.
func TestStripBrokenPsdiag(t *testing.T) {
	bad := "Антивирус обнаружил угрозы. Проверьте, удалена ли угроза.\n" +
		"🔍 PowerShell 4104: \ufffd\ufffd\ufffd Scriptblock (1 из 4): …\n" +
		"🔍 Расположение скрипта: C:\\Temp\\evil.ps1"
	want := "Антивирус обнаружил угрозы. Проверьте, удалена ли угроза.\n" +
		"🔍 Расположение скрипта: C:\\Temp\\evil.ps1"
	if got := stripBrokenPsdiag(bad); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	good := "текст\n🔍 PowerShell 4104: Создание текста Scriptblock (4 из 4):"
	if got := stripBrokenPsdiag(good); got != good {
		t.Fatalf("нормальная строка удалена: %q", got)
	}
	if got := stripBrokenPsdiag("просто текст"); got != "просто текст" {
		t.Fatalf("изменён чистый текст: %q", got)
	}
}
