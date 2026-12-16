package admin

import "testing"

// Пути контроля из textarea настроек: перевод строки, ';' и пустые строки.
func TestSplitWatchPaths(t *testing.T) {
	got := splitWatchPaths("C:\\Windows\\Temp\\iis.exe\r\ntsched:\\Mysal;  reg:\\HKLM\\X:Actions  \n\n")
	want := []string{`C:\Windows\Temp\iis.exe`, `tsched:\Mysal`, `reg:\HKLM\X:Actions`}
	if len(got) != len(want) {
		t.Fatalf("splitWatchPaths: %d путей (%q), ждали %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("путь %d = %q, ждали %q", i, got[i], want[i])
		}
	}
	if splitWatchPaths("  \n ; ") != nil {
		t.Errorf("пустые строки должны дать nil")
	}
}

// Угроза Kind "watch" должна иметь заголовок и совет в журнале тревог.
func TestWatchHeadAdvice(t *testing.T) {
	if threatHead("watch") == "" {
		t.Error("threatHead(\"watch\") пустой")
	}
	if threatAdvice("watch") == "" {
		t.Error("threatAdvice(\"watch\") пустой")
	}
}
