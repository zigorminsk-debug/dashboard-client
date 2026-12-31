package admin

// Скрытые заметки оборудования (1.0.304), просьба владельца: «сделай кнопку
// ок которая больше не будет выводить это уведомление так как я не могу
// ничего больше настроить… такая ситуация может быть на любом клиенте».
//
// Заметки «ℹ» страницы оборудования (Hardware.Notes: нет CIM-провайдера,
// контроллер без состояния дисков, нет прав на CIM / SEL…) — подсказки, не
// тревоги. Кнопка «✓ OK, больше не показывать» заносит ПОДПИСЬ заметки в
// Settings.HWNotesHidden — для всех хостов всех клиентов. Подпись — хвост
// текста (до 100 знаков, цифры → #): адрес хоста и модель контроллера
// стоят в начале заметки и в подпись не попадают, а постоянная часть
// (что делать) — в конце. Вернуть — «Скрытые заметки» на странице
// оборудования. Тревоги (сломанный диск, массив) этим не скрываются.

import (
	"crypto/sha1"
	"encoding/hex"
	"net/http"
	"strings"
	"time"
	"unicode"
)

// HWNoteHidden — одна скрытая заметка оборудования.
type HWNoteHidden struct {
	Sig  string    `json:"sig"`
	Text string    `json:"text"` // пример текста — для списка «Скрытые заметки»
	At   time.Time `json:"at"`
}

// hwNote — заметка для страницы оборудования с подписью для кнопки «OK».
type hwNote struct {
	Text string `json:"text"`
	Sig  string `json:"sig"`
}

const hwNoteTail = 100

func hwNoteSig(text string) string {
	t := strings.ToLower(strings.TrimSpace(text))
	if t == "" {
		return ""
	}
	// «172.29.0.32: …», «esx01.local: …» — адрес хоста в начале
	if i := strings.Index(t, ": "); i > 0 && i < 80 && !strings.ContainsAny(t[:i], " \t") {
		t = t[i+2:]
	}
	var b strings.Builder
	space := false
	for _, r := range t {
		switch {
		case unicode.IsDigit(r):
			r = '#'
		case unicode.IsSpace(r):
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		space = false
		b.WriteRune(r)
	}
	rs := []rune(strings.TrimSpace(b.String()))
	if len(rs) > hwNoteTail {
		rs = rs[len(rs)-hwNoteTail:]
	}
	h := sha1.Sum([]byte(string(rs)))
	return "n:" + hex.EncodeToString(h[:8])
}

// hwNotesLocked: видимые заметки записи оборудования (скрытые убраны).
func (a *App) hwNotesLocked(r *AgentRec) []hwNote {
	if r == nil || r.Report == nil || r.Report.Hardware == nil {
		return nil
	}
	hidden := map[string]bool{}
	for _, h := range a.data.Settings.HWNotesHidden {
		hidden[h.Sig] = true
	}
	out := []hwNote{}
	for _, n := range r.Report.Hardware.Notes {
		sig := hwNoteSig(n)
		if sig == "" || hidden[sig] {
			continue
		}
		out = append(out, hwNote{Text: n, Sig: sig})
	}
	return out
}

// apiHWNotes: GET hw-notes/hidden — список; POST hw-notes/hide {text} —
// скрыть заметку для всех хостов; POST hw-notes/unhide {sig} — вернуть.
func (a *App) apiHWNotes(w http.ResponseWriter, r *http.Request, op string) {
	if op == "hidden" {
		a.mu.RLock()
		out := append([]HWNoteHidden{}, a.data.Settings.HWNotesHidden...)
		a.mu.RUnlock()
		writeJSON(w, map[string]interface{}{"items": out})
		return
	}
	var req struct {
		Text string `json:"text"`
		Sig  string `json:"sig"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	switch op {
	case "hide":
		sig := hwNoteSig(req.Text)
		if sig == "" {
			writeErr(w, 400, "пустая заметка")
			return
		}
		for _, h := range a.data.Settings.HWNotesHidden {
			if h.Sig == sig {
				writeJSON(w, map[string]interface{}{"ok": true, "sig": sig})
				return
			}
		}
		if len(a.data.Settings.HWNotesHidden) >= 200 {
			writeErr(w, 400, "скрыто уже 200 заметок — верните ненужные в «Скрытые заметки»")
			return
		}
		a.data.Settings.HWNotesHidden = append(a.data.Settings.HWNotesHidden,
			HWNoteHidden{Sig: sig, Text: trimRunes(strings.TrimSpace(req.Text), 400), At: time.Now()})
		a.logLocked("info", "", "ℹ Заметка оборудования скрыта для всех клиентов", trimRunes(req.Text, 300))
		a.requestSave()
		writeJSON(w, map[string]interface{}{"ok": true, "sig": sig})
	case "unhide":
		list := a.data.Settings.HWNotesHidden[:0:0]
		found := false
		for _, h := range a.data.Settings.HWNotesHidden {
			if h.Sig == req.Sig {
				found = true
				continue
			}
			list = append(list, h)
		}
		a.data.Settings.HWNotesHidden = list
		if found {
			a.logLocked("info", "", "ℹ Заметка оборудования снова показывается", "")
			a.requestSave()
		}
		writeJSON(w, map[string]interface{}{"ok": found})
	default:
		writeErr(w, 404, "нет такого действия")
	}
}
