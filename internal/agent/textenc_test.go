package agent

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

// enc encodes s into a single-byte code page with the table high.
func enc(t *testing.T, s string, high []rune) []byte {
	t.Helper()
	var b []byte
	for _, r := range s {
		if r < 0x80 {
			b = append(b, byte(r))
			continue
		}
		i := -1
		for k, h := range high {
			if h == r {
				i = k
				break
			}
		}
		if i < 0 {
			t.Fatalf("%q is not in the code page", r)
		}
		b = append(b, byte(0x80+i))
	}
	return b
}

const vssMsg = "Ошибка поставщика теневого копирования тома: ошибка при создании объекта COM поставщика с CLSID {3e02620c-e180-44f3-b154-2473646e4cb8} [0x80040154, Класс не зарегистрирован]. Ёлка \"Windows\" №5"

func TestFixEncodingCP866(t *testing.T) {
	raw := enc(t, "EVT\tsrc=VSS\tmsg="+vssMsg+"\r\n", cp866High)
	if utf8.Valid(raw) {
		t.Fatal("test data must not be valid UTF-8")
	}
	// what the server showed before: «�詮�� …»
	if s := string(bytes.ToValidUTF8(raw, []byte("\uFFFD"))); !strings.Contains(s, "\uFFFD") {
		t.Fatal("expected broken text")
	}
	got := string(fixEncoding(raw))
	if want := "EVT\tsrc=VSS\tmsg=" + vssMsg + "\r\n"; got != want {
		t.Fatalf("got %q", got)
	}
}

func TestFixEncodingCP1251(t *testing.T) {
	raw := enc(t, vssMsg, cp1251High)
	if got := string(fixEncoding(raw)); got != vssMsg {
		t.Fatalf("got %q", got)
	}
}

func TestFixEncodingMixedLines(t *testing.T) {
	// valid UTF-8 lines stay as they are, only the broken ones are decoded
	in := append([]byte("OS\tcaption=Microsoft Windows Server 2008 R2 Стандартный\n"), enc(t, "SVC\tname=Служба теневого копирования\n", cp866High)...)
	in = append(in, []byte("END\tok=1")...)
	want := "OS\tcaption=Microsoft Windows Server 2008 R2 Стандартный\nSVC\tname=Служба теневого копирования\nEND\tok=1"
	if got := string(fixEncoding(in)); got != want {
		t.Fatalf("got %q", got)
	}
}

func TestFixEncodingUTF8Unchanged(t *testing.T) {
	in := []byte("EVT\tmsg=" + vssMsg + " ░ test\n")
	if got := fixEncoding(in); !bytes.Equal(got, in) {
		t.Fatalf("valid UTF-8 changed: %q", got)
	}
	if got := fixEncoding(nil); len(got) != 0 {
		t.Fatal("nil")
	}
}

func TestCodePageTables(t *testing.T) {
	if len(cp866High) != 128 || len(cp1251High) != 128 {
		t.Fatalf("tables: %d %d", len(cp866High), len(cp1251High))
	}
	// all Russian letters are in both tables
	for _, r := range "АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯабвгдеёжзийклмнопрстуфхцчшщъыьэюя" {
		for _, h := range [][]rune{cp866High, cp1251High} {
			if !strings.ContainsRune(string(h), r) {
				t.Fatalf("%q missing", r)
			}
		}
	}
}
