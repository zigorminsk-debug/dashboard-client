package report

import "testing"

func TestScriptAllowMatch(t *testing.T) {
	// точный путь, без «*»
	a := ScriptAllow{Path: `C:\Scripts\backup.ps1`}
	if !a.Matches(`C:\Scripts\backup.ps1`, "") {
		t.Fatal("exact path must match")
	}
	if !a.Matches(`c:\scripts\BACKUP.ps1`, "") {
		t.Fatal("match is case-insensitive")
	}
	if a.Matches(`C:\Scripts\other.ps1`, "") {
		t.Fatal("another path must not match")
	}
	if a.Matches("", "") {
		t.Fatal("empty execution path must not match")
	}
	// шаблон с «*»
	g := ScriptAllow{Path: `C:\Scripts\*.ps1`}
	if !g.Matches(`C:\Scripts\Backup\job.ps1`, "") {
		t.Fatal("glob must match a subfolder")
	}
	if g.Matches(`C:\Tools\job.ps1`, "") {
		t.Fatal("glob must not match another tree")
	}
	// строгий исключение: хеш обязан совпасть
	s := ScriptAllow{Path: `C:\Scripts\a.ps1`, Hash: "AA"}
	if !s.Matches(`C:\Scripts\a.ps1`, "aa") {
		t.Fatal("hash must match case-insensitively")
	}
	if s.Matches(`C:\Scripts\a.ps1`, "bb") {
		t.Fatal("another content must not match a strict exception")
	}
	if s.Matches(`C:\Scripts\a.ps1`, "") {
		t.Fatal("an unreadable content must not match a strict exception")
	}
	// путь-шаблон + пустой хеш = любое содержимое
	l := ScriptAllow{Path: `C:\Scripts\a.ps1`}
	if !l.Matches(`C:\Scripts\a.ps1`, "whatever") {
		t.Fatal("a path-only exception covers any content")
	}
	// поиск по списку: первое исключение не подходит, второе — подходит
	hit, ok := ScriptAllowHit([]ScriptAllow{{ID: "x", Path: `C:\nope.ps1`}, {ID: "s", Path: `C:\Scripts\a.ps1`, Hash: "AA"}}, `C:\Scripts\a.ps1`, "aa")
	if !ok || hit != "s" {
		t.Fatalf("hit: %q %v", hit, ok)
	}
	if _, ok := ScriptAllowHit([]ScriptAllow{{ID: "s", Path: `C:\Scripts\a.ps1`, Hash: "AA"}}, `C:\Scripts\a.ps1`, "cc"); ok {
		t.Fatal("no hit expected")
	}
}
