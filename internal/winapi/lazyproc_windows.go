//go:build windows

package winapi

import (
	"sync"
	"syscall"
)

// lazyProc (1.0.293): функция DLL, объявленная статическими данными, а не
// вызовом NewProc при инициализации пакета. Так имя функции попадает в exe
// только вместе с кодом, который её вызывает: в лёгкой сборке агента (без
// удалённой помощи) нет ни снимка экрана, ни ввода мыши и клавиатуры, ни
// буфера обмена, ни запуска процессов в сеансе пользователя — и их имён
// (BitBlt, SendInput…) в exe тоже нет. Вызовы — те же, что у syscall.LazyProc.
type lazyProc struct {
	dll, name string
	once      sync.Once
	p         *syscall.LazyProc
}

func (l *lazyProc) proc() *syscall.LazyProc {
	l.once.Do(func() { l.p = syscall.NewLazyDLL(l.dll).NewProc(l.name) })
	return l.p
}

// Call — как syscall.LazyProc.Call.
func (l *lazyProc) Call(a ...uintptr) (r1, r2 uintptr, lastErr error) { return l.proc().Call(a...) }

// Find — как syscall.LazyProc.Find.
func (l *lazyProc) Find() error { return l.proc().Find() }
