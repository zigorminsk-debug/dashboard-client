package probe

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

// Пинг выключен — проверок пинга быть не должно, даже когда других проверок
// тоже нет (раньше пинг подменялся принудительно: узлы с закрытым ICMP
// падали с «превышен интервал ожидания», хотя пинг был выключен в настройках).
func TestRunPingDisabled(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, ok, _, errs := Run(ctx, Target{Address: "127.0.0.1", Ping: false, Timeout: 3 * time.Second})
	if !ok {
		t.Fatalf("узел без проверок должен считаться доступным, ошибки: %v", errs)
	}
	if len(errs) != 0 {
		t.Fatalf("ошибок быть не должно: %v", errs)
	}
	// выключенный пинг + заданный порт: только TCP, без пинга
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("нет локального слушателя:", err)
	}
	defer l.Close()
	go func() { // принимать соединения: без этого backlog копится и проверка падает
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	checks, ok, _, errs := Run(ctx, Target{Address: "127.0.0.1", Ping: false, Ports: []int{port}, Timeout: 3 * time.Second})
	if !ok || len(errs) != 0 {
		t.Fatalf("TCP к слушающему порту не должен падать… ok=%v errs=%v", ok, errs)
	}
	for _, c := range checks {
		if c.Name == "ping" {
			t.Fatal("пинг выключен, но проверка пинга выполнена")
		}
	}
	found := false
	for _, c := range checks {
		if strings.HasPrefix(c.Name, "tcp/") {
			found = true
		}
	}
	if !found {
		t.Fatalf("нет проверки TCP-порта: %v", checks)
	}
	// пинг включён — проверка пинга выполняется
	checks, _, _, _ = Run(ctx, Target{Address: "127.0.0.1", Ping: true, Timeout: 3 * time.Second})
	found = false
	for _, c := range checks {
		if c.Name == "ping" {
			found = true
		}
	}
	if !found {
		t.Fatalf("пинг включён, но проверки пинга нет: %v", checks)
	}
}
