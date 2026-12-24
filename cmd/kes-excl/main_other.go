//go:build !windows

package main

import "fmt"

// ZentrixCSL-KES собирается только для Windows (двойной клик на сервере
// или машине панели). Заглушка для GOOS=linux go vet ./... в CI —
// по образцу internal/winapi/*_other.go.
func main() {
	fmt.Println("ZentrixCSL-KES — программа для Windows (сборка GOOS=windows)")
}
