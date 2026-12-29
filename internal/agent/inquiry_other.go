//go:build !windows

package agent

// inquireFn: автоматическое расследование читает журналы Windows; на других
// системах его нет — находки уходят сразу, без придержки (inquiry.go).
var inquireFn func(q inqQuery) *inqRaw
