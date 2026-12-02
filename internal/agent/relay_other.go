//go:build !windows

package agent

func openRelayFirewall(port int) string { return "" }
func closeRelayFirewall()               {}
