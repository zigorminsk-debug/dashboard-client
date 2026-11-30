package report

import "strings"

// AppKind classifies a business-critical service by its name, executable
// path and display name.
func AppKind(name string, more ...string) string {
	n := strings.ToUpper(name)
	path, display := "", ""
	if len(more) > 0 {
		path = strings.ToLower(more[0])
	}
	if len(more) > 1 {
		display = strings.ToLower(more[1])
	}
	all := strings.ToLower(name) + " " + display + " " + path
	is1C := strings.Contains(all, "1c") || strings.Contains(all, "1с") // latin / cyrillic
	switch {
	case n == "MSSQLSERVER" || strings.HasPrefix(n, "MSSQL$"):
		return "mssql"
	case n == "SQLSERVERAGENT" || strings.HasPrefix(n, "SQLAGENT"):
		return "mssql-agent"
	case strings.HasPrefix(n, "POSTGRESQL"):
		return "postgres"
	case strings.HasPrefix(n, "MSSQL"):
		return "mssql"
	case strings.Contains(path, `\ras.exe`):
		return "1c-ras"
	case strings.Contains(path, "crserver.exe"):
		return "1c-crserver"
	case strings.Contains(path, "ragent.exe"):
		return "1c"
	case strings.Contains(path, "hasplms") || n == "HASPLMS":
		return "hasp"
	case is1C && (strings.Contains(all, "licen") || strings.Contains(all, "лиценз")):
		return "1c-license"
	case strings.Contains(all, "kerio") && (strings.Contains(all, "vpn")):
		return "kerio-vpn"
	case strings.Contains(all, "kerio") && (strings.Contains(all, "connect") || strings.Contains(all, "mail")):
		return "kerio-connect"
	case strings.Contains(all, "kerio"):
		return "kerio"
	case n == "W3SVC":
		return "iis"
	case strings.HasPrefix(n, "APACHE"):
		return "apache"
	case n == "TERMSERVLICENSING":
		return "rds-license"
	case n == "TSGATEWAY":
		return "rdgateway"
	case n == "NTDS":
		return "ad"
	case n == "DNS":
		return "dns"
	case n == "DHCPSERVER":
		return "dhcp"
	case strings.HasPrefix(n, "1C:ENTERPRISE") || strings.HasPrefix(n, "1C:ПРЕДПРИЯТИЕ"):
		return "1c"
	}
	return "custom"
}
