package admin

import "testing"

// Fuzz (audit stage 3): importing a hosts table from an untrusted file must
// not panic (delimiter detection, Windows-1251, missing/extra columns).
func FuzzParseHostsCSV(f *testing.F) {
	f.Add([]byte("\xef\xbb\xbfКлиент;Узел;Адрес;Тип\r\nТехноград;Шлюз;192.168.0.1;router\r\n"))
	f.Add([]byte("client,name,address\nA,B,10.0.0.1,extra,\"q\"\"\n"))
	f.Add([]byte("\xca\xeb\xe8\xe5\xed\xf2\t\xd3\xe7\xe5\xeb\n\xc0\t\xc1\n"))
	f.Add([]byte(";;;\n\n\"\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		parseHostsCSV(b)
	})
}
