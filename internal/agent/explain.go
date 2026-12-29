package agent

import (
	"errors"
	"net"
	"net/url"
	"strings"
)

// Why a report could not be delivered, in words an administrator can act on
// (1.0.17). Before, agent.log had only the raw Go error («dial tcp …: i/o
// timeout»), and a new agent that could not reach Zentrix CSL simply never
// appeared in the «Агенты» list. The code is also the exit code of
// «NetMonitorAgent.exe check» — the installer turns it into a message
// (installer/agent.iss, CheckMessage).
const (
	LinkOK          = 0
	LinkNotSet      = 2 // no server address or key
	LinkUnreachable = 3 // timeout, refused, no route
	LinkDNS         = 4 // the server name does not resolve
	LinkCert        = 5 // pinned fingerprint differs
	LinkKey         = 6 // 403: the key is not known to the server
	LinkProtocol    = 7 // something else answers on that port / http vs https
	LinkOther       = 8
)

// ExplainSendError classifies a delivery error and returns a hint.
func ExplainSendError(err error, server string) (int, string) {
	if err == nil {
		return LinkOK, "сервер принял отчёт"
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	host, port := server, "8766"
	if u, e := url.Parse(server); e == nil && u.Host != "" {
		host, port = u.Hostname(), u.Port()
	}
	var dnsErr *net.DNSError
	var netErr net.Error
	switch {
	case strings.Contains(msg, "не настроены адрес"):
		return LinkNotSet, "не указаны адрес сервера Zentrix CSL и ключ. Выполните: NetMonitorAgent.exe config --server АДРЕС --key КЛЮЧ (команда есть в Zentrix CSL: карточка клиента → «Агент мониторинга»)"
	case strings.Contains(msg, "отпечаток сертификата"):
		return LinkCert, msg + ". Если Zentrix CSL переустанавливали или перенесли на другой компьютер, у него новый сертификат: переустановите агент командой из карточки клиента (она содержит новый отпечаток) или выполните NetMonitorAgent.exe config --server " + server + " (без --fp — отпечаток запомнится заново)"
	case strings.Contains(msg, "сервер ответил 403") && (strings.Contains(msg, "главным агентом") || strings.Contains(msg, "главный агент")):
		// отказал главный агент сети (relay.go), а не Zentrix CSL
		return LinkKey, msg + ". Ключ отклонил главный агент " + host + ": возьмите команду (или ключ) в Zentrix CSL на вкладке «Агент мониторинга» клиента этого главного агента — блок «через главного агента» — и выполните NetMonitorAgent.exe config --key КЛЮЧ"
	case strings.Contains(msg, "сервер ответил 403"):
		return LinkKey, msg + ". Ключ агента не подходит ни к одному клиенту и не совпадает с общим ключом: скопируйте ключ в Zentrix CSL (карточка клиента → «Агент мониторинга») и выполните NetMonitorAgent.exe config --key КЛЮЧ"
	case strings.Contains(msg, "сервер ответил 400") && strings.Contains(low, "https server"):
		return LinkProtocol, "Zentrix CSL на " + host + ":" + port + " принимает отчёты по TLS: укажите адрес https://" + host + ":" + port
	case strings.Contains(msg, "сервер ответил 404"), strings.Contains(msg, "сервер ответил 405"):
		return LinkProtocol, msg + ". По адресу " + host + ":" + port + " отвечает не Zentrix CSL (или очень старая версия). Проверьте адрес и порт: порт приёма отчётов агентов указан в Zentrix CSL → Настройки (по умолчанию 8766)"
	case errors.As(err, &dnsErr):
		return LinkDNS, "имя «" + host + "» не найдено (DNS). Укажите IP-адрес компьютера Zentrix CSL или проверьте имя"
	case strings.Contains(low, "server gave http response to https client"), strings.Contains(low, "first record does not look like a tls handshake"):
		return LinkProtocol, "Zentrix CSL на " + host + ":" + port + " принимает отчёты без TLS: укажите адрес http://" + host + ":" + port + " или включите TLS для агентов в настройках Zentrix CSL"
	case strings.Contains(low, "http: server gave") || strings.Contains(low, "malformed http response"):
		return LinkProtocol, msg + ". По адресу " + host + ":" + port + " отвечает не Zentrix CSL"
	case strings.Contains(low, "actively refused") || strings.Contains(low, "connection refused") || strings.Contains(low, "connectex: no connection could be made"):
		return LinkUnreachable, "компьютер " + host + " доступен, но порт " + port + " закрыт: Zentrix CSL не запущен, приём отчётов агентов выключен в его настройках, порт другой или это не тот компьютер (" + msg + ")"
	case strings.Contains(low, "no route to host") || strings.Contains(low, "network is unreachable") || strings.Contains(low, "unreachable network") || strings.Contains(low, "unreachable host"):
		return LinkUnreachable, "нет маршрута до " + host + ": этот сервер не видит адрес Zentrix CSL. Если адрес — IP в VPN (Radmin 26.x, WireGuard, Kerio, Ideco…), этот сервер должен быть подключён к той же VPN; иначе укажите другой адрес компьютера Zentrix CSL (" + msg + ")"
	case (errors.As(err, &netErr) && netErr.Timeout()) || strings.Contains(low, "timeout") || strings.Contains(low, "timed out") || strings.Contains(low, "did not properly respond"):
		return LinkUnreachable, "нет ответа от " + host + ":" + port + ". Чаще всего: 1) этот сервер не видит адрес Zentrix CSL — адрес в VPN (Radmin 26.x, WireGuard, Kerio…), а сервер к этой VPN не подключён, укажите адрес, доступный с этого сервера; 2) порт " + port + " закрыт брандмауэром на компьютере Zentrix CSL (Настройки → «Открыть порт в брандмауэре»); 3) компьютер Zentrix CSL выключен (" + msg + ")"
	case strings.Contains(low, "certificate") || strings.Contains(low, "tls:"):
		return LinkProtocol, "ошибка TLS при подключении к " + host + ":" + port + ": " + msg
	}
	return LinkOther, msg
}
