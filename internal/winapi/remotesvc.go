package winapi

import "fmt"

// SCMError: a failure of the service control manager of a remote computer
// (Code — the Windows error: 5 access denied, 1722 RPC unavailable, …).
type SCMError struct {
	Op   string
	Code uint32
}

func (e *SCMError) Error() string {
	return fmt.Sprintf("%s: ошибка Windows %d", e.Op, e.Code)
}
