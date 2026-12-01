//go:build !windows

package winapi

import "errors"

var errACL = errors.New("права доступа Windows недоступны")

func FileSDDL(path string) (string, error) { return "", errACL }
func LockDir(path string) error            { return errACL }
func LockDirTree(path string) error        { return errACL }
func IsReparsePoint(path string) bool      { return false }
func AccountName(sid string) string        { return "" }
func IsLocalAdmin(sid string) (bool, bool) { return false, false }
