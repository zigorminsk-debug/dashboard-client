//go:build !windows

package agent

import (
	"context"
	"errors"

	"github.com/zigorminsk-debug/dashboard-client/internal/report"
)

var errRemoteWin = &installErr{"удалённая установка выполняется только главным агентом под Windows", ""}

type otherOps struct{}

func newRemoteOps() remoteOps { return otherOps{} }

func (otherOps) connect(string, report.Credential) error { return errRemoteWin }
func (otherOps) copyFile(string, string) error           { return errRemoteWin }
func (otherOps) run(context.Context, string, report.Credential, string, func()) error {
	return errors.New(errRemoteWin.msg)
}
func (otherOps) runSvc(context.Context, string, report.Credential, string, func()) error {
	return errRemoteWin
}
func (otherOps) remove(string)     {}
func (otherOps) disconnect(string) {}
