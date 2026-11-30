//go:build windows

package winapi

import "unsafe"

var procGetSystemPowerStatus = kernel32.NewProc("GetSystemPowerStatus")

type systemPowerStatus struct {
	ACLineStatus        byte
	BatteryFlag         byte
	BatteryLifePercent  byte
	SystemStatusFlag    byte
	BatteryLifeTime     uint32
	BatteryFullLifeTime uint32
}

// PowerStatus reads the power state (GetSystemPowerStatus): a UPS connected
// over USB is seen by Windows as a battery.
func PowerStatus() (Power, bool) {
	var s systemPowerStatus
	r, _, _ := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&s)))
	if r == 0 {
		return Power{}, false
	}
	p := Power{ACKnown: s.ACLineStatus != 255, OnAC: s.ACLineStatus == 1, Percent: -1, Seconds: -1,
		NoBattery: s.BatteryFlag == 128, Low: s.BatteryFlag != 255 && s.BatteryFlag&2 != 0, Critical: s.BatteryFlag != 255 && s.BatteryFlag&4 != 0}
	if s.BatteryLifePercent <= 100 {
		p.Percent = int(s.BatteryLifePercent)
	}
	if s.BatteryLifeTime != 0xFFFFFFFF {
		p.Seconds = int(s.BatteryLifeTime)
	}
	return p, true
}
