## Diag report: NetMonitor server

_Run: 2026-12-08 10:25:30 _

**System**

- Computer: DESKTOP-RNCO16C, runner: nt authority\network service
- OS: Майкрософт Windows 11 IoT Корпоративная LTSC 10.0.26100

**NetMonitor services and processes**

```
PID 5124  NetMonitor  v=  
```

**Server API (read only)**

```
data.json not found (3 paths checked)
Profiles seen by the runner service: Igor, Public
NOTE: the runner service runs as NETWORK SERVICE which cannot read user profiles (ACL).
FIX: switch the runner service to log on as the NetMonitor user (services.msc -> actions.runner...SRV-NETMON -> Log On -> DESKTOP-RNCO16C\Igor), then restart the service.
```
