; Zentrix CSL — установщик программы администратора (Inno Setup 6)
; Сборка: ISCC.exe /DAppVersion=1.0.1 installer\netmonitor.iss
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{6F1C2B7E-5A4D-4E8B-9C3A-2D1E0F9B8A71}
AppName=Zentrix CSL
AppVersion={#AppVersion}
AppVerName=Zentrix CSL {#AppVersion}
AppPublisher=CSL.BY
AppPublisherURL=https://csl.by
AppContact=info@csl.by
AppSupportPhone=+375 29 337 14 12
VersionInfoCompany=CSL.BY
VersionInfoCopyright=(c) CSL.BY
AppSupportURL=https://csl.by/contacts/
AppUpdatesURL=https://github.com/zigorminsk-debug/dashboard-client/releases
VersionInfoVersion={#AppVersion}
VersionInfoProductName=Zentrix CSL
VersionInfoDescription=Zentrix CSL — мониторинг серверов и роутеров клиентов
; Установка для текущего пользователя (%LOCALAPPDATA%\Programs) — права
; администратора не нужны, и программа может обновлять себя сама.
PrivilegesRequired=lowest
DefaultDirName={autopf}\Zentrix CSL
DisableProgramGroupPage=yes
DisableDirPage=auto
OutputDir=..\dist
OutputBaseFilename=ZentrixCSL-Setup-{#AppVersion}
SetupIconFile=..\assets\netmonitor.ico
UninstallDisplayIcon={app}\ZentrixCSL.exe
UninstallDisplayName=Zentrix CSL
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
MinVersion=10.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes
RestartApplications=no

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"

[Files]
Source: "..\dist\NetMonitor.exe"; DestDir: "{app}"; DestName: "ZentrixCSL.exe"; Flags: ignoreversion

; прежний exe панели (копии до 1.0.193) при обновлении удаляется,
; чтобы рядом не остался устаревший NetMonitor.exe
[InstallDelete]
Type: files; Name: "{app}\NetMonitor.exe"

[Icons]
Name: "{autoprograms}\Zentrix CSL"; Filename: "{app}\ZentrixCSL.exe"; Comment: "Мониторинг серверов и роутеров клиентов"
Name: "{autodesktop}\Zentrix CSL"; Filename: "{app}\ZentrixCSL.exe"; Tasks: desktopicon

[Registry]
; Автозапуск вместе с Windows (программа поддерживает его сама, см. Настройки)
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Zentrix CSL"; ValueData: """{app}\ZentrixCSL.exe"" --background"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: none; ValueName: "NetMonitor"; Flags: deletevalue uninsdeletevalue

[Run]
Filename: "{app}\ZentrixCSL.exe"; Description: "{cm:LaunchProgram,Zentrix CSL}"; Flags: nowait postinstall skipifsilent
; после тихого обновления — снова запустить в фоне
Filename: "{app}\ZentrixCSL.exe"; Parameters: "--background"; Flags: nowait; Check: WizardSilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM ZentrixCSL.exe"; Flags: runhidden; RunOnceId: "KillZentrix CSL"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  R: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM ZentrixCSL.exe', '', SW_HIDE, ewWaitUntilTerminated, R);
  Sleep(800);
  Result := '';
end;
