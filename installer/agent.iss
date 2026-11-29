; NetMonitor Agent — установщик агента для серверов клиентов (Inno Setup 6)
; Тихая установка:
;   NetMonitorAgent-Setup.exe /VERYSILENT /SERVER=https://26.1.2.3:8766 /KEY=ключ [/FP=отпечаток]
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif

[Setup]
AppId={{B3E9A6D2-7C41-4F0E-8A5B-91D2C3E4F506}
AppName=NetMonitor Agent
AppVersion={#AppVersion}
AppVerName=NetMonitor Agent {#AppVersion}
AppPublisher=zigorminsk-debug
AppPublisherURL=https://github.com/zigorminsk-debug/dashboard-client
VersionInfoVersion={#AppVersion}
VersionInfoProductName=NetMonitor Agent
VersionInfoDescription=NetMonitor Agent — отправка состояния сервера администратору
PrivilegesRequired=admin
DefaultDirName={autopf}\NetMonitor Agent
DisableProgramGroupPage=yes
DisableDirPage=auto
OutputDir=..\dist
OutputBaseFilename=NetMonitorAgent-Setup
SetupIconFile=..\assets\agent.ico
UninstallDisplayIcon={app}\NetMonitorAgent.exe
UninstallDisplayName=NetMonitor Agent
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
MinVersion=6.1sp1
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Files]
; Windows 10 / Server 2016 и новее
Source: "..\dist\NetMonitorAgent.exe"; DestDir: "{app}"; DestName: "NetMonitorAgent.exe"; Flags: ignoreversion; Check: IsModernWindows
; Windows 7 / 8.1 / Server 2008 R2 / 2012 / 2012 R2
Source: "..\dist\NetMonitorAgent-legacy.exe"; DestDir: "{app}"; DestName: "NetMonitorAgent.exe"; Flags: ignoreversion; Check: not IsModernWindows

[Run]
Filename: "{app}\NetMonitorAgent.exe"; Parameters: "{code:InstallParams}"; Flags: runhidden waituntilterminated; StatusMsg: "Установка и запуск службы NetMonitor Agent..."

[UninstallRun]
Filename: "{app}\NetMonitorAgent.exe"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAgentService"

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\NetMonitorAgent"
Type: files; Name: "{app}\NetMonitorAgent.exe.old"

[Code]
var
  ServerPage: TInputQueryWizardPage;

function IsModernWindows: Boolean;
begin
  Result := GetWindowsVersion >= $0A000000;
end;

function ConfigExists: Boolean;
begin
  Result := FileExists(ExpandConstant('{commonappdata}\NetMonitorAgent\config.json'));
end;

procedure InitializeWizard;
begin
  ServerPage := CreateInputQueryPage(wpSelectDir,
    'Подключение к NetMonitor',
    'Куда отправлять данные о состоянии этого сервера?',
    'Укажите адрес компьютера администратора (белый IP, DNS-имя или IP в сети Radmin VPN) и ключ агента. ' +
    'Их можно скопировать в NetMonitor: карточка клиента → вкладка «Агент мониторинга».' + #13#10 +
    'При обновлении уже настроенного агента поля можно оставить пустыми.');
  ServerPage.Add('Адрес сервера (например https://26.10.20.30:8766):', False);
  ServerPage.Add('Ключ агента:', False);
  ServerPage.Add('Отпечаток сертификата (необязательно):', False);
  ServerPage.Values[0] := ExpandConstant('{param:SERVER|}');
  ServerPage.Values[1] := ExpandConstant('{param:KEY|}');
  ServerPage.Values[2] := ExpandConstant('{param:FP|}');
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = ServerPage.ID) and (not ConfigExists) then
  begin
    if (Trim(ServerPage.Values[0]) = '') or (Trim(ServerPage.Values[1]) = '') then
    begin
      MsgBox('Укажите адрес сервера и ключ агента.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function Quote(S: String): String;
begin
  Result := '"' + Trim(S) + '"';
end;

function InstallParams(Param: String): String;
begin
  Result := 'install';
  if Trim(ServerPage.Values[0]) <> '' then
    Result := Result + ' --server ' + Quote(ServerPage.Values[0]);
  if Trim(ServerPage.Values[1]) <> '' then
    Result := Result + ' --key ' + Quote(ServerPage.Values[1]);
  if Trim(ServerPage.Values[2]) <> '' then
    Result := Result + ' --fp ' + Quote(ServerPage.Values[2]);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  R: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop NetMonitorAgent', '', SW_HIDE, ewWaitUntilTerminated, R);
  Sleep(2500);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM NetMonitorAgent.exe', '', SW_HIDE, ewWaitUntilTerminated, R);
  Result := '';
end;
