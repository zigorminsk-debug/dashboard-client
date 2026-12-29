; Zentrix CSL Agent — установщик агента для серверов клиентов (Inno Setup 6)
; Тихая установка:
;   ZentrixCSL-Agent-Setup.exe /VERYSILENT /SERVER=https://26.1.2.3:8766 /KEY=ключ [/FP=отпечаток] [/COMMANDS=1]
;   /COMMANDS=1 разрешает удалённые команды администратора (перезапуск службы, очистка временных файлов,
;   перезагрузка), /COMMANDS=0 запрещает. Без параметра при обновлении сохраняется прежняя настройка.
#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
; Лёгкая версия (1.0.293): ISCC /DLight=1 — агент только для мониторинга
; (exe собран с тегом light: без удалённых команд, установки программ,
; удалённой помощи и самообновления), без опции RustDesk и без страницы
; «Удалённые команды». AppId общий с полной версией: установка лёгкой поверх
; полной заменяет её (и наоборот), настройки и папка данных сохраняются.
#ifdef Light
  #define AgentTitle "Zentrix CSL Agent Light"
  #define SetupBase "ZentrixCSL-Agent-Light-Setup"
  #define ExeModern "NetMonitorAgent-light.exe"
  #define ExeLegacy "NetMonitorAgent-legacy-light.exe"
  #define WithRustDesk 0
#else
  #define AgentTitle "Zentrix CSL Agent"
  #define SetupBase "ZentrixCSL-Agent-Setup"
  #define ExeModern "NetMonitorAgent.exe"
  #define ExeLegacy "NetMonitorAgent-legacy.exe"
  #define WithRustDesk FileExists(AddBackslash(SourcePath) + "rustdesk.msi")
#endif
; RustDesk (1.0.90+): опция «Установить RustDesk» на странице установки. MSI
; качает сборка на GitHub с сайта разработчика (rustdesk/rustdesk 1.4.5), а
; адрес сервера и ключ из Настроек панели приходят в installer/rustdesk-cfg.issinc.
; Без этих файлов установщик собирается как раньше — без опции RustDesk.
#if FileExists(AddBackslash(SourcePath) + "rustdesk-cfg.issinc")
  #include AddBackslash(SourcePath) + "rustdesk-cfg.issinc"
#endif
; Значения — сырые строки (26.1.2.3): в [Code] подставляются ТОЛЬКО внутри
; Pascal-литералов '{#RDeskServer}' — иначе ISPP даёт «String error».
#ifndef RDeskServer
  #define RDeskServer ""
#endif
#ifndef RDeskKey
  #define RDeskKey ""
#endif

[Setup]
AppId={{B3E9A6D2-7C41-4F0E-8A5B-91D2C3E4F506}
AppName={#AgentTitle}
AppVersion={#AppVersion}
AppVerName={#AgentTitle} {#AppVersion}
AppPublisher=CSL.BY
AppPublisherURL=https://csl.by
AppContact=info@csl.by
AppSupportPhone=+375 29 337 14 12
VersionInfoCompany=CSL.BY
VersionInfoCopyright=(c) CSL.BY
AppSupportURL=https://csl.by/contacts/
VersionInfoVersion={#AppVersion}
VersionInfoProductName={#AgentTitle}
VersionInfoDescription={#AgentTitle} — отправка состояния сервера администратору
PrivilegesRequired=admin
DefaultDirName={autopf}\Zentrix CSL Agent
DisableProgramGroupPage=yes
DisableDirPage=auto
OutputDir=..\dist
OutputBaseFilename={#SetupBase}-{#AppVersion}
SetupIconFile=..\assets\agent.ico
UninstallDisplayIcon={app}\NetMonitorAgent.exe
UninstallDisplayName={#AgentTitle}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
MinVersion=6.1sp1
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "ru"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
#if WithRustDesk
Name: "rustdesk"; Description: "Установить RustDesk — удалённый доступ для администратора (корпоративный сервер)"; GroupDescription: "Дополнительно:"; Flags: unchecked
#endif

[Files]
; Windows 10 / Server 2016 и новее
Source: "..\dist\{#ExeModern}"; DestDir: "{app}"; DestName: "NetMonitorAgent.exe"; Flags: ignoreversion; Check: IsModernWindows
; Windows 7 / 8.1 / Server 2008 R2 / 2012 / 2012 R2
Source: "..\dist\{#ExeLegacy}"; DestDir: "{app}"; DestName: "NetMonitorAgent.exe"; Flags: ignoreversion; Check: not IsModernWindows
; RustDesk: официальный MSI с сайта разработчика (скачивает сборка на GitHub)
#if WithRustDesk
Source: "rustdesk.msi"; DestDir: "{tmp}"; DestName: "rustdesk.msi"; Flags: ignoreversion; Tasks: rustdesk
#endif

[Dirs]
Name: "{commonappdata}\NetMonitorAgent"

; [Icons]: no shortcuts from the installer. The shortcut of the local console (NetMonitorAgent.exe console) is
; for administrators only and is kept by the service of the agent itself (internal/agent/shortcuts.go): in the
; personal Start menu of every logged-on member of the local Administrators group, on a main agent also on their
; desktop. The installer does not run on self-updates, and common folders would show it to every user.

[Run]
; Папка данных агента (ключ клиента, задания): только SYSTEM и администраторы, без наследования прав
; от C:\ProgramData, где обычные пользователи могут читать и создавать файлы (аудит A-12). Агент
; (команда install и каждый запуск службы) дополнительно сбрасывает владельца и права файлов внутри.
Filename: "{sys}\icacls.exe"; Parameters: """{commonappdata}\NetMonitorAgent"" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F"; Flags: runhidden waituntilterminated; StatusMsg: "Защита папки данных агента..."
Filename: "{app}\NetMonitorAgent.exe"; Parameters: "{code:InstallParams}"; Flags: runhidden waituntilterminated; StatusMsg: "Установка и запуск службы Zentrix CSL Agent..."
; RustDesk: тихая установка MSI, затем конфиг корпоративного сервера (WriteRustDeskCfg)
#if WithRustDesk
Filename: "msiexec"; Parameters: "/i ""{tmp}\rustdesk.msi"" /qn /norestart"; Flags: runhidden waituntilterminated; Tasks: rustdesk; StatusMsg: "Установка RustDesk..."
#endif

[UninstallRun]
Filename: "{app}\NetMonitorAgent.exe"; Parameters: "uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "RemoveAgentService"

[UninstallDelete]
Type: filesandordirs; Name: "{commonappdata}\NetMonitorAgent"
Type: files; Name: "{app}\NetMonitorAgent.exe.old"
; общий ярлык локальной консоли от установщика 1.0.43 (личные ярлыки администраторов убирает «NetMonitorAgent.exe uninstall»)
Type: files; Name: "{commonprograms}\Zentrix CSL Agent — локальная консоль.lnk"
Type: files; Name: "{commondesktop}\Zentrix CSL Agent — локальная консоль.lnk"

[Code]
var
  ServerPage: TInputQueryWizardPage;
  CmdPage: TInputOptionWizardPage;
  // «Что мониторить» (1.0.19): groups of checks and this server's services;
  // the unchecked ones go to «install --checks-off … --svc-off …», the agent
  // sends them with its reports and Zentrix CSL applies them once
  // (internal/admin/watchsel.go). CheckID must match checkCats there.
  ChecksPage: TInputOptionWizardPage;
  SvcPage: TInputOptionWizardPage;
  CheckID: array of String;
  SvcNames: TStringList;
  SvcLoaded: Boolean;
  WasInstalled: Boolean; // config.json existed before: an update or a reinstall

function IsModernWindows: Boolean;
begin
  Result := GetWindowsVersion >= $0A000000;
end;

function ConfigExists: Boolean;
begin
  Result := FileExists(ExpandConstant('{commonappdata}\NetMonitorAgent\config.json'));
end;

// CommandsWereAllowed reads the current agent setting (for updates).
function CommandsWereAllowed: Boolean;
var
  S: AnsiString;
begin
  Result := False;
  if LoadStringFromFile(ExpandConstant('{commonappdata}\NetMonitorAgent\config.json'), S) then
    Result := Pos('"allowCommands": true', String(S)) > 0;
end;

procedure InitializeWizard;
var
  I: Integer;
begin
  ServerPage := CreateInputQueryPage(wpSelectDir,
    'Подключение к Zentrix CSL',
    'Куда отправлять данные о состоянии этого сервера?',
    'Укажите адрес компьютера администратора (белый IP, DNS-имя или IP в VPN: Radmin, WireGuard, OpenVPN, Kerio, Ideco…) и ключ агента. ' +
    'Их можно скопировать в Zentrix CSL: карточка клиента → вкладка «Агент мониторинга».' + #13#10 +
    'При обновлении уже настроенного агента поля можно оставить пустыми.');
  ServerPage.Add('Адрес сервера (например https://26.10.20.30:8766):', False);
  ServerPage.Add('Ключ агента:', False);
  ServerPage.Add('Отпечаток сертификата (необязательно):', False);
  ServerPage.Values[0] := ExpandConstant('{param:SERVER|}');
  ServerPage.Values[1] := ExpandConstant('{param:KEY|}');
  ServerPage.Values[2] := ExpandConstant('{param:FP|}');
  CmdPage := CreateInputOptionPage(ServerPage.ID,
    'Удалённые команды',
    'Разрешить администратору выполнять действия на этом сервере?',
    'Если разрешить, администратор из Zentrix CSL сможет перезапустить остановленную службу, очистить временные файлы ' +
    'и перезагрузить сервер (каждое действие подтверждается). Команды принимаются только по защищённому каналу ' +
    'от сервера с проверенным сертификатом. Произвольные программы запускать нельзя.',
    False, False);
  CmdPage.Add('Разрешить удалённые команды администратора');
  if ExpandConstant('{param:COMMANDS|}') <> '' then
    CmdPage.Values[0] := ExpandConstant('{param:COMMANDS|}') = '1'
  else
    CmdPage.Values[0] := CommandsWereAllowed;

  WasInstalled := ConfigExists;
  ChecksPage := CreateInputOptionPage(CmdPage.ID,
    'Что мониторить',
    'О чём Zentrix CSL должен сообщать по этому серверу?',
    'Снимите галочки с того, о чём не нужно сообщать. Данные всё равно собираются и видны в Zentrix CSL — отключаются только тревоги. ' +
    'Выбор можно изменить потом в Zentrix CSL: страница сервера → «Что мониторить».',
    False, False);
  if WasInstalled then
    ChecksPage.SubCaptionLabel.Caption := 'Агент уже был установлен: если оставить все галочки, сохранится выбор, сделанный в Zentrix CSL. ' +
      'Снятые здесь галочки заменят его.';
  SetArrayLength(CheckID, 18);
  CheckID[0] := 'disks';    ChecksPage.Add('Место на дисках — мало места, прогноз заполнения');
  CheckID[1] := 'smart';    ChecksPage.Add('Здоровье дисков — S.M.A.R.T., Storage Spaces, перегрев');
  CheckID[2] := 'hwhealth'; ChecksPage.Add('Оборудование сервера — температура в серверной, ошибки памяти (WHEA), блоки питания');
  CheckID[3] := 'load';     ChecksPage.Add('Загрузка ЦП и памяти');
  CheckID[4] := 'services'; ChecksPage.Add('Службы Windows — остановленные и падающие (список — на следующей странице)');
  CheckID[5] := 'apps';     ChecksPage.Add('1С и SQL — службы, базы, журналы, память rphost');
  CheckID[6] := 'events';   ChecksPage.Add('Журнал событий — BSOD, внезапные перезагрузки, ошибки дисков, сбои программ');
  CheckID[7] := 'backups';  ChecksPage.Add('Резервные копии — папки с копиями, Windows Server Backup, Veeam');
  CheckID[8] := 'sqlbackup'; ChecksPage.Add('Свежесть копий SQL — полная резервная копия базы MS SQL не старше порога из Zentrix CSL (дней)');
  CheckID[9] := 'av';       ChecksPage.Add('Антивирус — защита выключена');
  CheckID[10] := 'updates';  ChecksPage.Add('Обновления Windows — давно не устанавливались, Центр обновления не работает');
  CheckID[11] := 'software'; ChecksPage.Add('Программы и активация — запрещённые программы (AnyDesk, TeamViewer…), Windows или Office не активированы');
  CheckID[12] := 'security'; ChecksPage.Add('Безопасность — подбор паролей, новые администраторы, шифровальщики');
  CheckID[13] := 'threats';  ChecksPage.Add('Вредоносные программы и аномалии — майнеры, шифровальщики, DDoS-боты, необычная нагрузка и трафик');
  CheckID[14] := 'hyperv';  ChecksPage.Add('Hyper-V — виртуальные машины');
  CheckID[15] := 'ups';     ChecksPage.Add('ИБП по USB — работа от батареи, замена батареи');
  CheckID[16] := 'isp';     ChecksPage.Add('Качество интернета — потери и обрывы канала');
  CheckID[17] := 'offline'; ChecksPage.Add('Агент на связи — тревога, если агент перестал присылать отчёты');
  for I := 0 to 17 do
    ChecksPage.Values[I] := True;

  SvcPage := CreateInputOptionPage(ChecksPage.ID,
    'Что мониторить: службы',
    'За какими службами этого сервера следить?',
    'Отмеченные службы с автозапуском контролируются: тревога, если служба остановлена или неожиданно завершилась. ' +
    'Снимите галочки со служб, о которых не нужно сообщать (например, программа, которая постоянно перезапускается). Сверху — остановленные службы.',
    False, True);
  SvcNames := TStringList.Create;
end;

// LoadServices fills the services page from WMI (auto-start services,
// stopped ones first) when it is shown for the first time.
procedure LoadServices;
var
  Locator, WMI, Svcs, Svc: Variant;
  I, Pass: Integer;
  Title, Name: String;
begin
  SvcLoaded := True;
  try
    Locator := CreateOleObject('WbemScripting.SWbemLocator');
    WMI := Locator.ConnectServer('.', 'root\CIMV2');
    for Pass := 0 to 1 do
    begin
      if Pass = 0 then
        Svcs := WMI.ExecQuery('SELECT Name, DisplayName, State FROM Win32_Service WHERE StartMode = ''Auto'' AND State <> ''Running''')
      else
        Svcs := WMI.ExecQuery('SELECT Name, DisplayName, State FROM Win32_Service WHERE StartMode = ''Auto'' AND State = ''Running''');
      for I := 0 to Svcs.Count - 1 do
      begin
        Svc := Svcs.ItemIndex(I);
        Name := Svc.Name;
        Title := Svc.DisplayName;
        if (Title = '') or (Title = Name) then
          Title := Name
        else
          Title := Title + '   (' + Name + ')';
        if Pass = 0 then
          Title := Title + '   — остановлена';
        SvcPage.Add(Title);
        SvcPage.Values[SvcNames.Count] := True;
        SvcNames.Add(Name);
      end;
    end;
  except
    Log('Список служб (WMI): ' + GetExceptionMessage);
  end;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (CurPageID = SvcPage.ID) and (not SvcLoaded) then
    LoadServices;
end;

// ChecksOffList / SvcOffList: the unchecked items, comma-separated.
function ChecksOffList: String;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to GetArrayLength(CheckID) - 1 do
    if not ChecksPage.Values[I] then
    begin
      if Result <> '' then
        Result := Result + ',';
      Result := Result + CheckID[I];
    end;
end;

function SvcOffList: String;
var
  I: Integer;
begin
  Result := '';
  for I := 0 to SvcNames.Count - 1 do
    if not SvcPage.Values[I] then
    begin
      if Result <> '' then
        Result := Result + ',';
      Result := Result + SvcNames[I];
    end;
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
  // «Что мониторить» chosen on the wizard pages (silent installs: in Zentrix CSL).
  // An update with everything left ticked keeps the choice made in Zentrix CSL.
  if (not WizardSilent) and ((not WasInstalled) or (ChecksOffList <> '') or (SvcOffList <> '')) then
    Result := Result + ' --checks-off ' + Quote(ChecksOffList) + ' --svc-off ' + Quote(SvcOffList);
#ifdef Light
  // лёгкая версия: удалённых команд нет — выключено и в настройках
  Result := Result + ' --commands false';
#else
  // silent update without /COMMANDS keeps the previous setting
  if (not WizardSilent) or (ExpandConstant('{param:COMMANDS|}') <> '') or (not ConfigExists) then
  begin
    if CmdPage.Values[0] then
      Result := Result + ' --commands true'
    else
      Result := Result + ' --commands false';
  end;
#endif
end;

#ifdef Light
// лёгкая версия: страницы «Удалённые команды» нет
function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := PageID = CmdPage.ID;
end;
#endif

// CheckParams: «NetMonitorAgent.exe check» with the values from the wizard
// (empty when an already configured agent is updated — then the saved config).
function CheckParams: String;
begin
  Result := 'check';
  if Trim(ServerPage.Values[0]) <> '' then
    Result := Result + ' --server ' + Quote(ServerPage.Values[0]);
  if Trim(ServerPage.Values[1]) <> '' then
    Result := Result + ' --key ' + Quote(ServerPage.Values[1]);
  if Trim(ServerPage.Values[2]) <> '' then
    Result := Result + ' --fp ' + Quote(ServerPage.Values[2]);
end;

// CheckMessage turns the exit code of «check» (internal/agent/explain.go) into advice.
// CheckDetail: the exact reason written by «check» (check.txt, ANSI code page).
function CheckDetail: String;
var
  S: AnsiString;
begin
  Result := '';
  if LoadStringFromFile(ExpandConstant('{commonappdata}\NetMonitorAgent\check.txt'), S) then
    Result := Trim(String(S));
end;

// NB: a string expression must not start with #13#10 — Pascal Script then
// compiles it as AnsiString in the build machine's code page, and Cyrillic
// turns into «????» (so it was in 1.0.17–1.0.18).
function CheckMessage(Code: Integer): String;
var
  Srv, Tail, Detail: String;
begin
  Srv := Trim(ServerPage.Values[0]);
  if Srv = '' then
    Srv := 'сервер из настроек агента';
  Tail := 'Служба агента установлена и повторяет попытки каждые 30 секунд — после исправления агент появится сам. ' +
    'Подробности: C:\ProgramData\NetMonitorAgent\agent.log, команда «NetMonitorAgent.exe status». ' +
    'Изменить адрес или ключ: «NetMonitorAgent.exe config --server АДРЕС --key КЛЮЧ» (в папке программы, от администратора).';
  case Code of
    0: Result := 'Связь с Zentrix CSL есть: сервер принял первый отчёт.' + #13#10 +
      'Агент уже виден в Zentrix CSL на странице «Агенты» (агент с общим ключом — как «не назначен», его можно привязать к клиенту). Полные данные (диски, службы, журналы) появятся через 1–3 минуты.';
    2: Result := 'Не указаны адрес сервера Zentrix CSL или ключ агента.';
    3: Result := 'Нет связи с Zentrix CSL (' + Srv + ').' + #13#10#13#10 +
      'Частые причины:' + #13#10 +
      '1) Этот сервер не видит указанный адрес. Если это IP в VPN (Radmin 26.x.x.x, WireGuard, Kerio, Ideco…), этот сервер должен быть подключён к той же VPN — иначе укажите другой адрес компьютера Zentrix CSL, доступный отсюда (в Zentrix CSL: «Агенты» → «Установка агента» → выбор адреса).' + #13#10 +
      '2) Порт закрыт брандмауэром на компьютере Zentrix CSL (Настройки → «Открыть порт в брандмауэре Windows»).' + #13#10 +
      '3) Zentrix CSL не запущен, или приём отчётов агентов выключен в его настройках.' + #13#10 +
      'Ping проверяет только связь между компьютерами, а агенту нужен TCP-порт Zentrix CSL (по умолчанию 8766). Проверка с этого сервера в PowerShell: Test-NetConnection ' + Srv + ' -Port 8766 — должно быть TcpTestSucceeded: True.';
    4: Result := 'Имя сервера Zentrix CSL не найдено (DNS): ' + Srv + '. Укажите IP-адрес.';
    5: Result := 'Сертификат сервера Zentrix CSL не совпадает с указанным отпечатком. Если Zentrix CSL переустанавливали или перенесли, скопируйте новую команду установки из Zentrix CSL (карточка клиента → «Агент мониторинга») или не указывайте отпечаток.';
    6: Result := 'Ключ агента отклонён: он не совпадает ни с ключом клиента, ни с общим ключом (если адрес — главный агент сети: с ключом, который принимает этот главный агент). Скопируйте ключ в Zentrix CSL (карточка клиента → «Агент мониторинга»; для главного агента — блок «через главного агента»). Попытка видна в Zentrix CSL на странице «Агенты» → «Отклонённые подключения» или на странице главного агента («Отклонено»).';
    7: Result := 'По адресу ' + Srv + ' отвечает не Zentrix CSL (неверный порт или протокол http/https). Порт приёма отчётов агентов — в настройках Zentrix CSL (по умолчанию 8766).';
  else
    Result := 'Проверка связи с Zentrix CSL не прошла (код ' + IntToStr(Code) + ').';
  end;
  if Code <> 0 then
  begin
    Detail := CheckDetail;
    if Detail <> '' then
      Result := Result + #13#10#13#10 + 'Точная причина: ' + Detail;
    Result := Result + #13#10#13#10 + Tail;
  end;
end;

// WriteRustDeskCfg (1.0.99+): после установки RustDesk (галка на странице
// установки) записывает адрес сервера и ключ из Настроек панели (defines
// сборки — installer/rustdesk-cfg.issinc) в RustDesk2.toml под [options]:
// профиль службы, ProgramData\config и профиль установщика. Раньше писали
// в RustDesk.toml (LocalConfig) — RustDesk такие ключи молча игнорировал.
// Заодно: файлы пересохраняются без UTF-8 BOM (его пишет обёртка CSL через
// Set-Content -Encoding UTF8 — служба на таком конфиге падает, интерфейс
// закрывается сразу после запуска) и убирается ярлык RustDesk с рабочего
// стола — доступ через кнопку Zentrix CSL и заявку «Позвать администратора».
// Служба перезапускается, если что-то изменилось. [Run] с msiexec
// отрабатывает до ssPostInstall — здесь установщик уже выполнен.
procedure WriteRustDeskCfg;
var
  Paths: TStringList;
  I, J, P, R, Changed, OI: Integer;
  Path, T, NM: String;
  Lines, Add: TStringList;
  HasOpt: Boolean;
begin
  // ярлык RustDesk на рабочий стол не ставим (1.0.99)
  DeleteFile(ExpandConstant('{commondesktop}\RustDesk.lnk'));
  DeleteFile(ExpandConstant('{userdesktop}\RustDesk.lnk'));
  Paths := TStringList.Create;
  Lines := TStringList.Create;
  Add := TStringList.Create;
  try
    Paths.Add('C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk2.toml');
    Paths.Add(ExpandConstant('{commonappdata}\RustDesk\config\RustDesk2.toml'));
    Paths.Add(ExpandConstant('{userappdata}\RustDesk\config\RustDesk2.toml'));
    Add.Clear;
    if '{#RDeskServer}' <> '' then
    begin
      Add.Add('custom-rendezvous-server = ''{#RDeskServer}''');
      Add.Add('relay-server = ''{#RDeskServer}''');
    end;
    if '{#RDeskKey}' <> '' then
      Add.Add('key = ''{#RDeskKey}''');
    Changed := 0;
    for I := 0 to Paths.Count - 1 do
    begin
      Path := Paths[I];
      if (Add.Count = 0) and (not FileExists(Path)) then
        Continue;
      ForceDirectories(ExtractFilePath(Path));
      Lines.Clear;
      if FileExists(Path) then
        Lines.LoadFromFile(Path);
      if Add.Count > 0 then
      begin
        for J := Lines.Count - 1 downto 0 do
        begin
          T := Trim(Lines[J]);
          P := Pos('=', T);
          NM := T;
          if P > 0 then
            NM := Trim(Copy(T, 1, P - 1));
          if (NM = 'custom-rendezvous-server') or (NM = 'relay-server') or (NM = 'key') then
            Lines.Delete(J);
        end;
        HasOpt := False;
        OI := -1;
        for J := 0 to Lines.Count - 1 do
          if Trim(Lines[J]) = '[options]' then
          begin
            HasOpt := True;
            OI := J;
            Break;
          end;
        if HasOpt then
        begin
          for J := Add.Count - 1 downto 0 do
            Lines.Insert(OI + 1, Add[J]);
        end
        else
        begin
          if (Lines.Count > 0) and (Trim(Lines[Lines.Count - 1]) <> '') then
            Lines.Add('');
          Lines.Add('[options]');
          for J := 0 to Add.Count - 1 do
            Lines.Add(Add[J]);
        end;
      end;
      Lines.SaveToFile(Path);
      Changed := Changed + 1;
    end;
  finally
    Add.Free;
    Lines.Free;
    Paths.Free;
  end;
  if Changed > 0 then
  begin
    Exec(ExpandConstant('{sys}\sc.exe'), 'stop RustDesk', '', SW_HIDE, ewWaitUntilTerminated, R);
    Sleep(2500);
    Exec(ExpandConstant('{sys}\sc.exe'), 'start RustDesk', '', SW_HIDE, ewWaitUntilTerminated, R);
  end;
end;

// After installation (the [Run] entry has installed and started the service)
// check the connection right away: before 1.0.17 a wrong address or a closed
// port showed up only as «the agent does not appear in Zentrix CSL».
procedure CurStepChanged(CurStep: TSetupStep);
var
  R: Integer;
begin
  if CurStep = ssPostInstall then
  begin
#if WithRustDesk
    if WizardIsTaskSelected('rustdesk') then WriteRustDeskCfg;
#endif
  end;
  if (CurStep = ssPostInstall) and (not WizardSilent) then
  begin
    WizardForm.StatusLabel.Caption := 'Проверка связи с Zentrix CSL...';
    DeleteFile(ExpandConstant('{commonappdata}\NetMonitorAgent\check.txt'));
    if Exec(ExpandConstant('{app}\NetMonitorAgent.exe'), CheckParams, '', SW_HIDE, ewWaitUntilTerminated, R) then
    begin
      Log('NetMonitorAgent check: ' + IntToStr(R));
      if R = 0 then
        MsgBox(CheckMessage(R), mbInformation, MB_OK)
      else
        MsgBox(CheckMessage(R), mbError, MB_OK);
    end;
  end;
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
