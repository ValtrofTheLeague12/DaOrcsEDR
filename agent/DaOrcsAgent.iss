#define AppName "DaOrcs Endpoint Agent"
#define AppVersion "0.13.0"
#define AppPublisher "DaOrcs"
#define AgentDir "dist\DaOrcsAgent"

[Setup]
AppId={{8F9D61A3-BB80-498A-93D2-37D2E2B6D462}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={commonappdata}\DaOrcs\Agent
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=output
OutputBaseFilename=DaOrcsAgent-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern dynamic
WizardImageFile=wizard-side.png
WizardSmallImageFile=wizard-small.png
WizardImageFileDynamicDark=wizard-side.png
WizardSmallImageFileDynamicDark=wizard-small.png
; The Kafka helper may already have made the folder.
DirExistsWarning=no
SetupIconFile=daorcs.ico
UninstallDisplayIcon={app}\DaOrcsAgent.exe
UninstallDisplayName={#AppName}
; Shown as a scrollable text area with Accept/Decline before anything is
; written. The same file is installed so it can be read again later.
LicenseFile=TERMS-OF-SERVICE.txt
; Inno's own logs (verbosity can be raised with /LOGLEVEL=verbose). Our
; install.log is separate and always written beside the agent logs. At exit,
; Setup's log is copied to logs\setup.log and Uninstall's to logs\uninstall.log.
SetupLogging=yes
CloseApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Dirs]
; Logs live in the user's AppData, not ProgramData. The service is given the
; same absolute folder through DAORCS_LOG_DIR (set by windows-service.ps1).
Name: "{userappdata}\DaOrcs\Agent\logs"

[Registry]
Root: HKLM; Subkey: "Software\DaOrcs\Agent"; ValueType: string; \
    ValueName: "LogDir"; ValueData: "{userappdata}\DaOrcs\Agent\logs"; \
    Flags: uninsdeletekey

[Tasks]
Name: "desktopicon"; Description: "Put a DaOrcs shortcut on the desktop"

[Icons]
; The agent's window: every file, and what became of it. Needs no administrator.
Name: "{group}\DaOrcs"; Filename: "{app}\DaOrcsAgent.exe"; Parameters: "--open"; \
    Comment: "See which files were checked or blocked"; Flags: runminimized
Name: "{commondesktop}\DaOrcs"; Filename: "{app}\DaOrcsAgent.exe"; Parameters: "--open"; \
    Comment: "See which files were checked or blocked"; Flags: runminimized; Tasks: desktopicon
; The .cmd triggers the Windows UAC prompt itself, so the shortcut works even
; when it is started from a non-elevated Explorer session.
Name: "{group}\DaOrcs service status (administrator)"; Filename: "{app}\daorcs-agent-admin.cmd"
Name: "{group}\DaOrcs README"; Filename: "{app}\README-AGENT.md"

[Files]
Source: "{#AgentDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "agent.example.json"; DestDir: "{app}"; DestName: "agent.json"; Flags: onlyifdoesntexist
Source: "windows-service.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "post-install.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "daorcs-agent-admin.cmd"; DestDir: "{app}"; Flags: ignoreversion
Source: "README-AGENT.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "TERMS-OF-SERVICE.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\logos\daorcs.logo"; DestDir: "{app}"; DestName: "daorcs.logo"; Flags: ignoreversion
; Native Kafka (KRaft) helpers. They are not run by this installer; they are
; shipped so the same media can bootstrap a broker without Docker.
Source: "kafka\*"; DestDir: "{app}\kafka"; Flags: ignoreversion recursesubdirs createallsubdirs

[InstallDelete]
; Shortcuts under their names before 0.13.0.
Type: files; Name: "{group}\DaOrcs Endpoint Agent (Administrator).lnk"
Type: files; Name: "{group}\DaOrcs Endpoint Agent README.lnk"

[Run]
Filename: "{app}\DaOrcsAgent.exe"; Parameters: "--open"; Description: "Open DaOrcs"; \
    Flags: postinstall nowait skipifsilent runasoriginaluser runminimized
; For administrators, in a visible terminal, after a successful install.
; It prints the DaOrcs logo, the agent version, README next steps and then
; probes the configured Kafka broker. -NoExit keeps the window open.
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoExit -NoProfile -ExecutionPolicy Bypass -File ""{app}\post-install.ps1"" -AppDir ""{app}"" -Version ""{#AppVersion}"" -LogPath ""{userappdata}\DaOrcs\Agent\logs\install.log"" -NoPause"; Description: "Test the connection to the server (for administrators)"; Flags: postinstall nowait skipifsilent unchecked

[UninstallRun]
; The firewall rules of an isolated PC outlive the program; without it nobody
; could remove them from the EDR any more.
Filename: "{app}\DaOrcsAgent.exe"; Parameters: "--release-isolation"; \
    Flags: runhidden skipifdoesntexist; RunOnceId: "ReleaseIsolation"

[Code]
const
  { Inno records the installed version here, so an earlier install can be
    recognised even when the user picks a different folder this time. }
  UninstallKey =
    'Software\Microsoft\Windows\CurrentVersion\Uninstall\' +
    '{8F9D61A3-BB80-498A-93D2-37D2E2B6D462}_is1';
  AgentServiceKey = 'SYSTEM\CurrentControlSet\Services\DaOrcsEndpointAgent';

  { Per-target configuration seeded into agent.json on a fresh install.
    The tokens are replaced with the /APIHOST, /APIPORT, /BROKERS and /TOPIC
    values (or the defaults below) before the file is written. The result must
    stay valid JSON: every value is character-validated, so a mistyped switch
    aborts setup instead of producing an agent that cannot reach the broker. }
  SeedConfigTemplate =
    '{"watch_dirs":["%PUBLIC%\\Downloads","%PUBLIC%\\Desktop"],' +
    '"downloads":{"enabled":true,"send_files":true},' +
    '"scan_interval_seconds":5,' +
    '"stable_seconds":2,' +
    '"chunk_bytes":262144,' +
    '"state_file":"%PROGRAMDATA%\\DaOrcs\\Agent\\state.sqlite3",' +
    '"log_file":"%APPDATA%\\DaOrcs\\Agent\\logs\\agent.log",' +
    '"detections_file":"%APPDATA%\\DaOrcs\\Agent\\logs\\detections.log",' +
    '"log_level":"INFO",' +
    '"api":{"enabled":true,"host":"@APIHOST@","port":@APIPORT@},' +
    '"kafka":{"bootstrap_servers":"@BROKERS@","topic":"@TOPIC@",' +
    '"producer_config":{}}}';

var
  LogDir: string;
  UninstallLogDir: string;
  InstallLogPath: string;
  ServiceInstallCode: Integer;
  IsUpgrade: Boolean;
  WipeLogs: Boolean;
  PreviousVersion: string;
  ConnectPage: TInputQueryWizardPage;
  ContentsPage: TWizardPage;
  ServerAddress: string;
  VerdictKey: string;
  ContentsMemo: TNewMemo;
  DeployApiHost: string;
  DeployApiPort: string;
  DeployBrokers: string;
  DeployTopic: string;
  DeployParamsGiven: Boolean;

function DetectExistingInstall: Boolean;
begin
  PreviousVersion := '';
  { The uninstall key covers every install made by this installer. The service
    key catches a deployment that was registered but never completed, or one
    whose uninstall entry was removed. }
  Result := RegQueryStringValue(HKLM, UninstallKey, 'DisplayVersion', PreviousVersion);
  if not Result then
    Result := RegKeyExists(HKLM, AgentServiceKey);
  if Result and (PreviousVersion = '') then
    PreviousVersion := 'unknown version';
end;

procedure DaOrcsLog(const Message: string);
var
  Line: string;
begin
  Line := GetDateTimeString('yyyy-mm-dd hh:nn:ss', #0, #0) + ' ' + Message;
  Log(Message);
  try
    ForceDirectories(ExtractFileDir(InstallLogPath));
    SaveStringToFile(InstallLogPath, Line + #13#10, True);
  except
    { Logging must never turn an install into a runtime error. }
  end;
end;

function ValidDeployBrokers(const Value: string): Boolean; forward;
function ValidVerdictKey(const Value: string): Boolean; forward;

function InstallSummaryText: string;
var
  Server, What: string;
begin
  if IsUpgrade then
  begin
    What := 'Update from ' + PreviousVersion + ' to {#AppVersion}';
    Server := 'Your settings (agent.json) and the list of checked files are kept.';
  end
  else
  begin
    What := 'New installation of {#AppVersion}';
    Server := 'Sends files to: ' + ServerAddress + #13#10;
    if VerdictKey = '' then
      Server := Server +
        'No EDR key was given. Decisions of the EDR are ignored until one is set.'
    else
      Server := Server + 'Accepts decisions signed with the EDR key you gave.';
  end;

  Result :=
    What + #13#10 + Server + #13#10 +
    '' + #13#10 +
    'What is installed' + #13#10 +
    '  Folder: ' + ExpandConstant('{app}') + #13#10 +
    '  The agent, its settings (agent.json), the README, the terms, and' + #13#10 +
    '  helper scripts (service, health check, optional Kafka setup).' + #13#10 +
    '' + #13#10 +
    'What changes in Windows' + #13#10 +
    '  A service, DaOrcsEndpointAgent, starts now and with Windows.' + #13#10 +
    '  It runs as LocalSystem and is restarted if it fails.' + #13#10 +
    '  Shortcuts in the Start menu and, if chosen, on the desktop.' + #13#10 +
    '  No firewall rule is added and the PC is not restarted.' + #13#10 +
    '' + #13#10 +
    'What can be reached over the network' + #13#10 +
    '  Port ' + DeployApiPort + ': state of the agent, recent files, and pause or resume' + #13#10 +
    '  of checking. It has no password, so allow only the console''s' + #13#10 +
    '  address in the firewall.' + #13#10 +
    '  The agent''s window (port 8788) answers this PC only.' + #13#10 +
    '' + #13#10 +
    'What the agent sends' + #13#10 +
    '  New programs in the watched folders, and risky files in Downloads:' + #13#10 +
    '  the whole file, its name, folder, size and hash, and the names of' + #13#10 +
    '  the PC and account. The terms list everything.' + #13#10 +
    '' + #13#10 +
    'Logs' + #13#10 +
    '  ' + LogDir + #13#10 +
    '  Uninstalling asks whether to delete them.';
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  { An update keeps its settings, and a deployment brings its own. }
  Result := (ConnectPage <> nil) and (PageID = ConnectPage.ID) and
    (IsUpgrade or DeployParamsGiven);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID <> ConnectPage.ID then
    exit;
  if not ValidDeployBrokers(Trim(ConnectPage.Values[0])) then
  begin
    MsgBox('Type the server as address:port, for example 192.168.56.1:9092.',
      mbError, MB_OK);
    Result := False;
  end
  else if not ValidVerdictKey(Trim(ConnectPage.Values[1])) then
  begin
    MsgBox('This is not an EDR key. It has 44 letters, digits and signs, and ' +
      'ends with "=". Copy it again, or leave the field empty.', mbError, MB_OK);
    Result := False;
  end
  else
  begin
    ServerAddress := Trim(ConnectPage.Values[0]);
    VerdictKey := Trim(ConnectPage.Values[1]);
  end;
end;

procedure InitializeWizard;
begin
  ServerAddress := DeployBrokers;
  ConnectPage := CreateInputQueryPage(
    wpSelectDir,
    'Connect to the server',
    'Where should this PC send files to be checked?',
    'Your administrator can tell you both values.');
  ConnectPage.Add('Server (address:port)', False);
  ConnectPage.Add('EDR key (without it, decisions of the EDR are ignored)', False);
  ConnectPage.Values[0] := DeployBrokers;
  ConnectPage.Values[1] := VerdictKey;
  ContentsPage := CreateCustomPage(
    ConnectPage.ID,
    'What will be installed',
    'Everything this installation writes and changes.');
  ContentsMemo := TNewMemo.Create(ContentsPage);
  ContentsMemo.Left := 0;
  ContentsMemo.Top := 0;
  ContentsMemo.Width := ContentsPage.SurfaceWidth;
  ContentsMemo.Height := ContentsPage.SurfaceHeight;
  ContentsMemo.ScrollBars := ssVertical;
  ContentsMemo.ReadOnly := True;
  ContentsMemo.WordWrap := True;
  ContentsMemo.Text := '';
  ContentsMemo.Parent := ContentsPage.Surface;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if (ContentsMemo <> nil) and (CurPageID = ContentsPage.ID) then
    ContentsMemo.Text := InstallSummaryText;
end;

procedure CopyInnoLog(const TargetDir, LogName: string);
var
  SourceLog: string;
  TargetLog: string;
  Contents: AnsiString;
begin
  SourceLog := ExpandConstant('{log}');
  if SourceLog = '' then
    exit;

  TargetLog := TargetDir + '\' + LogName;
  if CompareText(SourceLog, TargetLog) = 0 then
    exit;

  try
    ForceDirectories(ExtractFileDir(TargetLog));
  except
    { The agent install log already reports an unwritable data folder. }
  end;

  if CopyFile(SourceLog, TargetLog, False) then
  begin
    Log('Copied the Inno Setup log to ' + TargetLog);
    exit;
  end;

  { Setup keeps its log open while DeinitializeSetup runs. CopyFile normally
    succeeds, but fall back to a byte-preserving read/write if it does not. }
  try
    if LoadStringFromFile(SourceLog, Contents) then
    begin
      SaveStringToFile(TargetLog, Contents, False);
      Log('Copied the Inno Setup log (read fallback) to ' + TargetLog);
    end
    else
      Log('Could not read the Inno Setup log at ' + SourceLog);
  except
    Log('Could not copy the Inno Setup log to ' + TargetLog);
  end;
end;

procedure DeinitializeSetup;
begin
  CopyInnoLog(LogDir, 'setup.log');
end;

function CommandLineSwitchExists(const Switch: string): Boolean;
var
  Index: Integer;
begin
  Result := False;
  for Index := 1 to ParamCount do
    if CompareText(ParamStr(Index), Switch) = 0 then
    begin
      Result := True;
      exit;
    end;
end;

{ ---------------------------------------------------------------------------
  Deploy-time configuration (/APIHOST, /BROKERS, /TOPIC).

  One installer for every endpoint; the target's own IP is given on the
  command line, so a fresh install writes an agent.json whose heartbeat the
  panel can reach. The parameters are validated before anything is written:
  an invalid value aborts setup, because a silently defaulting config is an
  agent that never reports.
  --------------------------------------------------------------------------- }

function GetDeployValue(const Param: string; var Value: string): Boolean;
var
  Index: Integer;
  Argument: string;
begin
  Result := False;
  Value := '';
  for Index := 1 to ParamCount do
  begin
    Argument := ParamStr(Index);
    if Pos(UpperCase(Param) + '=', UpperCase(Argument)) = 1 then
    begin
      Value := Copy(Argument, Length(Param) + 2, MaxInt);
      Result := True;
      exit;
    end;
  end;
end;

function OnlyAllowedChars(const Value: string; const Extra: string;
    MaxLength: Integer): Boolean;
var
  Index, ExtraIndex: Integer;
  C: Char;
  Allowed: Boolean;
begin
  Result := False;
  if (Value = '') or (Length(Value) > MaxLength) then
    exit;
  for Index := 1 to Length(Value) do
  begin
    C := Value[Index];
    if not ((C >= 'A') and (C <= 'Z')) and
       not ((C >= 'a') and (C <= 'z')) and
       not ((C >= '0') and (C <= '9')) then
    begin
      Allowed := False;
      for ExtraIndex := 1 to Length(Extra) do
        if C = Extra[ExtraIndex] then
        begin
          Allowed := True;
          Break;
        end;
      if not Allowed then
        exit;
    end;
  end;
  Result := True;
end;

function ValidDeployHost(const Value: string): Boolean;
begin
  { ':' is allowed so an IPv6 literal works too; spaces, slashes and quotes
    are not, which is what would break the JSON or the command line. }
  Result := OnlyAllowedChars(Value, '.:-', 253);
end;

function ValidDeployTopic(const Value: string): Boolean;
begin
  Result := OnlyAllowedChars(Value, '._-', 249);
end;

function ValidDeployPort(const Value: string): Boolean;
var
  Index: Integer;
  PortNum: Integer;
begin
  { Digits only, in range; the seeded JSON must stay a bare JSON number. }
  Result := False;
  if (Value = '') or (Length(Value) > 5) then
    exit;
  for Index := 1 to Length(Value) do
    if (Value[Index] < '0') or (Value[Index] > '9') then
      exit;
  PortNum := StrToInt(Value);
  Result := (PortNum >= 1) and (PortNum <= 65535);
end;

function ValidDeployBrokers(const Value: string): Boolean;
var
  Rest, Entry, Host, PortText: string;
  Sep, Colon, Index, PortNum: Integer;
  C: Char;
begin
  { A comma-separated list of host:port entries (IPv4 or host names; an IPv6
    bootstrap entry should be bracketed and is accepted via the host check). }
  Result := False;
  if (Value = '') or (Length(Value) > 1024) then
    exit;
  Rest := Value + ',';
  while Length(Rest) > 0 do
  begin
    Sep := Pos(',', Rest);
    if Sep = 0 then
      exit;
    Entry := Copy(Rest, 1, Sep - 1);
    Rest := Copy(Rest, Sep + 1, MaxInt);
    Colon := RPos(':', Entry);
    if (Colon < 2) or (Colon = Length(Entry)) then
      exit;
    Host := Copy(Entry, 1, Colon - 1);
    PortText := Copy(Entry, Colon + 1, MaxInt);
    if (Length(Host) > 253) or (Length(PortText) > 5) then
      exit;
    for Index := 1 to Length(Host) do
    begin
      C := Host[Index];
      if not ((C >= 'A') and (C <= 'Z')) and
         not ((C >= 'a') and (C <= 'z')) and
         not ((C >= '0') and (C <= '9')) and
         (C <> '.') and (C <> '-') and (C <> ':') and (C <> '[') and
         (C <> ']') then
        exit;
    end;
    for Index := 1 to Length(PortText) do
      if (PortText[Index] < '0') or (PortText[Index] > '9') then
        exit;
    PortNum := StrToInt(PortText);
    if (PortNum < 1) or (PortNum > 65535) then
      exit;
  end;
  Result := True;
end;

function ValidVerdictKey(const Value: string): Boolean;
begin
  { 32 bytes in base64. The agent checks it again before it is saved. }
  Result := (Value = '') or ((Length(Value) = 44) and (Value[44] = '=') and
    OnlyAllowedChars(Value, '+/=', 44));
end;

procedure LoadDeployParameters(var Problems: string);
var
  Value: string;
  HasApiHost, HasApiPort, HasBrokers, HasTopic: Boolean;
begin
  DeployApiHost := '0.0.0.0';
  DeployApiPort := '8787';
  DeployBrokers := '192.168.56.1:9092';
  DeployTopic := 'analysis-artifacts';
  HasApiHost := GetDeployValue('/APIHOST', Value);
  if HasApiHost then
  begin
    if ValidDeployHost(Value) then
      DeployApiHost := Value
    else
      Problems := Problems +
        '  /APIHOST=' + Value +
        ' is not an IP address or host name.' + #13#10;
  end;
  HasApiPort := GetDeployValue('/APIPORT', Value);
  if HasApiPort then
  begin
    if ValidDeployPort(Value) then
      DeployApiPort := Value
    else
      Problems := Problems +
        '  /APIPORT=' + Value +
        ' is not a TCP port between 1 and 65535.' + #13#10;
  end;
  HasBrokers := GetDeployValue('/BROKERS', Value);
  if HasBrokers then
  begin
    if ValidDeployBrokers(Value) then
      DeployBrokers := Value
    else
      Problems := Problems +
        '  /BROKERS=' + Value +
        ' is not a comma-separated list of host:port entries.' + #13#10;
  end;
  HasTopic := GetDeployValue('/TOPIC', Value);
  if HasTopic then
  begin
    if ValidDeployTopic(Value) then
      DeployTopic := Value
    else
      Problems := Problems +
        '  /TOPIC=' + Value +
        ' uses characters outside A-Z a-z 0-9 . _ -.' + #13#10;
  end;
  VerdictKey := '';
  if GetDeployValue('/VERDICTKEY', Value) then
  begin
    if ValidVerdictKey(Value) then
      VerdictKey := Value
    else
      Problems := Problems + '  /VERDICTKEY is not a key printed by "keygen".' + #13#10;
  end;
  DeployParamsGiven := HasApiHost or HasApiPort or HasBrokers or HasTopic;
end;

function PromptWipeLogs: Boolean;
begin
  { Wiping is opt-in: the safe default keeps the logs for auditing. A silent
    uninstall gets that default, unless /WIPELOGS is passed explicitly. }
  if CommandLineSwitchExists('/WIPELOGS') then
  begin
    Log('Uninstall log removal requested with /WIPELOGS');
    Result := True;
    exit;
  end;

  if not DirExists(UninstallLogDir) then
  begin
    Result := False;
    exit;
  end;

  Result := SuppressibleMsgBox(
    'Delete the DaOrcs agent logs as well?' + #13#10 +
    '' + #13#10 +
    'Log folder:' + #13#10 +
    '  ' + UninstallLogDir + #13#10 +
    '' + #13#10 +
    'Yes removes agent.log, detections.log, service.log, install.log and the' + #13#10 +
    'setup/uninstall logs. No keeps them for auditing.' + #13#10 +
    '' + #13#10 +
    'Only the log folder is removed; state.sqlite3 is left untouched.',
    mbConfirmation, MB_YESNO, IDNO) = IDYES;
end;

function InitializeUninstall(): Boolean;
begin
  UninstallLogDir := ExpandConstant('{userappdata}\DaOrcs\Agent\logs');
  RegQueryStringValue(HKLM, 'Software\DaOrcs\Agent', 'LogDir', UninstallLogDir);
  { The service script runs during uninstall too; give it its own file so the
    Inno log copied below does not overwrite what it wrote. }
  InstallLogPath := UninstallLogDir + '\uninstall-service.log';
  WipeLogs := PromptWipeLogs;
  if WipeLogs then
    Log('The agent log folder will be removed at the end of the uninstall')
  else
    Log('The agent log folder will be kept');
  Result := True;
end;

procedure DeinitializeUninstall;
begin
  CopyInnoLog(UninstallLogDir, 'uninstall.log');
  { Remove the whole folder last, so it also takes the copy just written. }
  if WipeLogs and DirExists(UninstallLogDir) then
  begin
    Log('Removing the agent log folder: ' + UninstallLogDir);
    if DelTree(UninstallLogDir, True, True, True) then
    begin
      Log('Removed the agent log folder');
      { Remove the now-empty DaOrcs\Agent and DaOrcs parents, but only when
        nothing else lives there. }
      RemoveDir(ExtractFileDir(UninstallLogDir));
      RemoveDir(ExtractFileDir(ExtractFileDir(UninstallLogDir)));
    end
    else
      Log('Could not remove the agent log folder: ' + UninstallLogDir);
  end;
end;

function InitializeSetup(): Boolean;
var
  Problems: string;
begin
  LogDir := ExpandConstant('{userappdata}\DaOrcs\Agent\logs');
  InstallLogPath := LogDir + '\install.log';
  DaOrcsLog('DaOrcs Endpoint Agent setup starting');
  DaOrcsLog('Log folder: ' + LogDir);

  Problems := '';
  LoadDeployParameters(Problems);
  if Problems <> '' then
  begin
    DaOrcsLog('Refusing to run: deploy parameters are invalid:' + #13#10 +
      Problems);
    SuppressibleMsgBox(
      'DaOrcs Endpoint Agent setup was given invalid deploy parameters:' + #13#10 + #13#10 +
      Problems + #13#10 +
      'Re-run with corrected /APIHOST, /APIPORT, /BROKERS, /TOPIC and /VERDICTKEY values, ' +
      'or without them to use the defaults.',
      mbError, MB_OK, IDOK);
    Result := False;
    exit;
  end;
  if DeployParamsGiven then
    DaOrcsLog('Deploy parameters: APIHOST=' + DeployApiHost +
      ' APIPORT=' + DeployApiPort +
      ' BROKERS=' + DeployBrokers + ' TOPIC=' + DeployTopic)
  else
    DaOrcsLog('No deploy parameters: a fresh install will use the defaults');

  IsUpgrade := DetectExistingInstall;
  if IsUpgrade then
    DaOrcsLog('Existing installation detected (' + PreviousVersion +
      '); this run updates it in place and restarts the service')
  else
    DaOrcsLog('No existing installation detected; this is a fresh install');
  Result := True;
end;

procedure RunServiceScript(const Action: string; var ExitCode: Integer);
var
  ResultCode: Integer;
  Parameters: string;
begin
  Parameters :=
    '-NoProfile -ExecutionPolicy Bypass -File "' +
    ExpandConstant('{app}\windows-service.ps1') + '" -Action ' + Action +
    ' -LogPath "' + InstallLogPath + '"';
  DaOrcsLog('Launching service script: ' + Parameters);
  if not Exec(
    ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    Parameters, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    DaOrcsLog('Could not launch the Windows service installer.');
    ExitCode := -1;
    exit;
  end;
  DaOrcsLog('Service script "' + Action + '" exit code: ' + IntToStr(ResultCode));
  ExitCode := ResultCode;
end;

procedure PrepareForUpgrade;
var
  ResultCode: Integer;
  Parameters: string;
begin
  Parameters :=
    '-NoProfile -Command "$ErrorActionPreference=''Stop''; ' +
    '$name=''DaOrcsEndpointAgent''; ' +
    '$service=Get-Service -Name $name ' +
    '-ErrorAction SilentlyContinue; ' +
    'if ($service -and $service.Status -ne ''Stopped'') { ' +
    'Stop-Service -Name $name -Force; ' +
    '$service=Get-Service -Name $name; ' +
    '$service.WaitForStatus(' +
    '[System.ServiceProcess.ServiceControllerStatus]::Stopped, ' +
    '[TimeSpan]::FromSeconds(30)) }; ' +
    'try { & $env:SystemRoot\System32\schtasks.exe /End ' +
    '/TN ''DaOrcs Endpoint Agent'' 2>$null } catch {}; ' +
    'try { & $env:SystemRoot\System32\schtasks.exe /Delete ' +
    '/TN ''DaOrcs Endpoint Agent'' /F 2>$null } catch {}; ' +
    { A manually started copy (or a stuck service process) would keep the
      executable locked while Inno replaces it. }
    'Get-Process -Name ''DaOrcsAgent'' -ErrorAction SilentlyContinue | ' +
    'Stop-Process -Force -ErrorAction SilentlyContinue; exit 0"';
  DaOrcsLog('Stopping the existing agent and service before the update');
  if not Exec(
    ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    Parameters, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
  begin
    DaOrcsLog('Could not launch the upgrade stop step.');
    exit;
  end;
  DaOrcsLog('Upgrade stop step exit code: ' + IntToStr(ResultCode));
end;

procedure SeedAgentConfig;
var
  Target: string;
  Payload: string;
begin
  if not DeployParamsGiven then
    exit;
  if IsUpgrade then
  begin
    { An upgrade must never rewrite a configuration the operator tuned. }
    DaOrcsLog('Deploy parameters ignored: an existing agent.json is kept ' +
      'on upgrade');
    exit;
  end;
  Target := ExpandConstant('{app}') + '\agent.json';
  if FileExists(Target) then
  begin
    DaOrcsLog('Deploy parameters ignored: agent.json already exists at ' +
      Target);
    exit;
  end;
  Payload := SeedConfigTemplate;
  StringChangeEx(Payload, '@APIHOST@', DeployApiHost, True);
  StringChangeEx(Payload, '@APIPORT@', DeployApiPort, True);
  StringChangeEx(Payload, '@BROKERS@', DeployBrokers, True);
  StringChangeEx(Payload, '@TOPIC@', DeployTopic, True);
  try
    ForceDirectories(ExpandConstant('{app}'));
  except
    { A missing data folder is reported by the file write below. }
  end;
  if SaveStringToFile(Target, Payload + #13#10, False) then
    DaOrcsLog('Seeded agent.json: APIHOST=' + DeployApiHost +
      ' APIPORT=' + DeployApiPort +
      ' BROKERS=' + DeployBrokers + ' TOPIC=' + DeployTopic +
      ' (the panel can reach the heartbeat; allow inbound port ' +
      DeployApiPort + ' in this endpoint''s firewall, restricted to the ' +
      'panel''s subnet)')
  else
    DaOrcsLog('WARNING: could not write ' + Target +
      '; the example agent.json is installed instead');
end;

procedure ApplyConnection;
var
  Target: string;
  Contents: AnsiString;
  Changed: string;
  ResultCode: Integer;
begin
  Target := ExpandConstant('{app}\agent.json');
  { The address typed on the page; a deployment already wrote its own file. }
  if not IsUpgrade and not DeployParamsGiven and (ServerAddress <> DeployBrokers) then
    if LoadStringFromFile(Target, Contents) then
    begin
      Changed := String(Contents);
      if (StringChangeEx(Changed, '"' + DeployBrokers + '"',
          '"' + ServerAddress + '"', True) = 1) and
          SaveStringToFile(Target, AnsiString(Changed), False) then
        DaOrcsLog('agent.json: server set to ' + ServerAddress)
      else
        DaOrcsLog('WARNING: the server address could not be written to ' + Target);
    end;
  if VerdictKey <> '' then
    if Exec(ExpandConstant('{app}\DaOrcsAgent.exe'),
        '--config "' + Target + '" --set-verdict-key "' + VerdictKey + '"', '',
        SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0) then
      DaOrcsLog('agent.json: EDR key saved')
    else
      DaOrcsLog('WARNING: the EDR key could not be saved; decisions of the EDR are ignored');
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Detail: string;
begin
  if CurStep = ssInstall then
  begin
    if IsUpgrade then
      PrepareForUpgrade
    else
    begin
      DaOrcsLog('Fresh install: no existing agent or service to stop');
      { Before the [Files] step: the seeded file makes the example copy's
        onlyifdoesntexist flag skip it, so the target's own address wins. }
      SeedAgentConfig;
    end;
  end;

  if CurStep = ssPostInstall then
  begin
    { A key on the command line also reaches an existing installation. }
    if not IsUpgrade or (VerdictKey <> '') then
      ApplyConnection;
    { An upgrade keeps the existing service registration and only points it at
      the new files before restarting; a fresh install creates it. }
    if IsUpgrade then
      RunServiceScript('upgrade', ServiceInstallCode)
    else
      RunServiceScript('install', ServiceInstallCode);
    if ServiceInstallCode <> 0 then
    begin
      Detail :=
        'The agent files were installed, but the Windows service did not ' +
        'start (exit code ' + IntToStr(ServiceInstallCode) + ').' + #13#10 + #13#10 +
        'Nothing was rolled back. The install log explains exactly what ' +
        'happened and the post-install window will test the connection:' + #13#10 +
        InstallLogPath + #13#10 +
        LogDir + '\service.log' + #13#10 + #13#10 +
        'You can retry with:' + #13#10 +
        '"' + ExpandConstant('{app}\windows-service.ps1') + '" -Action install';
      DaOrcsLog('WARNING: ' + Detail);
      if not WizardSilent then
        MsgBox(Detail, mbError, MB_OK);
    end
    else if IsUpgrade then
      DaOrcsLog('Windows service updated and restarted successfully')
    else
      DaOrcsLog('Windows service installed and started successfully');
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  IgnoredCode: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    DaOrcsLog('Uninstall: removing the Windows service');
    RunServiceScript('uninstall', IgnoredCode);
    DaOrcsLog('Uninstall: service removal exit code: ' + IntToStr(IgnoredCode));
  end;
end;
