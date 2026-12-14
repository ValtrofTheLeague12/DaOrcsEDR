#define AppName "DaOrcs EDR Sandbox Agent"
#define AppVersion "0.1.0"
#define AppPublisher "DaOrcs EDR Lab"

[Setup]
AppId={{76E46E8A-A562-4D4A-B845-5A210D87D214}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={commonappdata}\EDR\app
DefaultGroupName=DaOrcs EDR Sandbox
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=output
OutputBaseFilename=DaOrcs-EDR-Sandbox-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
UninstallDisplayName={#AppName}
CloseApplications=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Dirs]
Name: "{commonappdata}\EDR\work"
Name: "{commonappdata}\EDR\logs"

[Files]
Source: "..\*.py"; DestDir: "{app}\edr"; Flags: ignoreversion
Source: "..\config.yaml"; DestDir: "{app}\edr"; Flags: onlyifdoesntexist
Source: "..\*.txt"; DestDir: "{app}\edr"; Flags: ignoreversion
Source: "..\*.md"; DestDir: "{app}\edr"; Flags: ignoreversion
Source: "..\guest\*.py"; DestDir: "{app}\edr\guest"; Flags: ignoreversion
Source: "..\host\*.py"; DestDir: "{app}\edr\host"; Flags: ignoreversion
Source: "..\tests\*.py"; DestDir: "{app}\edr\tests"; Flags: ignoreversion
Source: "..\tests\ahk\*.ahk"; DestDir: "{app}\edr\tests\ahk"; Flags: ignoreversion
Source: "..\tests\ahk\*.cmd"; DestDir: "{app}\edr\tests\ahk"; Flags: ignoreversion
Source: "setup-service.ps1"; DestDir: "{app}\edr\installer"; Flags: ignoreversion
Source: "postinstall.ps1"; DestDir: "{app}\edr\installer"; Flags: ignoreversion
Source: "..\..\logos\daorcs.logo"; DestDir: "{app}\edr\logos"; Flags: ignoreversion

[Icons]
Name: "{group}\Manage EDR Agent Service"; Filename: "{sys}\services.msc"
Name: "{group}\Edit EDR Configuration"; Filename: "{sys}\notepad.exe"; \
    Parameters: """{app}\edr\config.yaml"""
Name: "{group}\View EDR Agent Log"; Filename: "{sys}\notepad.exe"; \
    Parameters: """{commonappdata}\EDR\work\agent.log"""
Name: "{group}\Process Demo (AutoHotkey v2)"; \
    Filename: "{app}\edr\tests\ahk\edr_process_demo.ahk"

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
    Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\edr\installer\setup-service.ps1"" -Action Install -InstallRoot ""{app}"""; \
    StatusMsg: "Installing EDR dependencies and registering the Windows service..."; \
    Flags: runhidden waituntilterminated
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
    Parameters: "-NoExit -NoProfile -ExecutionPolicy Bypass -File ""{app}\edr\installer\postinstall.ps1"" -InstallRoot ""{app}"""; \
    Description: "Show setup instructions and the DaOrcs logo"; \
    Flags: postinstall nowait skipifsilent

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
    Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\edr\installer\setup-service.ps1"" -Action Uninstall -InstallRoot ""{app}"""; \
    RunOnceId: "RemoveEdrAgentService"; \
    Flags: runhidden waituntilterminated

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  if not Exec('python.exe', '-c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"',
       '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
    Result :=
      'Python 3.10 or newer must be installed for all users and available as python.exe on PATH.' + #13#10 +
      'Install Python, then run this setup again.';
end;
