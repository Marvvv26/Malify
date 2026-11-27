; Inno Setup script for Malify. Built by .github/workflows/release.yml:
;   iscc /DAppVersion=0.2.0 /DSourceDir=dist\Malify installer\malify.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\dist\Malify"
#endif

[Setup]
AppId={{6B1C9E2A-4F7D-4C1B-9E35-8D2A6F0B7C41}
AppName=Malify
AppVersion={#AppVersion}
AppPublisher=Marvvv26
AppPublisherURL=https://github.com/Marvvv26/Malify
AppSupportURL=https://github.com/Marvvv26/Malify/issues
DefaultDirName={localappdata}\Programs\Malify
DefaultGroupName=Malify
DisableProgramGroupPage=yes
; Per-user install: no admin prompt needed.
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\dist
OutputBaseFilename=Malify-Setup-{#AppVersion}
SetupIconFile=malify.ico
UninstallDisplayIcon={app}\Malify.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=yes

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Shortcuts:"
Name: "startup"; Description: "Start Malify with Windows (runs in the tray for real-time protection)"; GroupDescription: "Protection:"; Flags: unchecked
Name: "addtopath"; Description: "Add the malify-cli command-line tool to PATH"; GroupDescription: "Advanced:"; Flags: unchecked

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Malify"; Filename: "{app}\Malify.exe"
Name: "{group}\Uninstall Malify"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Malify"; Filename: "{app}\Malify.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "Malify"; ValueData: """{app}\Malify.exe"" --minimized"; Tasks: startup; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath(ExpandConstant('{app}'))

[Run]
Filename: "{app}\Malify.exe"; Description: "Launch Malify"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: filesandordirs; Name: "{app}"

[Code]
function NeedsAddPath(Param: string): boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + Uppercase(Param) + ';', ';' + Uppercase(OrigPath) + ';') = 0;
end;
