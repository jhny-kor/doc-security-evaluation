#pragma codepage utf-8

#define MyAppName "K-SecProof"
#define MyAppVersion "0.1.0"
#define MyAppPublisher "K-SecProof"
#define MyAppExeName "K-SecProof.exe"

[Setup]
AppId={{B8F0D6A3-84D4-4B4D-B0A3-2D2B4B2D6F31}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\K-SecProof
DefaultGroupName=K-SecProof
OutputDir=..\..\dist\windows\installer
OutputBaseFilename=K-SecProof-Setup-{#MyAppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
UninstallDisplayIcon={app}\{#MyAppExeName}

[Files]
Source: "..\..\dist\windows\K-SecProof\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "config.example.env"; DestDir: "{commonappdata}\K-SecProof"; DestName: "config.example.env"; Flags: ignoreversion onlyifdoesntexist uninsneveruninstall

[Dirs]
Name: "{commonappdata}\K-SecProof"

[Icons]
Name: "{group}\K-SecProof"; Filename: "{app}\{#MyAppExeName}"
Name: "{commondesktop}\K-SecProof"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "바탕 화면 바로 가기 만들기"; GroupDescription: "추가 바로 가기:"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "K-SecProof 실행"; Flags: nowait postinstall skipifsilent
