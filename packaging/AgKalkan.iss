; Inno Setup betiği - packaging\build_windows.bat tarafından çağrılır
#define AppName "AgKalkan"
#define AppVersion "3.0.0"
#define AppPublisher "Elnur Azizov"

[Setup]
AppId={{6E2B8F0E-3C1A-4B7A-9E58-5A1F0C2D0200}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL=https://github.com/Elnur-Azizov/AgKalkan
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
OutputBaseFilename=AgKalkan-{#AppVersion}-kurulum
SetupIconFile=..\gui\resources\agkalkan.ico
UninstallDisplayIcon={app}\AgKalkan.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
ArchitecturesAllowed=x64compatible
; Program Files altına kurulur: yönetici izniyle çalışan yakalama süreci, başka programların
; değiştirebileceği bir klasörde durmamalı.
PrivilegesRequired=admin
MinVersion=10.0.17763
CloseApplications=yes
LicenseFile=..\LICENSE

[Languages]
Name: "turkish"; MessagesFile: "compiler:Languages\Turkish.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "assoc"; Description: ".pcap ve .pcapng dosyalarını AgKalkan ile ilişkilendir"; GroupDescription: "Dosya ilişkilendirme:"; Flags: unchecked

[Files]
Source: "..\dist\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\AgKalkan.exe"
Name: "{group}\{cm:UninstallProgram,{#AppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\AgKalkan.exe"; Tasks: desktopicon

[Registry]
Root: HKA; Subkey: "Software\Classes\.pcap\OpenWithProgids"; ValueType: string; ValueName: "AgKalkan.Capture"; ValueData: ""; Flags: uninsdeletevalue; Tasks: assoc
Root: HKA; Subkey: "Software\Classes\.pcapng\OpenWithProgids"; ValueType: string; ValueName: "AgKalkan.Capture"; ValueData: ""; Flags: uninsdeletevalue; Tasks: assoc
Root: HKA; Subkey: "Software\Classes\AgKalkan.Capture"; ValueType: string; ValueName: ""; ValueData: "Ağ yakalama dosyası"; Flags: uninsdeletekey; Tasks: assoc
Root: HKA; Subkey: "Software\Classes\AgKalkan.Capture\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\AgKalkan.exe,0"; Tasks: assoc
Root: HKA; Subkey: "Software\Classes\AgKalkan.Capture\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\AgKalkan.exe"" ""%1"""; Tasks: assoc

[Run]
Filename: "{app}\AgKalkan.exe"; Description: "{cm:LaunchProgram,{#AppName}}"; Flags: nowait postinstall skipifsilent
