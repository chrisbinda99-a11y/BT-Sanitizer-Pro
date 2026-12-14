; SPDX-License-Identifier: MIT
; Copyright (c) 2026 Tiktakticus
; https://github.com/chrisbinda99-a11y/bt-sanitizer-pro

#define MyAppName "BT-Sanitizer Pro"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "Tiktakticus"
#define MyAppURL "https://github.com/chrisbinda99-a11y/bt-sanitizer-pro"
#define MyAppExeName "BT-Sanitizer Pro-v1.0.0-Windows-Portable.exe"

[Setup]
AppId={{9C2A84B7-5A41-4F26-9B83-3F81E621C904}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\Sanizer
DefaultGroupName={#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
OutputDir=..\dist_exe
OutputBaseFilename=BT-Sanitizer-Pro-v{#MyAppVersion}-Setup-x64
SetupIconFile=sanizer.ico
UninstallDisplayIcon={app}\sanizer.ico
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

[Languages]
Name: "german"; MessagesFile: "compiler:Languages\German.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist_exe\{#MyAppExeName}"; DestDir: "{app}"; DestName: "BT-Sanitizer-Pro.exe"; Flags: ignoreversion
Source: "sanizer.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\PRIVACY.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\BT-Sanitizer-Pro.exe"; IconFilename: "{app}\sanizer.ico"
Name: "{group}\{#MyAppName} (Im System-Tray starten)"; Filename: "{app}\BT-Sanitizer-Pro.exe"; Parameters: "--tray --auto-optimize"; IconFilename: "{app}\sanizer.ico"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\BT-Sanitizer-Pro.exe"; IconFilename: "{app}\sanizer.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\BT-Sanitizer-Pro.exe"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent runascurrentuser

[UninstallRun]
; Entfernt beim Deinstallieren sauber den Aufgabenplanungs-Eintrag \SanizerAutoGuard sowie Logs/Config (Backups bleiben standardmaessig erhalten)
Filename: "{app}\BT-Sanitizer-Pro.exe"; Parameters: "--uninstall-cleanup"; Flags: runhidden waituntilterminated; RunOnceId: "SanizerUninstallCleanup"
