; Inno Setup Script - Builds DeceptionTechnology-Setup.exe
[Setup]
AppId={{9F3E7A21-4B8D-4C1E-9A55-7D2F8E11B001}
AppName=Deception Technology Platform
AppVersion=1.0.0
AppPublisher=Deception Technology
DefaultDirName={autopf}\Deception Technology
DefaultGroupName=Deception Technology
OutputDir=..\dist
OutputBaseFilename=DeceptionTechnology-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin

[Files]
Source: "..\dist\DeceptionPlatform.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\.env.example"; DestDir: "{app}"; Flags: ignoreversion
Source: "Open-Deception-Dashboard.bat"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Deception Technology Platform"; Filename: "{app}\DeceptionPlatform.exe"
Name: "{group}\Deception Server (Headless)"; Filename: "{app}\DeceptionPlatform.exe"; Parameters: "--no-browser"
Name: "{group}\Open Web Dashboard"; Filename: "{app}\Open-Deception-Dashboard.bat"
Name: "{autodesktop}\Deception Technology"; Filename: "{app}\DeceptionPlatform.exe"

[Run]
Filename: "{app}\DeceptionPlatform.exe"; Description: "Launch Deception Technology Platform and open Web UI"; Flags: nowait postinstall skipifsilent
