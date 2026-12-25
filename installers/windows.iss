[Setup]
AppId=SecurePass-122-Lab
AppName=SecurePass Test
AppVersion=1.2.2-dev
AppVerName=SecurePass 1.2.2-dev (Test only)
VersionInfoVersion=1.2.2.0
VersionInfoDescription=SecurePass testing only - use fictitious data
DefaultDirName={localappdata}\Programs\SecurePass-Test-1.2.2-dev
DefaultGroupName=SecurePass Test
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
DisableDirPage=yes
UsePreviousAppDir=no
AllowCancelDuringInstall=yes
SetupIconFile=..\web\icon.ico
UninstallDisplayIcon={app}\SecurePass-Test.exe
OutputDir=..\packages
OutputBaseFilename=SecurePass-1.2.2-dev-Windows-x64-Test-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Files]
Source: "..\dist\SecurePass-Test.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\SecurePass Test 1.2.2-dev"; Filename: "{app}\SecurePass-Test.exe"; WorkingDir: "{app}"
