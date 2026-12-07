; UNSIGNED core evaluation kit only. Does not install Python or run MEGALODON.
; KitDir, OutDir, CandidateVersion, CandidateId and WheelName are supplied by the exact-head CI job.
[Setup]
AppId=MEGALODON.CoreEvaluationKit.{#CandidateId}
AppName=MEGALODON Core Evaluation Kit (unsigned)
AppVersion={#CandidateVersion}
AppPublisher=MEGALODON
AppPublisherURL=https://github.com/bartytime4life/MEGALODON
DefaultDirName={localappdata}\MEGALODON-Core-Evaluation-Kit-{#CandidateId}
DefaultGroupName=MEGALODON Core Evaluation Kit {#CandidateId}
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os
DisableProgramGroupPage=yes
DisableDirPage=yes
Uninstallable=yes
OutputDir={#OutDir}
OutputBaseFilename=MEGALODON-Windows-x64-Core-Evaluation-Setup-UNSIGNED
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
[Files]
Source: "{#KitDir}\{#WheelName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#KitDir}\candidate.json"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#KitDir}\START-HERE.txt"; DestDir: "{app}"; Flags: ignoreversion
[Icons]
Name: "{group}\Read MEGALODON core evaluation instructions"; Filename: "{app}\START-HERE.txt"
