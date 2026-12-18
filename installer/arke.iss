; Arke's installer (Inno Setup 6.7.4 or later; 6.6 brought dark mode).
;
;   iscc /DAppVersion=0.4.0 /DArch=x64 /DSourceExe=..\dist\arc-drive-0.4.0.exe \
;        /DSyncdExe=..\target\...\arke-syncd.exe /DShellExtDll=..\target\...\arke_shell_ext.dll \
;        /DWinFspMsi=..\third_party\winfsp\winfsp.msi /O..\dist installer\arke.iss
;
; `cargo xtask build` runs this when Inno Setup is installed. It installs for the current user by
; default (%LOCALAPPDATA%\Programs\ARC Drive, no administrator approval); the first dialog also
; offers "all users" (Program Files). Bundles `arke-syncd.exe` (sign-in auto-start via
; ...\Run\ArkeSyncd: HKCU for a current-user install, HKLM for all users), `arke_shell_ext.dll`
; (Out-of-Process COM Shell Extension registered via regsvr32), and the WinFsp kernel driver MSI
; (silently installed only if not already present).
;
; Elevation: a current-user install stays non-elevated, except that a kernel driver and Explorer's
; status overlays (read from HKLM only) need administrator rights, so Setup asks Windows for one
; UAC approval for each of those when it needs it. A silent update never prompts: it reuses what
; is already registered. Declining the prompt for the Shell Extension falls back to per-user
; registration (context menu works, overlays need the machine-wide registration).
;
; Arke's own updater runs a newer setup with /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
; /NOREDIRECTIONGUARD, and /LAUNCH to start Arke again when it is done (with /BACKGROUND: in the
; background, no window). Without /LAUNCH (Arke was quit) nothing starts; the next start is the new
; version.
;
; RedirectionGuard (#406): Inno Setup 6.7.0 and later turn on this Windows mitigation for Setup,
; and a process with it can't follow junctions a standard user made (Scoop's `current`: os error
; 448). 6.7.0 to 6.7.3 pass it on to the Arke started by [Run], and so does 6.7.4 when Setup didn't
; have to ask for elevation, as in a per-user install; Arke then starts itself again through the
; desktop shell (crates/app/src/platform/windows/redirection_guard.rs). An update is per-user and
; silent, so the updater turns the mitigation off for it (/NOREDIRECTIONGUARD); an install started
; by hand keeps it.
; Uninstalling runs `arke.exe --uninstall --quiet` first, which undoes what Arke changed itself
; (the search service, "Open folders in Arke", saved passwords, its data folders). Settings are
; kept or removed as asked; /KEEPSETTINGS or /REMOVESETTINGS answer for the in-app "Remove Arke".

; 6.7.0 to 6.7.3 pass RedirectionGuard on to the programs [Run] starts (see above).
#if Ver < EncodeVer(6,7,4)
  #error Inno Setup 6.7.4 or later is needed (6.7.0 to 6.7.3 pass RedirectionGuard on to Arke, #406)
#endif

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef Arch
  #define Arch "x64"
#endif
; Previews only: /DWizardMode=light or dark; releases follow Windows (dynamic).
#ifndef WizardMode
  #define WizardMode "dynamic"
#endif
#ifndef SourceExe
  #error Pass /DSourceExe=<path to arke.exe>
#endif
#if Arch == "arm64"
  #define ArchSuffix "-arm64"
  #define ArchAllowed "arm64"
#else
  #define ArchSuffix ""
  #define ArchAllowed "x64compatible"
#endif

[Setup]
AppId={{6E2B8F14-9C3D-4A7E-B1F5-8D4C2A9E6F30}
AppName=ARC Drive
AppVersion={#AppVersion}
AppVerName=ARC Drive {#AppVersion}
AppPublisher=ARC Drive
AppPublisherURL=https://github.com/nehalmahamuddev/ARC-drive
AppSupportURL=https://github.com/nehalmahamuddev/ARC-drive/issues
AppUpdatesURL=https://github.com/nehalmahamuddev/ARC-drive/releases
VersionInfoVersion={#Copy(AppVersion, 1, Pos("-", AppVersion + "-") - 1)}
VersionInfoProductName=ARC Drive
VersionInfoDescription=ARC Drive setup
DefaultDirName={autopf}\ARC Drive
DisableProgramGroupPage=yes
DisableReadyPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed={#ArchAllowed}
ArchitecturesInstallIn64BitMode={#ArchAllowed}
MinVersion=10.0.17763
OutputBaseFilename=arc-drive-{#AppVersion}{#ArchSuffix}-setup
SetupIconFile=..\crates\app\assets\brand\arke.ico
UninstallDisplayIcon={app}\arc-drive.exe
UninstallDisplayName=ARC Drive
WizardStyle=modern {#WizardMode}
WizardSizePercent=100
WizardImageFile=wizard-100.bmp,wizard-125.bmp,wizard-150.bmp,wizard-175.bmp,wizard-200.bmp
WizardSmallImageFile=wizard-small-100.bmp,wizard-small-125.bmp,wizard-small-150.bmp,wizard-small-175.bmp,wizard-small-200.bmp
; Dynamic mode takes separate images for dark; the transparent ones work on both backgrounds.
WizardImageFileDynamicDark=wizard-100.bmp,wizard-125.bmp,wizard-150.bmp,wizard-175.bmp,wizard-200.bmp
WizardSmallImageFileDynamicDark=wizard-small-100.bmp,wizard-small-125.bmp,wizard-small-150.bmp,wizard-small-175.bmp,wizard-small-200.bmp
WizardImageAlphaFormat=defined
WizardImageStretch=no
WizardImageBackColor=$fbfbfb
WizardImageBackColorDynamicDark=$272727
Compression=lzma2/max
SolidCompression=yes
; Arke and arke-syncd are asked to quit cleanly first (PrepareToInstall); whatever is left is closed by Windows.
CloseApplications=force
CloseApplicationsFilter=arc-drive.exe,arke-syncd.exe
RestartApplications=no

; Traditional and Simplified Chinese when this Inno Setup has them (they ship as unofficial
; translations in some versions).
#define ZhTw FileExists(CompilerPath + "Languages\ChineseTraditional.isl")
#define ZhCn FileExists(CompilerPath + "Languages\ChineseSimplified.isl")

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
#if ZhTw
Name: "zhtw"; MessagesFile: "compiler:Languages\ChineseTraditional.isl"
#endif
#if ZhCn
Name: "zhcn"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"
#endif

[Messages]
; The tasks page starts the install (no Ready page), and its button says so.
en.SelectTasksLabel2=Select the additional tasks you would like Setup to perform while installing [name], then click Install.
#if Arch == "arm64"
; What Setup says on a PC `ArchitecturesAllowed` leaves out (a Windows too old has a message of its
; own). Its usual text blames the version of Windows (#1507).
en.WindowsVersionNotSupported=This is the ARM64 version of Arke, for Windows PCs with an ARM processor. This PC needs the other one: arke-setup.exe, on the same download page.
#if ZhTw
zhtw.WindowsVersionNotSupported=這是 Arke 的 ARM64 版，給使用 ARM 處理器的 Windows 電腦。這台電腦要用另一個安裝檔：同一個下載頁的 arke-setup.exe。
#endif
#if ZhCn
zhcn.WindowsVersionNotSupported=这是 Arke 的 ARM64 版，给使用 ARM 处理器的 Windows 电脑。这台电脑要用另一个安装包：同一个下载页的 arke-setup.exe。
#endif
#endif

[CustomMessages]
en.KeepSettings=Keep your Arke settings, pinned folders and workspaces for next time?
en.WinFspInstallFailed=ARC Drive could not install the WinFsp virtual drive driver (it needs administrator approval). ARC Drive is installed, but the virtual drive will not mount until WinFsp is installed from https://winfsp.dev.
#if ZhTw
zhtw.WinFspInstallFailed=ARC Drive 無法安裝 WinFsp 虛擬磁碟驅動程式（需要系統管理員核准）。ARC Drive 已安裝，但在安裝 WinFsp（https://winfsp.dev）之前，虛擬磁碟無法掛載。
#endif
#if ZhCn
zhcn.WinFspInstallFailed=ARC Drive 无法安装 WinFsp 虚拟磁盘驱动程序（需要管理员批准）。ARC Drive 已安装，但在安装 WinFsp（https://winfsp.dev）之前，虚拟磁盘无法挂载。
#endif
#if ZhTw
zhtw.KeepSettings=要保留 Arke 的設定、釘選的資料夾和工作區，下次安裝時繼續使用嗎？
#endif
#if ZhCn
zhcn.KeepSettings=要保留 Arke 的设置、固定的文件夹和工作区，下次安装时继续使用吗？
#endif

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "arc-drive.exe"; Flags: ignoreversion
#ifdef TdJsonDll
Source: "{#TdJsonDll}"; DestDir: "{app}"; DestName: "tdjson.dll"; Flags: ignoreversion
#endif
#ifdef SyncdExe
Source: "{#SyncdExe}"; DestDir: "{app}"; DestName: "arke-syncd.exe"; Flags: ignoreversion
#endif
#ifdef ShellExtDll
Source: "{#ShellExtDll}"; DestDir: "{app}"; DestName: "arke_shell_ext.dll"; Flags: ignoreversion restartreplace uninsrestartdelete; Check: IsAdminInstallMode
Source: "{#ShellExtDll}"; DestDir: "{app}"; DestName: "arke_shell_ext.dll"; Flags: ignoreversion; Check: not IsAdminInstallMode
#endif
#ifdef WinFspMsi
Source: "{#WinFspMsi}"; DestDir: "{tmp}"; DestName: "winfsp.msi"; Flags: deleteafterinstall; Check: not IsWinFspInstalled
#endif

[Icons]
; The installed copy's AppUserModelID (`crates/platform/src/windows/app_id.rs`): pinned from
; these, ARC Drive shares the taskbar button of its windows (#589).
Name: "{autoprograms}\ARC Drive"; Filename: "{app}\arc-drive.exe"; AppUserModelID: "nehalmahamuddev.ARCDrive"
Name: "{autodesktop}\ARC Drive"; Filename: "{app}\arc-drive.exe"; AppUserModelID: "nehalmahamuddev.ARCDrive"; Tasks: desktopicon

[Registry]
; All users only (#451): "Open folders in Arke" points folders at Arke's COM class from HKCU, but a
; program running as administrator doesn't read per-user COM classes, so it got "Class not
; registered". The class in HKLM lets it reach Arke; RunAs "Interactive User" makes COM start
; arke.exe as the signed-in user, never as administrator. On its own (the setting off) nothing uses
; it. Uninstalling deletes both keys.
Root: HKLM; Subkey: "Software\Classes\CLSID\{{A7C4D9E2-5B18-4F6A-9D3E-2C8B1F0A4E71}"; ValueType: string; ValueName: ""; ValueData: "ARC Drive"; Flags: uninsdeletekey; Check: IsAdminInstallMode
Root: HKLM; Subkey: "Software\Classes\CLSID\{{A7C4D9E2-5B18-4F6A-9D3E-2C8B1F0A4E71}"; ValueType: string; ValueName: "AppID"; ValueData: "{{A7C4D9E2-5B18-4F6A-9D3E-2C8B1F0A4E71}"; Check: IsAdminInstallMode
Root: HKLM; Subkey: "Software\Classes\CLSID\{{A7C4D9E2-5B18-4F6A-9D3E-2C8B1F0A4E71}\LocalServer32"; ValueType: string; ValueName: ""; ValueData: """{app}\arc-drive.exe"""; Check: IsAdminInstallMode
Root: HKLM; Subkey: "Software\Classes\AppID\{{A7C4D9E2-5B18-4F6A-9D3E-2C8B1F0A4E71}"; ValueType: string; ValueName: "RunAs"; ValueData: "Interactive User"; Flags: uninsdeletekey; Check: IsAdminInstallMode
; Current-user Windows sign-in auto-start for `arke-syncd` (remounts configured ARC Drive letter when signed in).
; HKA is HKCU for a current-user install and HKLM for an all-users install.
Root: HKA; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "ArkeSyncd"; ValueData: """{app}\arke-syncd.exe"" run"; Flags: uninsdeletevalue; Check: HasSyncd

[Run]
; The WinFsp driver and the Shell Extension are installed in CurStepChanged(ssPostInstall) (elevated
; where Windows requires it), before this line. Start the background sync daemon immediately for the current user (remounts configured drive when signed in).
Filename: "{app}\arke-syncd.exe"; Parameters: "run"; Flags: nowait runhidden runasoriginaluser; Check: HasSyncd
; Each ARC Drive started here says so (`--from-setup`, and 0 in `--after-update 0`): it starts itself
; again through the desktop shell, or the programs it opens stay tied to Setup (#414).
Filename: "{app}\arc-drive.exe"; Parameters: "--from-setup"; Description: "{cm:LaunchProgram,ARC Drive}"; Flags: nowait postinstall skipifsilent runasoriginaluser
; After an update ARC Drive reopens the tabs that were open (`--after-update`; 0: the old process is
; already gone, there is nothing to wait for).
Filename: "{app}\arc-drive.exe"; Parameters: "--after-update 0"; Check: LaunchAfterUpdate; Flags: nowait runasoriginaluser
; Updated while ARC Drive ran in the background with no window open: back in the background.
Filename: "{app}\arc-drive.exe"; Parameters: "--from-setup --background"; Check: LaunchInBackground; Flags: nowait runasoriginaluser

[Code]
var
  KeepSettings: Boolean;

function HasParam(Name: String): Boolean;
begin
  Result := Pos(Uppercase(Name), Uppercase(GetCmdTail)) > 0;
end;

{ Arke's updater passes /LAUNCH so the new version starts when the silent update is done. }
function LaunchAfterUpdate: Boolean;
begin
  Result := WizardSilent and HasParam('/LAUNCH') and not HasParam('/BACKGROUND');
end;

{ /LAUNCH /BACKGROUND: Arke ran in the background with no window, and goes back to that. }
function LaunchInBackground: Boolean;
begin
  Result := WizardSilent and HasParam('/LAUNCH') and HasParam('/BACKGROUND');
end;

{ Returns True when the WinFsp kernel driver is already present on this machine. }
function IsWinFspInstalled: Boolean;
begin
  Result :=
    RegKeyExists(HKLM32, 'SOFTWARE\WinFsp') or
    RegKeyExists(HKLM64, 'SOFTWARE\WinFsp') or
    FileExists(ExpandConstant('{commonpf32}\WinFsp\bin\winfsp-x64.dll')) or
    FileExists(ExpandConstant('{commonpf}\WinFsp\bin\winfsp-x64.dll')) or
    FileExists(ExpandConstant('{commonpf32}\WinFsp\bin\winfsp-a64.dll')) or
    FileExists(ExpandConstant('{commonpf}\WinFsp\bin\winfsp-a64.dll'));
end;

{ Install the bundled WinFsp MSI silently only when WinFsp is not already installed. }
function ShouldInstallWinFsp: Boolean;
begin
  Result := (not IsWinFspInstalled) and FileExists(ExpandConstant('{tmp}\winfsp.msi'));
end;

function HasSyncd: Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\arke-syncd.exe'));
end;

function HasShellExt: Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\arke_shell_ext.dll'));
end;

const
  { `APPID_ARKE_SHELL_EXT` in crates/shell-ext/src/ids.rs. }
  ShellExtAppId = '{9E3F5A10-7C4B-4D82-A1F0-8B6C3E2D4F00}';

{ True when the Shell Extension is registered machine-wide (Explorer reads overlays only there). }
function IsShellExtRegisteredMachine: Boolean;
begin
  Result := RegKeyExists(HKLM64, 'Software\Classes\AppID\' + ShellExtAppId);
end;

{ Runs regsvr32 with Args; with Elevate and no administrator rights yet, through one UAC prompt.
  True when it ran and returned 0. }
function RunRegsvr32(Args: String; Elevate: Boolean): Boolean;
var
  Exe: String;
  Code: Integer;
begin
  Exe := ExpandConstant('{sys}\regsvr32.exe');
  Code := -1;
  if Elevate and (not IsAdminInstallMode) then
    Result := ShellExec('runas', Exe, Args, '', SW_HIDE, ewWaitUntilTerminated, Code)
  else
    Result := Exec(Exe, Args, '', SW_HIDE, ewWaitUntilTerminated, Code);
  Result := Result and (Code = 0);
  Log(Format('regsvr32 %s (elevate=%d): ok=%d code=%d', [Args, Ord(Elevate), Ord(Result), Code]));
end;

{ Installs the bundled WinFsp MSI silently; the driver needs administrator rights, so a
  current-user Setup asks Windows for approval (an elevated Setup already has it). }
procedure InstallWinFsp;
var
  Code: Integer;
  Started: Boolean;
begin
  if not ShouldInstallWinFsp then
    Exit;
  Code := -1;
  Started := ShellExec('runas', ExpandConstant('{sys}\msiexec.exe'),
    '/i "' + ExpandConstant('{tmp}\winfsp.msi') + '" /qn /norestart INSTALLLEVEL=1000',
    '', SW_HIDE, ewWaitUntilTerminated, Code);
  Log(Format('WinFsp msiexec: started=%d code=%d', [Ord(Started), Code]));
  if (not Started) or ((Code <> 0) and (Code <> 3010)) then
    SuppressibleMsgBox(CustomMessage('WinFspInstallFailed'), mbError, MB_OK, IDOK);
end;

{ Registers the Out-of-Process Shell Extension. Explorer reads status overlays from HKLM only, so
  ask for administrator approval unless Setup is silent (updates never prompt); when that is
  declined or impossible, register for the current user. }
procedure RegisterShellExtension;
var
  Args: String;
begin
  if not HasShellExt then
    Exit;
  Args := '/s "' + ExpandConstant('{app}\arke_shell_ext.dll') + '"';
  if IsAdminInstallMode or (not WizardSilent) then
    if RunRegsvr32(Args, True) then
      Exit;
  if WizardSilent and IsShellExtRegisteredMachine then
    Exit;
  RunRegsvr32(Args, False);
end;

{ Cleanly stops arke-syncd over IPC as the signed-in user (its pipe only accepts that user),
  unmounting the WinFsp volume and flushing Manifest without deleting any files in the Drive
  Channel or Trash. Returns False when it did not stop in time. }
function StopSyncDaemonCleanly(PrepareUninstall: Boolean): Boolean;
var
  SyncdPath, CmdArg: String;
  Code: Integer;
begin
  Result := True;
  if (not PrepareUninstall) and (not CheckForMutexes('Local\arke-syncd-instance')) then
    Exit;
  SyncdPath := ExpandConstant('{app}\arke-syncd.exe');
  if FileExists(SyncdPath) then
  begin
    if PrepareUninstall then
      CmdArg := 'prepare-uninstall'
    else
      CmdArg := 'shutdown';
    Code := -1;
    Result := ExecAsOriginalUser(SyncdPath, CmdArg, '', SW_HIDE, ewWaitUntilTerminated, Code)
      and (Code = 0);
    Log(Format('arke-syncd %s: ok=%d code=%d', [CmdArg, Ord(Result), Code]));
  end;
end;

{ Unregisters the Out-of-Process Shell Extension DLL (and removes its overlay icons on uninstall).
  A machine-wide registration needs administrator rights: Setup asks for them only when the
  caller allows a prompt, and an upgrade reuses the registration it re-creates right after. }
procedure UnregisterShellExtension(RemoveIcons, AllowElevation: Boolean);
var
  DllPath, IconDir, Args: String;
begin
  DllPath := ExpandConstant('{app}\arke_shell_ext.dll');
  if FileExists(DllPath) then
  begin
    Args := '/s /u "' + DllPath + '"';
    RunRegsvr32(Args, False);
    if AllowElevation and (not IsAdminInstallMode) and IsShellExtRegisteredMachine then
      RunRegsvr32(Args, True);
  end;
  if RemoveIcons then
  begin
    IconDir := ExpandConstant('{app}\shell-icons');
    if DirExists(IconDir) then
      DelTree(IconDir, True, True, True);
  end;
end;

procedure SweepStaleShellExtBackups;
var
  Dir: String;
  FindRec: TFindRec;
begin
  Dir := ExpandConstant('{app}');
  if FindFirst(Dir + '\arke_shell_ext.dll.*.old', FindRec) then
  begin
    try
      repeat
        if (FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) = 0 then
          DeleteFile(Dir + '\' + FindRec.Name);
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

{ Moves an Explorer-locked `arke_shell_ext.dll` aside via same-directory rename
  so per-user upgrades succeed without `DeleteFile failed; code 5` or admin
  `PendingFileRenameOperations` rights. }
procedure ReleaseLockedShellExtensionDll;
var
  DllPath, BackupPath: String;
  I: Integer;
begin
  SweepStaleShellExtBackups;
  DllPath := ExpandConstant('{app}\arke_shell_ext.dll');
  if (not FileExists(DllPath)) or DeleteFile(DllPath) then
    Exit;
  for I := 0 to 99 do
  begin
    BackupPath := DllPath + '.' + IntToStr(I) + '.old';
    if not FileExists(BackupPath) then
    begin
      if RenameFile(DllPath, BackupPath) then
      begin
        Log('Moved locked arke_shell_ext.dll aside to ' + BackupPath);
        Exit;
      end;
    end;
  end;
end;

{ Without the Ready page, the page before it starts the install: say so on its button. }
procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpSelectTasks then
    WizardForm.NextButton.Caption := SetupMessage(msgButtonInstall);
end;

{ Quits ARC Drive first (it may hold files open on the mounted drive), then cleanly unmounts WinFsp
  via arke-syncd shutdown and unregisters the old shell extension before binaries are replaced
  during an upgrade (never deletes Drive Channel or Trash files). }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Result := '';
  if FileExists(ExpandConstant('{app}\arc-drive.exe')) then
  begin
    { Returns once ARC Drive is gone (up to 10 s); whatever is left is closed by Windows. }
    Exec(ExpandConstant('{app}\arc-drive.exe'), '--quit', '', SW_HIDE, ewWaitUntilTerminated, Code);
  end;
  if not StopSyncDaemonCleanly(False) then
    Log('arke-syncd did not stop cleanly; Windows closes what is left');
  UnregisterShellExtension(False, False);
  ReleaseLockedShellExtensionDll;
end;

{ Installs the WinFsp driver and registers the Shell Extension once the files are in place;
  the Run entry that follows starts arke-syncd. }
procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    InstallWinFsp;
    RegisterShellExtension;
    SweepStaleShellExtBackups;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Params: String;
  Code, I: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    { Ask first: nothing is torn down until the question is answered. }
    if HasParam('/KEEPSETTINGS') then
      KeepSettings := True
    else if HasParam('/REMOVESETTINGS') then
      KeepSettings := False
    else if UninstallSilent then
      KeepSettings := True
    else
      KeepSettings := MsgBox(CustomMessage('KeepSettings'), mbConfirmation, MB_YESNO) = IDYES;

    { Quit ARC Drive so it lets go of the mounted drive, then stop arke-syncd so the WinFsp
      volume unmounts cleanly and Manifest flushes without triggering any Drive Channel or Trash
      deletions (this also clears the sign-in start-up entry), then unregister the extension. }
    if FileExists(ExpandConstant('{app}\arc-drive.exe')) then
      Exec(ExpandConstant('{app}\arc-drive.exe'), '--quit', '', SW_HIDE, ewWaitUntilTerminated, Code);
    if not StopSyncDaemonCleanly(True) then
      Log('arke-syncd did not stop cleanly during uninstall');
    UnregisterShellExtension(True, not UninstallSilent);
    SweepStaleShellExtBackups;

    Params := '--uninstall --quiet';
    if KeepSettings then
      Params := Params + ' --keep-settings';
    Exec(ExpandConstant('{app}\arc-drive.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, Code);
    { Wait briefly for arc-drive.exe and arke-syncd.exe handles to clear before removing files. }
    for I := 1 to 30 do
    begin
      if (not FileExists(ExpandConstant('{app}\arc-drive.exe'))) and
         (not FileExists(ExpandConstant('{app}\arke-syncd.exe'))) then
        Break;
      DeleteFile(ExpandConstant('{app}\arc-drive.exe'));
      DeleteFile(ExpandConstant('{app}\arke-syncd.exe'));
      if (not FileExists(ExpandConstant('{app}\arc-drive.exe'))) and
         (not FileExists(ExpandConstant('{app}\arke-syncd.exe'))) then
        Break;
      Sleep(500);
    end;
  end;
end;
