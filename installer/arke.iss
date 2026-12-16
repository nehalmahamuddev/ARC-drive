; Arke's installer (Inno Setup 6.7.4 or later; 6.6 brought dark mode).
;
;   iscc /DAppVersion=0.4.0 /DArch=x64 /DSourceExe=..\dist\arke-0.4.0.exe /O..\dist installer\arke.iss
;
; `cargo xtask build` runs this when Inno Setup is installed. It installs for the current user by
; default (%LOCALAPPDATA%\Programs\Arke, no administrator approval); the first dialog also offers
; "all users" (Program Files). Besides the files it only writes the uninstall entry Windows lists
; under Settings > Apps, and for all users Arke's COM class (see [Registry]).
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
; Arke is asked to quit first (PrepareToInstall); whatever is left is closed by Windows.
CloseApplications=force
CloseApplicationsFilter=arc-drive.exe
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

[Run]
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

{ Without the Ready page, the page before it starts the install: say so on its button. }
procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpSelectTasks then
    WizardForm.NextButton.Caption := SetupMessage(msgButtonInstall);
end;

{ Ask a running Arke to quit before its exe is replaced. Nothing happens when none is running. }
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
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Params: String;
  Code, I: Integer;
begin
  if CurUninstallStep = usUninstall then
  begin
    if HasParam('/KEEPSETTINGS') then
      KeepSettings := True
    else if HasParam('/REMOVESETTINGS') then
      KeepSettings := False
    else if UninstallSilent then
      KeepSettings := True
    else
      KeepSettings := MsgBox(CustomMessage('KeepSettings'), mbConfirmation, MB_YESNO) = IDYES;
    Params := '--uninstall --quiet';
    if KeepSettings then
      Params := Params + ' --keep-settings';
    Exec(ExpandConstant('{app}\arc-drive.exe'), Params, '', SW_HIDE, ewWaitUntilTerminated, Code);
    { ARC Drive has quit, but Windows may hold its exe a moment longer: wait until it can go. }
    for I := 1 to 30 do
    begin
      if not FileExists(ExpandConstant('{app}\arc-drive.exe')) then
        Break;
      if DeleteFile(ExpandConstant('{app}\arc-drive.exe')) then
        Break;
      Sleep(500);
    end;
  end;
end;
