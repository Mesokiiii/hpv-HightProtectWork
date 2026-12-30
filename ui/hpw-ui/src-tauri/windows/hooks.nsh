; new_hpw NSIS perMachine installer & self-healing uninstaller hooks.
; Installed alongside hpw-ui.exe, hpw-tray.exe, hpwd.exe, and new_hpw.exe.

!macro NSIS_HOOK_POSTINSTALL
  ; Best-effort cleanup of any legacy broken SCM service left over from v0.1.0.
  ; hpwd.exe runs as a user-launched daemon (with on-demand UAC for TUN/WFP), not an SCM service.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop new_hpw_daemon'
  Sleep 300
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete new_hpw_daemon'
  Sleep 200

  ; De-elevated launch of hpw-tray.exe via interactive Explorer shell token.
  ; Never launches the GUI or tray icon with Administrator privileges!
  IfFileExists "$INSTDIR\hpw-tray.exe" 0 +2
    Exec '"$WINDIR\explorer.exe" "$INSTDIR\hpw-tray.exe"'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Gracefully terminate ephemeral UI and native tray launcher first.
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM hpw-ui.exe'
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM hpw-tray.exe'

  ; Stop any legacy SCM service and background daemon before healing network state.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" stop new_hpw_daemon'
  Sleep 500
  nsExec::ExecToLog '"$SYSDIR\taskkill.exe" /F /IM hpwd.exe'

  ; Mandatory network self-heal: restores WinINET proxy, WFP filters, routes, DNS.
  IfFileExists "$INSTDIR\new_hpw.exe" 0 +2
    nsExec::ExecToLog '"$INSTDIR\new_hpw.exe" --net-heal'

  ; Best-effort removal of any legacy v0.1.0 daemon Windows Service.
  nsExec::ExecToLog '"$SYSDIR\sc.exe" delete new_hpw_daemon'
!macroend
