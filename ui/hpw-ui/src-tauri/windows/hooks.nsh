; new_hpw NSIS perMachine installer & self-healing uninstaller hooks.
; Installed alongside hpw-ui.exe, hpw-tray.exe, hpwd.exe, and new_hpw.exe.

!macro NSIS_HOOK_POSTINSTALL
  ; Reconfigure idempotently on fresh install or upgrade.
  nsExec::ExecToLog 'sc.exe stop new_hpw_daemon'
  Sleep 500
  nsExec::ExecToLog 'sc.exe delete new_hpw_daemon'
  Sleep 300

  ; Register and start privileged background daemon service (hpwd.exe).
  IfFileExists "$INSTDIR\hpwd.exe" 0 +5
    nsExec::ExecToLog 'sc.exe create new_hpw_daemon binPath= "\"$INSTDIR\hpwd.exe\" --session hpwd" start= auto DisplayName= "new_hpw Post-Quantum VPN Daemon"'
    nsExec::ExecToLog 'sc.exe description new_hpw_daemon "Hardened zero-dependency post-quantum VPN engine daemon"'
    nsExec::ExecToLog 'sc.exe failure new_hpw_daemon reset= 60 actions= restart/3000/restart/5000/restart/10000'
    nsExec::ExecToLog 'sc.exe start new_hpw_daemon'

  ; De-elevated launch of hpw-tray.exe via interactive Explorer shell token.
  ; Never launches the GUI or tray icon with Administrator privileges!
  IfFileExists "$INSTDIR\hpw-tray.exe" 0 +2
    Exec '"$WINDIR\explorer.exe" "$INSTDIR\hpw-tray.exe"'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Gracefully terminate ephemeral UI and native tray launcher first.
  nsExec::ExecToLog 'taskkill.exe /F /IM hpw-ui.exe'
  nsExec::ExecToLog 'taskkill.exe /F /IM hpw-tray.exe'

  ; Stop background daemon before healing network state.
  nsExec::ExecToLog 'sc.exe stop new_hpw_daemon'
  Sleep 1000
  nsExec::ExecToLog 'taskkill.exe /F /IM hpwd.exe'

  ; Mandatory network self-heal: restores WinINET proxy, WFP filters, routes, DNS.
  IfFileExists "$INSTDIR\new_hpw.exe" 0 +2
    nsExec::ExecToLog '"$INSTDIR\new_hpw.exe" --net-heal'

  ; Remove daemon Windows Service cleanly.
  nsExec::ExecToLog 'sc.exe delete new_hpw_daemon'
!macroend
