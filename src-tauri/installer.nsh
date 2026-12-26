!macro NSIS_HOOK_PREINSTALL
  StrCpy $INSTDIR "$LOCALAPPDATA\Bento\bento-cleaner"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  CreateDirectory "$INSTDIR"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  CreateShortCut "$DESKTOP\Bento Cleaner.lnk" "$INSTDIR\bento-cleaner.exe"
  CreateDirectory "$SMPROGRAMS\Bento"
  CreateShortCut "$SMPROGRAMS\Bento\Bento Cleaner.lnk" "$INSTDIR\bento-cleaner.exe"
  RMDir /r "$LOCALAPPDATA\Programs\Bento Cleaner"
!macroend