; HexSeal – Explorer integration (installed per user under HKCU).
; Included by the Tauri NSIS template via bundle.windows.nsis.installerHooks.

Var HexSealEncLabel
Var HexSealDecLabel

!macro HEXSEAL_PICK_LABELS
  StrCpy $HexSealEncLabel "Encrypt with HexSeal"
  StrCpy $HexSealDecLabel "Decrypt with HexSeal"
  ${If} $LANGUAGE == 1031
    StrCpy $HexSealEncLabel "Mit HexSeal verschlüsseln"
    StrCpy $HexSealDecLabel "Mit HexSeal entschlüsseln"
  ${EndIf}
  ${If} $LANGUAGE == 1036
    StrCpy $HexSealEncLabel "Chiffrer avec HexSeal"
    StrCpy $HexSealDecLabel "Déchiffrer avec HexSeal"
  ${EndIf}
  ${If} $LANGUAGE == 1034
    StrCpy $HexSealEncLabel "Cifrar con HexSeal"
    StrCpy $HexSealDecLabel "Descifrar con HexSeal"
  ${EndIf}
  ${If} $LANGUAGE == 1040
    StrCpy $HexSealEncLabel "Crittografa con HexSeal"
    StrCpy $HexSealDecLabel "Decrittografa con HexSeal"
  ${EndIf}
  ${If} $LANGUAGE == 1043
    StrCpy $HexSealEncLabel "Versleutelen met HexSeal"
    StrCpy $HexSealDecLabel "Ontsleutelen met HexSeal"
  ${EndIf}
  ${If} $LANGUAGE == 1045
    StrCpy $HexSealEncLabel "Zaszyfruj za pomocą HexSeal"
    StrCpy $HexSealDecLabel "Odszyfruj za pomocą HexSeal"
  ${EndIf}
  ${If} $LANGUAGE == 1046
    StrCpy $HexSealEncLabel "Criptografar com HexSeal"
    StrCpy $HexSealDecLabel "Descriptografar com HexSeal"
  ${EndIf}
  ${If} $LANGUAGE == 1055
    StrCpy $HexSealEncLabel "HexSeal ile şifrele"
    StrCpy $HexSealDecLabel "HexSeal ile şifreyi çöz"
  ${EndIf}
  ${If} $LANGUAGE == 1049
    StrCpy $HexSealEncLabel "Зашифровать с HexSeal"
    StrCpy $HexSealDecLabel "Расшифровать с HexSeal"
  ${EndIf}
!macroend

!macro HEXSEAL_ADD_VERB ROOT LABEL ARG
  WriteRegStr HKCU "Software\Classes\${ROOT}\shell\HexSeal.${ARG}" "MUIVerb" "${LABEL}"
  WriteRegStr HKCU "Software\Classes\${ROOT}\shell\HexSeal.${ARG}" "Icon" "$INSTDIR\HexSeal.exe,0"
  WriteRegStr HKCU "Software\Classes\${ROOT}\shell\HexSeal.${ARG}" "MultiSelectModel" "Player"
  WriteRegStr HKCU "Software\Classes\${ROOT}\shell\HexSeal.${ARG}\command" "" '"$INSTDIR\HexSeal.exe" --${ARG} "%1"'
!macroend

!macro NSIS_HOOK_POSTINSTALL
  !insertmacro HEXSEAL_PICK_LABELS
  !insertmacro HEXSEAL_ADD_VERB "*" "$HexSealEncLabel" "encrypt"
  WriteRegStr HKCU "Software\Classes\*\shell\HexSeal.encrypt" "AppliesTo" "NOT System.FileExtension:=.hxs"
  !insertmacro HEXSEAL_ADD_VERB "Directory" "$HexSealEncLabel" "encrypt"
  !insertmacro HEXSEAL_ADD_VERB "HexSeal.Container" "$HexSealDecLabel" "decrypt"
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DeleteRegKey HKCU "Software\Classes\*\shell\HexSeal.encrypt"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\HexSeal.encrypt"
  DeleteRegKey HKCU "Software\Classes\HexSeal.Container\shell\HexSeal.decrypt"
  System::Call 'shell32::SHChangeNotify(i 0x08000000, i 0, p 0, p 0)'
!macroend
