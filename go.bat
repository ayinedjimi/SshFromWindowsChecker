@echo off
REM Script de compilation pour SshFromWindowsChecker
REM Auteur: Ayi NEDJIMI

echo ========================================
echo Compilation de SshFromWindowsChecker
echo ========================================

REM Verifier la presence de cl.exe
where cl.exe >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo ERREUR: cl.exe non trouve. Veuillez executer ce script depuis un "Developer Command Prompt for VS"
    pause
    exit /b 1
)

REM Compiler
echo Compilation en cours...
cl.exe /EHsc /W4 /O2 /D UNICODE /D _UNICODE ^
    SshFromWindowsChecker.cpp ^
    /link ^
    comctl32.lib advapi32.lib user32.lib gdi32.lib ^
    /OUT:SshFromWindowsChecker.exe

if %ERRORLEVEL% EQU 0 (
    echo.
    echo ========================================
    echo Compilation reussie!
    echo Executable: SshFromWindowsChecker.exe
    echo ========================================

    REM Nettoyer les fichiers intermediaires
    if exist SshFromWindowsChecker.obj del SshFromWindowsChecker.obj

    echo.
    echo Lancement de l'application...
    start SshFromWindowsChecker.exe
) else (
    echo.
    echo ========================================
    echo ERREUR: La compilation a echoue
    echo ========================================
    pause
    exit /b 1
)
