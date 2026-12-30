:: Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
:: SPDX-License-Identifier: BSD-3-Clause

@echo off
setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
set "BUILD_ROOT=%SCRIPT_DIR%target"

REM   --no_sign_required  skip signing entirely (output is unsigned)
REM   --dryrun_sign       run the full sign/CAB flow, sign nothing
REM   --keylocker_sign    sign via DigiCert KeyLocker instead of the lab EVSS
set "NO_SIGN=0"
set "SIGN_BACKEND=evss"

for %%A in (%*) do (
    if /i "%%A"=="--no_sign_required" set "NO_SIGN=1"
    if /i "%%A"=="--dryrun_sign"      set "SIGN_BACKEND=dryrun"
    if /i "%%A"=="--keylocker_sign"   set "SIGN_BACKEND=keylocker"
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%build_drivers.ps1" -OutputTo "%BUILD_ROOT%"
if %ERRORLEVEL% neq 0 exit /b %ERRORLEVEL%

REM Signing is fatal. A signing step that was asked for and then failed must
REM never fall through to a silently unsigned release - that is exactly the
REM failure an automated pipeline would not notice.
REM Delayed expansion throughout: %VAR% inside a parenthesised block expands when
REM the block is parsed, not when it runs, which would read stale values.
if "!NO_SIGN!"=="1" (
    echo [INFO] --no_sign_required: skipping signing. Output is UNSIGNED.
) else (
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%sign.ps1" -Backend !SIGN_BACKEND!
    if !ERRORLEVEL! neq 0 (
        echo [ERROR] Signing failed - aborting.
        exit /b !ERRORLEVEL!
    )
)

echo [DONE] Output: %BUILD_ROOT%

endlocal
exit /b 0
