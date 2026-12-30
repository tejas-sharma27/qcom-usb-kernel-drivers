:: Copyright (c) Qualcomm Technologies, Inc. and/or its subsidiaries.
:: SPDX-License-Identifier: BSD-3-Clause

@echo off
setlocal enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"

REM   --no_sign_required  skip signing entirely (output is unsigned)
REM   --dryrun_sign       run the signing flow, sign nothing
REM   --keylocker_sign    sign via DigiCert KeyLocker instead of the lab EVSS
set "NO_SIGN=0"
set "SIGN_BACKEND=evss"

for %%A in (%*) do (
    if /i "%%A"=="--no_sign_required" set "NO_SIGN=1"
    if /i "%%A"=="--dryrun_sign"      set "SIGN_BACKEND=dryrun"
    if /i "%%A"=="--keylocker_sign"   set "SIGN_BACKEND=keylocker"
)

for %%A in (x64 arm64) do (
    REM Build tools for this architecture
    powershell -ExecutionPolicy Bypass -File "%SCRIPT_DIR%build_tools.ps1" -Platform %%A
    if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!

    REM Build installer with arch-specific output name and architecture
    if "!NO_SIGN!"=="1" (
        powershell -ExecutionPolicy Bypass -File "%SCRIPT_DIR%build-installer.ps1" -OutputName "qcom_usb_kernel_drivers_%%A.exe" -Arch %%A -SkipSignCheck
    ) else (
        powershell -ExecutionPolicy Bypass -File "%SCRIPT_DIR%build-installer.ps1" -OutputName "qcom_usb_kernel_drivers_%%A.exe" -Arch %%A
    )
    if !ERRORLEVEL! neq 0 exit /b !ERRORLEVEL!

    REM Sign the installer. Fatal: an installer that was meant to be signed and
    REM is not must never reach a release.
    if "!NO_SIGN!"=="1" (
        echo [INFO] --no_sign_required: skipping signing for %%A. Installer is UNSIGNED.
    ) else (
        powershell -ExecutionPolicy Bypass -File "%SCRIPT_DIR%sign.ps1" -InputFrom "%SCRIPT_DIR%target\qcom_usb_kernel_drivers_%%A.exe" -Backend !SIGN_BACKEND!
        if !ERRORLEVEL! neq 0 (
            echo [ERROR] Signing failed for %%A - aborting.
            exit /b !ERRORLEVEL!
        )
    )

    echo [DONE] %SCRIPT_DIR%target\qcom_usb_kernel_drivers_%%A.exe
)

endlocal
exit /b 0