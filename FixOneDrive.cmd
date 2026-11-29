@echo off
rem One-click fix for OneDrive business account sign-in loop (no sign-out)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Fix-OneDriveSignIn.ps1" %*