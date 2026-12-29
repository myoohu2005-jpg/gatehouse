@echo off
rem Double-click to start Gatehouse. Works from a USB drive.
setlocal
cd /d "%~dp0"
title Gatehouse

set "PY="
if exist "runtime\python\python.exe" set "PY=runtime\python\python.exe"
if not defined PY (where py >nul 2>nul && set "PY=py -3")
if not defined PY (where python >nul 2>nul && set "PY=python")

if not defined PY (
  echo Gatehouse needs Python 3.10 or newer.
  echo Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH",
  echo or put a portable Python in the runtime\python folder on this drive.
  start "" "https://www.python.org/downloads/"
  pause
  exit /b 1
)

%PY% -m hub.server %*
if errorlevel 1 pause
