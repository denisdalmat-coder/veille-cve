@echo off
rem Ouvre Veille CVE avec l'analyse de ce PC. Rien n'est installe. Fermez la fenetre "Veille CVE" pour arreter.
if not exist "%~dp0pc\agent.ps1" (
  echo Extrayez d'abord tout le contenu du fichier ZIP, puis relancez ce fichier.
  pause
  exit /b 1
)
start "Veille CVE" /min powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0pc\agent.ps1"
