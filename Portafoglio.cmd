@echo off
title Portafoglio
where node >nul 2>nul || (echo Instale o Node.js em https://nodejs.org & pause & exit /b 1)
set "PF_DIR=%~dp0"
set "PF_EU=%~f0"
rem cria o icone na area de trabalho na primeira vez
powershell -NoProfile -Command "$d=$env:PORTAFOGLIO_ATALHOS; if(-not $d){$d=[Environment]::GetFolderPath('Desktop')}; $a=Join-Path $d 'Portafoglio.lnk'; if(-not (Test-Path $a)){$l=(New-Object -ComObject WScript.Shell).CreateShortcut($a); $l.TargetPath=$env:PF_EU; $l.WorkingDirectory=$env:PF_DIR; $l.IconLocation=(Join-Path $env:PF_DIR 'icone.ico'); $l.WindowStyle=7; $l.Save()}"
rem inicia o app sem janela; se ele falhar logo de inicio, mostra o erro aqui
powershell -NoProfile -Command "$p=Start-Process node -ArgumentList 'local\servidor.mjs' -WorkingDirectory $env:PF_DIR -WindowStyle Hidden -PassThru; $null=$p.Handle; if($p.WaitForExit(2500) -and $p.ExitCode -ne 0){exit 1}"
if errorlevel 1 (node "%~dp0local\servidor.mjs" & pause)
