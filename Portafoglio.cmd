@echo off
title Portafoglio
where node >nul 2>nul || (echo Instale o Node.js em https://nodejs.org & pause & exit /b 1)
node "%~dp0local\servidor.mjs"
if errorlevel 1 pause
