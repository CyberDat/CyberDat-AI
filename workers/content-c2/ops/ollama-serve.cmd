@echo off
rem Ollama server for the C2 worker, started by the task "CyberDat Ollama" at Windows start (no sign-in needed).
rem Same settings as the Ollama tray app passed on 17.12 (server config line of server.log): loopback only,
rem context 8192 by default (the worker asks 16384 itself), Vulkan on. Models: %USERPROFILE%\.ollama\models.
rem The tray app is not used: it auto-installed an update at start on 17.12 while serve warmed up.
set OLLAMA_HOST=127.0.0.1:11434
set OLLAMA_CONTEXT_LENGTH=8192
set OLLAMA_VULKAN=1
if not exist "%LOCALAPPDATA%\Ollama" mkdir "%LOCALAPPDATA%\Ollama"
rem Every start has its own server.log, the five before it are kept (ollama-log.ps1).
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0ollama-log.ps1"
echo === start %DATE% %TIME% >> "%LOCALAPPDATA%\Ollama\server.log"
"%LOCALAPPDATA%\Programs\Ollama\ollama.exe" serve >> "%LOCALAPPDATA%\Ollama\server.log" 2>&1
echo === exit %ERRORLEVEL% %DATE% %TIME% >> "%LOCALAPPDATA%\Ollama\server.log"
