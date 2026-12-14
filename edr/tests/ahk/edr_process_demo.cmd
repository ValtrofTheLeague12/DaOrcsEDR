@echo off
setlocal
echo EDR sandbox process-telemetry demo
echo This script runs only benign built-in Windows utilities.
echo.
echo --- whoami ---
whoami
echo.
echo --- hostname ---
hostname
echo.
echo --- Holding a child process open for ETW and resource sampling ---
echo The EDR agent should observe cmd.exe and ping.exe for about 30 seconds.
ping.exe -n 31 127.0.0.1
echo.
echo Demo complete. Leave this window open for the final screenshot, then close it.
