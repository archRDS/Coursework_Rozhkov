@echo off
setlocal
pushd "%~dp0"
for /f "tokens=2 delims=:" %%C in ('chcp') do for /f "tokens=1" %%N in ("%%C") do set "OLD_CP=%%N"
chcp 65001 >nul
if not exist securestorage.exe (
    echo Put this launcher next to the SecureStorage executable and the web directory.
    goto failed
)
set "PORT="
for /f "delims=" %%P in ('powershell.exe -NoProfile -NonInteractive -Command "foreach ($p in @(8080..8090)+0) { $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $p); try { $listener.ExclusiveAddressUse = $true; $listener.Start(); $listener.LocalEndpoint.Port; break } catch [Net.Sockets.SocketException] {} finally { $listener.Stop() } }"') do set "PORT=%%P"
if not defined PORT (
    echo Could not find a free local TCP port.
    goto failed
)
if not exist runtime (
    mkdir runtime
    if errorlevel 1 goto failed
)
if not exist runtime\data\meta.sqlite3 (
    securestorage.exe init runtime\data runtime\keys\master.key
    if errorlevel 1 goto failed
)
echo Open http://127.0.0.1:%PORT% in your browser. Stop the server with Ctrl+C.
securestorage.exe serve runtime\data runtime\keys\master.key web %PORT% http://127.0.0.1:%PORT%
if errorlevel 1 goto failed
if defined OLD_CP chcp %OLD_CP% >nul
popd
exit /b 0

:failed
if defined OLD_CP chcp %OLD_CP% >nul
popd
pause
exit /b 1
