@echo off
echo Compiling server...
g++ server.cpp -o server.exe -lws2_32
if %errorlevel% neq 0 (
    echo Compilation failed!
    pause
    exit /b %errorlevel%
)
echo Compilation successful!
echo Starting server on http://localhost:8080...
server.exe
