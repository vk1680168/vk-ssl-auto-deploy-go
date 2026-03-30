@echo off
chcp 65001 >nul
echo Building vk-ssl-auto-deploy-go...

set "GOPROXY=https://goproxy.cn,direct"
set "GO111MODULE=on"

echo [Step 1] Downloading dependencies...
"D:\Program Files (x86)\Go\bin\go.exe" mod tidy
if %errorlevel% neq 0 (
    echo [Error] Failed to download dependencies
    pause
    exit /b 1
)

echo [Step 2] Preparing releases directory...
if not exist releases mkdir releases

echo [Step 3] Building Windows version...
set CGO_ENABLED=0
set GOOS=windows
set GOARCH=amd64
"D:\Program Files (x86)\Go\bin\go.exe" build -ldflags "-s -w" -o releases\vk-ssl-auto-deploy.exe ./cmd/server
if %errorlevel% neq 0 (
    echo [Error] Windows build failed
    pause
    exit /b 1
)
echo [Success] Windows: releases\vk-ssl-auto-deploy.exe

echo [Step 4] Building Linux AMD64 version...
set CGO_ENABLED=0
set GOOS=linux
set GOARCH=amd64
"D:\Program Files (x86)\Go\bin\go.exe" build -ldflags "-s -w" -o releases\vk-ssl-auto-deploy-linux-amd64 ./cmd/server
if %errorlevel% neq 0 (
    echo [Error] Linux AMD64 build failed
    pause
    exit /b 1
)
echo [Success] Linux AMD64: releases\vk-ssl-auto-deploy-linux-amd64

echo [Step 5] Building Linux ARM64 version...
set CGO_ENABLED=0
set GOOS=linux
set GOARCH=arm64
"D:\Program Files (x86)\Go\bin\go.exe" build -ldflags "-s -w" -o releases\vk-ssl-auto-deploy-linux-arm64 ./cmd/server
if %errorlevel% neq 0 (
    echo [Error] Linux ARM64 build failed
    pause
    exit /b 1
)
echo [Success] Linux ARM64: releases\vk-ssl-auto-deploy-linux-arm64

set CGO_ENABLED=
set GOOS=
set GOARCH=

echo.
echo ========================================
echo Build completed! Output: releases\
echo   - releases\vk-ssl-auto-deploy.exe          (Windows)
echo   - releases\vk-ssl-auto-deploy-linux-amd64  (Linux x86_64)
echo   - releases\vk-ssl-auto-deploy-linux-arm64  (Linux ARM64)
echo ========================================
pause
