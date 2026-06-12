@echo off
echo ========================================
echo   DNS Relay Server 编译脚本
echo ========================================
echo.

REM 检查 GCC (MinGW) —— 优先使用
where gcc >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    echo [信息] 使用 MinGW GCC 编译...
    gcc -Wall -O2 -o dnsrelay_student.exe dnsrelay.c -lws2_32 -lwsock32
    if %ERRORLEVEL% EQU 0 goto success
    echo [错误] MinGW 编译失败
    pause
    exit /b 1
)

REM 检查 MSVC cl.exe
where cl >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    REM 尝试加载 VS 2022 / 2019 环境
    for %%v in ("Community" "Professional" "Enterprise") do (
        if exist "C:\Program Files\Microsoft Visual Studio\2022\%%~v\VC\Auxiliary\Build\vcvars64.bat" (
            call "C:\Program Files\Microsoft Visual Studio\2022\%%~v\VC\Auxiliary\Build\vcvars64.bat"
            goto :compile_msvc
        )
    )
    if exist "C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvars64.bat" (
        call "C:\Program Files (x86)\Microsoft Visual Studio\2019\Community\VC\Auxiliary\Build\vcvars64.bat"
        goto :compile_msvc
    )
    echo [错误] 未找到 Visual Studio 或 MinGW,请安装任一编译器后重试
    pause
    exit /b 1
)

:compile_msvc
echo [信息] 使用 Visual Studio 编译...
cl /nologo /W4 /O2 dnsrelay.c /Fe:dnsrelay_student.exe /link ws2_32.lib
if %ERRORLEVEL% EQU 0 goto success
echo [错误] MSVC 编译失败
pause
exit /b 1

:success
echo.
echo ========================================
echo   编译成功! 生成: dnsrelay_student.exe
echo ========================================
echo.
echo 运行方法:
echo   dnsrelay_student.exe              (默认上游 DNS: 114.114.114.114)
echo   dnsrelay_student.exe 8.8.8.8      (指定上游 DNS)
echo.
echo 注意: 需要以管理员权限运行!
echo.
pause
