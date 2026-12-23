@echo off
setlocal
rem ------------------------------------------------------------------
rem AgKalkan - Windows derleme ve paketleme betiği
rem Gereksinimler: Visual Studio 2022 (C++), Qt 6 (msvc2022_64), CMake, Ninja
rem İsteğe bağlı: Inno Setup 6 (kurulum dosyası için)
rem Kullanım: "x64 Native Tools Command Prompt for VS 2022" içinde çalıştırın.
rem ------------------------------------------------------------------

if "%QTDIR%"=="" set QTDIR=C:\Qt\6.11.0\msvc2022_64
if not exist "%QTDIR%\bin\windeployqt.exe" (
    echo [HATA] Qt bulunamadi: %QTDIR%
    echo QTDIR ortam degiskenini Qt kurulum klasorune ayarlayin.
    exit /b 1
)

cd /d "%~dp0\.."

cmake -S . -B out\build\release -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="%QTDIR%" || exit /b 1
cmake --build out\build\release || exit /b 1
ctest --test-dir out\build\release --output-on-failure || exit /b 1

if exist dist rmdir /s /q dist
mkdir dist
copy out\build\release\gui\AgKalkan.exe dist\ >nul
copy out\build\release\agkalkan-cli.exe dist\ >nul
copy data\oui.txt dist\ >nul
copy LICENSE dist\LICENSE.txt >nul
copy THIRD_PARTY.md dist\ >nul
"%QTDIR%\bin\windeployqt.exe" --release --no-translations --no-opengl-sw dist\AgKalkan.exe || exit /b 1

rem Visual C++ calisma zamani DLL'leri (hedef bilgisayarda kurulu olmayabilir)
if exist dist\vc_redist.x64.exe del dist\vc_redist.x64.exe
for /d %%d in ("%VCToolsRedistDir%x64\Microsoft.VC*.CRT") do copy "%%d\*.dll" dist\ >nul
if not exist dist\vcruntime140.dll echo [UYARI] Visual C++ calisma zamani DLL'leri kopyalanamadi.

if not exist packaging\Output mkdir packaging\Output
powershell -NoProfile -Command "Compress-Archive -Force -Path dist\* -DestinationPath packaging\Output\AgKalkan-3.0.0-tasinabilir.zip" || exit /b 1

set ISCC="%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if exist %ISCC% (
    %ISCC% packaging\AgKalkan.iss || exit /b 1
    echo Kurulum dosyasi: packaging\Output\
) else (
    echo Inno Setup bulunamadi; yalnizca dist\ klasoru hazirlandi.
)
echo Tamamlandi.
