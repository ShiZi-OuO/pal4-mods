@echo off
chcp 65001 >nul
rem 在项目目录编译，所有中间产物留在 build 中。
setlocal
cd /d "%~dp0"
rem 先设置 PAL4PLUS_SDK 为已解压的 v0.3.8 SDK 根目录。
if not defined PAL4PLUS_SDK exit /b 1
call "%USERPROFILE%\VSBuildTools\VC\Auxiliary\Build\vcvars32.bat" >nul || exit /b 1
if not exist build mkdir build
if not exist files\bin mkdir files\bin
pushd build
cl /nologo /utf-8 /W4 /EHsc /O2 /MT /std:c++17 /I"%PAL4PLUS_SDK%\include" /LD ..\src\entry.cpp /link /DEF:..\src\exports.def /OUT:..\files\bin\travel.dll /IMPLIB:travel.lib || exit /b 1
cl /nologo /utf-8 /W4 /EHsc /O2 /MT /std:c++17 /I"%PAL4PLUS_SDK%\include" ..\tests\test.cpp /Fe:test.exe || exit /b 1
test.exe || exit /b 1
popd
