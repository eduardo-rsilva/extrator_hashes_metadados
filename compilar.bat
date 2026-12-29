@echo off
cd /d "%~dp0"

echo ===========================================
echo ATIVANDO COMPILADOR MSVC E AMBIENTE VIRTUAL
echo ===========================================

REM 1. Ativa o ambiente virtual do Python 3.12 ancorado na pasta do script BAT
set "VENV_ACTIVATE=%~dp0..\..\PyCharm_venvs\extrator_hashes_metadados_estavel\Scripts\activate.bat"
if not exist "%VENV_ACTIVATE%" (
    echo.
    echo [ERRO] Ambiente virtual nao encontrado em:
    echo   "%VENV_ACTIVATE%"
    pause
    exit /b 1
)
call "%VENV_ACTIVATE%"
if %ERRORLEVEL% neq 0 (
    echo.
    echo [ERRO] Falha ao ativar o ambiente virtual! Codigo: %ERRORLEVEL%
    pause
    exit /b %ERRORLEVEL%
)

REM 2. Inicia a compilacao usando o Nuitka no mesmo terminal
echo Iniciando build.py...
python build.py
if %ERRORLEVEL% neq 0 (
    echo.
    echo [ERRO] Falha ou interrupcao durante a compilacao em build.py! Codigo: %ERRORLEVEL%
    pause
    exit /b %ERRORLEVEL%
)

echo.
echo Compilacao finalizada com sucesso!
pause
