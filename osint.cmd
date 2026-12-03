@echo off
rem OSINT Platform da terminale su Windows:  osint scan acme.it --auth "riferimento"
rem Al primo avvio crea l'ambiente Python (.venv) e installa le dipendenze.
setlocal
set "DIR=%~dp0"
set "PY=%DIR%.venv\Scripts\python.exe"
if not exist "%PY%" (
  echo [*] Primo avvio: creo l'ambiente Python in %DIR%.venv 1>&2
  py -3 -m venv "%DIR%.venv" 2>nul || python -m venv "%DIR%.venv" || (echo [-] Serve Python 3 1>&2 & exit /b 1)
  "%PY%" -m pip install -q --disable-pip-version-check -r "%DIR%requirements.txt" 1>&2
)
pushd "%DIR%"
"%PY%" -m app.cli %*
set "RC=%ERRORLEVEL%"
popd
exit /b %RC%
