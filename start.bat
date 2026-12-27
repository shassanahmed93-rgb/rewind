@echo off
cd /d "%~dp0"
if not exist site\index.html python run.py
python -m rewind serve
pause
