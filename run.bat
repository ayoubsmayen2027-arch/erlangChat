@echo off
cd /d "%~dp0"
if not exist ebin mkdir ebin
erl -noshell -make
erl -pa ebin -s securechat start
