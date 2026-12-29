@echo off
chcp 65001 >nul
setlocal EnableExtensions
cd /d "%~dp0."

set "PY_EXE=%~dp0.venv\Scripts\python.exe"
if not exist "%PY_EXE%" set "PY_EXE=python"

"%PY_EXE%" -c "from pathlib import Path; import pythoncom; from win32com.shell import shell; root=Path.cwd().resolve(); target=root/'CHAY_OGK_PHU_HUYNH.bat'; assert target.is_file(), 'Khong tim thay CHAY_OGK_PHU_HUYNH.bat'; desk=Path(shell.SHGetFolderPath(0, 0x0010, None, 0)); lnk=desk/'OGK - May Phu Huynh.lnk'; sl=pythoncom.CoCreateInstance(shell.CLSID_ShellLink, None, pythoncom.CLSCTX_INPROC_SERVER, shell.IID_IShellLink); sl.SetPath(str(target)); sl.SetWorkingDirectory(str(root)); sl.SetDescription('Khoi dong May chu Phu huynh OpenGuard Kids'); sl.SetIconLocation(r'C:\Windows\System32\shell32.dll', 13); sl.QueryInterface(pythoncom.IID_IPersistFile).Save(str(lnk), 0); print('[OGK] Da tao shortcut thanh cong:', lnk)"
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "$dir=(Get-Location).Path; $target=Join-Path $dir 'CHAY_OGK_PHU_HUYNH.bat'; $ws=New-Object -ComObject WScript.Shell; $lnk=Join-Path ([Environment]::GetFolderPath('Desktop')) 'OGK - May Phu Huynh.lnk'; $sc=$ws.CreateShortcut($lnk); $sc.TargetPath='C:\Windows\System32\cmd.exe'; $sc.Arguments='/c \"' + $target + '\"'; $sc.WorkingDirectory=$dir; $sc.IconLocation='shell32.dll,13'; $sc.Save(); Write-Output ('[OGK] Da tao shortcut: ' + $lnk)"
)
if "%1" neq "--silent" pause
