# Windows Command Line Cheat Sheet

The Windows Command Prompt (`cmd.exe`) is the built-in shell for file, process, user, and network administration. This sheet covers day-to-day `cmd` commands. For object-based scripting, see the [PowerShell cheat sheet](./powershell.md). For Unix equivalents, see [Windows to Unix](./windows-to-unix.md).

> Run administrative commands only on systems you own or are authorized to administer. Recursive deletes, permission changes, and service stops can interrupt production hosts immediately.

## Contents

- [Opening the shell and getting help](#opening-the-shell-and-getting-help)
- [Paths and navigation](#paths-and-navigation)
- [Listing and finding files](#listing-and-finding-files)
- [File and directory operations](#file-and-directory-operations)
- [Viewing and searching text](#viewing-and-searching-text)
- [Environment variables](#environment-variables)
- [Redirection and pipes](#redirection-and-pipes)
- [Processes and services](#processes-and-services)
- [Users, groups, and identity](#users-groups-and-identity)
- [Permissions and attributes](#permissions-and-attributes)
- [Networking](#networking)
- [System information](#system-information)
- [Scheduled tasks](#scheduled-tasks)
- [Batch file basics](#batch-file-basics)
- [Common mistakes](#common-mistakes)
- [Resources](#resources)

## Opening the shell and getting help

```cmd
cmd
cmd /c hostname
cmd /k ipconfig
help
dir /?
where cmd
```

| Command | Purpose |
|---------|---------|
| `cmd /c <command>` | Run a command and exit |
| `cmd /k <command>` | Run a command and keep the shell open |
| `<command> /?` | Show help for a built-in command |
| `help` | List many built-in commands |
| `cls` | Clear the screen |
| `exit` | Close the current shell |

Command names and switches are usually case-insensitive. Paths are also case-insensitive on NTFS by default, but matching the on-disk spelling avoids surprises when files are later used on Unix.

## Paths and navigation

Windows paths use a drive letter and backslashes. Quote any path that contains spaces.

```cmd
cd
cd C:\Users\Public
cd ..
cd \
D:
pushd C:\Windows\System32
popd
echo %CD%
```

| Path | Meaning |
|------|---------|
| `C:\Users\alice` | Absolute path on drive `C:` |
| `.\logs` | Relative path in the current directory |
| `..\..` | Two levels up |
| `%USERPROFILE%` | Current user's profile directory |
| `%SystemRoot%` | Windows directory, usually `C:\Windows` |
| `\\server\share\file.txt` | UNC path to a network share |

`cd` without arguments prints the current directory. Changing the drive letter with `D:` switches the current drive; `cd /d D:\data` changes drive and directory together.

## Listing and finding files

```cmd
dir
dir /a
dir /s *.log
dir /o-d
dir /q
tree /f
where python
where /r C:\Tools *.exe
```

| Switch | Meaning |
|--------|---------|
| `/a` | Include hidden and system files |
| `/s` | Recurse into subdirectories |
| `/b` | Bare names only |
| `/o-d` | Sort by date, newest first |
| `/q` | Show file owners |
| `/r` | Show alternate data streams |

`where` searches `PATH` and the current directory for executables. `where /r` searches a directory tree for matching names.

## File and directory operations

```cmd
mkdir reports
copy notes.txt notes.bak
copy *.txt C:\Backup\
xcopy C:\src C:\dst /e /i /y
robocopy C:\src C:\dst /e /z /mt
move old.txt archive\
ren old.txt new.txt
del /q temp.txt
rmdir empty-folder
rmdir /s /q scratch
type file.txt > copy.txt
mklink link.txt target.txt
mklink /d linkdir targetdir
```

| Command | Purpose |
|---------|---------|
| `copy` | Copy files in the current scope |
| `xcopy` | Copy files and directories |
| `robocopy` | Restartable copy for larger trees |
| `move` | Move or rename |
| `ren` | Rename |
| `del` | Delete files |
| `rmdir /s` | Delete a directory tree |
| `mklink` | Create a symbolic link; often needs elevation |

`robocopy` exit codes `0` through `7` indicate success or extra files, not a hard failure. Check `robocopy /?` before treating a non-zero code as an error.

## Viewing and searching text

```cmd
type readme.txt
more readme.txt
find "error" app.log
find /i /n "timeout" app.log
findstr /i /n "fail warn" *.log
findstr /s /i /m "timeout" *.config
fc file1.txt file2.txt
sort names.txt
```

| Command | Purpose |
|---------|---------|
| `type` | Print a file |
| `more` | Page through output |
| `find` | Literal string search |
| `findstr` | Search with simple regular expressions |
| `fc` | Compare two files |
| `sort` | Sort lines |

Useful `findstr` switches: `/i` ignore case, `/n` show line numbers, `/s` recurse, `/v` invert the match, `/m` print only matching file names, `/c:"two words"` search for a phrase.

## Environment variables

```cmd
set
set PATH
echo %USERNAME%
echo %COMPUTERNAME%
set TEMP=C:\Temp
setx EDITOR notepad
```

| Variable | Meaning |
|----------|---------|
| `%PATH%` | Command search path |
| `%PATHEXT%` | Executable extensions |
| `%USERPROFILE%` | User home directory |
| `%TEMP%` / `%TMP%` | Temporary directory |
| `%ERRORLEVEL%` | Exit code of the previous command |
| `%CD%` | Current directory |

`set` changes a variable for the current session. `setx` writes a persistent user or machine value and does not update the already-open shell.

## Redirection and pipes

```cmd
dir > listing.txt
dir >> listing.txt
dir 2> errors.txt
dir > listing.txt 2>&1
ipconfig | findstr IPv4
tasklist | find /i "chrome"
echo hello | clip
```

| Operator | Meaning |
|----------|---------|
| `>` | Write standard output to a file |
| `>>` | Append standard output |
| `2>` | Redirect standard error |
| `2>&1` | Send standard error to the same place as standard output |
| `\|` | Pipe output into another command |
| `<` | Read standard input from a file |

`>` overwrites the destination file. Use `>>` when you need to keep existing content.

## Processes and services

```cmd
tasklist
tasklist /svc
tasklist /fi "imagename eq notepad.exe"
taskkill /pid 1234
taskkill /im notepad.exe
sc query
sc query wuauserv
sc qc wuauserv
net start
net start wuauserv
net stop wuauserv
```

| Command | Purpose |
|---------|---------|
| `tasklist` | List processes |
| `taskkill` | Stop a process by PID or image name |
| `sc query` | Show service state |
| `sc qc` | Show service configuration |
| `net start` / `net stop` | Start or stop a service |

Stopping a service or killing a process can drop remote sessions. Confirm the PID with `tasklist` before using `taskkill`.

## Users, groups, and identity

```cmd
whoami
whoami /user
whoami /groups
whoami /priv
net user
net user alice
net localgroup
net localgroup Administrators
query user
```

| Command | Purpose |
|---------|---------|
| `whoami` | Current account name |
| `whoami /groups` | Group memberships and SIDs |
| `whoami /priv` | Privileges on the current token |
| `net user` | Local user accounts |
| `net localgroup` | Local groups |
| `query user` | Interactive sessions on this host |

Create, disable, or delete accounts only as part of authorized administration. `net user` can change passwords; treat those commands as sensitive.

## Permissions and attributes

```cmd
icacls C:\Data
icacls C:\Data\file.txt
icacls C:\Data /grant alice:(OI)(CI)M
icacls C:\Data /remove alice
attrib file.txt
attrib +h +s secret.txt
attrib -h -s secret.txt
takeown /f C:\Data\file.txt
```

| Command | Purpose |
|---------|---------|
| `icacls` | Display or change NTFS DACLs |
| `attrib` | Show or change hidden, system, and read-only attributes |
| `takeown` | Take ownership of a file or directory |

Common `icacls` rights include `F` full control, `M` modify, `RX` read and execute, and `R` read. `(OI)` and `(CI)` apply the ACE to files and subdirectories. Recursive `icacls` changes can lock out services; test on a copy first.

## Networking

```cmd
hostname
ipconfig
ipconfig /all
ipconfig /displaydns
getmac
ping -n 4 1.1.1.1
tracert example.com
pathping example.com
nslookup example.com
netstat -ano
netstat -ano | findstr LISTENING
route print
arp -a
netsh interface show interface
netsh advfirewall show currentprofile
```

| Command | Purpose |
|---------|---------|
| `ipconfig` | Addresses, gateways, and DNS servers |
| `ping` / `tracert` / `pathping` | Reachability and path checks |
| `nslookup` | DNS lookups |
| `netstat -ano` | Connections, listening ports, and PIDs |
| `route print` | Routing table |
| `arp -a` | Neighbor cache |
| `netsh` | Interface, firewall, and WLAN configuration |

Use packet capture and firewall changes only on networks you are authorized to inspect or administer.

## System information

```cmd
ver
systeminfo
systeminfo | findstr /b /c:"OS Name" /c:"OS Version"
driverquery
wmic os get caption,version
hostname
echo %DATE% %TIME%
```

`systeminfo` reports OS version, install date, hotfixes, and hardware. `wmic` is deprecated on current Windows releases; prefer `systeminfo`, `driverquery`, or PowerShell CIM cmdlets when they are available.

## Scheduled tasks

```cmd
schtasks /query
schtasks /query /tn "\Microsoft\Windows\WindowsUpdate\Scheduled Start" /v /fo list
schtasks /create /tn "DailyBackup" /tr "C:\Scripts\backup.cmd" /sc daily /st 02:00
schtasks /run /tn "DailyBackup"
schtasks /delete /tn "DailyBackup" /f
```

Review task names, run-as accounts, and actions before creating or deleting tasks on a shared host.

## Batch file basics

```cmd
@echo off
setlocal
if exist C:\Backup\done.txt (
  echo Backup already completed
) else (
  echo Starting backup
)
for %%f in (*.log) do echo %%f
endlocal
```

| Element | Purpose |
|---------|---------|
| `@echo off` | Hide command echo |
| `setlocal` / `endlocal` | Keep variable changes local to the script |
| `%1` | First argument |
| `%%f` | Loop variable inside a `.bat` or `.cmd` file |
| `%ERRORLEVEL%` | Check the previous command result |
| `if exist` | Branch on file presence |
| `goto :eof` | Return from a subroutine or end the script |

Save scripts as `.cmd` unless you specifically need legacy `.bat` behavior.

## Common mistakes

| Mistake | Better approach |
|---------|-----------------|
| Unquoted paths with spaces | Quote the full path: `"C:\Program Files\App"` |
| Using `/` as a path separator everywhere | Prefer `\` in `cmd`; some tools accept `/` |
| Assuming `del` sends files to the Recycle Bin | `del` removes files immediately |
| Treating every `robocopy` non-zero code as failure | Codes `0`–`7` are success or extra files |
| Changing `PATH` with `setx` and expecting the current shell to update | Open a new shell after `setx` |
| Running `rmdir /s /q` from the wrong directory | Print `%CD%` and list the target first |
| Mixing PowerShell syntax into `cmd` | Use `cmd` operators here, or switch to PowerShell |

## Resources

- [Windows Commands](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/windows-commands)
- [cmd](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd)
- [dir](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/dir)
- [robocopy](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/robocopy)
- [findstr](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/findstr)
- [icacls](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/icacls)
- [netstat](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netstat)
- [PowerShell cheat sheet](./powershell.md)
- [Windows to Unix cheat sheet](./windows-to-unix.md)
