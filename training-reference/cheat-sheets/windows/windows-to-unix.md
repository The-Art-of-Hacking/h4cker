# Windows to Unix Cheat Sheet

This sheet maps common Windows Command Prompt and PowerShell tasks to Unix and Linux equivalents. Use it when moving between `cmd.exe`, PowerShell, and a POSIX shell. For Windows command details, see the [Windows Command Line cheat sheet](./command-line.md). For Linux command details, see the [Linux Survival Guide](../linux/survival-guide.md).

> Translate commands only for systems you own or are authorized to administer. A Windows delete, permission change, or service stop has the same operational impact as its Unix counterpart.

## Contents

- [Shell and path differences](#shell-and-path-differences)
- [Help and discovery](#help-and-discovery)
- [Navigation and listing](#navigation-and-listing)
- [Files and directories](#files-and-directories)
- [Text viewing and search](#text-viewing-and-search)
- [Environment and shell features](#environment-and-shell-features)
- [Processes and services](#processes-and-services)
- [Users and permissions](#users-and-permissions)
- [Networking](#networking)
- [System information](#system-information)
- [Archives and disks](#archives-and-disks)
- [PowerShell aliases](#powershell-aliases)
- [WSL and Git Bash notes](#wsl-and-git-bash-notes)
- [Common translation mistakes](#common-translation-mistakes)
- [Resources](#resources)

## Shell and path differences

| Topic | Windows | Unix / Linux |
|-------|---------|--------------|
| Default shells | `cmd.exe`, PowerShell | `bash`, `zsh`, `sh` |
| Path separator | `\` | `/` |
| Root of the tree | Drive letters such as `C:\` | Single root `/` |
| Home directory | `%USERPROFILE%` or `$HOME` | `$HOME` or `~` |
| Case sensitivity | Usually case-insensitive | Case-sensitive |
| Line endings | CRLF | LF |
| Executable marker | File extension such as `.exe` or `.cmd` | Execute permission bit |
| Hidden files | Hidden attribute | Name starts with `.` |
| Command help | `command /?` or `Get-Help` | `man command` or `command --help` |
| Privilege elevation | Run as Administrator | `sudo` |

PowerShell accepts both `/` and `\` in many paths. `cmd.exe` expects `\`. Unix tools in WSL or Git Bash expect `/`.

```text
Windows:  C:\Users\alice\notes.txt
Unix:     /home/alice/notes.txt
WSL view: /mnt/c/Users/alice/notes.txt
```

## Help and discovery

| Task | Windows `cmd` | PowerShell | Unix |
|------|---------------|------------|------|
| Command help | `dir /?` | `Get-Help Get-ChildItem` | `man ls` |
| List commands | `help` | `Get-Command` | `compgen -c` or `man -k .` |
| Find a program | `where python` | `Get-Command python` | `which python` or `command -v python` |
| Clear the screen | `cls` | `Clear-Host` | `clear` |
| Command history | `doskey /history` | `Get-History` | `history` |

## Navigation and listing

| Task | Windows `cmd` | PowerShell | Unix |
|------|---------------|------------|------|
| Print current directory | `cd` | `Get-Location` | `pwd` |
| Change directory | `cd C:\Temp` | `Set-Location C:\Temp` | `cd /tmp` |
| Go home | `cd %USERPROFILE%` | `Set-Location ~` | `cd ~` |
| Go up one level | `cd ..` | `cd ..` | `cd ..` |
| List files | `dir` | `Get-ChildItem` | `ls` |
| List hidden files | `dir /a` | `Get-ChildItem -Force` | `ls -la` |
| Recursive list | `dir /s` | `Get-ChildItem -Recurse` | `ls -R` or `find .` |
| Directory tree | `tree` | `tree` if installed | `tree` or `find . -print` |
| Switch drive | `D:` | `Set-Location D:` | Not applicable |

## Files and directories

| Task | Windows `cmd` | PowerShell | Unix |
|------|---------------|------------|------|
| Create a directory | `mkdir logs` | `New-Item -ItemType Directory logs` | `mkdir logs` |
| Create parent directories | `mkdir a\b\c` | `New-Item -ItemType Directory -Force a\b\c` | `mkdir -p a/b/c` |
| Copy a file | `copy a.txt b.txt` | `Copy-Item a.txt b.txt` | `cp a.txt b.txt` |
| Copy a tree | `xcopy src dst /e /i` | `Copy-Item src dst -Recurse` | `cp -a src dst` |
| Robust tree copy | `robocopy src dst /e` | `Copy-Item` or `robocopy` | `rsync -a src/ dst/` |
| Move or rename | `move a.txt b.txt` | `Move-Item a.txt b.txt` | `mv a.txt b.txt` |
| Rename | `ren a.txt b.txt` | `Rename-Item a.txt b.txt` | `mv a.txt b.txt` |
| Delete a file | `del a.txt` | `Remove-Item a.txt` | `rm a.txt` |
| Delete a tree | `rmdir /s /q logs` | `Remove-Item logs -Recurse -Force` | `rm -rf logs` |
| Print a file | `type a.txt` | `Get-Content a.txt` | `cat a.txt` |
| Page a file | `more a.txt` | `Get-Content a.txt \| more` | `less a.txt` |
| Create an empty file | `type nul > a.txt` | `New-Item a.txt` | `touch a.txt` |
| Symbolic link | `mklink link target` | `New-Item -ItemType SymbolicLink` | `ln -s target link` |
| Compare files | `fc a.txt b.txt` | `Compare-Object` | `diff a.txt b.txt` |

`cmd` `mkdir` can create intermediate directories. Unix `mkdir` needs `-p` for the same behavior.

## Text viewing and search

| Task | Windows `cmd` | PowerShell | Unix |
|------|---------------|------------|------|
| Search in a file | `find "error" app.log` | `Select-String error app.log` | `grep error app.log` |
| Case-insensitive search | `findstr /i error *.log` | `Select-String -Pattern error -Path *.log` | `grep -i error *.log` |
| Recursive search | `findstr /s /i error *.*` | `Get-ChildItem -Recurse \| Select-String error` | `grep -R error .` |
| Show line numbers | `findstr /n error app.log` | `Select-String error app.log` | `grep -n error app.log` |
| Invert a match | `findstr /v error app.log` | `Select-String -Pattern error -Path app.log -NotMatch` | `grep -v error app.log` |
| Find files by name | `dir /s /b *.log` | `Get-ChildItem -Recurse -Filter *.log` | `find . -name '*.log'` |
| Sort lines | `sort names.txt` | `Get-Content names.txt \| Sort-Object` | `sort names.txt` |
| Count lines | `find /c /v "" file.txt` | `(Get-Content file.txt).Count` | `wc -l file.txt` |
| First lines | Not built in | `Get-Content file.txt -TotalCount 10` | `head file.txt` |
| Last lines | Not built in | `Get-Content file.txt -Tail 10` | `tail file.txt` |

`findstr` regular expressions are not identical to GNU `grep`. Test a pattern on sample data before using it in a script.

## Environment and shell features

| Task | Windows `cmd` | PowerShell | Unix |
|------|---------------|------------|------|
| Show all variables | `set` | `Get-ChildItem Env:` | `env` or `printenv` |
| Show one variable | `echo %PATH%` | `$env:PATH` | `echo $PATH` |
| Set a session variable | `set NAME=value` | `$env:NAME = 'value'` | `export NAME=value` |
| Persist a variable | `setx NAME value` | `[Environment]::SetEnvironmentVariable(...)` | Edit `~/.bashrc` or equivalent |
| Redirect output | `dir > out.txt` | `Get-ChildItem > out.txt` | `ls > out.txt` |
| Append output | `dir >> out.txt` | `Get-ChildItem >> out.txt` | `ls >> out.txt` |
| Pipe | `dir \| find "txt"` | `Get-ChildItem -Name \| Select-String txt` | `ls \| grep txt` |
| Previous exit code | `%ERRORLEVEL%` | `$LASTEXITCODE` | `$?` |
| Run and exit | `cmd /c hostname` | `powershell -Command hostname` | `bash -c hostname` |

In `cmd`, `%VAR%` expands when the line is parsed. In Unix shells, `$VAR` expands according to quoting rules. Single quotes preserve literals in Unix; `cmd` does not treat single quotes as quoting characters.

## Processes and services

| Task | Windows `cmd` | PowerShell | Unix |
|------|---------------|------------|------|
| List processes | `tasklist` | `Get-Process` | `ps aux` |
| Find a process | `tasklist \| find /i "notepad"` | `Get-Process notepad` | `pgrep -a notepad` or `ps aux \| grep notepad` |
| Stop a process | `taskkill /pid 1234` | `Stop-Process -Id 1234` | `kill 1234` |
| Force stop | `taskkill /f /pid 1234` | `Stop-Process -Id 1234 -Force` | `kill -9 1234` |
| List services | `sc query` or `net start` | `Get-Service` | `systemctl list-units --type=service` |
| Service status | `sc query wuauserv` | `Get-Service wuauserv` | `systemctl status ssh` |
| Start a service | `net start wuauserv` | `Start-Service wuauserv` | `sudo systemctl start ssh` |
| Stop a service | `net stop wuauserv` | `Stop-Service wuauserv` | `sudo systemctl stop ssh` |
| Scheduled jobs | `schtasks /query` | `Get-ScheduledTask` | `crontab -l` or `systemctl list-timers` |

Windows service names and Linux unit names are different even when the software is the same. Confirm the local name before starting or stopping anything.

## Users and permissions

| Task | Windows `cmd` | PowerShell | Unix |
|------|---------------|------------|------|
| Current user | `whoami` | `whoami` | `whoami` or `id -un` |
| User and group IDs | `whoami /user` | `whoami /user` | `id` |
| Group membership | `whoami /groups` | `whoami /groups` | `groups` or `id` |
| List local users | `net user` | `Get-LocalUser` | `cut -d: -f1 /etc/passwd` |
| List local groups | `net localgroup` | `Get-LocalGroup` | `getent group` |
| Show file ACL | `icacls file.txt` | `Get-Acl file.txt` | `ls -l file.txt` or `getfacl file.txt` |
| Change owner | `takeown /f file.txt` | `Set-Acl` after taking ownership | `chown user file.txt` |
| Change mode bits | Not a direct equivalent | Not a direct equivalent | `chmod 640 file.txt` |
| Hidden attribute | `attrib +h file.txt` | `(Get-Item file.txt).Attributes += 'Hidden'` | Rename to `.file.txt` |

Windows uses NTFS ACLs. Unix uses owner, group, other mode bits, and optional POSIX ACLs. `icacls` grants are not the same as `chmod 755`.

## Networking

| Task | Windows `cmd` | PowerShell | Unix |
|------|---------------|------------|------|
| Hostname | `hostname` | `hostname` | `hostname` |
| Addresses | `ipconfig` | `Get-NetIPAddress` | `ip addr` |
| Full adapter details | `ipconfig /all` | `Get-NetIPConfiguration` | `ip -br addr` |
| Routing table | `route print` | `Get-NetRoute` | `ip route` |
| Neighbor cache | `arp -a` | `Get-NetNeighbor` | `ip neigh` |
| DNS lookup | `nslookup example.com` | `Resolve-DnsName example.com` | `dig example.com` |
| Reachability | `ping -n 4 1.1.1.1` | `Test-Connection 1.1.1.1` | `ping -c 4 1.1.1.1` |
| Path trace | `tracert example.com` | `Test-NetConnection example.com -TraceRoute` | `traceroute example.com` |
| Listening ports | `netstat -ano` | `Get-NetTCPConnection` | `ss -tulpn` |
| Firewall profile | `netsh advfirewall show currentprofile` | `Get-NetFirewallProfile` | `ufw status` or `nft list ruleset` |
| Download a URL | `curl.exe -o example.html https://example.com` | `Invoke-WebRequest https://example.com -OutFile example.html` | `curl -o example.html https://example.com` |

On current Windows, `curl.exe` is the real curl binary. In PowerShell, bare `curl` may be an alias for `Invoke-WebRequest`.

## System information

| Task | Windows `cmd` | PowerShell | Unix |
|------|---------------|------------|------|
| OS version | `ver` or `systeminfo` | `Get-ComputerInfo` | `uname -a` or `cat /etc/os-release` |
| Hostname and user | `hostname` and `whoami` | `$env:COMPUTERNAME` | `hostname` and `whoami` |
| Date and time | `echo %DATE% %TIME%` | `Get-Date` | `date` |
| Disk free space | `wmic logicaldisk get size,freespace,caption` | `Get-PSDrive -PSProvider FileSystem` | `df -h` |
| Directory size | `dir /s` | Measure `Get-ChildItem -Recurse` | `du -sh .` |
| Memory | `systeminfo \| findstr Memory` | `Get-CimInstance Win32_OperatingSystem` | `free -h` |
| Uptime | `systeminfo \| findstr Boot` | `(Get-CimInstance Win32_OperatingSystem).LastBootUpTime` | `uptime` |
| Installed drivers | `driverquery` | `Get-WindowsDriver` | `lsmod` |

## Archives and disks

| Task | Windows `cmd` | PowerShell | Unix |
|------|---------------|------------|------|
| Create a zip | Not built into older `cmd` | `Compress-Archive` | `zip -r archive.zip dir` |
| Extract a zip | `tar -xf archive.zip` on current Windows | `Expand-Archive` | `unzip archive.zip` |
| Create a tar archive | `tar -cf archive.tar dir` | `tar -cf archive.tar dir` | `tar -cf archive.tar dir` |
| Extract gzip tar | `tar -xzf archive.tar.gz` | `tar -xzf archive.tar.gz` | `tar -xzf archive.tar.gz` |
| List volumes | `wmic logicaldisk get caption` | `Get-Volume` | `lsblk` |
| Check a volume | `chkdsk C:` | `Repair-Volume` | `fsck` on an unmounted filesystem |

Current Windows includes `tar`. Older hosts may need PowerShell archive cmdlets or a third-party tool.

## PowerShell aliases

PowerShell ships aliases that look like Unix or `cmd` commands. The alias runs a cmdlet, so the flags are not the same.

| Alias | Cmdlet | Looks like | Important difference |
|-------|--------|------------|----------------------|
| `ls`, `dir` | `Get-ChildItem` | `ls` / `dir` | Use `-Force` and `-Recurse`, not `ls -la` |
| `cd` | `Set-Location` | `cd` | Works, but `cd` with no args goes to the home directory |
| `pwd` | `Get-Location` | `pwd` | Works |
| `cat`, `type` | `Get-Content` | `cat` / `type` | Use `-Tail` instead of piping to `tail` unless `tail` exists |
| `cp`, `copy` | `Copy-Item` | `cp` / `copy` | Use `-Recurse` instead of `cp -r` |
| `mv`, `move` | `Move-Item` | `mv` / `move` | Works for simple cases |
| `rm`, `del` | `Remove-Item` | `rm` / `del` | Use `-Recurse` instead of `rm -rf` |
| `echo` | `Write-Output` | `echo` | Works for simple output |
| `ps` | `Get-Process` | `ps` | `ps aux` is not valid PowerShell |
| `kill` | `Stop-Process` | `kill` | Use `-Name notepad` for a process name or `-Id 1234` for a PID |
| `man` | `Get-Help` | `man` | Help topics, not Unix man pages |
| `curl`, `wget` | `Invoke-WebRequest` | `curl` / `wget` | Call `curl.exe` for real curl |

```powershell
Get-Alias ls, cat, rm, curl
Get-Command curl
```

## WSL and Git Bash notes

WSL and Git Bash provide Unix tools on Windows. Paths and permissions still cross a boundary.

| Task | Command |
|------|---------|
| Open WSL | `wsl` |
| Run one Linux command | `wsl uname -a` |
| Convert a Windows path | `wsl --exec wslpath -a "C:\Users\alice"` |
| Convert a WSL path | `wsl wslpath -w /home/alice` |
| See Windows files from WSL | `ls /mnt/c/Users` |
| See WSL files from Windows | `\\wsl$\Ubuntu\home\alice` |

Line endings, executable bits, and case sensitivity can change when files move between NTFS and a Linux filesystem. Keep scripts in the environment that will run them when possible.

## Common translation mistakes

| Mistake | Better approach |
|---------|-----------------|
| Running `ls -la` in `cmd` | Use `dir /a` in `cmd`, or `Get-ChildItem -Force` in PowerShell |
| Using `grep` in `cmd` | Use `findstr`, or switch to PowerShell, WSL, or Git Bash |
| Copying `rm -rf` into `cmd` | Use `rmdir /s /q` only after confirming the path |
| Assuming `chmod +x` works on NTFS | Windows uses extensions and ACLs; WSL files on `/mnt/c` are a special case |
| Treating PowerShell `curl` as curl | Call `curl.exe` when you need curl flags |
| Mixing `%VAR%` and `$VAR` | Use `%VAR%` in `cmd`, `$env:VAR` in PowerShell, `$VAR` in Unix shells |
| Expecting `ping` to stop after four packets on Windows | Windows `ping` already sends four; Unix `ping` needs `-c 4` |
| Using `/` paths in `cmd` batch files | Prefer `\` and quoted paths |

## Resources

- [Windows Commands](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/windows-commands)
- [PowerShell documentation](https://learn.microsoft.com/en-us/powershell/)
- [WSL documentation](https://learn.microsoft.com/en-us/windows/wsl/)
- [Linux man pages](https://man7.org/linux/man-pages/index.html)
- [Windows Command Line cheat sheet](./command-line.md)
- [PowerShell cheat sheet](./powershell.md)
- [Linux Survival Guide](../linux/survival-guide.md)
