# Linux Process Management Cheat Sheet

A process is a running program with a PID, owner, state, and resource usage. This sheet covers listing, inspecting, controlling, and troubleshooting processes on Linux.

> Stop or renice processes only on systems you own or are authorized to administer. `kill -9` can interrupt writes and leave services in a partial state.

## Contents

- [Process basics](#process-basics)
- [Listing processes](#listing-processes)
- [Interactive monitors](#interactive-monitors)
- [Process details](#process-details)
- [Signals and termination](#signals-and-termination)
- [Job control](#job-control)
- [Priority](#priority)
- [systemd services](#systemd-services)
- [Open files and ports](#open-files-and-ports)
- [Troubleshooting](#troubleshooting)
- [Resources](#resources)

## Process basics

| Term | Meaning |
|------|---------|
| PID | Process ID |
| PPID | Parent process ID |
| UID | User who owns the process |
| TTY | Controlling terminal, or `?` if none |
| STAT | Process state |
| NI | Nice value |

Common `STAT` codes:

| Code | Meaning |
|------|---------|
| `R` | Running or runnable |
| `S` | Interruptible sleep |
| `D` | Uninterruptible sleep, often I/O |
| `T` | Stopped |
| `Z` | Zombie |
| `s` | Session leader |
| `+` | Foreground process group |
| `<` | High priority |
| `N` | Low priority |

PID 1 is usually `systemd` on modern distributions.

## Listing processes

```bash
ps
ps aux
ps -ef
ps -eLf
ps -u alice
ps -C nginx
ps --forest
ps -eo pid,ppid,user,stat,ni,pcpu,pmem,cmd
pgrep -a nginx
pidof sshd
```

`ps aux` is BSD syntax. `ps -ef` is UNIX syntax. Both are widely used. `ps -aux` is not recommended because the leading dash changes how some options are parsed.

Useful filters:

```bash
ps aux --sort=-pcpu | head
ps aux --sort=-pmem | head
ps -eo pid,user,cmd | grep '[n]ginx'
```

The `[n]ginx` pattern avoids matching the `grep` process itself.

## Interactive monitors

```bash
top
top -u alice
htop
```

Common `top` keys:

| Key | Action |
|-----|--------|
| `P` | Sort by CPU |
| `M` | Sort by memory |
| `k` | Kill a PID |
| `r` | Renice a PID |
| `1` | Show per-CPU usage |
| `c` | Show full command lines |
| `q` | Quit |

`htop` is easier for tree view, search, and sending signals, if it is installed.

## Process details

```bash
ps -p 1234 -o pid,ppid,user,stat,lstart,cmd
cat /proc/1234/status
tr '\0' ' ' < /proc/1234/cmdline; echo
ls -l /proc/1234/cwd /proc/1234/exe
ls /proc/1234/fd
cat /proc/1234/environ | tr '\0' '\n'
pmap -x 1234
```

`/proc/<PID>/` is the kernel's live view of a process. The command line, environment, open files, and current directory are often more useful than `ps` alone.

To see the process tree:

```bash
pstree -p
pstree -ap 1234
ps -ejH
```

## Signals and termination

```bash
kill 1234
kill -TERM 1234
kill -HUP 1234
kill -STOP 1234
kill -CONT 1234
kill -KILL 1234
killall nginx
pkill -u alice
pkill -f 'python app.py'
```

Common signals:

| Signal | Number | Typical use |
|--------|--------|-------------|
| `SIGHUP` | 1 | Reload or hangup |
| `SIGINT` | 2 | Interrupt, same as Ctrl+C |
| `SIGKILL` | 9 | Force stop; cannot be caught |
| `SIGTERM` | 15 | Graceful stop; default for `kill` |
| `SIGSTOP` | 19 | Pause a process |
| `SIGCONT` | 18 | Resume a stopped process |

Prefer `SIGTERM` first. Use `SIGKILL` only if the process ignores a graceful stop. `kill -9` does not give the program a chance to flush files or close sockets cleanly.

`killall` matches the process name. `pkill` matches a pattern. Confirm the match with `pgrep -a` before sending a signal.

## Job control

```bash
command &
jobs
Ctrl+Z
bg
fg
fg %1
disown %1
nohup command > output.log 2>&1 &
```

| Action | Result |
|--------|--------|
| `&` | Start in the background |
| Ctrl+Z | Suspend the foreground job |
| `bg` | Resume a suspended job in the background |
| `fg` | Bring a job to the foreground |
| `nohup` | Keep a command running after logout |
| `disown` | Remove a job from the shell's job table |

For long-running work, prefer `systemd` services, `tmux`, or `screen` over a forgotten background shell.

## Priority

Nice values range from `-20` (highest priority) to `19` (lowest priority). The default is `0`.

```bash
nice -n 10 command
renice -n 5 -p 1234
renice -n 5 -u alice
```

Only root can set a negative nice value or raise another user's priority.

## systemd services

```bash
systemctl status ssh
systemctl list-units --type=service
systemctl --failed
sudo systemctl start nginx
sudo systemctl stop nginx
sudo systemctl restart nginx
sudo systemctl reload nginx
sudo systemctl enable nginx
sudo systemctl disable nginx
journalctl -u nginx -e
journalctl -u nginx --since "1 hour ago"
```

`reload` asks a service to reread configuration without a full restart, if the unit supports it. `journalctl` is the usual place to find why a service failed.

## Open files and ports

```bash
lsof -p 1234
lsof -u alice
lsof -i :443
ss -tulpn
fuser -v 443/tcp
```

These commands help answer "which process is using this file or port?" `ss -tulpn` usually needs root to show process names for other users.

## Troubleshooting

| Symptom | What to check |
|---------|----------------|
| High CPU | `top`, `ps aux --sort=-pcpu` |
| High memory | `ps aux --sort=-pmem`, `pmap` |
| Process will not die | Confirm PID, try `SIGTERM`, then inspect state `D` or `Z` |
| Zombie process | The parent is not reaping children; inspect the PPID |
| Port already in use | `ss -tulpn`, `lsof -i :PORT` |
| Service fails at boot | `systemctl status`, `journalctl -u` |
| Permission denied | Check the process user and file permissions |
| Deleted file still using disk | `lsof \| grep deleted` |

A process in `D` state is waiting on the kernel, often disk or NFS. Signals may not take effect until that wait ends.

Quick health snapshot:

```bash
uptime
free -h
ps aux --sort=-pcpu | head
ps aux --sort=-pmem | head
systemctl --failed
```

## Resources

- [ps(1)](https://man7.org/linux/man-pages/man1/ps.1.html)
- [top(1)](https://man7.org/linux/man-pages/man1/top.1.html)
- [kill(1)](https://man7.org/linux/man-pages/man1/kill.1.html)
- [signal(7)](https://man7.org/linux/man-pages/man7/signal.7.html)
- [proc(5)](https://man7.org/linux/man-pages/man5/proc.5.html)
- [systemctl(1)](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [Linux Survival Guide](./survival-guide.md)
- [Linux Networking](./networking.md)
