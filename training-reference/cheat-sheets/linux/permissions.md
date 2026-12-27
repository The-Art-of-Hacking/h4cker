# Linux File Permissions Cheat Sheet

Linux permissions control who can read, write, or execute a file, and who can list or enter a directory. This sheet covers traditional mode bits, ownership, umask, special bits, and POSIX ACLs.

> Change permissions only on systems you own or are authorized to administer. Recursive `chmod` and `chown` can lock out services or expose sensitive files.

## Contents

- [Reading permission bits](#reading-permission-bits)
- [Numeric and symbolic modes](#numeric-and-symbolic-modes)
- [chmod](#chmod)
- [Ownership](#ownership)
- [umask](#umask)
- [Directory permissions](#directory-permissions)
- [Special bits](#special-bits)
- [Access control lists](#access-control-lists)
- [Finding risky permissions](#finding-risky-permissions)
- [Common mistakes](#common-mistakes)
- [Resources](#resources)

## Reading permission bits

```bash
ls -l file.txt
ls -ld directory
stat file.txt
namei -l /path/to/file
```

A typical `ls -l` line:

```text
-rwxr-xr--  1 alice  developers  4096 Dec 27 15:00 script.sh
```

| Field | Meaning |
|-------|---------|
| First character | File type: `-` file, `d` directory, `l` symlink |
| Next 9 characters | Owner, group, and other permissions |
| Owner / group | User and group that own the file |

Permission letters:

| Bit | File | Directory |
|-----|------|-----------|
| `r` | Read file contents | List directory entries |
| `w` | Modify file contents | Create, delete, or rename entries |
| `x` | Execute the file | Enter or search the directory |

`namei -l` is useful when a path fails because a parent directory is not searchable.

## Numeric and symbolic modes

Each permission set is an octal digit:

| Value | Bits | Meaning |
|-------|------|---------|
| `7` | `rwx` | Read, write, execute |
| `6` | `rw-` | Read, write |
| `5` | `r-x` | Read, execute |
| `4` | `r--` | Read only |
| `0` | `---` | No access |

Common modes:

| Mode | Typical use |
|------|-------------|
| `644` | Regular file: owner can edit, others can read |
| `600` | Private file such as an SSH key |
| `755` | Executable or directory |
| `750` | Group-readable directory, no access for others |
| `700` | Private directory |
| `1777` | World-writable directory with sticky bit, like `/tmp` |

Symbolic mode uses `u` owner, `g` group, `o` other, and `a` all:

```bash
chmod u+x script.sh
chmod g-w file.txt
chmod o-rwx secret.txt
chmod a+r README.md
chmod u=rw,g=r,o= file.txt
```

Operators: `+` add, `-` remove, `=` set exactly.

## chmod

```bash
chmod 644 file.txt
chmod 755 script.sh
chmod u+x script.sh
chmod -R u+rwX,go+rX project/
chmod --reference=template.txt target.txt
```

`X` adds execute only on directories or files that already have an execute bit. That is safer than `chmod -R 755`, which would make every file executable.

`chmod` does not change the permissions of a symbolic link itself on Linux. It changes the target.

Avoid:

```bash
chmod -R 777 /var/www
chmod 777 ~/.ssh
```

World-writable application directories and private key directories are common findings in security reviews.

## Ownership

```bash
chown alice file.txt
chown alice:developers file.txt
chgrp developers file.txt
chown -R alice:developers /srv/app
ls -ln file.txt
```

Only root can give a file to another user. A normal user can change the group only to a group they belong to.

`chown -R` follows command-line symlinks by default on many systems. Check the target before running it on a tree that contains links.

## umask

`umask` removes permission bits from newly created files and directories.

```bash
umask
umask -S
umask 022
umask 027
umask 077
```

| umask | New files | New directories |
|-------|-----------|-----------------|
| `022` | `644` | `755` |
| `027` | `640` | `750` |
| `077` | `600` | `700` |

Files usually start from `666` and directories from `777`, then the umask bits are cleared. `umask` affects only the current shell unless it is set in a login profile or service unit.

## Directory permissions

Directory execute permission is required to access files inside the directory, even if the file itself is readable.

```bash
# Owner can enter and list; others cannot
chmod 700 /home/alice

# Shared group directory
chgrp developers /srv/shared
chmod 2770 /srv/shared
```

To read `/srv/app/config.yml`, a user needs search permission on `/`, `/srv`, and `/srv/app`, plus read permission on the file.

## Special bits

| Bit | Octal | File effect | Directory effect |
|-----|-------|-------------|------------------|
| setuid | `4xxx` | Run as the file owner | Rarely used |
| setgid | `2xxx` | Run as the file group | New files inherit the directory group |
| sticky | `1xxx` | Historical swap behavior | Only the owner can delete or rename entries |

```bash
chmod u+s /usr/local/bin/helper
chmod g+s /srv/shared
chmod +t /tmp
chmod 4755 /usr/local/bin/helper
chmod 2770 /srv/shared
chmod 1777 /tmp
```

In `ls -l`, setuid appears as `s` in the owner execute position, setgid as `s` in the group execute position, and sticky as `t` in the other execute position. A capital `S` or `T` means the special bit is set but execute is not.

setuid root binaries deserve review. A writable setuid file is especially dangerous.

## Access control lists

ACLs grant permissions to named users or groups beyond the traditional owner/group/other bits.

```bash
getfacl file.txt
setfacl -m u:bob:rw file.txt
setfacl -m g:auditors:r file.txt
setfacl -m m:rx file.txt
setfacl -x u:bob file.txt
setfacl -b file.txt
```

Default ACLs apply to new files created in a directory:

```bash
setfacl -d -m g:developers:rwx /srv/shared
getfacl /srv/shared
```

`ls -l` shows a `+` at the end of the mode when an ACL is present:

```text
-rw-rw----+ 1 alice developers 120 Dec 27 15:00 notes.txt
```

The ACL mask limits named users and groups. If `getfacl` shows `#effective`, the mask is reducing the listed rights.

## Finding risky permissions

Use these on systems you administer:

```bash
# World-writable files
find /srv /home /opt -xdev -type f -perm -0002 -ls

# World-writable directories without the sticky bit
find /srv /home /opt -xdev -type d -perm -0002 ! -perm -1000 -ls

# setuid and setgid files
find / -xdev \( -perm -4000 -o -perm -2000 \) -type f -ls

# Files with no owner or group
find / -xdev \( -nouser -o -nogroup \) -ls

# Private key files that are too open
find /home /root -name 'id_*' ! -name '*.pub' -perm /077 -ls
```

Review unexpected setuid binaries, writable service files, and home directories that other users can enter.

## Common mistakes

| Mistake | Better approach |
|---------|-----------------|
| `chmod -R 777` to "fix" access | Grant the minimum rights to the needed user or group |
| Making every file executable | Use `chmod -R u+rwX,go+rX` |
| Forgetting directory execute bits | Check the full path with `namei -l` |
| Leaving SSH keys at `644` | Use `600` for private keys and `700` for `~/.ssh` |
| Ignoring ACLs | Run `getfacl` when `ls -l` shows `+` |
| Recursive changes through symlinks | Inspect links before `chmod -R` or `chown -R` |

## Resources

- [chmod(1)](https://man7.org/linux/man-pages/man1/chmod.1.html)
- [chown(1)](https://man7.org/linux/man-pages/man1/chown.1.html)
- [umask(1p)](https://man7.org/linux/man-pages/man1/umask.1p.html)
- [getfacl(1)](https://man7.org/linux/man-pages/man1/getfacl.1.html)
- [setfacl(1)](https://man7.org/linux/man-pages/man1/setfacl.1.html)
- [Linux Survival Guide](./survival-guide.md)
- [User Management](./user_management.md)
