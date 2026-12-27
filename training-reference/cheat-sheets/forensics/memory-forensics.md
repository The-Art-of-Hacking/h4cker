# Memory Forensics Cheat Sheet

Memory forensics is the collection and analysis of volatile data from RAM and related sources such as page files, swap, hibernation files, and crash dumps. It is used in incident response to recover running processes, network state, loaded code, and other artifacts that often disappear after shutdown.

This sheet covers the investigation workflow. For Volatility plugin syntax, see the [Volatility cheat sheet](./volatility.md).

> Acquire and analyze memory only from systems you own or are explicitly authorized to investigate. Memory images can contain credentials, personal data, and other sensitive material. Handle them as restricted evidence.

## Contents

- [Why memory matters](#why-memory-matters)
- [Order of volatility](#order-of-volatility)
- [Preparation](#preparation)
- [Acquisition workflow](#acquisition-workflow)
- [Windows acquisition](#windows-acquisition)
- [Linux acquisition](#linux-acquisition)
- [macOS and virtual machines](#macos-and-virtual-machines)
- [Related volatile sources](#related-volatile-sources)
- [Integrity and chain of custody](#integrity-and-chain-of-custody)
- [Analysis workflow](#analysis-workflow)
- [Volatility 3 triage](#volatility-3-triage)
- [MemProcFS triage](#memprocfs-triage)
- [What to look for](#what-to-look-for)
- [Common pitfalls](#common-pitfalls)
- [Reporting notes](#reporting-notes)
- [Resources](#resources)

## Why memory matters

Disk images show what was stored. Memory shows what was running.

Useful artifacts that often live in RAM:

- Running and recently exited processes
- Command lines, environment variables, and loaded modules
- Network connections and listening sockets
- Injected or unpacked code that never touched disk
- Open files, registry hives, and clipboard or console history
- Encryption keys, tokens, and other secrets used by legitimate software or malware
- Kernel modules, drivers, and signs of rootkit tampering

A live capture is a point-in-time snapshot. It is not a perfect atomic copy of every page. Concurrent activity, inaccessible pages, and the acquisition tool itself all affect the result.

## Order of volatility

[RFC 3227](https://www.rfc-editor.org/rfc/rfc3227.html) recommends collecting evidence from more volatile to less volatile. A typical order is:

1. CPU registers and cache
2. Routing table, ARP cache, process table, kernel statistics, and memory
3. Temporary file systems
4. Disk
5. Remote logs and monitoring data
6. Physical configuration and network topology
7. Archival media

In practice, capture memory before reboot, shutdown, or other containment actions that destroy volatile state. Network isolation can still be appropriate if it preserves the running system.

## Preparation

Prepare tools before the incident:

- Validated acquisition binaries for each OS you support
- External or case storage large enough for RAM plus related files
- Hashing tools
- A trusted analysis workstation that is not the suspect host
- Written notes template: operator, time, tool, version, command, destination, errors

Guidance from RFC 3227:

- Follow the site incident plan and legal requirements
- Keep detailed, timestamped notes and record clock drift versus UTC
- Minimize changes to the system
- Do not trust binaries already on the suspect host; run collection tools from known-good media when possible
- Collect first, analyze later
- Do not shut the system down until volatile evidence has been collected, unless safety requires it

Do not disable endpoint protection just to make an acquisition driver load. Record any tool failure and escalate according to the response plan.

## Acquisition workflow

1. Confirm authorization and scope.
2. Record hostname, OS, architecture, RAM size, logged-on users, and current time.
3. Capture live volatile state that will not survive in the memory image alone, if your plan requires it: process list, network connections, logged-on users. Prefer trusted tools.
4. Acquire memory to case storage, not to a location that overwrites evidence.
5. Hash the completed image.
6. Record tool name, version, command, start and end time, operator, and any errors.
7. Protect the evidence copy. Analyze a verified working copy.
8. Collect related sources such as `pagefile.sys`, `swapfile.sys`, `hiberfil.sys`, or Linux swap when the plan calls for them.

A memory image is often as large as installed RAM. Confirm free space before starting.

## Windows acquisition

Volatility does not acquire memory. Common Windows acquisition options include WinPmem, Magnet DumpIt, Magnet RAM Capture, and commercial IR platforms.

### WinPmem

WinPmem is a widely used open-source Windows memory acquisition tool. The mini executable writes a raw image and loads the matching driver automatically.

```bat
winpmem_mini_x64.exe physmem.raw
```

Check the current WinPmem release notes for the Windows versions and architectures you need to support. Driver signing, Secure Boot, and endpoint controls can block acquisition.

### Other Windows options

| Tool | Notes |
|------|--------|
| Magnet DumpIt | Common IR imager for modern Windows; also used by MemProcFS live mode |
| Magnet RAM Capture | Free Windows RAM capture utility |
| FTK Imager | Can capture memory as well as disk |
| Velociraptor | Can collect memory through `Windows.Memory.Acquisition` |
| EDR live response | Useful when interactive logon is undesirable |

Write the image to external or remote case storage whenever possible.

## Linux acquisition

Modern Linux systems often restrict `/dev/mem`. Prefer a maintained acquisition tool and avoid compiling software on the suspect host.

### AVML

[AVML](https://github.com/microsoft/avml) is a portable Linux acquisition tool. It does not need kernel headers or on-target compilation. Uncompressed output uses LiME format.

```bash
# Uncompressed LiME image
sudo ./avml acquire memory.lime

# Compressed image
sudo ./avml acquire --compress memory.lime.compressed

# Convert a compressed image before analysis if needed
./avml convert memory.lime.compressed memory.lime
```

AVML tries `/proc/kcore`, then `/dev/crash`, then `/dev/mem`. If kernel lockdown is enabled, acquisition may fail. Destination files must not already exist.

Stream off-host when local disk should not hold the image:

```bash
# Collector
nc -l 9000 > snapshot.lime

# Target
sudo ./avml stream tcp collector.example.com:9000
```

AVML TCP streaming is not encrypted. Use an SSH tunnel or another protected channel on untrusted networks.

### LiME

[LiME](https://github.com/504ensicsLabs/LiME) is a loadable kernel module. Build it on a trusted system against the target kernel. Do not install compilers on the suspect host during the incident.

```bash
sudo insmod ./lime-$(uname -r).ko "path=/mnt/evidence/memory.lime format=lime"
```

Use `format=lime` unless you have a specific reason not to. The raw format can lose address-space layout and break analysis.

LiME can also listen on TCP:

```bash
# Target
sudo insmod ./lime-$(uname -r).ko "path=tcp:4444 format=lime"

# Collector
nc target.example 4444 > memory.lime
```

Module signature enforcement, mismatched kernel versions, and lockdown can prevent LiME from loading.

## macOS and virtual machines

macOS memory acquisition is constrained on modern releases. User-mode tools are often insufficient after recent OS hardening. Many investigations rely on commercial IR tooling, virtualization snapshots, unified logs, and `sysdiagnose` rather than a raw RAM image. Confirm current tool support before promising a macOS memory capture.

For virtual machines:

- Prefer a hypervisor snapshot or vendor memory dump if it preserves RAM
- Record whether the guest was running, paused, or suspended
- Keep the snapshot, `.vmem`, `.vmss`, or equivalent files together
- Analyze a copy, not the only snapshot

Cloud hosts follow the same rule: capture memory before stop, reboot, or terminate. Isolating a VM with security-group changes can preserve running state.

## Related volatile sources

RAM is not the only source of memory artifacts.

| Source | Why collect it |
|--------|----------------|
| Windows `pagefile.sys` | Paged-out process memory |
| Windows `swapfile.sys` | Additional Windows swap data |
| Windows `hiberfil.sys` | Hibernation image of RAM |
| Windows crash dumps | Kernel or complete dumps created by the OS |
| Linux swap | Paged-out anonymous memory |
| Process core dumps | One process address space |
| Hypervisor snapshots | Guest RAM plus device state |

MemProcFS can load a Windows dump together with page files:

```bash
memprocfs.exe -device unknown-x64-dump.raw -pagefile0 pagefile.sys -pagefile1 swapfile.sys
```

Collect these files with a method that can read locked system files, and document how they were acquired.

## Integrity and chain of custody

After acquisition:

```bash
sha256sum memory.lime
shasum -a 256 physmem.raw
```

Record:

- Case or incident identifier
- System identifiers
- Who collected the image, when, and where it was stored
- Tool and version
- Hash algorithm and value
- Who accessed or transferred the image later

A hash detects later changes. It does not by itself prove who collected the image or that every page was captured. Keep notes with the evidence, restrict write access to the master copy, and analyze a working copy.

Memory images often contain personal data. Limit access to people who need it for the investigation.

## Analysis workflow

Work from a verified copy on a trusted workstation.

1. Identify the image type and operating system.
2. Confirm the analysis tool can parse the image.
3. Establish system context: OS version, boot time, users.
4. Review processes and parent-child relationships.
5. Review network connections and listening sockets.
6. Inspect command lines, loaded modules, and open handles or files.
7. Look for hidden processes, injected code, and kernel tampering.
8. Extract suspicious binaries or memory regions for malware analysis.
9. Build a timeline and correlate with disk, logs, and network evidence.
10. Record plugin output, tool versions, and negative results that matter.

Treat strings, process names, and plugin hits as leads. Confirm important findings with more than one source when possible.

## Volatility 3 triage

Volatility 3 is the current open-source standard for memory analysis. It auto-detects many Windows images. Linux and macOS images usually need matching symbol tables.

```bash
# Identify the image
python3 vol.py -f memory.raw windows.info
python3 vol.py -f memory.lime banners.Banners
```

Windows first pass:

```bash
python3 vol.py -f memory.raw windows.pslist
python3 vol.py -f memory.raw windows.pstree
python3 vol.py -f memory.raw windows.psscan
python3 vol.py -f memory.raw windows.cmdline
python3 vol.py -f memory.raw windows.dlllist --pid <PID>
python3 vol.py -f memory.raw windows.netscan
python3 vol.py -f memory.raw windows.malfind
python3 vol.py -f memory.raw windows.svcscan
python3 vol.py -f memory.raw windows.filescan
```

Linux first pass:

```bash
python3 vol.py -f memory.lime linux.pslist
python3 vol.py -f memory.lime linux.pstree
python3 vol.py -f memory.lime linux.bash
python3 vol.py -f memory.lime linux.lsmod
python3 vol.py -f memory.lime linux.sockstat
python3 vol.py -f memory.lime linux.malfind
python3 vol.py -f memory.lime linux.ip.Addr
```

Compare `pslist` with `psscan`. A process that appears in a pool scan but not in the active list deserves review. The same idea applies to modules: compare the walked list with a scan.

See [volatility.md](./volatility.md) for installation, profiles, extraction, and additional plugins.

## MemProcFS triage

[MemProcFS](https://github.com/ufrisk/MemProcFS) mounts a memory image as a virtual file system. It is useful for fast triage with ordinary file tools.

```bash
# Linux
./memprocfs -device /dumps/memory.raw -mount /mnt/memfs

# Windows
memprocfs.exe -device C:\cases\physmem.raw
memprocfs.exe -device C:\cases\physmem.raw -forensic 1
```

Useful paths after mounting:

```text
/mnt/memfs/name/          processes by name
/mnt/memfs/pid/           processes by PID
/mnt/memfs/sys/proc/      process listing
/mnt/memfs/sys/net/       network information
/mnt/memfs/sys/modules/   kernel modules
```

Example inspection:

```bash
ls /mnt/memfs/pid
cat /mnt/memfs/pid/<PID>/cmdline
cat /mnt/memfs/sys/net/netstat.txt
```

Unmount when finished. Use Volatility when you need a specific plugin, symbol workflow, or deeper kernel analysis.

## What to look for

### Processes

- Unexpected parent-child relationships
- Misspelled system process names
- Processes running from user-writable or temporary paths
- Short-lived processes that appear only in a scan
- Unusual command lines, encoded PowerShell, or unexpected interpreters

### Network

- Connections to rare external addresses
- Unexpected listeners
- Legitimate processes with atypical network peers
- Interfaces in promiscuous mode

### Code and modules

- Private executable memory that is not backed by a file
- Unsigned or unexpected drivers and kernel modules
- DLLs loaded from unusual directories
- Hooks, callbacks, or other kernel tampering indicators

### User and session artifacts

- Recently typed shell commands recovered from process memory
- Open documents, archives, or scripts
- Clipboard, console, or terminal history when available
- Evidence of credential use or secret material needed to explain impact

Handle recovered secrets as sensitive evidence. Do not paste live credentials into tickets or chat.

### Cross-checks

| Question | Useful comparison |
|----------|-------------------|
| Is a process hidden? | Active process list versus pool scan |
| Did a process exit? | Scan results with exit times |
| Is a module hidden? | Loaded module list versus module scan |
| Is code injected? | `malfind` or equivalent, then manual review of the region |
| Does disk agree? | Memory process path versus on-disk file and prefetch or logs |

## Common pitfalls

| Problem | What to do |
|---------|------------|
| Host was rebooted before capture | Memory is gone; collect crash dumps, page files, and disk artifacts |
| Acquisition tool will not load | Record the error; try an approved alternative; do not disable security controls without authorization |
| Image is truncated or smaller than RAM | Re-acquire if the system is still available; document the shortfall |
| Volatility cannot find symbols | For Linux or macOS, obtain or generate the matching symbol table |
| Wrong profile or OS assumption | Identify the image first with `windows.info`, `banners`, or equivalent |
| Analysis done on the suspect host | Move the image to a trusted workstation |
| Only `strings` were used | Strings can find leads, but they miss structure and produce many false positives |
| Findings not correlated | Confirm with disk, logs, EDR, and network data |
| Sensitive output stored loosely | Restrict hashes, dumps, and extracted secrets to the case store |

## Reporting notes

A useful memory-forensics note includes:

- What was captured, from which system, and when
- Tooling and hashes
- What was found, with plugin or path references
- Why the finding matters
- What was checked and not found, if that affects the conclusion
- Gaps: missing pages, failed plugins, unsupported OS, or unavailable page files

Keep the evidence image, working copy, extracted files, and notes distinguishable.

## Resources

- [Volatility 3 documentation](https://volatility3.readthedocs.io/)
- [Volatility 3 Windows tutorial](https://volatility3.readthedocs.io/en/latest/getting-started-windows-tutorial.html)
- [Volatility 3 Linux tutorial](https://volatility3.readthedocs.io/en/latest/getting-started-linux-tutorial.html)
- [Volatility cheat sheet in this repository](./volatility.md)
- [WinPmem](https://github.com/Velocidex/WinPmem)
- [AVML](https://github.com/microsoft/avml)
- [LiME](https://github.com/504ensicsLabs/LiME)
- [MemProcFS](https://github.com/ufrisk/MemProcFS)
- [RFC 3227: Guidelines for Evidence Collection and Archiving](https://www.rfc-editor.org/rfc/rfc3227.html)
- [SANS Volatility memory forensics cheat sheet](https://digital-forensics.sans.org/media/volatility-memory-forensics-cheat-sheet.pdf)
