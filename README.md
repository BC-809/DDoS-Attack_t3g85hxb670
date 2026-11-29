# DDoS-Attack Distributed Denial of Service Attack Simulation Tool

# [English](README.md) | [中文](README-Chinese.md)

## Strict Legal and Ethical Warning

- **This project is for educational purposes only!** It is designed to help security researchers, network administrators, and students understand the principles of DDoS attacks so they can design better defense strategies.
- **Unauthorized attacks on any server, network, or device that you do not personally own is a serious crime and will be severely punished by law.**
- **Please ensure that you only run this code in an isolated experimental environment over which you have full control (for example, a local virtual machine or a self-built test network).** The author assumes no responsibility for any misuse.

---

## Project Overview

"DDoS-Attack_t3g85hxb670" is a cross-platform, high-performance DDoS simulation tool available in **Python**, **Java**, and **C** implementations. It can send UDP flood packets to a specified IP and port. All versions are highly optimized and support multi-threading / multi-processing, batch sending, random ports, and more.

The project also ships with an interactive shell — **Sucodesuddos** — which lets you enter a command-line environment with a single command from any directory. It supports **Chinese / English bilingual interactive modes** and can quickly locate, compile, and run any target file.

---

## Key Features

### Common Features

- Clean command-line interactive interface + full command-line argument support
- Customizable target IP, port, total traffic (GB), thread count, burst size, and more
- Automatic target reachability check before attack (avoids ineffective attacks)
- Real-time progress display (send progress, rate, ETA, drop statistics)
- Incremental statistics updates (reduce lock contention and improve high-concurrency performance)
- Retry mechanism (only retries on EAGAIN / EWOULDBLOCK)
- Immediate stop (Ctrl+C signal handling)
- Logging support
- ASCII art banner (requires figlet)
- **Sucodesuddos interactive shell** (single command from any directory, no `cd` required)
- **Sucodesuddos bilingual modes** (`-c` / `--chinese` to switch to Chinese)

### Python Version Features

- Cross-platform (Windows / Linux / macOS / Android Termux)
- Multi-threaded sending
- Cross-platform clear-screen function

### Java Version Features

- Blocking DatagramChannel (reliable and simple)
- Pre-allocated SocketAddress array for random ports
- ThreadLocalRandom for fast random numbers
- LongAdder for low-contention statistics
- BindException fallback handling

### C Version Features (Linux)

- Linux `sendmmsg()` batch-send support (multiple packets in one syscall, greatly improved throughput)
- POSIX sockets + pthread multi-threading
- Pre-allocated sockaddr_in array
- Atomic statistics
- High-precision monotonic clock
- Linux only (Windows version provided separately)

### C Version Features (Windows)

- Winsock2 + `_beginthreadex` multi-threading
- Built-in argument parsing (no getopt dependency)
- Interlocked atomic operations
- Pre-allocated address array
- Supports `--no-prealloc` to disable pre-allocation

---

## Project Structure

```
DDOS-Attack/
├── DDOS/
│   ├── Chinese/
│   │   ├── DDOS-Attack_01_c.py      → Attack code file (full version), Chinese
│   │   ├── DDOS-Attack_02_c.py      → Quick version (pure CLI, no ASCII art), Chinese
│   │   ├── DDOS-Attack_03_c.py      → Source-IP spoofing version (requires ROOT), Chinese
│   │   ├── DDOS-Attack_04_c.py      → Minecraft Java fake-player attack, Chinese
│   │   ├── DDOS-Attack_05_c.c       → C language version, Windows only, Chinese
│   │   ├── DDOS-Attack_06_c.java    → Java version, Chinese
│   │   └── DDOS-Attack_07_c.c       → C language version, Linux only, Chinese
│   └── English/
│       ├── DDOS-Attack_01_e.py      → Attack code file (full version), English
│       ├── DDOS-Attack_02_e.py      → Quick version (pure CLI, no ASCII art), English
│       ├── DDOS-Attack_03_e.py      → Source-IP spoofing version (requires ROOT), English
│       ├── DDOS-Attack_04_e.py      → Minecraft Java fake-player attack, English
│       ├── DDOS-Attack_05_e.c       → C language version, Windows only, English
│       ├── DDOS-Attack_06_e.java    → Java version, English
│       └── DDOS-Attack_07_e.c       → C language version, Linux only, English
├── Launcher/
│   ├── LauncherWindows.bat          → Windows run file (auto-installs deps and selects a file to run)
│   └── LauncherLinux                → Linux run file (auto-installs deps and selects a file to run)
├── Art/
│   ├── Figlet_DDOS-Attack           → figlet font preview (DDOS-Attack)
│   ├── Figlet_AttackStarting        → figlet font preview (Attack Starting)
│   └── print-DDOS.py                → DDOS font preview (ALL)
├── Sucodesuddos.py                  → Interactive shell (Python source)
├── build.bat                        → Package + install Sucodesuddos.exe (Windows one-click)
├── README-Chinese.md                → Chinese introduction
├── README.md                        → English introduction
└── LICENSE                          → Open source license (GPLv3)
```

---

## Sucodesuddos Interactive Shell

### Overview

`Sucodesuddos` is an interactive command-line tool. Once launched, it provides a unified prompt `[Sucodesuddos]> ` (**identical in both English and Chinese modes**), from which you can:

- `ls` to view the project structure
- `help` to view all commands and per-file usage tutorials
- `run` to compile and run any target file in one command (auto-detects `.py` / `.c` / `.java`)
- `cat` to quickly inspect source code
- `selftest` to check environment dependencies at a glance
- `-c` / `--chinese` to switch to Chinese interactive mode

### Version

- **Current version**: v1.3.1
- **New**: `-c` / `--chinese` Chinese mode; `run` invalid language suffix now falls back to the current shell language

### Install (Windows)

**Prerequisites**: Python 3.8+ installed, with `python` or `py` available on PATH.

**Steps**:

1. Put `Sucodesuddos.py` and `build.bat` in the project root (same level as `DDOS/`)
2. **Double-click `build.bat`**
3. Wait for it to finish. It will automatically:
   - Package into `Sucodesuddos.exe` using PyInstaller
   - Install to `%LOCALAPPDATA%\Sucodesuddos\`
   - Add the folder to the user `PATH` and write the project root to `SUCODES_ROOT`
4. **Close the current window and open a NEW CMD or PowerShell window**
5. In **any directory**, run:

```cmd
REM English mode (default)
Sucodesuddos

REM Chinese mode
Sucodesuddos -c
Sucodesuddos --chinese
```

You will enter the interactive shell — **no `cd` required**.

### Install (Linux / macOS)

```bash
# 1. Put it in the project root
cp Sucodesuddos.py /path/to/DDOS-Attack/Sucodesuddos.py
chmod +x /path/to/DDOS-Attack/Sucodesuddos.py

# 2. Symlink into PATH
sudo ln -sf /path/to/DDOS-Attack/Sucodesuddos.py /usr/local/bin/Sucodesuddos

# 3. Set the project root (choose one)
export SUCODES_ROOT=/path/to/DDOS-Attack         # current session
echo 'export SUCODES_ROOT=/path/to/DDOS-Attack' >> ~/.bashrc   # persistent
```

Then, from any directory:

```bash
Sucodesuddos          # English mode
Sucodesuddos -c       # Chinese mode
```

### Example (English mode)

```text
$ Sucodesuddos
==================================================================
  Sucodesuddos Shell v1.3.1
  Project : D:\path\to\DDOS-Attack
  Platform: Windows AMD64
  Mode    : frozen (exe)
==================================================================
[+] Project root: D:\path\to\DDOS-Attack
[*] Type 'help' for commands, 'ls' for project tree, 'exit' to quit.

[Sucodesuddos]> ls
DDOS-Attack/
├── DDOS/
...

[Sucodesuddos]> run 01c
[>] Running: D:\path\to\DDOS-Attack\DDOS\Chinese\DDOS-Attack_01_c.py
(enters the 01 interactive UI)

[Sucodesuddos]> run 02e -t 127.0.0.1 -p 8080 -g 0.001 -y
[>] Running: ...\DDOS-Attack_02_e.py
[>] Args: -t 127.0.0.1 -p 8080 -g 0.001 -y

[Sucodesuddos]> help
(shows all commands and per-file tutorials)

[Sucodesuddos]> exit
Bye.
```

### Example (Chinese mode `-c`)

```text
$ Sucodesuddos -c
==================================================================
  Sucodesuddos Shell v1.3.1
  项目根  : D:\path\to\DDOS-Attack
  平台    : Windows AMD64
  模式    : 已打包 (exe)
==================================================================
[+] 项目根目录: D:\path\to\DDOS-Attack
[*] 输入 'help' 查看命令，'ls' 查看项目树，'exit' 退出。

[Sucodesuddos]> run 01
[>] 正在运行: ...\DDOS\Chinese\DDOS-Attack_01_c.py

[Sucodesuddos]> run 01n
[>] 正在运行: ...\DDOS\Chinese\DDOS-Attack_01_c.py
(invalid suffix → current mode language)

[Sucodesuddos]> run 01e
[>] 正在运行: ...\DDOS\English\DDOS-Attack_01_e.py
(explicit e stays English)

[Sucodesuddos]> help
(Chinese help and per-file tutorials)
```

### Command Reference

| Command | Description |
|---------|-------------|
| `ls` / `list` / `ll` | Show project tree |
| `help` | Show all commands + per-file tutorials (in the current shell language) |
| `help run` | `run` subcommand help |
| `help cat` | `cat` subcommand help |
| `run <id><lang>` | Run by ID, e.g. `run 01c` / `run 01e` |
| `run <id> <lang>` | Space-separated form, e.g. `run 01 c` |
| `run <id><lang> <args...>` | With arguments, e.g. `run 02c -t 1.1.1.1 -p 53 -g 1 -y` |
| `run <filename>` | Run by filename |
| `cat <file>` | View source |
| `clear` / `cls` | Clear screen |
| `history` / `hist` | Command history |
| `pwd` | Current directory + project root |
| `version` / `ver` | Version information |
| `art` | Call `Art/print-DDOS.py` to show DDOS ASCII art |
| `selftest` | Environment check (Python / Java / gcc / project files) |
| `exit` / `quit` / `q` | Exit |

### `run` Language Argument Rules

> **Core rule**: explicit `c` → Chinese; explicit `e` → English; **omitted or invalid suffix → current shell language**.

| Command | English mode `Sucodesuddos` | Chinese mode `Sucodesuddos -c` | Notes |
|---------|-----------------------------|-------------------------------|-------|
| `run 01c` | Chinese | Chinese | Explicit `c` |
| `run 01C` | Chinese | Chinese | Case-insensitive |
| `run 01e` | English | English | Explicit `e` |
| `run 01E` | English | English | Case-insensitive |
| `run 01` | **English** | **Chinese** | No suffix → current mode |
| `run 01n` | **English** | **Chinese** | Invalid suffix → current mode |
| `run 01x` | **English** | **Chinese** | Invalid suffix → current mode |
| `run 01nt` | **English** | **Chinese** | Invalid suffix → current mode |
| `run 1c` | Chinese | Chinese | Leading zero optional |
| `run 01 c` | Chinese | Chinese | Space-separated form |
| `run 01 -t 1.1.1.1 -p 53 -g 1` | **English** + args | **Chinese** + args | `-t` is an argument, not a language |
| `cat 01` | English | Chinese | Follows the same rule |
| `cat 01n` | English | Chinese | Follows the same rule |

### Argument Error Rules

| Input | Output |
|-------|--------|
| `run` (no arguments) | `ERROR: Invalid arguments, type <help> for help` |
| `cat` (no arguments) | `ERROR: Invalid arguments, type <help> for help` |
| `help foo` (unknown subcommand) | `ERROR: Invalid arguments, type <help> for help` |
| `run 99c` (valid format, file missing) | `[!] No matching file: DDOS-Attack_99_c` |

**Format error → `ERROR`; valid format but missing file → `[!] No matching file`**, so you can distinguish them.

### Command-line Launch Arguments

| Argument | Description |
|----------|-------------|
| `-c` / `--chinese` | Enter Chinese interactive mode |
| `--root <dir>` | Override project root (takes precedence over `SUCODES_ROOT`) |
| `--version` | Show version |
| `-h` / `--help` | Show usage help (in the language selected by `-c`) |

### Environment Variables

| Variable | Description |
|----------|-------------|
| `SUCODES_ROOT` | Path to the project root (folder containing `DDOS/`). `build.bat` sets this automatically; when set manually, you can launch from any directory |

Set manually (Windows, persistent):

```cmd
setx SUCODES_ROOT "D:\path\to\DDOS-Attack"
```

(Linux / macOS):

```bash
export SUCODES_ROOT=/path/to/DDOS-Attack
```

### Uninstall

Delete the `%LOCALAPPDATA%\Sucodesuddos\` directory and remove that folder from the user PATH. To also remove `SUCODES_ROOT`:

```cmd
REG delete HKCU\Environment /v SUCODES_ROOT /f
```

---

## Environment Requirements

### Python Version

- **Python 3.6+** (3.9+ recommended)
- OS: Linux, Windows, macOS, Android (Termux)
- Dependencies: `git` for cloning the repo, `figlet` for ASCII art banner (optional)

### Java Version

- **JDK 8+** (JDK 11+ recommended)
- OS: Linux, Windows, macOS
- Dependencies: `figlet` for ASCII art banner (optional)

### C Version (Linux)

- **GCC 4.9+** or Clang
- OS: Linux (kernel 3.0+ for `sendmmsg` support)
- Dependencies: `figlet` for ASCII art banner (optional)

### C Version (Windows)

- **MinGW-w64** or **Microsoft Visual Studio**
- OS: Windows 7+
- Dependencies: `figlet` for ASCII art banner (optional)

### Sucodesuddos Shell

- **Python 3.8+** (needed for packaging to exe and for `run .py`)
- **PyInstaller** (`build.bat` installs it automatically)
- Optional: `javac` / `java` / `gcc` (for `run` to compile `.java` / `.c`)

---

## Command-line Arguments

All attack files support the following common arguments:

| Argument | Description | Default |
|----------|-------------|---------|
| `-t, --target` | Target IP | Required |
| `-p, --port` | Target UDP port | Required |
| `-g, --gb` | Total traffic (GB) | Required |
| `-P, --processes` | Threads / processes | 4 |
| `-T, --threads` | Same as `-P` | — |
| `-b, --burst` | Packets per burst | 50 |
| `-r, --rate` | Rate limit (seconds per burst) | 0 (unlimited) |
| `-d, --duration` | Attack duration (seconds) | 0 (until finished) |
| `-s, --src-port` | Source port base | -1 (random) |
| `--size` | Packet size (bytes) | 1490 |
| `--random-port` | Randomize target port | Off |
| `--log` | Log file path | None |
| `--no-interactive` | Skip confirmation | Off |
| `--max-retries` | Max retries per packet | 3 |
| `--no-prealloc` | Disable pre-allocation (C / Java) | Off |
| `-h, --help` | Show help | — |

---

## Performance Comparison

| Language | Platform | Key technique | Estimated PPS (64-byte packets) |
|----------|----------|---------------|--------------------------------|
| Python | Cross-platform | Multi-thread + asyncio | 50k ~ 80k |
| Java | Cross-platform | Multi-thread + NIO | 50k ~ 100k |
| C (Linux) | Linux | sendmmsg + multi-process | 300k ~ 500k |
| C (Windows) | Windows | Multi-thread + sendto | 20k ~ 50k |

> Note: real-world PPS depends on CPU, NIC, kernel parameters, and target link. The figures above are for reference only. Before testing, consider running `sysctl` to tune kernel parameters (see the hints printed when `Sucodesuddos` starts).

---

## Disclaimer

- This tool is intended for learning and research only. Users must comply with local laws and regulations and must not use this tool for any illegal purpose. The author assumes no legal responsibility for any misuse.

---

## Open Source License

- This repository is licensed under **GPLv3**. See the `LICENSE` file for details.

---

## Contributions and Feedback

- Issues and Pull Requests are welcome. For suggestions or questions, please contact us through GitHub Issues.

---

## Author

- **Su-StackTrace**
- GitHub: https://github.com/Su-StackTrace/Su-StackTrace.git
- Email: 3805908465@qq.com
