# KernelGuard
### eBPF-Powered Runtime Security Sandbox

KernelGuard is a Linux-based runtime security monitoring project built using **eBPF, C, and libbpf**. It monitors process execution, termination, and file activity to identify potentially suspicious system behaviour.

## Objectives
- Monitor kernel-level process and file events.
- Detect potentially suspicious runtime activities.
- Track process execution and lifecycle information.
- Generate structured security logs and alerts.
- Explore Linux runtime security using eBPF.

## Tech Stack
- C, eBPF, libbpf
- Linux, Clang, LLVM, bpftool
- JSONL
- Make

## Implemented Features
- Process execution and termination monitoring.
- Process metadata and parent process identification.
- BPF ring buffer event handling and dropped-event tracking.
- Structured JSONL logging.
- Suspicious executable path detection.
- Parent-based process execution burst detection.
- File activity and sensitive file access monitoring.
- Repeated process execution and file access detection.
- Unusual executable monitoring.
- Process lifecycle tracking and execution history.
- Runtime security and behavioural alert statistics.
- Session-level risk classification (LOW, MEDIUM, HIGH).

## Development Environment
- Ubuntu 24.04 on WSL2
- Clang 18.1.3, LLVM 18.1.3
- libbpf 1.3.0
- Linux kernel with BTF support
- bpftool

## Project Structure

```text
KernelGuard/
├── bpf/        # eBPF programs
├── src/        # Userspace monitoring application
├── include/    # Kernel type definitions
├── build/      # Generated build files
├── logs/       # Runtime event logs
├── Makefile
└── README.md
```

## Building and Running

Build:

```bash
make
```

Run:

```bash
sudo ./build/monitor
```

Clean:

```bash
make clean
```

## Development Progress

| Milestone | Focus |
|---|---|
| Day 1–3 | Process monitoring and structured logging |
| Day 4–7 | Runtime threat detection and alert statistics |
| Day 8–10 | File activity and process termination monitoring |
| Day 11–13 | Lifecycle tracking and behavioural detection |
| Day 14–15 | Unusual executable monitoring and risk classification |

## Current Status
 Development is ongoing, with additional monitoring and security features planned.


GitHub: [navyashreesreddy](https://github.com/navyashreesreddy)

---

*An ongoing systems programming project exploring eBPF-based runtime observability and Linux security mechanisms.*