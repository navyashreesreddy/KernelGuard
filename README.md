# KernelGuard 🔐
### eBPF-Powered Runtime Security Sandbox

KernelGuard is a Linux-based runtime security project designed
to monitor process execution and identify potentially unsafe
runtime activities using eBPF.

## Tech Stack
- C
- eBPF
- libbpf
- Linux
- Clang and LLVM
- bpftool
- Python (planned)

## Implemented Features

### Process Execution Monitoring
- Detects process execution using the Linux sched_process_exec tracepoint.
- Captures PID and previous PID.
- Captures parent process ID (PPID).
- Captures user ID (UID) and group ID (GID).
- Captures process command name.
- Captures executable file path.
- Records monotonic kernel timestamps.
- Transfers events using a BPF ring buffer.
- Displays events through a userspace C monitor.

## Development Environment
- Ubuntu 24.04 on WSL2
- Clang 18.1.3
- LLVM 18.1.3
- libbpf 1.3.0
- Kernel BTF support

## Project Structure

- bpf/: eBPF kernel programs
- src/: Userspace monitoring application
- include/: Kernel type definitions
- build/: Generated build files (not tracked)

## Upcoming Features
- Event loss tracking and validation
- Runtime security rule engine
- Suspicious process detection
- Policy-based security enforcement
- Security alerts and logging
- Testing and performance evaluation

## Project Details
Organization: Infotact Solutions

Domain: Systems Programming & Cybersecurity

Status: Under Development
