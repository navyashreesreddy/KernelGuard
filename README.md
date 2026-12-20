# KernelGuard
### eBPF-Powered Runtime Security Sandbox

KernelGuard is a Linux-based runtime security monitoring project using eBPF to observe and identify potentially unsafe system activities.

## Project Objectives
- Monitor selected kernel-level events.
- Identify potentially suspicious runtime behaviour.
- Explore runtime security and enforcement mechanisms.
- Provide structured monitoring information.

## Tech Stack
- C
- eBPF
- libbpf
- Linux
- Clang and LLVM
- bpftool
- Python (planned)
- JSON (planned)

## Architecture
1. Kernel Monitoring Layer
2. Event Processing Layer
3. Security Analysis Layer
4. Enforcement Layer
5. Reporting Layer

## Implemented Features

### Process Execution Monitoring
- Detects process execution using the sched_process_exec tracepoint.
- Captures PID, previous PID and PPID.
- Captures UID and GID.
- Captures process command name and executable path.
- Records monotonic kernel timestamps.
- Transfers events through a BPF ring buffer.
- Displays events through a userspace C application.

## Development Environment
- Ubuntu 24.04 on WSL2
- Clang 18.1.3
- LLVM 18.1.3
- libbpf 1.3.0
- Kernel BTF support
- bpftool

## Project Structure
- bpf/: eBPF kernel programs
- src/: Userspace monitoring application
- include/: Kernel type definitions
- build/: Generated build files (not tracked)

## Upcoming Features
- Event loss tracking and validation
- Runtime security rule engine
- Suspicious process detection
- Structured JSON logging
- Policy-based security enforcement
- Security alerts and performance evaluation

## Project Information
- Organization: Infotact Solutions
- Domain: Systems Programming & Cybersecurity
- Status: Under Development

## Disclaimer
KernelGuard is an educational development project and is not a production-ready security solution.

## Day 2 - Event Loss Tracking

### Implemented
- Added a per-CPU BPF array map to track dropped process events.
- Added dropped-event counting when ring buffer reservation fails.
- Added userspace reading of dropped-event counters across all possible CPUs.
- Added live dropped-event count display.
- Added final dropped-event reporting during shutdown.

### Testing
- Successfully compiled the eBPF program and userspace monitor.
- Verified process execution events for commands such as ls, whoami, python3, and true.
- Verified process metadata including PID, PPID, UID, GID, command, and executable path.
- Confirmed the dropped-event counter remained at zero during testing.
