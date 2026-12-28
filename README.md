# KernelGuard
### eBPF-Powered Runtime Security Sandbox

KernelGuard is a Linux-based runtime security monitoring project that uses eBPF to observe and identify potentially suspicious system activities.

## Objectives
- Monitor kernel-level process events.
- Detect potentially suspicious runtime behaviour.
- Generate structured security logs.
- Explore runtime security mechanisms.

## Tech Stack
- C, eBPF, libbpf
- Linux, Clang, LLVM, bpftool
- JSONL

## Implemented Features
- Process execution monitoring using `sched_process_exec`.
- Process metadata collection (PID, PPID, UID, GID, command and executable path).
- BPF ring buffer event handling.
- Dropped-event tracking.
- Structured JSONL logging.
- Suspicious executable path detection.
- Parent-based process execution burst detection.

## Development Environment
- Ubuntu 24.04 on WSL2
- Clang 18.1.3, LLVM 18.1.3
- libbpf 1.3.0
- Kernel BTF support and bpftool

## Project Structure
- `bpf/` – eBPF programs
- `src/` – Userspace application
- `include/` – Kernel type definitions
- `build/` – Generated build files
- `logs/` – Runtime logs

## Development Log

### Day 1 – Process Monitoring
- Set up the eBPF development environment.
- Implemented kernel-level process execution monitoring.
- Captured process metadata using a BPF ring buffer.

### Day 2 – Event Loss Tracking
- Added per-CPU dropped-event tracking.
- Implemented userspace counter collection.
- Verified event monitoring with zero dropped events during testing.

### Day 3 – Structured Logging
- Implemented JSONL event logging.
- Added JSON string escaping.
- Validated generated logs using Python.

### Day 4 – Runtime Threat Detection
- Added suspicious executable path detection for `/tmp/`, `/var/tmp/` and `/dev/shm/`.
- Implemented parent-based process execution burst detection (10 executions within 5 seconds).
- Added security and behavioral alerts to JSONL logs.
- Successfully tested both detection mechanisms.

### Day 5 – Parent Process Identification
- Added parent process name capture using eBPF.
- Displayed parent process information alongside execution events.
- Extended JSONL logs with parent process names.
- Verified parent identification and preserved existing detection features.

### Day 6 – Feature Integration and Verification
- Verified process execution monitoring and parent identification.
- Tested parent-based process spawn burst detection.
- Verified suspicious executable path detection.
- Validated executable execution history tracking.
- Verified JSONL logging with 320 valid JSON records.
- Confirmed zero dropped events during the monitoring test.

### Day 7 – Runtime Alert Statistics

- Implemented runtime security alert counters.
- Added behavioral alert counters for process spawning bursts.
- Developed a runtime alert summary displayed when monitoring stops.
- Tracks total security alerts, behavioral alerts, and combined alerts.
- Tested alert statistics using suspicious executable paths and rapid process execution.
- Verified successful detection with zero dropped events.

## Day 8: File System Activity Monitoring

- Implemented file activity monitoring using the eBPF `sys_enter_openat` tracepoint.
- Captures process ID, user ID, group ID, command, filename, file flags and directory file descriptor.
- Uses a separate eBPF ring buffer for file activity events.
- Stores captured events in `logs/file_events.jsonl`.
- Monitors file-open attempts at syscall entry.

## Day 9: Suspicious File Access Detection

- Implemented userspace detection for sensitive file access attempts.
- Identifies access attempts involving:
  - `/etc/passwd`
  - `/etc/shadow`
  - `/etc/gshadow`
  - `/etc/sudoers`
  - `/etc/sudoers.d`
  - `/root/`
  - SSH configuration and key paths.
- Generates security alerts for suspicious access attempts.
- Records suspicious access status and detection reasons in JSONL logs.
### Verification Results

- Successfully captured normal and sensitive file-open attempts.
- Detected `/etc/passwd` and `/etc/shadow` access attempts.
- Verified suspicious access reasons in JSONL logs.
- Confirmed separate process and file event monitoring.
- Observed zero dropped process and file events during testing.

### Testing

- Verified file activity capture using common Linux commands.
- Tested suspicious access detection against sensitive system paths.
- Validated JSONL log records using Python's JSON parser.

**Note:** File monitoring detects open attempts; it does not determine whether the operation ultimately succeeded.

