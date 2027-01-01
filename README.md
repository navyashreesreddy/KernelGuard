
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
- Make

## Implemented Features
- Process execution monitoring using `sched_process_exec`.
- Process termination monitoring using `sched_process_exit`.
- Process metadata collection (PID, PPID, UID, GID, command and executable path).
- Process termination metadata collection (PID, TID, UID, GID and command).
- BPF ring buffer event handling.
- Dropped-event tracking.
- Structured JSONL logging.
- Suspicious executable path detection.
- Parent-based process execution burst detection.
- File activity monitoring.
- Suspicious file access detection.
- Executable execution history.
- Runtime security and behavioral alert statistics.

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
- `Makefile` – Build automation

## Building and Running

Build the project:

```bash
make
```

Run the monitor:

```bash
sudo ./build/monitor
```

Clean generated build files:

```bash
make clean
```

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

### Day 8 – File System Activity Monitoring
- Implemented file activity monitoring using the eBPF `sys_enter_openat` tracepoint.
- Captures process ID, user ID, group ID, command, filename, file flags and directory file descriptor.
- Uses a separate eBPF ring buffer for file activity events.
- Stores captured events in `logs/file_events.jsonl`.
- Monitors file-open attempts at syscall entry.

### Day 9 – Suspicious File Access Detection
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

#### Verification Results
- Successfully captured normal and sensitive file-open attempts.
- Detected `/etc/passwd` and `/etc/shadow` access attempts.
- Verified suspicious access reasons in JSONL logs.
- Confirmed separate process and file event monitoring.
- Observed zero dropped process and file events during testing.

### Day 10 – Process Termination Monitoring
- Implemented process termination monitoring using the eBPF `sched_process_exit` tracepoint.
- Captures process ID, thread ID, user ID, group ID, command and timestamp.
- Uses a separate eBPF ring buffer for termination events.
- Stores termination events in `logs/exit_events.jsonl`.
- Integrated process termination monitoring with existing process and file activity monitoring.
- Added JSONL logging with JSON string escaping.
- Added Makefile-based build automation.

#### Verification Results
- Successfully captured process termination events.
- Verified PID, TID, UID, GID and command information.
- Recorded 7 termination events during testing.
- Validated JSONL records successfully using Python's JSON parser.

### Day 11 – Process Lifecycle Tracking

- Implemented process lifecycle tracking by correlating process execution and termination events.
- Added process start timestamp tracking.
- Implemented process runtime calculation using execution and termination timestamps.
- Added pending termination queue to handle events received out of order.
- Implemented matched and unmatched lifecycle event tracking.
- Added lifecycle event logging to `logs/lifecycle_events.jsonl`.
- Added lifecycle statistics, including matched processes, unmatched terminations, tracking capacity drops, and active processes.
- Verified lifecycle tracking using multiple process execution tests.
- Successfully validated lifecycle JSONL records.
- Confirmed zero dropped process and file events during testing.

### Day 12 – Rapid Process Execution Detection

- Implemented rapid repeated process execution detection.
- Added command-based execution frequency tracking.
- Configured a threshold of 5 executions within 30 seconds.
- Integrated behavioral alerts with runtime alert statistics.
- Verified detection using repeated `/bin/true` executions.
- Successfully generated a behavioral alert during testing.

### Day 13 – Repeated Sensitive File Access Detection

- Implemented repeated sensitive file access detection.
- Added UID-based and filename-based access tracking.
- Configured a threshold of 5 access attempts within 10 seconds.
- Integrated repeated access detection with behavioral alert statistics.
- Generated alerts for repeated access to sensitive system files.
- Verified detection using repeated access to `/etc/passwd`.
- Confirmed successful alert generation during testing.

### Day 14 – Unusual Executable Monitoring

- Implemented monitoring of selected dual-use executable utilities.
- Added executable-name-based detection.
- Monitored utilities including `nc`, `ncat`, `netcat`, `socat`, `wget`, and `curl`.
- Integrated unusual executable detection with security alert statistics.
- Added a separate counter for unusual executable alerts.
- Verified detection using `/usr/bin/curl`.
- Successfully generated an alert during runtime testing.
- Confirmed zero dropped process and file events during testing.

**Note:** The current exit-code field is a placeholder and does not represent the actual process exit status. The `sched_process_exit` tracepoint records termination events for threads as well as process leaders.
