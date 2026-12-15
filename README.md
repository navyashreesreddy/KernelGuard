# 🔐 KernelGuard
### eBPF-Powered Runtime Security Sandbox

KernelGuard is a Linux-based runtime security monitoring project that explores the capabilities of **Extended Berkeley Packet Filter (eBPF)** for observing and restricting potentially unsafe system activities.

The project aims to provide kernel-level visibility into system behaviour and build a lightweight security monitoring solution that can identify suspicious runtime activities. By leveraging eBPF, KernelGuard explores how security monitoring can be performed efficiently without requiring modifications to the Linux kernel source code.

---

## 🎯 Project Objectives

- Explore eBPF technology for kernel-level monitoring.
- Monitor selected system activities during runtime.
- Understand how Linux kernel events can be observed using eBPF.
- Identify potentially suspicious or unexpected system behaviour.
- Explore mechanisms for restricting selected unsafe activities.
- Build a lightweight and efficient runtime security sandbox.
- Provide structured monitoring information through JSON-based outputs.

---

## 🛠️ Tech Stack

| Technology | Purpose |
|---|---|
| Python | Supporting scripts and monitoring logic |
| C | Writing eBPF programs |
| eBPF | Kernel-level monitoring and security enforcement |
| BCC | eBPF development and tracing tools |
| Linux | Target operating system |
| bpftool | Inspecting and managing eBPF programs and maps |
| libbpf | Loading and interacting with eBPF programs |
| JSON | Structured monitoring data and output |

---

## 🏗️ Project Architecture

KernelGuard is planned around the following conceptual components:

1. **Kernel Monitoring Layer:** Uses eBPF to observe selected kernel-level events.
2. **Event Processing Layer:** Processes monitoring information collected from the kernel.
3. **Security Analysis Layer:** Examines collected events for potentially suspicious behaviour.
4. **Enforcement Layer:** Explores mechanisms to restrict selected activities where supported.
5. **Reporting Layer:** Organizes monitoring information into structured JSON output.

---

## 💻 Development Environment

The initial development environment is configured using Ubuntu on Windows Subsystem for Linux (WSL2).

### Environment Setup

- Verified Linux kernel version and architecture.
- Checked essential eBPF kernel configuration options.
- Confirmed support for BPF, BPF syscall, BPF JIT, Kprobes, Tracepoints and Cgroup BPF.
- Mounted the BPF filesystem at `/sys/fs/bpf`.
- Built and installed bpftool from its official source repository.
- Verified eBPF kernel capabilities using bpftool.
- Inspected existing eBPF programs and maps.
- Verified kernel BTF availability for CO-RE development.
- Installed and verified libbpf version 1.3.0.

---

## 📅 Development Progress

### Day 1 – eBPF Environment Setup

**Completed:**

- Initial Ubuntu WSL2 development environment setup.
- Kernel compatibility and eBPF configuration verification.
- BPF filesystem mounting.
- bpftool compilation and installation.
- eBPF capability inspection.
- Existing BPF program and map inspection.
- BTF availability verification.
- libbpf installation verification.

**Next Milestones:**

- Verify Clang and LLVM toolchain compatibility.
- Develop a basic eBPF program using C.
- Compile the program into BPF bytecode.
- Load and test the program in the Linux kernel.
- Begin implementing KernelGuard monitoring functionality.

---

## 🚀 Planned Features

- Runtime system activity monitoring.
- Kernel event observation using eBPF.
- Detection of selected suspicious activities.
- Structured event collection and reporting.
- Security policy exploration.
- Lightweight monitoring and analysis.
- JSON-based event logs.

*These features are planned and will be implemented incrementally during development.*

---

## 📂 Project Structure

The repository will be organized as development progresses.

```text
KernelGuard/
│
├── README.md
├── src/
│   ├── ebpf/
│   ├── monitor/
│   └── analyzer/
│
├── scripts/
├── config/
├── logs/
└── tests/
```

*The directory structure above represents the planned organization; components will be added as implementation progresses.*

---

## 🔬 Learning Outcomes

Through KernelGuard, the project aims to explore:

- Linux kernel architecture and system-level programming.
- eBPF program development and execution.
- Kernel tracing and event monitoring.
- BPF maps and helper functions.
- BTF and Compile Once – Run Everywhere (CO-RE).
- Runtime security concepts.
- Interaction between user-space applications and kernel-space programs.

---

## 📌 Project Information

- **Project Name:** KernelGuard
- **Domain:** Systems Programming & Cybersecurity
- **Organization:** Infotact Solutions
- **Platform:** Linux / Ubuntu WSL2
- **Status:** 🚧 Under Development

---

## ⚠️ Disclaimer

KernelGuard is currently an educational and development project. Its monitoring and enforcement capabilities are under development and should not be considered a production-ready security solution.

---

*Building a deeper understanding of Linux security, one kernel event at a time.* 🔐
