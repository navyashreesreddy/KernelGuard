# KernelGuard 🔐
### eBPF-Powered Runtime Security Sandbox

KernelGuard is a Linux-based security tool designed to monitor and restrict potentially unsafe runtime activities using eBPF. It aims to improve system visibility and protection through kernel-level monitoring.

## Tech Stack
- Python
- C
- eBPF
- BCC
- Linux
- JSON
- bpftool
- libbpf

## Day 1: Environment Setup

- Set up Ubuntu WSL2 for eBPF development.
- Verified Linux kernel version and architecture.
- Checked essential eBPF kernel configurations.
- Mounted the BPF filesystem.
- Built and installed bpftool from source.
- Verified eBPF kernel capabilities.
- Inspected existing BPF programs and maps.
- Verified kernel BTF support for CO-RE.
- Verified libbpf version 1.3.0.

## Upcoming Work
- Verify Clang and LLVM.
- Develop and compile a basic eBPF program.
- Load and test the program in the kernel.
- Implement runtime monitoring and security features.

## Project Details
**Domain:** Systems Programming & Cybersecurity

**Organization:** Infotact Solutions

**Status:** Under Development