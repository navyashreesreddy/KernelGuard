#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define MAX_FILENAME_LEN 256
#define TASK_COMM_LEN 16

struct process_event {
    __u64 timestamp;
    __u32 pid;
    __u32 old_pid;
    __u32 ppid;
    __u32 uid;
    __u32 gid;
    char comm[TASK_COMM_LEN];
    char filename[MAX_FILENAME_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

SEC("tracepoint/sched/sched_process_exec")
int handle_process_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    struct process_event *event;

    event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);

    if (!event)
        return 0;

    event->timestamp = bpf_ktime_get_ns();
    event->pid = ctx->pid;
    event->old_pid = ctx->old_pid;

    struct task_struct *task =
        (struct task_struct *)bpf_get_current_task_btf();

    event->ppid = BPF_CORE_READ(task, real_parent, tgid);

    __u64 uid_gid = bpf_get_current_uid_gid();

    event->uid = (__u32)uid_gid;
    event->gid = (__u32)(uid_gid >> 32);

    bpf_get_current_comm(event->comm, sizeof(event->comm));

    __u32 filename_offset = ctx->__data_loc_filename & 0xFFFF;

    const char *filename =
        (const char *)ctx + filename_offset;

    bpf_probe_read_kernel_str(
        event->filename,
        sizeof(event->filename),
        filename
    );

    bpf_ringbuf_submit(event, 0);

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
