
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

#define MAX_FILENAME_LEN 256
#define TASK_COMM_LEN 16

/* Process execution event structure */
struct process_event {
    __u64 timestamp;
    __u32 pid;
    __u32 old_pid;
    __u32 ppid;
    __u32 uid;
    __u32 gid;
    char comm[TASK_COMM_LEN];
    char parent_comm[TASK_COMM_LEN];
    char filename[MAX_FILENAME_LEN];
};

/* File activity event structure */
struct file_event {
    __u64 timestamp;
    __u32 pid;
    __u32 uid;
    __u32 gid;
    __s32 dfd;
    __u32 flags;
    char comm[TASK_COMM_LEN];
    char filename[MAX_FILENAME_LEN];
};
struct exit_event {
    __u64 timestamp;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 gid;
    __s32 exit_code;
    char comm[TASK_COMM_LEN];
};

/* Ring buffer for process execution events */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} events SEC(".maps");

/* Ring buffer for file activity events */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} file_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} exit_events SEC(".maps");
/* Per-CPU array for tracking dropped process events */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} dropped_events SEC(".maps");

/* Per-CPU array for tracking dropped file events */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} file_dropped_events SEC(".maps");

/* Process execution monitoring */
SEC("tracepoint/sched/sched_process_exec")
int handle_process_exec(
    struct trace_event_raw_sched_process_exec *ctx)
{
    struct process_event *event;

    event = bpf_ringbuf_reserve(
        &events,
        sizeof(*event),
        0
    );

    /* Track dropped process events */
    if (!event) {
        __u32 key = 0;
        __u64 *count;

        count = bpf_map_lookup_elem(
            &dropped_events,
            &key
        );

        if (count)
            __sync_fetch_and_add(count, 1);

        return 0;
    }

    /* Capture timestamp and process identifiers */
    event->timestamp = bpf_ktime_get_ns();
    event->pid = ctx->pid;
    event->old_pid = ctx->old_pid;

    /* Capture parent process information */
    struct task_struct *task =
        (struct task_struct *)bpf_get_current_task_btf();

    event->ppid = BPF_CORE_READ(
        task,
        real_parent,
        tgid
    );

    struct task_struct *parent =
        BPF_CORE_READ(task, real_parent);

    bpf_core_read(
        event->parent_comm,
        sizeof(event->parent_comm),
        &parent->comm
    );

    /* Capture user and group IDs */
    __u64 uid_gid = bpf_get_current_uid_gid();

    event->uid = (__u32)uid_gid;
    event->gid = (__u32)(uid_gid >> 32);

    /* Capture process command */
    bpf_get_current_comm(
        event->comm,
        sizeof(event->comm)
    );

    /* Capture executable filename */
    __u32 filename_offset =
        ctx->__data_loc_filename & 0xFFFF;

    const char *filename =
        (const char *)ctx + filename_offset;

    bpf_probe_read_kernel_str(
        event->filename,
        sizeof(event->filename),
        filename
    );

    /* Submit process event */
    bpf_ringbuf_submit(event, 0);

    return 0;
}

/* File activity monitoring */
SEC("tracepoint/syscalls/sys_enter_openat")
int handle_file_open(
    struct trace_event_raw_sys_enter *ctx)
{
    struct file_event *event;

    event = bpf_ringbuf_reserve(
        &file_events,
        sizeof(*event),
        0
    );

    /* Track dropped file events */
    if (!event) {
        __u32 key = 0;
        __u64 *count;

        count = bpf_map_lookup_elem(
            &file_dropped_events,
            &key
        );

        if (count)
            __sync_fetch_and_add(count, 1);

        return 0;
    }

    /* Capture timestamp */
    event->timestamp = bpf_ktime_get_ns();

    /* Capture process ID */
    __u64 pid_tgid = bpf_get_current_pid_tgid();

    event->pid = pid_tgid >> 32;

    /* Capture user and group IDs */
    __u64 uid_gid = bpf_get_current_uid_gid();

    event->uid = (__u32)uid_gid;
    event->gid = (__u32)(uid_gid >> 32);

    /* Capture openat arguments */
    event->dfd = (__s32)ctx->args[0];
    event->flags = (__u32)ctx->args[2];

    /* Capture process command */
    bpf_get_current_comm(
        event->comm,
        sizeof(event->comm)
    );

    /* Capture requested filename */
    bpf_probe_read_user_str(
        event->filename,
        sizeof(event->filename),
        (const char *)ctx->args[1]
    );

    /* Submit file event */
    bpf_ringbuf_submit(event, 0);

    return 0;
}
SEC("tracepoint/sched/sched_process_exit")
int handle_process_exit(void *ctx)
{
    struct exit_event *event;

    event = bpf_ringbuf_reserve(
        &exit_events,
        sizeof(*event),
        0
    );

    if (!event)
        return 0;

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();

    event->timestamp = bpf_ktime_get_ns();
    event->pid = pid_tgid >> 32;
    event->tid = (__u32)pid_tgid;
    event->uid = uid_gid & 0xFFFFFFFF;
    event->gid = uid_gid >> 32;
    event->exit_code = 0;

    bpf_get_current_comm(
        event->comm,
        sizeof(event->comm)
    );

    bpf_ringbuf_submit(event, 0);

    return 0;
}
char LICENSE[] SEC("license") = "GPL";
