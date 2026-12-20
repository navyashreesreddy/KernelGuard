
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <signal.h>
#include <string.h>
#include <inttypes.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "process_monitor.skel.h"

#define MAX_FILENAME_LEN 256
#define TASK_COMM_LEN 16

struct process_event {
    uint64_t timestamp;
    uint32_t pid;
    uint32_t old_pid;
    uint32_t ppid;
    uint32_t uid;
    uint32_t gid;
    char comm[TASK_COMM_LEN];
    char filename[MAX_FILENAME_LEN];
};

static volatile sig_atomic_t exiting = 0;

static void handle_signal(int signal)
{
    (void)signal;
    exiting = 1;
}

static int handle_event(void *ctx, void *data, size_t data_sz)
{
    (void)ctx;

    if (data_sz != sizeof(struct process_event)) {
        fprintf(stderr, "Invalid event size: %zu\n", data_sz);
        return 0;
    }

    const struct process_event *event = data;

    printf(
        "Process Executed | PID: %u | Old PID: %u | "
        "PPID: %u | UID: %u | GID: %u | "
        "Command: %.*s | File: %.*s | Timestamp(ns): %" PRIu64 "\n",
        event->pid,
        event->old_pid,
        event->ppid,
        event->uid,
        event->gid,
        TASK_COMM_LEN, event->comm,
        MAX_FILENAME_LEN, event->filename,
        event->timestamp
    );

    return 0;
}

/* Read dropped-event counters from all CPUs */
static int read_dropped_events(int map_fd, uint64_t *total)
{
    uint32_t key = 0;
    int cpu_count = libbpf_num_possible_cpus();

    if (cpu_count < 0)
        return cpu_count;

    uint64_t *values = calloc(cpu_count, sizeof(uint64_t));

    if (!values)
        return -ENOMEM;

    int err = bpf_map_lookup_elem(map_fd, &key, values);

    if (err) {
        err = -errno;
        free(values);
        return err;
    }

    *total = 0;

    for (int i = 0; i < cpu_count; i++)
        *total += values[i];

    free(values);
    return 0;
}

int main(void)
{
    struct process_monitor_bpf *skel;
    struct ring_buffer *rb = NULL;
    int err = 0;
    int dropped_map_fd;
    uint64_t dropped_total = 0;

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

    skel = process_monitor_bpf__open();

    if (!skel) {
        fprintf(stderr, "Failed to open BPF skeleton\n");
        return 1;
    }

    err = process_monitor_bpf__load(skel);

    if (err) {
        fprintf(stderr, "Failed to load BPF program: %d\n", err);
        goto cleanup;
    }

    err = process_monitor_bpf__attach(skel);

    if (err) {
        fprintf(stderr, "Failed to attach BPF program: %d\n", err);
        goto cleanup;
    }

    dropped_map_fd = bpf_map__fd(skel->maps.dropped_events);

    rb = ring_buffer__new(
        bpf_map__fd(skel->maps.events),
        handle_event,
        NULL,
        NULL
    );

    if (!rb) {
        fprintf(stderr, "Failed to create ring buffer\n");
        err = -1;
        goto cleanup;
    }

    printf("KernelGuard Enhanced Process Monitor Started!\n");
    printf("Monitoring process execution events...\n");
    printf("Event loss tracking enabled.\n");
    printf("Press Ctrl+C to stop.\n\n");

    while (!exiting) {
        err = ring_buffer__poll(rb, 100);

        if (err == -EINTR) {
            err = 0;
            break;
        }

        if (err < 0) {
            fprintf(stderr, "Ring buffer polling failed: %d\n", err);
            break;
        }

        err = 0;

        if (read_dropped_events(dropped_map_fd, &dropped_total) == 0) {
            printf("\rDropped Events: %" PRIu64 "   ", dropped_total);
            fflush(stdout);
        }
    }

    if (read_dropped_events(dropped_map_fd, &dropped_total) == 0)
        printf("\nTotal Dropped Events: %" PRIu64 "\n", dropped_total);

cleanup:
    ring_buffer__free(rb);
    process_monitor_bpf__destroy(skel);

    printf("\nKernelGuard Process Monitor Stopped.\n");

    return err < 0 ? 1 : 0;
}
