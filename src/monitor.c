
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <signal.h>
#include <string.h>
#include <inttypes.h>
#include <unistd.h>
#include <sys/stat.h>

#include <bpf/libbpf.h>
#include <bpf/bpf.h>

#include "process_monitor.skel.h"

#define MAX_FILENAME_LEN 256
#define TASK_COMM_LEN 16

#define BURST_THRESHOLD 10
#define BURST_WINDOW_NS 5000000000ULL
#define MAX_TRACKED_PARENTS 1024
#define MAX_TRACKED_EXECUTABLES 1024

/* Structure received from the eBPF program */
struct process_event {
    uint64_t timestamp;
    uint32_t pid;
    uint32_t old_pid;
    uint32_t ppid;
    uint32_t uid;
    uint32_t gid;
    char comm[TASK_COMM_LEN];
    char parent_comm[TASK_COMM_LEN];
    char filename[MAX_FILENAME_LEN];
};

/* Track process executions by parent PID */
struct parent_tracker {
    uint32_t ppid;
    uint64_t timestamps[BURST_THRESHOLD];
    uint64_t last_seen;
    unsigned int head;
    int alerted;
};

static struct parent_tracker parent_trackers[MAX_TRACKED_PARENTS];

/* Track execution history for each executable */
struct executable_tracker {
    char filename[MAX_FILENAME_LEN];
    uint64_t execution_count;
    uint64_t first_seen;
    uint64_t last_seen;
};

static struct executable_tracker
    executable_trackers[MAX_TRACKED_EXECUTABLES];

static volatile sig_atomic_t exiting = 0;

/* Track runtime alert statistics */
static uint64_t security_alert_count = 0;
static uint64_t behavior_alert_count = 0;

/* Handle termination signals */
static void handle_signal(int signal)
{
    (void)signal;
    exiting = 1;
}

/* Safely write strings in JSON format */
static void write_json_string(
    FILE *file,
    const char *value,
    size_t max_len)
{
    fputc('"', file);

    for (size_t i = 0; i < max_len && value[i] != '\0'; i++) {

        unsigned char c = (unsigned char)value[i];

        switch (c) {
        case '"':
            fputs("\\\"", file);
            break;

        case '\\':
            fputs("\\\\", file);
            break;

        case '\n':
            fputs("\\n", file);
            break;

        case '\r':
            fputs("\\r", file);
            break;

        case '\t':
            fputs("\\t", file);
            break;

        default:
            if (c < 0x20)
                fprintf(file, "\\u%04x", c);
            else
                fputc(c, file);
        }
    }

    fputc('"', file);
}

/* Detect potentially suspicious executable locations */
static const char *detect_suspicious_path(const char *filename)
{
    if (strncmp(filename, "/tmp/", 5) == 0)
        return "Executable launched from /tmp";

    if (strncmp(filename, "/var/tmp/", 9) == 0)
        return "Executable launched from /var/tmp";

    if (strncmp(filename, "/dev/shm/", 9) == 0)
        return "Executable launched from /dev/shm";

    return NULL;
}

/* Find or allocate a parent tracker */
static struct parent_tracker *get_parent_tracker(uint32_t ppid)
{
    struct parent_tracker *free_slot = NULL;
    struct parent_tracker *oldest = NULL;

    for (int i = 0; i < MAX_TRACKED_PARENTS; i++) {

        struct parent_tracker *tracker = &parent_trackers[i];

        if (tracker->last_seen != 0 &&
            tracker->ppid == ppid) {
            return tracker;
        }

        if (tracker->last_seen == 0 && free_slot == NULL)
            free_slot = tracker;

        if (tracker->last_seen != 0 &&
            (oldest == NULL ||
             tracker->last_seen < oldest->last_seen)) {
            oldest = tracker;
        }
    }

    struct parent_tracker *tracker =
        free_slot != NULL ? free_slot : oldest;

    if (tracker == NULL)
        return NULL;

    memset(tracker, 0, sizeof(*tracker));
    tracker->ppid = ppid;

    return tracker;
}

/* Detect rapid process executions from the same parent */
static int detect_spawn_burst(
    uint32_t ppid,
    uint64_t timestamp)
{
    struct parent_tracker *tracker =
        get_parent_tracker(ppid);

    if (tracker == NULL)
        return 0;

    unsigned int recent = 0;

    for (int i = 0; i < BURST_THRESHOLD; i++) {

        uint64_t previous = tracker->timestamps[i];

        if (previous != 0 &&
            timestamp >= previous &&
            timestamp - previous <= BURST_WINDOW_NS) {
            recent++;
        }
    }

    if (recent < BURST_THRESHOLD - 1)
        tracker->alerted = 0;

    tracker->timestamps[tracker->head] = timestamp;

    tracker->head =
        (tracker->head + 1) % BURST_THRESHOLD;

    tracker->last_seen = timestamp;

    recent++;

    if (recent >= BURST_THRESHOLD && !tracker->alerted) {

        tracker->alerted = 1;
        return 1;
    }

    return 0;
}

/* Update execution history for an executable */
static void update_execution_history(
    const char *filename,
    uint64_t timestamp)
{
    size_t filename_len =
        strnlen(filename, MAX_FILENAME_LEN);

    struct executable_tracker *free_slot = NULL;
    struct executable_tracker *oldest = NULL;

    /* Find an existing entry or an available slot */
    for (int i = 0; i < MAX_TRACKED_EXECUTABLES; i++) {

        struct executable_tracker *tracker =
            &executable_trackers[i];

        if (tracker->execution_count > 0) {

            if (strncmp(
                    tracker->filename,
                    filename,
                    MAX_FILENAME_LEN) == 0 &&
                strnlen(tracker->filename, MAX_FILENAME_LEN)
                    == filename_len) {

                tracker->execution_count++;
                tracker->last_seen = timestamp;
                return;
            }

            if (oldest == NULL ||
                tracker->last_seen < oldest->last_seen) {
                oldest = tracker;
            }

        } else if (free_slot == NULL) {
            free_slot = tracker;
        }
    }

    /* Use an empty slot, or replace the oldest entry */
    struct executable_tracker *tracker =
        free_slot != NULL ? free_slot : oldest;

    if (tracker == NULL)
        return;

    memset(tracker, 0, sizeof(*tracker));

    memcpy(tracker->filename, filename, filename_len);
    tracker->filename[filename_len] = '\0';

    tracker->execution_count = 1;
    tracker->first_seen = timestamp;
    tracker->last_seen = timestamp;
}

/* Print execution history when monitoring stops */
static void print_execution_history(void)
{
    printf("\n\n");
    printf("========================================\n");
    printf("       EXECUTABLE EXECUTION HISTORY\n");
    printf("========================================\n");

    int found = 0;

    for (int i = 0; i < MAX_TRACKED_EXECUTABLES; i++) {

        struct executable_tracker *tracker =
            &executable_trackers[i];

        if (tracker->execution_count == 0)
            continue;

        found = 1;

        printf("\nExecutable: %s\n", tracker->filename);

        printf(
            "Execution Count: %" PRIu64 "\n",
            tracker->execution_count
        );

        printf(
            "First Seen (ns): %" PRIu64 "\n",
            tracker->first_seen
        );

        printf(
            "Last Seen (ns): %" PRIu64 "\n",
            tracker->last_seen
        );

        printf("----------------------------------------\n");
    }

    if (!found)
        printf("No executable events were recorded.\n");

    printf("========================================\n");
}

/* Print runtime alert statistics */
static void print_alert_summary(void)
{
    printf("\n\n");
    printf("========================================\n");
    printf("       KERNELGUARD ALERT SUMMARY\n");
    printf("========================================\n");

    printf(
        "Total Security Alerts   : %" PRIu64 "\n",
        security_alert_count
    );

    printf(
        "Total Behavioral Alerts : %" PRIu64 "\n",
        behavior_alert_count
    );

    printf(
        "Total Alerts            : %" PRIu64 "\n",
        security_alert_count + behavior_alert_count
    );

    printf("========================================\n");
}

/* Handle incoming process events */
static int handle_event(
    void *ctx,
    void *data,
    size_t data_sz)
{
    FILE *log_file = ctx;

    if (data_sz != sizeof(struct process_event)) {
        fprintf(stderr,
                "Invalid event size: %zu\n",
                data_sz);
        return 0;
    }

    const struct process_event *event = data;

    /* Security analysis */
    const char *alert =
        detect_suspicious_path(event->filename);

    /* Behavioral analysis */
    int burst_detected =
        detect_spawn_burst(
            event->ppid,
            event->timestamp
        );

    /* Update runtime alert statistics */
    if (alert != NULL) {
        security_alert_count++;
    }

    if (burst_detected) {
        behavior_alert_count++;
    }

    /* Update executable execution history */
    update_execution_history(
        event->filename,
        event->timestamp
    );

    /* Display process information */
    printf(
        "Process Executed | PID: %u | Old PID: %u | "
        "PPID: %u | Parent: %.*s | UID: %u | GID: %u | "
        "Command: %.*s | File: %.*s | Timestamp(ns): %" PRIu64 "\n",

        event->pid,
        event->old_pid,
        event->ppid,
        TASK_COMM_LEN, event->parent_comm,
        event->uid,
        event->gid,
        TASK_COMM_LEN, event->comm,
        MAX_FILENAME_LEN, event->filename,
        event->timestamp
    );

    /* Display suspicious path alert */
    if (alert != NULL) {

        printf(
            "\n[SECURITY ALERT] %s | PID: %u | File: %.*s\n",

            alert,
            event->pid,
            MAX_FILENAME_LEN,
            event->filename
        );
    }

    /* Display process spawning burst alert */
    if (burst_detected) {

        printf(
            "\n[BEHAVIOR ALERT] Possible process spawning burst detected!\n"
            "Parent PID: %u | Parent: %.*s\n"
            "Threshold: %d executions within 5 seconds\n",

            event->ppid,
            TASK_COMM_LEN, event->parent_comm,
            BURST_THRESHOLD
        );
    }

    /* Write process event to JSONL */
    fprintf(
        log_file,
        "{\"timestamp_ns\":%" PRIu64
        ",\"pid\":%u"
        ",\"old_pid\":%u"
        ",\"ppid\":%u"
        ",\"uid\":%u"
        ",\"gid\":%u"
        ",\"command\":",

        event->timestamp,
        event->pid,
        event->old_pid,
        event->ppid,
        event->uid,
        event->gid
    );

    write_json_string(
        log_file,
        event->comm,
        TASK_COMM_LEN
    );

    fputs(",\"parent_command\":", log_file);

    write_json_string(
        log_file,
        event->parent_comm,
        TASK_COMM_LEN
    );

    fputs(",\"filename\":", log_file);

    write_json_string(
        log_file,
        event->filename,
        MAX_FILENAME_LEN
    );

    fputs(",\"security_alert\":", log_file);

    if (alert != NULL) {
        write_json_string(
            log_file,
            alert,
            strlen(alert)
        );
    } else {
        fputs("null", log_file);
    }

    fputs(",\"behavior_alert\":", log_file);

    if (burst_detected) {

        const char *message =
            "Possible process spawning burst detected";

        write_json_string(
            log_file,
            message,
            strlen(message)
        );

    } else {
        fputs("null", log_file);
    }

    fputs("}\n", log_file);

    fflush(log_file);

    return 0;
}

/* Read dropped-event counters from all CPUs */
static int read_dropped_events(
    int map_fd,
    uint64_t *total)
{
    uint32_t key = 0;

    int cpu_count = libbpf_num_possible_cpus();

    if (cpu_count < 0)
        return cpu_count;

    uint64_t *values =
        calloc(cpu_count, sizeof(*values));

    if (!values)
        return -ENOMEM;

    int err =
        bpf_map_lookup_elem(map_fd, &key, values);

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

    FILE *log_file = NULL;

    int err = 0;
    int dropped_map_fd;

    uint64_t dropped_total = 0;

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    libbpf_set_strict_mode(LIBBPF_STRICT_ALL);

    /* Open BPF skeleton */
    skel = process_monitor_bpf__open();

    if (!skel) {
        fprintf(stderr,
                "Failed to open BPF skeleton\n");
        return 1;
    }

    /* Load BPF program */
    err = process_monitor_bpf__load(skel);

    if (err) {
        fprintf(stderr,
                "Failed to load BPF program: %d\n",
                err);
        goto cleanup;
    }

    /* Attach BPF program */
    err = process_monitor_bpf__attach(skel);

    if (err) {
        fprintf(stderr,
                "Failed to attach BPF program: %d\n",
                err);
        goto cleanup;
    }

    /* Create logs directory if it does not exist */
    if (mkdir("logs", 0755) < 0 && errno != EEXIST) {

        perror("Failed to create logs directory");

        err = -errno;
        goto cleanup;
    }

    /* Open JSONL log file */
    log_file = fopen(
        "logs/process_events.jsonl",
        "a"
    );

    if (!log_file) {

        perror("Failed to open JSON log file");

        err = -errno;
        goto cleanup;
    }

    /* Get dropped-event map FD */
    dropped_map_fd =
        bpf_map__fd(skel->maps.dropped_events);

    if (dropped_map_fd < 0) {

        fprintf(stderr,
                "Failed to get dropped-event map FD\n");

        err = dropped_map_fd;
        goto cleanup;
    }

    /* Create ring buffer */
    rb = ring_buffer__new(
        bpf_map__fd(skel->maps.events),
        handle_event,
        log_file,
        NULL
    );

    if (!rb) {

        fprintf(stderr,
                "Failed to create ring buffer\n");

        err = -1;
        goto cleanup;
    }

    /* Startup information */
    printf("\n========================================\n");
    printf(" KernelGuard Process Monitor Started!\n");
    printf("========================================\n");

    printf("Process execution monitoring enabled.\n");
    printf("Parent process identification enabled.\n");
    printf("Event loss tracking enabled.\n");
    printf("JSONL logging enabled.\n");
    printf("Suspicious path detection enabled.\n");
    printf("Process spawn burst detection enabled.\n");
    printf("Executable execution history enabled.\n");
    printf("Runtime alert statistics enabled.\n");

    printf(
        "Burst threshold: %d executions within 5 seconds.\n",
        BURST_THRESHOLD
    );

    printf("Press Ctrl+C to stop.\n\n");

    /* Process incoming events */
    while (!exiting) {

        err = ring_buffer__poll(rb, 100);

        if (err == -EINTR) {
            err = 0;
            break;
        }

        if (err < 0) {

            fprintf(stderr,
                    "Ring buffer polling failed: %d\n",
                    err);

            break;
        }

        err = 0;

        /* Display dropped-event count */
        if (read_dropped_events(
                dropped_map_fd,
                &dropped_total) == 0) {

            printf(
                "\rDropped Events: %" PRIu64 "   ",
                dropped_total
            );

            fflush(stdout);
        }
    }

    /* Final dropped-event count */
    if (read_dropped_events(
            dropped_map_fd,
            &dropped_total) == 0) {

        printf(
            "\nTotal Dropped Events: %" PRIu64 "\n",
            dropped_total
        );
    }

    /* Display executable execution history */
    print_execution_history();

    /* Display runtime alert statistics */
    print_alert_summary();

cleanup:

    if (rb)
        ring_buffer__free(rb);

    if (log_file)
        fclose(log_file);

    process_monitor_bpf__destroy(skel);

    printf("\nKernelGuard Process Monitor Stopped.\n");

    return err < 0 ? 1 : 0;
}
