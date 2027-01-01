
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
#define MAX_TRACKED_PROCESSES 4096
#define MAX_PENDING_EXITS 4096
#define MAX_RESTART_TRACKERS 256
#define RESTART_THRESHOLD 5
#define RESTART_WINDOW_NS 30000000000ULL
#define SENSITIVE_ACCESS_THRESHOLD 5
#define SENSITIVE_ACCESS_WINDOW_NS 10000000000ULL

/* Process execution event structure */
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

/* File activity event structure */
struct file_event {
    uint64_t timestamp;
    uint32_t pid;
    uint32_t uid;
    uint32_t gid;
    int32_t dfd;
    uint32_t flags;
    char comm[TASK_COMM_LEN];
    char filename[MAX_FILENAME_LEN];
};
struct sensitive_access_tracker {
    uint32_t uid;
    char filename[MAX_FILENAME_LEN];
    uint32_t count;
    uint64_t window_start;
    int alerted;
    int active;
};

static struct sensitive_access_tracker sensitive_trackers[256];
static uint64_t repeated_access_alert_count = 0;
static uint64_t unusual_executable_alert_count = 0;

/* Process termination event structure */
struct exit_event {
    uint64_t timestamp;
    uint32_t pid;
    uint32_t tid;
    uint32_t uid;
    uint32_t gid;
    int32_t exit_code;
    char comm[TASK_COMM_LEN];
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
struct process_tracker {
    uint32_t pid;
    uint64_t start_timestamp;
    char comm[TASK_COMM_LEN];
    int active;
};
struct restart_tracker {
    char comm[TASK_COMM_LEN];
    uint32_t count;
    uint64_t window_start;
    int alerted;
    int active;
};

static struct restart_tracker
    restart_trackers[MAX_RESTART_TRACKERS];

static uint64_t restart_alert_count = 0;
struct pending_exit {
    struct exit_event event;
    int active;
};

static struct pending_exit pending_exits[MAX_PENDING_EXITS];

static struct process_tracker
    process_trackers[MAX_TRACKED_PROCESSES];

static uint64_t lifecycle_matched = 0;
static uint64_t lifecycle_unmatched = 0;
static uint64_t lifecycle_capacity_drops = 0;

static FILE *lifecycle_log = NULL;

static struct executable_tracker
    executable_trackers[MAX_TRACKED_EXECUTABLES];

static volatile sig_atomic_t exiting = 0;

/* Runtime alert statistics */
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
/* Day 14: Monitor selected dual-use executables */
static const char *detect_unusual_executable(const char *filename)
{
    const char *name = strrchr(filename, '/');
    name = (name != NULL) ? name + 1 : filename;

    const char *monitored_tools[] = {
        "nc",
        "ncat",
        "netcat",
        "socat",
        "wget",
        "curl"
    };

    size_t count = sizeof(monitored_tools) /
                   sizeof(monitored_tools[0]);

    for (size_t i = 0; i < count; i++) {
        if (strcmp(name, monitored_tools[i]) == 0)
            return "Execution of monitored dual-use utility";
    }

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

    if (filename_len >= MAX_FILENAME_LEN)
        filename_len = MAX_FILENAME_LEN - 1;

    struct executable_tracker *free_slot = NULL;
    struct executable_tracker *oldest = NULL;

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

/* Print execution history */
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
        uint64_t total_alerts =
        security_alert_count + behavior_alert_count;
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
        total_alerts
    );

    const char *risk_level;

    if (total_alerts == 0)
        risk_level = "LOW";
    else if (total_alerts < 5)
        risk_level = "MEDIUM";
    else
        risk_level = "HIGH";

    printf("----------------------------------------\n");
    printf("Session Risk Level      : %s\n", risk_level);
    
    printf(
    "Repeated File Access Alerts: %" PRIu64 "\n",
    repeated_access_alert_count
);
printf(
    "Unusual Executable Alerts: %" PRIu64 "\n",
    unusual_executable_alert_count
);

    printf("========================================\n");
}
/* Track process execution */

/* Correlate process termination with execution */

/* Record a process start */
static void log_process_start(const struct process_event *event)
{
    if (!lifecycle_log)
        return;

    fprintf(
        lifecycle_log,
        "{\"event\":\"process_start\",\"pid\":%u,"
        "\"timestamp_ns\":%" PRIu64 ",\"command\":",
        event->pid,
        event->timestamp
    );

    write_json_string(
        lifecycle_log,
        event->comm,
        TASK_COMM_LEN
    );

    fputs("}\n", lifecycle_log);
    fflush(lifecycle_log);
}

/* Record a successfully matched lifecycle */
static void record_lifecycle_match(
    const struct process_tracker *tracker,
    const struct exit_event *event)
{
    uint64_t duration =
        event->timestamp >= tracker->start_timestamp
        ? event->timestamp - tracker->start_timestamp
        : 0;

    lifecycle_matched++;

    printf(
        "[LIFECYCLE] Process completed | PID: %u | "
        "Runtime: %" PRIu64 " ns\n",
        event->pid,
        duration
    );

    if (lifecycle_log) {
        fprintf(
            lifecycle_log,
            "{\"event\":\"process_exit\","
            "\"status\":\"matched\","
            "\"pid\":%u,"
            "\"start_timestamp_ns\":%" PRIu64 ","
            "\"exit_timestamp_ns\":%" PRIu64 ","
            "\"runtime_ns\":%" PRIu64 ","
            "\"command\":",
            event->pid,
            tracker->start_timestamp,
            event->timestamp,
            duration
        );

        write_json_string(
            lifecycle_log,
            tracker->comm,
            TASK_COMM_LEN
        );

        fputs("}\n", lifecycle_log);
        fflush(lifecycle_log);
    }
}
static void detect_rapid_execution(
    const struct process_event *event)
{
    struct restart_tracker *slot = NULL;

    for (int i = 0; i < MAX_RESTART_TRACKERS; i++) {

        struct restart_tracker *tracker =
            &restart_trackers[i];

        if (tracker->active &&
            strncmp(tracker->comm, event->comm,
                    TASK_COMM_LEN) == 0) {

            slot = tracker;
            break;
        }

        if (!tracker->active && slot == NULL)
            slot = tracker;
    }

    if (slot == NULL)
        return;

    if (!slot->active ||
        event->timestamp < slot->window_start ||
        event->timestamp - slot->window_start > RESTART_WINDOW_NS) {

        memset(slot, 0, sizeof(*slot));

        memcpy(slot->comm, event->comm, TASK_COMM_LEN);

        slot->window_start = event->timestamp;
        slot->count = 1;
        slot->active = 1;

        return;
    }

    slot->count++;

    if (slot->count >= RESTART_THRESHOLD &&
        !slot->alerted) {

        slot->alerted = 1;
        restart_alert_count++;
        behavior_alert_count++;

        printf(
            "\n[BEHAVIOR ALERT] Rapid repeated execution detected!"
            " | Command: %.*s | Count: %u\n",
            TASK_COMM_LEN,
            slot->comm,
            slot->count
        );
    }
}

/* Track process execution and check pending terminations */
static void track_process_start(
    const struct process_event *event)
{
    log_process_start(event);
    detect_rapid_execution(event);

    int pending_index = -1;
    uint64_t earliest_exit = UINT64_MAX;

    /* Look for an exit event received before its start event */
    for (int i = 0; i < MAX_PENDING_EXITS; i++) {

        struct pending_exit *pending = &pending_exits[i];

        if (pending->active &&
            pending->event.pid == event->pid &&
            pending->event.timestamp >= event->timestamp &&
            pending->event.timestamp < earliest_exit) {

            earliest_exit = pending->event.timestamp;
            pending_index = i;
        }
    }

    if (pending_index >= 0) {

        struct process_tracker completed = {0};

        completed.pid = event->pid;
        completed.start_timestamp = event->timestamp;

        memcpy(
            completed.comm,
            event->comm,
            TASK_COMM_LEN
        );

        record_lifecycle_match(
            &completed,
            &pending_exits[pending_index].event
        );

        pending_exits[pending_index].active = 0;
        return;
    }

    struct process_tracker *slot = NULL;

    for (int i = 0; i < MAX_TRACKED_PROCESSES; i++) {

        struct process_tracker *tracker =
            &process_trackers[i];

        if (tracker->active && tracker->pid == event->pid)
            return;

        if (!tracker->active && slot == NULL)
            slot = tracker;
    }

    if (slot == NULL) {
        lifecycle_capacity_drops++;
        return;
    }

    memset(slot, 0, sizeof(*slot));

    slot->pid = event->pid;
    slot->start_timestamp = event->timestamp;
    slot->active = 1;

    memcpy(slot->comm, event->comm, TASK_COMM_LEN);
}

/* Track process termination */
static void track_process_exit(
    const struct exit_event *event)
{
    /* Ignore individual thread exits */
    if (event->pid != event->tid)
        return;

    /* Find an existing process start */
    for (int i = 0; i < MAX_TRACKED_PROCESSES; i++) {

        struct process_tracker *tracker =
            &process_trackers[i];

        if (tracker->active &&
            tracker->pid == event->pid &&
            event->timestamp >= tracker->start_timestamp) {

            record_lifecycle_match(tracker, event);

            memset(tracker, 0, sizeof(*tracker));
            return;
        }
    }

    /* No start found: temporarily store termination */
    for (int i = 0; i < MAX_PENDING_EXITS; i++) {

        if (!pending_exits[i].active) {

            pending_exits[i].event = *event;
            pending_exits[i].active = 1;

            return;
        }
    }

    lifecycle_capacity_drops++;

    fprintf(
        stderr,
        "Warning: Pending termination queue is full. PID: %u\n",
        event->pid
    );
}

/* Finalize terminations without matching start events */
static void finalize_pending_exits(void)
{
    for (int i = 0; i < MAX_PENDING_EXITS; i++) {

        struct pending_exit *pending = &pending_exits[i];

        if (!pending->active)
            continue;

        const struct exit_event *event = &pending->event;

        lifecycle_unmatched++;

        printf(
            "[LIFECYCLE] Unmatched termination | PID: %u\n",
            event->pid
        );

        if (lifecycle_log) {

            fprintf(
                lifecycle_log,
                "{\"event\":\"process_exit\","
                "\"status\":\"unmatched\","
                "\"reason\":\"no_matching_start_event\","
                "\"pid\":%u,"
                "\"timestamp_ns\":%" PRIu64 "}\n",
                event->pid,
                event->timestamp
            );

            fflush(lifecycle_log);
        }

        pending->active = 0;
    }
}

/* Handle incoming process execution events */
static int handle_event(
    void *ctx,
    void *data,
    size_t data_sz)
{
    FILE *log_file = ctx;

    if (data_sz != sizeof(struct process_event)) {
        fprintf(stderr,
                "Invalid process event size: %zu\n",
                data_sz);
        return 0;
    }

    const struct process_event *event = data;
    track_process_start(event);

    /* Security analysis */
    const char *alert =
        detect_suspicious_path(event->filename);
        const char *unusual_alert =
    detect_unusual_executable(event->filename);

if (unusual_alert != NULL) {
    unusual_executable_alert_count++;
    security_alert_count++;

    printf(
        "[SECURITY ALERT] Monitored Executable | "
        "PID: %u | Command: %.*s | File: %.*s | Reason: %s\n",
        event->pid,
        TASK_COMM_LEN, event->comm,
        MAX_FILENAME_LEN, event->filename,
        unusual_alert
    );
}

    /* Behavioral analysis */
    int burst_detected =
        detect_spawn_burst(
            event->ppid,
            event->timestamp
        );

    /* Update alert statistics */
    if (alert != NULL)
        security_alert_count++;

    if (burst_detected)
        behavior_alert_count++;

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

/* Identify sensitive file access attempts */
static const char *detect_suspicious_file(const char *filename)
{
    if (strcmp(filename, "/etc/shadow") == 0)
        return "Sensitive password shadow file access";

    if (strcmp(filename, "/etc/gshadow") == 0)
        return "Sensitive group password file access";

    if (strcmp(filename, "/etc/passwd") == 0)
        return "System user account file access";

    if (strcmp(filename, "/etc/sudoers") == 0)
        return "Sudo configuration file access";

    if (strncmp(filename, "/etc/sudoers.d/", 15) == 0 ||
        strcmp(filename, "/etc/sudoers.d") == 0)
        return "Sudoers directory or file access";

    if (strcmp(filename, "/root") == 0 ||
        strncmp(filename, "/root/", 6) == 0)
        return "Root user directory access";

    if (strstr(filename, "/.ssh/") != NULL ||
        strstr(filename, "/.ssh") != NULL)
        return "SSH configuration or key access";

    return NULL;
}
static void detect_repeated_sensitive_access(
    const struct file_event *event,
    const char *filename)
{
    struct sensitive_access_tracker *slot = NULL;

    for (int i = 0; i < 256; i++) {
        struct sensitive_access_tracker *tracker =
            &sensitive_trackers[i];

        if (tracker->active &&
            tracker->uid == event->uid &&
            strcmp(tracker->filename, filename) == 0) {
            slot = tracker;
            break;
        }

        if (!tracker->active && slot == NULL)
            slot = tracker;
    }

    if (slot == NULL)
        return;

    if (!slot->active ||
        event->timestamp < slot->window_start ||
        event->timestamp - slot->window_start >
            SENSITIVE_ACCESS_WINDOW_NS) {

        memset(slot, 0, sizeof(*slot));

        slot->uid = event->uid;
        strncpy(slot->filename, filename,
                MAX_FILENAME_LEN - 1);

        slot->count = 1;
        slot->window_start = event->timestamp;
        slot->active = 1;
        return;
    }

    slot->count++;

    if (slot->count >= SENSITIVE_ACCESS_THRESHOLD &&
        !slot->alerted) {

        slot->alerted = 1;
        repeated_access_alert_count++;
        behavior_alert_count++;

        printf(
            "\n[BEHAVIOR ALERT] Repeated Sensitive File Access!\n"
            "File: %s | UID: %u | Attempts: %u\n",
            filename,
            event->uid,
            slot->count
        );
    }
}
/* Handle incoming file activity events */
static int handle_file_event(
    void *ctx,
    void *data,
    size_t data_sz)
{
    FILE *file_log = ctx;

    if (data_sz != sizeof(struct file_event)) {
        fprintf(stderr,
                "Invalid file event size: %zu\n",
                data_sz);
        return 0;
    }

    const struct file_event *event = data;

    /* Safely null-terminate filename */
    char filename[MAX_FILENAME_LEN + 1];

    memcpy(filename, event->filename, MAX_FILENAME_LEN);
    filename[MAX_FILENAME_LEN] = '\0';

    /* Check suspicious file access attempts */
    const char *reason = detect_suspicious_file(filename);
    if (reason != NULL) {
    detect_repeated_sensitive_access(event, filename);
}

    if (reason != NULL) {
        security_alert_count++;

        printf(
            "\n[SECURITY ALERT] Suspicious File Access Attempt!\n"
            "PID: %u | Command: %.*s\n"
            "File: %s\n"
            "Reason: %s\n",
            event->pid,
            TASK_COMM_LEN,
            event->comm,
            filename,
            reason
        );
    } else {
        printf(
            "\nFile Access Attempt | PID: %u | "
            "UID: %u | GID: %u | Command: %.*s | "
            "File: %s | Flags: 0x%x | DFD: %d\n",
            event->pid,
            event->uid,
            event->gid,
            TASK_COMM_LEN,
            event->comm,
            filename,
            event->flags,
            event->dfd
        );
    }

    /* Write file event to JSONL */
    fprintf(
        file_log,
        "{\"timestamp_ns\":%" PRIu64
        ",\"pid\":%u"
        ",\"uid\":%u"
        ",\"gid\":%u"
        ",\"dfd\":%d"
        ",\"flags\":%u"
        ",\"command\":",
        event->timestamp,
        event->pid,
        event->uid,
        event->gid,
        event->dfd,
        event->flags
    );

    write_json_string(
        file_log,
        event->comm,
        TASK_COMM_LEN
    );

    fputs(",\"filename\":", file_log);

    write_json_string(
        file_log,
        filename,
        MAX_FILENAME_LEN
    );

    fprintf(
        file_log,
        ",\"suspicious_access\":%s,\"reason\":",
        reason != NULL ? "true" : "false"
    );

    if (reason != NULL) {
        write_json_string(
            file_log,
            reason,
            strlen(reason)
        );
    } else {
        fputs("null", file_log);
    }

    fputs("}\n", file_log);

    fflush(file_log);

    return 0;
}

/* Read dropped event counters from all CPUs */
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

/* Handle incoming process termination events */
static int handle_exit_event(
    void *ctx,
    void *data,
    size_t data_sz)
{
    FILE *log_file = ctx;

    if (data_sz != sizeof(struct exit_event)) {
        fprintf(stderr,
                "Invalid exit event size: %zu\n",
                data_sz);
        return 0;
    }

    const struct exit_event *event = data;
    track_process_exit(event);

    printf(
        "\nProcess Terminated | PID: %u | TID: %u | "
        "UID: %u | GID: %u | Command: %.*s\n",
        event->pid,
        event->tid,
        event->uid,
        event->gid,
        TASK_COMM_LEN,
        event->comm
    );

    /* Write termination event to JSONL */
    if (log_file) {

        fprintf(
            log_file,
            "{\"timestamp_ns\":%" PRIu64
            ",\"pid\":%u"
            ",\"tid\":%u"
            ",\"uid\":%u"
            ",\"gid\":%u"
            ",\"exit_code\":%d"
            ",\"command\":",
            event->timestamp,
            event->pid,
            event->tid,
            event->uid,
            event->gid,
            event->exit_code
        );

        write_json_string(
            log_file,
            event->comm,
            TASK_COMM_LEN
        );

        fputs("}\n", log_file);

        fflush(log_file);
    }

    return 0;
}

/* Main function */
int main(void)
{
    struct process_monitor_bpf *skel = NULL;

    struct ring_buffer *rb = NULL;
    struct ring_buffer *file_rb = NULL;
    struct ring_buffer *exit_rb = NULL;

    FILE *log_file = NULL;
    FILE *file_log = NULL;
    FILE *exit_log = NULL;

    int err = 0;

    int dropped_map_fd = -1;
    int file_dropped_map_fd = -1;

    uint64_t dropped_total = 0;
    uint64_t file_dropped_total = 0;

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

    /* Load BPF programs */
    err = process_monitor_bpf__load(skel);

    if (err) {
        fprintf(stderr,
                "Failed to load BPF programs: %d\n",
                err);
        goto cleanup;
    }

    /* Create logs directory */
    if (mkdir("logs", 0755) < 0 && errno != EEXIST) {

        perror("Failed to create logs directory");

        err = -errno;
        goto cleanup;
    }

    /* Open process event log */
    log_file = fopen(
        "logs/process_events.jsonl",
        "a"
    );

    if (!log_file) {

        perror("Failed to open process event log");

        err = -errno;
        goto cleanup;
    }

    /* Open file activity log */
    file_log = fopen(
        "logs/file_events.jsonl",
        "a"
    );

    if (!file_log) {

        perror("Failed to open file activity log");

        err = -errno;
        goto cleanup;
    }

    /* Open process termination log */
    exit_log = fopen(
        "logs/exit_events.jsonl",
        "a"
    );

    if (!exit_log) {

        perror("Failed to open exit event log");

        err = -errno;
        goto cleanup;
    }
    lifecycle_log = fopen(
    "logs/lifecycle_events.jsonl",
    "a"
);

if (!lifecycle_log) {
    perror("Failed to open lifecycle log");
    err = -errno;
    goto cleanup;
}

    /* Attach BPF programs */
    err = process_monitor_bpf__attach(skel);

    if (err) {
        fprintf(stderr,
                "Failed to attach BPF programs: %d\n",
                err);
        goto cleanup;
    }

    /* Get process dropped-event map FD */
    dropped_map_fd =
        bpf_map__fd(skel->maps.dropped_events);

    if (dropped_map_fd < 0) {

        fprintf(stderr,
                "Failed to get process dropped-event map FD\n");

        err = dropped_map_fd;
        goto cleanup;
    }

    /* Get file dropped-event map FD */
    file_dropped_map_fd =
        bpf_map__fd(skel->maps.file_dropped_events);

    if (file_dropped_map_fd < 0) {

        fprintf(stderr,
                "Failed to get file dropped-event map FD\n");

        err = file_dropped_map_fd;
        goto cleanup;
    }

    /* Create process event ring buffer */
    rb = ring_buffer__new(
        bpf_map__fd(skel->maps.events),
        handle_event,
        log_file,
        NULL
    );

    if (!rb) {

        fprintf(stderr,
                "Failed to create process ring buffer\n");

        err = -1;
        goto cleanup;
    }

    /* Create file activity ring buffer */
    file_rb = ring_buffer__new(
        bpf_map__fd(skel->maps.file_events),
        handle_file_event,
        file_log,
        NULL
    );

    if (!file_rb) {

        fprintf(stderr,
                "Failed to create file activity ring buffer\n");

        err = -1;
        goto cleanup;
    }

    /* Create process termination ring buffer */
    exit_rb = ring_buffer__new(
        bpf_map__fd(skel->maps.exit_events),
        handle_exit_event,
        exit_log,
        NULL
    );

    if (!exit_rb) {

        fprintf(stderr,
                "Failed to create exit event ring buffer\n");

        err = -1;
        goto cleanup;
    }

    /* Attach BPF programs */
    /* Startup information */
    printf("\n========================================\n");
    printf("       KERNELGUARD MONITOR STARTED\n");
    printf("========================================\n");

    printf("Process execution monitoring enabled.\n");
    printf("Parent process identification enabled.\n");
    printf("Process event loss tracking enabled.\n");
    printf("Process JSONL logging enabled.\n");
    printf("Suspicious executable detection enabled.\n");
    printf("Process spawn burst detection enabled.\n");
    printf("Executable execution history enabled.\n");
    printf("Runtime alert statistics enabled.\n");
    printf("File activity monitoring enabled.\n");
    printf("File activity JSONL logging enabled.\n");
    printf("File event loss tracking enabled.\n");
    printf("Process termination monitoring enabled.\n");
    printf("Process termination JSONL logging enabled.\n");
    printf("Process lifecycle tracking enabled.\n");
    printf("Process runtime correlation enabled.\n");
    printf("Lifecycle JSONL logging enabled.\n");

    printf(
        "Burst threshold: %d executions within 5 seconds.\n",
        BURST_THRESHOLD
    );

    printf("Press Ctrl+C to stop.\n\n");

    /* Process all three incoming event streams */
    while (!exiting) {

        /* Poll process execution events */
        err = ring_buffer__poll(rb, 50);

        if (err == -EINTR) {
            err = 0;
            break;
        }

        if (err < 0) {

            fprintf(stderr,
                    "Process ring buffer polling failed: %d\n",
                    err);

            break;
        }

        /* Poll file activity events */
        err = ring_buffer__poll(file_rb, 50);

        if (err == -EINTR) {
            err = 0;
            break;
        }

        if (err < 0) {

            fprintf(stderr,
                    "File ring buffer polling failed: %d\n",
                    err);

            break;
        }

        /* Poll process termination events */
        err = ring_buffer__poll(exit_rb, 50);

        if (err == -EINTR) {
            err = 0;
            break;
        }

        if (err < 0) {

            fprintf(stderr,
                    "Exit ring buffer polling failed: %d\n",
                    err);

            break;
        }

        err = 0;

        /* Read both dropped-event counters */
        int process_status = read_dropped_events(
            dropped_map_fd,
            &dropped_total
        );

        int file_status = read_dropped_events(
            file_dropped_map_fd,
            &file_dropped_total
        );

        if (process_status == 0 && file_status == 0) {

            printf(
                "\rDropped Process Events: %" PRIu64
                " | Dropped File Events: %" PRIu64 "   ",
                dropped_total,
                file_dropped_total
            );

            fflush(stdout);
        }
    }

    /* Final process dropped-event count */
    if (read_dropped_events(
            dropped_map_fd,
            &dropped_total) == 0) {

        printf(
            "\nTotal Dropped Process Events: %" PRIu64 "\n",
            dropped_total
        );
    }

    /* Final file dropped-event count */
    if (read_dropped_events(
            file_dropped_map_fd,
            &file_dropped_total) == 0) {

        printf(
            "Total Dropped File Events: %" PRIu64 "\n",
            file_dropped_total
        );
    }
    finalize_pending_exits();
    printf("\n========================================\n");
printf("       PROCESS LIFECYCLE SUMMARY\n");
printf("========================================\n");

printf(
    "Matched Lifecycles   : %" PRIu64 "\n",
    lifecycle_matched
);

printf(
    "Unmatched Terminations: %" PRIu64 "\n",
    lifecycle_unmatched
);

printf(
    "Tracking Capacity Drops: %" PRIu64 "\n",
    lifecycle_capacity_drops
);

uint64_t active_processes = 0;

for (int i = 0; i < MAX_TRACKED_PROCESSES; i++) {
    if (process_trackers[i].active)
        active_processes++;
}

printf(
    "Still Tracked Processes: %" PRIu64 "\n",
    active_processes
);

printf("========================================\n");
printf(
    "Rapid Execution Alerts  : %" PRIu64 "\n",
    restart_alert_count
);

    /* Display executable execution history */
    print_execution_history();

    /* Display runtime alert statistics */
    print_alert_summary();

cleanup:

    /* Release all ring buffers */
    if (exit_rb)
        ring_buffer__free(exit_rb);

    if (file_rb)
        ring_buffer__free(file_rb);

    if (rb)
        ring_buffer__free(rb);

    /* Close all log files */
    if (exit_log)
        fclose(exit_log);

    if (lifecycle_log)
        fclose(lifecycle_log);

    if (file_log)
        fclose(file_log);

    if (log_file)
        fclose(log_file);

    /* Destroy BPF skeleton */
    if (skel)
        process_monitor_bpf__destroy(skel);

    printf("\nKernelGuard Monitor Stopped.\n");

    return err < 0 ? 1 : 0;
}
