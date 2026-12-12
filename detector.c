#include "detector.h"
#include <dirent.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define MAX_READ_BYTES (1024 * 1024)

int monitor_dir(const char *dir, double entropy_threshold,
                size_t file_threshold, double window_sec);

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0) {
        return 0.0;
    }

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++) {
        counts[buf[i]]++;
    }

    double entropy = 0.0;
    double total = (double)len;
    for (int i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double p = (double)counts[i] / total;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL) {
        return -1;
    }

    struct stat st;
    if (lstat(path, &st) != 0) {
        return -1;
    }

    if (!S_ISREG(st.st_mode)) {
        return -1;
    }

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        return -1;
    }

    uint8_t *buf = malloc(MAX_READ_BYTES);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total_read = 0;
    while (total_read < MAX_READ_BYTES) {
        ssize_t n = read(fd, buf + total_read, MAX_READ_BYTES - total_read);
        if (n < 0) {
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total_read += (size_t)n;
    }

    close(fd);

    if (total_read == 0) {
        free(buf);
        return 0;
    }

    double ent = shannon_entropy(buf, total_read);
    free(buf);

    return (ent >= threshold) ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold, char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0) {
        return 0;
    }

    DIR *dp = opendir(dir);
    if (dp == NULL) {
        return 0;
    }

    size_t count = 0;
    struct dirent *entry;
    while ((entry = readdir(dp)) != NULL) {
        if (count >= max) {
            break;
        }

        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }

        size_t dir_len = strlen(dir);
        size_t name_len = strlen(entry->d_name);
        int has_slash = (dir_len > 0 && dir[dir_len - 1] == '/');
        size_t full_len = dir_len + (has_slash ? 0 : 1) + name_len + 1;

        char *full_path = malloc(full_len);
        if (full_path == NULL) {
            continue;
        }

        if (has_slash) {
            snprintf(full_path, full_len, "%s%s", dir, entry->d_name);
        } else {
            snprintf(full_path, full_len, "%s/%s", dir, entry->d_name);
        }

        if (looks_encrypted(full_path, threshold) == 1) {
            flagged[count++] = full_path;
        } else {
            free(full_path);
        }
    }

    closedir(dp);
    return count;
}

/* Bonus Task: Detect rapid low-to-high entropy spikes across files in a directory */
typedef struct {
    char *path;
    int was_low;
    int jumped;
} tracked_file_t;

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static char *join_path(const char *dir, const char *name)
{
    size_t dlen = strlen(dir);
    size_t nlen = strlen(name);
    int has_slash = (dlen > 0 && dir[dlen - 1] == '/');
    size_t len = dlen + (has_slash ? 0 : 1) + nlen + 1;
    char *out = malloc(len);
    if (!out) {
        return NULL;
    }
    if (has_slash) {
        snprintf(out, len, "%s%s", dir, name);
    } else {
        snprintf(out, len, "%s/%s", dir, name);
    }
    return out;
}

static void free_tracked(tracked_file_t *list, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        free(list[i].path);
    }
    free(list);
}

int monitor_dir(const char *dir, double entropy_threshold,
                size_t file_threshold, double window_sec)
{
    if (dir == NULL || file_threshold == 0 || window_sec <= 0.0) {
        return -1;
    }

    DIR *dp = opendir(dir);
    if (dp == NULL) {
        return -1;
    }

    size_t cap = 32;
    size_t count = 0;
    tracked_file_t *files = malloc(cap * sizeof(*files));
    if (files == NULL) {
        closedir(dp);
        return -1;
    }

    struct dirent *entry;
    while ((entry = readdir(dp)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char *fp = join_path(dir, entry->d_name);
        if (fp == NULL) {
            continue;
        }
        int status = looks_encrypted(fp, entropy_threshold);
        if (status == 0) {
            if (count == cap) {
                cap *= 2;
                tracked_file_t *tmp = realloc(files, cap * sizeof(*files));
                if (tmp == NULL) {
                    free(fp);
                    free_tracked(files, count);
                    closedir(dp);
                    return -1;
                }
                files = tmp;
            }
            files[count].path = fp;
            files[count].was_low = 1;
            files[count].jumped = 0;
            count++;
        } else {
            free(fp);
        }
    }
    closedir(dp);

    if (count < file_threshold) {
        free_tracked(files, count);
        return 0;
    }

    double deadline = now_sec() + window_sec;
    size_t jumped_count = 0;

    while (now_sec() < deadline) {
        for (size_t i = 0; i < count; i++) {
            if (files[i].was_low && !files[i].jumped) {
                if (looks_encrypted(files[i].path, entropy_threshold) == 1) {
                    files[i].jumped = 1;
                    jumped_count++;
                    if (jumped_count >= file_threshold) {
                        free_tracked(files, count);
                        return 1;
                    }
                }
            }
        }
        struct timespec req = {0, 50000000L}; /* 50 ms poll interval */
        nanosleep(&req, NULL);
    }

    free_tracked(files, count);
    return (jumped_count >= file_threshold) ? 1 : 0;
}

