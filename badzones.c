// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * badzones - Bad zone checker for zoned block devices (SMR drives)
 *
 * This tool reads through all zones of a host-managed SMR drive to detect
 * bad sectors, bad blocks, or bad zones. It uses the Linux zoned block
 * device API (blkzoned.h) and direct I/O for accurate results.
 *
 * Usage: badzones [options] <device>
 *
 * Compile: gcc -O2 -Wall -o zonecheck zonecheck.c
 *
 * Copyright 2025-2026 PlayerCatboy <me@ralf.ren>
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <linux/blkzoned.h>
#include <linux/fs.h>
#include <time.h>
#include <signal.h>
#include <getopt.h>

/**
 * @defgroup constants Constants
 * @brief Compile-time constants for badzones
 * @{
 */

/**
 * @brief Standard sector size in bytes
 * @details Used for converting between sector counts and byte offsets
 */
#define SECTOR_SIZE           512ULL

/**
 * @brief Default number of zones to fetch per BLKREPORTZONE ioctl call
 * @details Higher values reduce syscall overhead but increase memory usage
 */
#define DEFAULT_BATCH_ZONES   256

/**
 * @brief Maximum read buffer size in bytes (256 MiB)
 * @details Limits memory allocation for read operations
 */
#define MAX_READ_SIZE         (256 * 1024 * 1024ULL)

/**
 * @brief Minimum read buffer size in bytes (4 KiB)
 * @details Ensures reads are at least one memory page
 */
#define MIN_READ_SIZE         (4 * 1024)

/**
 * @brief Interval between progress updates in seconds
 * @details Controls how often the progress line is refreshed
 */
#define PROGRESS_INTERVAL     1

/** @} */

/**
 * @defgroup globals Global Variables
 * @brief Global state and lookup tables
 * @{
 */

/**
 * @brief Zone type string lookup table
 * @details Maps BLK_ZONE_TYPE_* enum values to human-readable strings
 */
static const char *zone_type_str[] = {
    [BLK_ZONE_TYPE_CONVENTIONAL]  = "CONVENTIONAL",
    [BLK_ZONE_TYPE_SEQWRITE_REQ]  = "SEQ_WRITE_REQ",
    [BLK_ZONE_TYPE_SEQWRITE_PREF] = "SEQ_WRITE_PREF",
};

/**
 * @brief Zone condition string lookup table
 * @details Maps BLK_ZONE_COND_* enum values to human-readable strings
 */
static const char *zone_cond_str[] = {
    [BLK_ZONE_COND_NOT_WP]      = "NOT_WP",
    [BLK_ZONE_COND_EMPTY]       = "EMPTY",
    [BLK_ZONE_COND_IMP_OPEN]    = "IMP_OPEN",
    [BLK_ZONE_COND_EXP_OPEN]    = "EXP_OPEN",
    [BLK_ZONE_COND_CLOSED]      = "CLOSED",
    [BLK_ZONE_COND_READONLY]    = "READONLY",
    [BLK_ZONE_COND_FULL]        = "FULL",
    [BLK_ZONE_COND_OFFLINE]     = "OFFLINE",
};

/**
 * @brief Flag indicating a stop was requested via signal
 * @details Set to 1 by SIGINT/SIGTERM handlers for graceful shutdown
 */
static volatile sig_atomic_t g_stop_requested = 0;

/**
 * @brief Flag indicating progress should be displayed
 * @details Set to 1 by SIGALRM handler for periodic progress updates
 */
static volatile sig_atomic_t g_show_progress = 0;

/** @} */

/**
 * @defgroup structures Data Structures
 * @brief Core data structures for badzones
 * @{
 */

/**
 * @brief Statistics collected during zone checking
 * @details Accumulates counters for various zone types and conditions
 */
struct check_stats {
    /** @brief Total number of zones to check */
    uint64_t total_zones;
    /** @brief Number of zones already checked */
    uint64_t checked_zones;
    /** @brief Count of conventional (non-sequential) zones */
    uint64_t conv_zones;
    /** @brief Count of sequential write zones */
    uint64_t seq_zones;
    /** @brief Count of empty zones (no data written) */
    uint64_t empty_zones;
    /** @brief Count of offline zones (inaccessible, likely bad) */
    uint64_t offline_zones;
    /** @brief Count of read-only zones */
    uint64_t readonly_zones;
    /** @brief Count of zones with detected errors */
    uint64_t bad_zones;
    /** @brief Total bytes successfully read */
    uint64_t total_bytes_read;
    /** @brief Count of read operation failures */
    uint64_t read_errors;
    /** @brief Timestamp when checking started */
    time_t   start_time;
};

/**
 * @brief Command-line options and configuration
 * @details Parsed from command-line arguments
 */
struct options {
    /** @brief Path to the block device to check */
    const char *device;
    /** @brief First zone number to check */
    uint64_t   start_zone;
    /** @brief Last zone number to check (0 means all zones) */
    uint64_t   end_zone;
    /** @brief Size of read buffer in bytes */
    size_t     read_size;
    /** @brief Enable verbose output for each zone */
    bool       verbose;
    /** @brief Also read-test empty sequential zones */
    bool       read_empty;
    /** @brief Show information for all zones */
    bool       show_all_zones;
    /** @brief Perform write test (destructive, reserved for future use) */
    bool       write_test;
    /** @brief Pattern for write test (reserved for future use) */
    int        pattern;
};

/** @} */

/**
 * @brief           Handle SIGINT and SIGTERM signals
 * @details         Sets the global stop flag for graceful shutdown
 *
 * @param[in]       sig             Signal number (unused)
 *
 * @return          void
 */
static void sigint_handler(int sig)
{
    (void)sig;
    g_stop_requested = 1;
    fprintf(stderr, "\nInterrupt received, stopping after current zone...\n");
}

/**
 * @brief           Handle SIGALRM signal for progress updates
 * @details         Sets the global progress flag to trigger display update
 *
 * @param[in]       sig             Signal number (unused)
 *
 * @return          void
 */
static void sigalrm_handler(int sig)
{
    (void)sig;
    g_show_progress = 1;
}

/**
 * @brief           Get human-readable zone type string
 * @details         Performs bounds checking on the lookup table
 *
 * @param[in]       type            Zone type code from blk_zone struct
 *
 * @return          const char* Pointer to static string describing the zone type,
 *                  or "UNKNOWN" if type is out of range
 */
static const char *get_zone_type(uint8_t type)
{
    if (type < sizeof(zone_type_str) / sizeof(zone_type_str[0]) && zone_type_str[type]) {
        return zone_type_str[type];
    }

    return "UNKNOWN";
}

/**
 * @brief           Get human-readable zone condition string
 * @details         Performs bounds checking on the lookup table
 *
 * @param[in]       cond            Zone condition code from blk_zone struct
 *
 * @return          const char* Pointer to static string describing the zone condition,
 *                  or "UNKNOWN" if condition is out of range
 */
static const char *get_zone_cond(uint8_t cond)
{
    if (cond < sizeof(zone_cond_str) / sizeof(zone_cond_str[0]) && zone_cond_str[cond]) {
        return zone_cond_str[cond];
    }

    return "UNKNOWN";
}

/**
 * @brief           Query device zone size via ioctl
 * @details         Uses BLKGETZONESZ ioctl to get zone size in sectors
 *
 * @param[in]       fd              Open file descriptor for the block device
 * @param[out]      zone_size_sectors Pointer to store zone size in sectors
 *
 * @return          int 0 on success, -1 on failure
 */
static int get_zone_size(int fd, uint32_t *zone_size_sectors)
{
    if (ioctl(fd, BLKGETZONESZ, zone_size_sectors) < 0) {
        perror("BLKGETZONESZ ioctl failed");
        return -1;
    }

    return 0;
}

/**
 * @brief           Query total number of zones via ioctl
 * @details         Uses BLKGETNRZONES ioctl to get zone count
 *
 * @param[in]       fd              Open file descriptor for the block device
 * @param[out]      nr_zones        Pointer to store total zone count
 *
 * @return          int 0 on success, -1 on failure
 */
static int get_nr_zones(int fd, uint32_t *nr_zones)
{
    if (ioctl(fd, BLKGETNRZONES, nr_zones) < 0) {
        perror("BLKGETNRZONES ioctl failed");
        return -1;
    }

    return 0;
}

/**
 * @brief           Query device size via ioctl
 * @details         Uses BLKGETSIZE64 ioctl to get device size in bytes
 *
 * @param[in]       fd              Open file descriptor for the block device
 * @param[out]      size            Pointer to store device size in bytes
 *
 * @return          int 0 on success, -1 on failure
 */
static int get_device_size(int fd, uint64_t *size)
{
    if (ioctl(fd, BLKGETSIZE64, size) < 0) {
        perror("BLKGETSIZE64 ioctl failed");
        return -1;
    }

    return 0;
}

/**
 * @brief           Query logical block size via ioctl
 * @details         Uses BLKSSZGET ioctl to get logical sector size
 *
 * @param[in]       fd              Open file descriptor for the block device
 * @param[out]      block_size      Pointer to store block size in bytes
 *
 * @return          int 0 on success, -1 on failure
 */
static int get_block_size(int fd, int *block_size)
{
    if (ioctl(fd, BLKSSZGET, block_size) < 0) {
        perror("BLKSSZGET ioctl failed");
        return -1;
    }

    return 0;
}

/**
 * @brief           Retrieve zone information from device
 * @details         Uses BLKREPORTZONE ioctl to get zone descriptors
 *
 * @param[in]       fd              Open file descriptor for the block device
 * @param[in]       start_sector    Starting sector for zone report
 * @param[out]      zones           Array to store zone information
 * @param[in,out]   nr_zones        On input: max zones to report;
 *                                  on output: actual zones returned
 *
 * @return          int 0 on success, -1 on failure
 */
static int report_zones(int fd, uint64_t start_sector, struct blk_zone *zones,
                        uint32_t *nr_zones)
{
    size_t rep_size;
    struct blk_zone_report *rep;
    int ret;

    rep_size = sizeof(struct blk_zone_report) + sizeof(struct blk_zone) * (*nr_zones);
    rep = calloc(1, rep_size);
    if (!rep) {
        perror("malloc failed");
        return -1;
    }

    rep->sector = start_sector;
    rep->nr_zones = *nr_zones;

    ret = ioctl(fd, BLKREPORTZONE, rep);
    if (ret < 0) {
        perror("BLKREPORTZONE ioctl failed");
        free(rep);
        return -1;
    }

    *nr_zones = rep->nr_zones;
    if (rep->nr_zones > 0) {
        memcpy(zones, rep->zones, sizeof(struct blk_zone) * rep->nr_zones);
    }

    free(rep);
    return 0;
}

/**
 * @brief           Allocate memory-aligned buffer for direct I/O
 * @details         Uses posix_memalign for alignment required by O_DIRECT
 *
 * @param[in]       size            Buffer size in bytes
 * @param[in]       alignment       Required memory alignment (usually block size)
 *
 * @return          void* Pointer to allocated buffer, or NULL on failure
 */
static void *alloc_aligned_buffer(size_t size, size_t alignment)
{
    void *buf;

    if (posix_memalign(&buf, alignment, size) != 0) {
        return NULL;
    }

    memset(buf, 0, size);
    return buf;
}

/**
 * @brief           Read-test a single zone for errors
 * @details         Reads zone data in chunks and counts read failures
 *
 * @param[in]       fd              Open file descriptor for the block device
 * @param[in]       zone            Zone descriptor from BLKREPORTZONE
 * @param[in]       buffer          Pre-allocated read buffer
 * @param[in]       read_size       Size of each read operation in bytes
 * @param[in,out]   stats           Statistics structure to update
 * @param[in]       opts            Command-line options
 *
 * @return          int Number of errors encountered during zone read
 */
static int check_zone_read(int fd, const struct blk_zone *zone, void *buffer,
                           size_t read_size, struct check_stats *stats,
                           const struct options *opts)
{
    uint64_t zone_start_bytes = zone->start * SECTOR_SIZE;
    uint64_t zone_len_bytes;
    uint64_t bytes_to_read;
    uint64_t offset;
    ssize_t ret;
    int errors = 0;

    /* Determine how much of the zone to read */
    if (zone->type == BLK_ZONE_TYPE_CONVENTIONAL) {
        /* Read full conventional zone */
        zone_len_bytes = zone->len * SECTOR_SIZE;
        bytes_to_read = zone_len_bytes;

    } else {
        /* Sequential zone - read up to write pointer or capacity */
        if (zone->cond == BLK_ZONE_COND_EMPTY) {
            if (!opts->read_empty) {
                return 0;  /* Skip empty zones unless requested */
            }
            /* Try to read the full capacity anyway for testing */
            zone_len_bytes = zone->capacity * SECTOR_SIZE;

        } else if (zone->cond == BLK_ZONE_COND_FULL) {
            zone_len_bytes = zone->capacity * SECTOR_SIZE;

        } else {
            /* Read up to write pointer */
            zone_len_bytes = (zone->wp - zone->start) * SECTOR_SIZE;
        }

        bytes_to_read = zone_len_bytes;
    }

    if (bytes_to_read == 0) {
        return 0;
    }

    /* Read the zone in chunks */
    offset = 0;
    while (offset < bytes_to_read && !g_stop_requested) {
        size_t chunk = read_size;
        if (offset + chunk > bytes_to_read) {
            chunk = bytes_to_read - offset;
            /* Align chunk size down to sector boundary */
            chunk = (chunk / SECTOR_SIZE) * SECTOR_SIZE;
            if (chunk == 0) {
                break;
            }
        }

        ret = pread(fd, buffer, chunk, zone_start_bytes + offset);
        if (ret < 0) {
            fprintf(stderr, "Read error at offset 0x%llx (zone start + 0x%llx): %s\n",
                    (unsigned long long)(zone_start_bytes + offset),
                    (unsigned long long)offset,
                    strerror(errno));
            errors++;
            stats->read_errors++;
            /* Try to continue with next chunk */
            offset += chunk;
            continue;
        }

        if ((size_t)ret != chunk) {
            fprintf(stderr, "Short read at offset 0x%llx: expected %zu, got %zd\n",
                    (unsigned long long)(zone_start_bytes + offset),
                    chunk, ret);
            errors++;
            stats->read_errors++;
        }

        stats->total_bytes_read += ret;
        offset += ret;
    }

    return errors;
}

/**
 * @brief           Display current check progress on stderr
 * @details         Shows percentage, zones checked, data read, speed, and errors
 *
 * @param[in]       stats           Current statistics
 * @param[in]       current_zone    Currently processing zone (unused, reserved)
 *
 * @return          void
 */
static void print_progress(const struct check_stats *stats, const struct blk_zone *current_zone)
{
    time_t now = time(NULL);
    double elapsed = difftime(now, stats->start_time);
    double percent = 0;
    double speed = 0;
    char speed_unit[16] = "B/s";

    if (stats->total_zones > 0) {
        percent = (double)stats->checked_zones / stats->total_zones * 100.0;
    }

    if (elapsed > 0) {
        speed = stats->total_bytes_read / elapsed;
        if (speed >= 1024 * 1024 * 1024) {
            speed /= 1024 * 1024 * 1024;
            strcpy(speed_unit, "GiB/s");
        } else if (speed >= 1024 * 1024) {
            speed /= 1024 * 1024;
            strcpy(speed_unit, "MiB/s");
        } else if (speed >= 1024) {
            speed /= 1024;
            strcpy(speed_unit, "KiB/s");
        }
    }

    fprintf(stderr, "\rProgress: %5.1f%% | Zone %lu/%lu | Read: %.2f GiB | Speed: %.2f %s | Errors: %lu",
            percent,
            (unsigned long)stats->checked_zones,
            (unsigned long)stats->total_zones,
            (double)stats->total_bytes_read / (1024 * 1024 * 1024),
            speed, speed_unit,
            (unsigned long)stats->read_errors);
    fflush(stderr);
}

/**
 * @brief           Display detailed zone information
 * @details         Prints zone number, addresses, type, condition, and bad flag
 *
 * @param[in]       zone            Zone descriptor to display
 * @param[in]       zone_num        Zone number for display
 * @param[in]       is_bad          Whether the zone has errors
 *
 * @return          void
 */
static void print_zone_info(const struct blk_zone *zone, uint32_t zone_num, bool is_bad)
{
    printf("Zone %5u: start=0x%09llx len=0x%06llx cap=0x%06llx wp=0x%09llx "
           "type=%-14s cond=%-8s%s\n",
           zone_num,
           (unsigned long long)zone->start,
           (unsigned long long)zone->len,
           (unsigned long long)zone->capacity,
           (unsigned long long)zone->wp,
           get_zone_type(zone->type),
           get_zone_cond(zone->cond),
           is_bad ? " [BAD]" : "");
}

/**
 * @brief           Print program usage information
 * @details         Displays command-line syntax, options, and examples
 *
 * @param[in]       prog            Program name (argv[0])
 *
 * @return          void
 */
static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [options] <device>\n"
        "\n"
        "Read-test zones on a zoned block device (SMR drive) to check for bad sectors.\n"
        "\n"
        "Options:\n"
        "  -s, --start <zone>    Start from zone number (default: 0)\n"
        "  -e, --end <zone>      End at zone number (default: last zone)\n"
        "  -b, --block <size>    Read block size in bytes (default: zone size, max 256M)\n"
        "  -v, --verbose         Show info for each zone\n"
        "  -E, --read-empty      Also read empty sequential zones\n"
        "  -a, --all             Show all zone info (implies -v)\n"
        "  -h, --help            Show this help\n"
        "\n"
        "Examples:\n"
        "  %s /dev/sda                    # Check all zones\n"
        "  %s -s 100 -e 200 /dev/sda      # Check zones 100-200\n"
        "  %s -v /dev/sda                 # Verbose output\n"
        "\n"
        "Press Ctrl+C to stop gracefully.\n"
        "\n", prog, prog, prog, prog);
}

/**
 * @brief           Parse command-line arguments
 * @details         Processes short and long options using getopt_long
 *
 * @param[in]       argc            Argument count from main
 * @param[in]       argv            Argument vector from main
 * @param[out]      opts            Options structure to populate
 *
 * @return          int 0 on success, -1 on failure or invalid arguments
 */
static int parse_options(int argc, char *argv[], struct options *opts)
{
    static struct option long_options[] = {
        {"start",      required_argument, 0, 's'},
        {"end",        required_argument, 0, 'e'},
        {"block",      required_argument, 0, 'b'},
        {"verbose",    no_argument,       0, 'v'},
        {"read-empty", no_argument,       0, 'E'},
        {"all",        no_argument,       0, 'a'},
        {"help",       no_argument,       0, 'h'},
        {0, 0, 0, 0}
    };

    int opt;
    int option_index = 0;

    /* Defaults */
    memset(opts, 0, sizeof(*opts));
    opts->read_size = 0;  /* Will be set to zone size later */

    while ((opt = getopt_long(argc, argv, "s:e:b:vEah", long_options, &option_index)) != -1) {
        switch (opt) {
        case 's':
            opts->start_zone = strtoull(optarg, NULL, 0);
            break;

        case 'e':
            opts->end_zone = strtoull(optarg, NULL, 0);
            break;

        case 'b':
            opts->read_size = strtoull(optarg, NULL, 0);
            if (opts->read_size < MIN_READ_SIZE) {
                fprintf(stderr, "Block size too small (minimum %llu)\n",
                        (unsigned long long)MIN_READ_SIZE);
                return -1;
            }

            if (opts->read_size > MAX_READ_SIZE) {
                fprintf(stderr, "Block size too large (maximum %llu)\n",
                        (unsigned long long)MAX_READ_SIZE);
                return -1;
            }
            break;

        case 'v':
            opts->verbose = true;
            break;

        case 'E':
            opts->read_empty = true;
            break;

        case 'a':
            opts->show_all_zones = true;
            opts->verbose = true;
            break;

        case 'h':
            usage(argv[0]);
            exit(0);

        default:
            return -1;
        }
    }

    if (optind >= argc) {
        fprintf(stderr, "Error: device argument required\n");
        usage(argv[0]);
        return -1;
    }

    opts->device = argv[optind];
    return 0;
}

/**
 * @brief           Main device checking routine
 * @details         Opens device, iterates zones, performs read tests, and prints summary
 *
 * @param[in]       opts            Parsed command-line options
 *
 * @return          int Exit code: 0=success, 1=error, 2=errors found, 3=interrupted
 */
static int check_device(const struct options *opts)
{
    int fd;
    int block_size;
    uint32_t zone_size_sectors;
    uint32_t nr_zones;
    uint64_t device_size;
    uint64_t zone_size_bytes;
    size_t read_size;
    void *buffer = NULL;
    struct blk_zone *zones = NULL;
    struct check_stats stats;
    uint64_t start_zone, end_zone;
    int ret = 0;

    /* Initialize stats */
    memset(&stats, 0, sizeof(stats));
    stats.start_time = time(NULL);

    /* Open device with O_DIRECT for accurate reads */
    fd = open(opts->device, O_RDONLY | O_DIRECT | O_LARGEFILE);
    if (fd < 0) {
        /* Try without O_DIRECT */
        fd = open(opts->device, O_RDONLY | O_LARGEFILE);
        if (fd < 0) {
            perror("Failed to open device");
            return 1;
        }

        fprintf(stderr, "Warning: O_DIRECT not supported, using buffered I/O\n");
    }

    /* Get device info */
    if (get_block_size(fd, &block_size) < 0 ||
        get_device_size(fd, &device_size) < 0 ||
        get_zone_size(fd, &zone_size_sectors) < 0 ||
        get_nr_zones(fd, &nr_zones) < 0) {
        ret = 1;
        goto out;
    }

    zone_size_bytes = (uint64_t)zone_size_sectors * SECTOR_SIZE;

    printf("Device: %s\n", opts->device);
    printf("  Size: %llu bytes (%.2f GiB)\n",
           (unsigned long long)device_size,
           (double)device_size / (1024 * 1024 * 1024));
    printf("  Logical block size: %d bytes\n", block_size);
    printf("  Zone size: %u sectors (%llu bytes, %.0f MiB)\n",
           zone_size_sectors,
           (unsigned long long)zone_size_bytes,
           (double)zone_size_bytes / (1024 * 1024));
    printf("  Number of zones: %u\n", nr_zones);
    printf("\n");

    /* Determine read size */
    read_size = opts->read_size;
    if (read_size == 0) {
        read_size = zone_size_bytes;
        if (read_size > MAX_READ_SIZE) {
            read_size = MAX_READ_SIZE;
        }
    }
    /* Align to block size */
    read_size = (read_size / block_size) * block_size;
    printf("Read block size: %zu bytes (%.2f MiB)\n", read_size,
           (double)read_size / (1024 * 1024));

    /* Determine zone range */
    start_zone = opts->start_zone;
    end_zone = opts->end_zone;
    if (end_zone == 0 || end_zone > nr_zones) {
        end_zone = nr_zones;
    }

    if (start_zone >= end_zone) {
        fprintf(stderr, "Invalid zone range: start=%lu end=%lu\n",
                (unsigned long)start_zone, (unsigned long)end_zone);
        ret = 1;
        goto out;
    }

    stats.total_zones = end_zone - start_zone;
    printf("Checking zones %lu to %lu (%lu zones)\n\n",
           (unsigned long)start_zone, (unsigned long)end_zone - 1,
           (unsigned long)stats.total_zones);

    /* Allocate aligned buffer */
    buffer = alloc_aligned_buffer(read_size, block_size);
    if (!buffer) {
        perror("Failed to allocate read buffer");
        ret = 1;
        goto out;
    }

    /* Allocate zone info buffer */
    zones = calloc(DEFAULT_BATCH_ZONES, sizeof(struct blk_zone));
    if (!zones) {
        perror("Failed to allocate zone buffer");
        ret = 1;
        goto out;
    }

    /* Set up signal handlers */
    signal(SIGINT, sigint_handler);
    signal(SIGTERM, sigint_handler);
    signal(SIGALRM, sigalrm_handler);
    alarm(PROGRESS_INTERVAL);

    /* Main checking loop */
    uint64_t current_sector = start_zone * zone_size_sectors;
    uint64_t current_zone = start_zone;

    while (current_zone < end_zone && !g_stop_requested) {
        uint32_t batch_zones = DEFAULT_BATCH_ZONES;
        if (current_zone + batch_zones > end_zone) {
            batch_zones = end_zone - current_zone;
        }

        /* Get zone info */
        if (report_zones(fd, current_sector, zones, &batch_zones) < 0) {
            ret = 1;
            goto out;
        }

        if (batch_zones == 0) {
            break;
        }

        /* Process each zone */
        for (uint32_t i = 0; i < batch_zones && !g_stop_requested; i++) {
            struct blk_zone *zone = &zones[i];
            int zone_errors = 0;
            bool is_bad = false;

            /* Update statistics based on zone type/condition */
            if (zone->type == BLK_ZONE_TYPE_CONVENTIONAL) {
                stats.conv_zones++;
            } else {
                stats.seq_zones++;
            }

            if (zone->cond == BLK_ZONE_COND_EMPTY) {
                stats.empty_zones++;
            } else if (zone->cond == BLK_ZONE_COND_OFFLINE) {
                stats.offline_zones++;
                stats.bad_zones++;
                is_bad = true;
                fprintf(stderr, "Zone %lu is OFFLINE (bad zone)\n",
                        (unsigned long)current_zone);
            } else if (zone->cond == BLK_ZONE_COND_READONLY) {
                stats.readonly_zones++;
            }

            /* Read-test the zone (unless offline) */
            if (zone->cond != BLK_ZONE_COND_OFFLINE) {
                zone_errors = check_zone_read(fd, zone, buffer, read_size, &stats, opts);
                if (zone_errors > 0) {
                    stats.bad_zones++;
                    is_bad = true;
                }
            }

            /* Print zone info if requested */
            if (opts->show_all_zones || (opts->verbose && (is_bad || zone_errors > 0))) {
                print_zone_info(zone, current_zone, is_bad);
            }

            stats.checked_zones++;
            current_zone++;

            /* Show progress periodically */
            if (g_show_progress) {
                g_show_progress = 0;
                print_progress(&stats, zone);
                alarm(PROGRESS_INTERVAL);
            }
        }

        /* Move to next batch */
        if (batch_zones > 0) {
            current_sector = zones[batch_zones - 1].start + zones[batch_zones - 1].len;
        }
    }

    /* Final progress update */
    alarm(0);
    print_progress(&stats, NULL);
    printf("\n\n");

    /* Print summary */
    time_t end_time = time(NULL);
    double elapsed = difftime(end_time, stats.start_time);

    printf("=== Summary ===\n");
    printf("Zones checked:     %lu / %lu\n",
           (unsigned long)stats.checked_zones, (unsigned long)stats.total_zones);
    printf("Conventional:      %lu\n", (unsigned long)stats.conv_zones);
    printf("Sequential:        %lu\n", (unsigned long)stats.seq_zones);
    printf("Empty zones:       %lu\n", (unsigned long)stats.empty_zones);
    printf("Offline zones:     %lu\n", (unsigned long)stats.offline_zones);
    printf("Read-only zones:   %lu\n", (unsigned long)stats.readonly_zones);
    printf("Bad zones:         %lu\n", (unsigned long)stats.bad_zones);
    printf("Read errors:       %lu\n", (unsigned long)stats.read_errors);
    printf("Total data read:   %.2f GiB\n",
           (double)stats.total_bytes_read / (1024 * 1024 * 1024));
    printf("Elapsed time:      %.0f seconds (%.1f minutes)\n", elapsed, elapsed / 60);
    if (elapsed > 0) {
        printf("Average speed:     %.2f MiB/s\n",
               (double)stats.total_bytes_read / (1024 * 1024) / elapsed);
    }

    if (stats.bad_zones > 0 || stats.read_errors > 0) {
        printf("\n*** ERRORS DETECTED ***\n");
        ret = 2;
    } else if (g_stop_requested) {
        printf("\n*** CHECK INTERRUPTED ***\n");
        ret = 3;
    } else {
        printf("\n*** NO ERRORS DETECTED ***\n");
        ret = 0;
    }

out:
    if (buffer) free(buffer);
    if (zones) free(zones);
    if (fd >= 0) close(fd);
    return ret;
}

/**
 * @brief           Program entry point
 * @details         Parses arguments, checks root privileges, and runs device check
 *
 * @param[in]       argc            Argument count
 * @param[in]       argv            Argument vector
 *
 * @return          int Exit code: 0=success, 1=error, 2=errors found, 3=interrupted
 */
int main(int argc, char *argv[])
{
    struct options opts;

    if (parse_options(argc, argv, &opts) < 0) {
        return 1;
    }

    /* Check if running as root */
    if (geteuid() != 0) {
        fprintf(stderr, "Badzones requires to run as root.\n");
        return 1;
    }

    return check_device(&opts);
}
