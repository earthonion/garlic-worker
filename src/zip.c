#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <errno.h>
#include <time.h>

#include "zip.h"
#include "util.h"
#include "log.h"

/* ── CRC32 ─────────────────────────────────────────────────────── */
static uint32_t crc_tab[256];

void zip_init_crc(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++) c = (c >> 1) ^ (c & 1 ? 0xEDB88320 : 0);
        crc_tab[i] = c;
    }
}

/* ── Timestamp helpers (MS-DOS + Info-ZIP 0x5455 UTC mtime) ────── */
static void unix_to_dos_time(time_t t, uint16_t *dos_time, uint16_t *dos_date) {
    if (t <= 0) {
        *dos_time = 0;
        *dos_date = 0;
        return;
    }
    struct tm tm_val;
    if (!gmtime_r(&t, &tm_val)) {
        *dos_time = 0;
        *dos_date = 0;
        return;
    }
    int year = tm_val.tm_year + 1900;
    if (year < 1980) {
        *dos_time = 0;
        *dos_date = (1 << 5) | 1;
        return;
    }
    if (year > 2107) {
        *dos_time = (uint16_t)((23 << 11) | (59 << 5) | (58 / 2));
        *dos_date = (uint16_t)(((2107 - 1980) << 9) | (12 << 5) | 31);
        return;
    }
    int sec = tm_val.tm_sec > 59 ? 59 : tm_val.tm_sec;
    *dos_date = (uint16_t)(((year - 1980) << 9) | ((tm_val.tm_mon + 1) << 5) | tm_val.tm_mday);
    *dos_time = (uint16_t)((tm_val.tm_hour << 11) | (tm_val.tm_min << 5) | (sec / 2));
}

static time_t dos_to_unix_time(uint16_t dos_time, uint16_t dos_date) {
    if (dos_date == 0) return 0;
    int year = ((dos_date >> 9) & 0x7F) + 1980;
    int mon = (dos_date >> 5) & 0x0F;
    int day = dos_date & 0x1F;
    int hour = (dos_time >> 11) & 0x1F;
    int min = (dos_time >> 5) & 0x3F;
    int sec = (dos_time & 0x1F) * 2;
    if (mon < 1 || mon > 12 || day < 1 || day > 31 || hour > 23 || min > 59 || sec > 59)
        return 0;
    if (year == 1980 && mon == 1 && day == 1 && hour == 0 && min == 0 && sec == 0)
        return 0;
    struct tm tm_val;
    memset(&tm_val, 0, sizeof(tm_val));
    tm_val.tm_year = year - 1900;
    tm_val.tm_mon = mon - 1;
    tm_val.tm_mday = day;
    tm_val.tm_hour = hour;
    tm_val.tm_min = min;
    tm_val.tm_sec = sec;
    time_t res = timegm(&tm_val);
    return res > 0 ? res : 0;
}

static time_t parse_ut_mtime(const uint8_t *extra, size_t extra_len) {
    size_t pos = 0;
    while (pos + 4 <= extra_len) {
        uint16_t id = 0, sz = 0;
        memcpy(&id, extra + pos, 2);
        memcpy(&sz, extra + pos + 2, 2);
        if (pos + 4 + sz > extra_len) break;
        if (id == 0x5455 && sz >= 5 && (extra[pos + 4] & 0x01)) {
            uint32_t ts = 0;
            memcpy(&ts, extra + pos + 5, 4);
            return ts > 0 ? (time_t)ts : 0;
        }
        pos += 4 + sz;
    }
    return 0;
}

static uint16_t build_ut_extra(time_t mtime, uint8_t out[9]) {
    if (mtime <= 0 || (int64_t)mtime > 0xFFFFFFFFLL) return 0;
    uint32_t ts32 = (uint32_t)mtime;
    out[0] = 0x55;
    out[1] = 0x54;
    out[2] = 0x05;
    out[3] = 0x00;
    out[4] = 0x01;
    memcpy(out + 5, &ts32, 4);
    return 9;
}

static int read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = buf;
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, p + got, len - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return 0;
}

/* ── ZIP extract (from file, streaming) ────────────────────────── */
int zip_extract_file(const char *zip_path, const char *dest_dir) {
    int zfd = open(zip_path, O_RDONLY);
    if (zfd < 0) {
        garlic_log("[Garlic] zip_extract: cannot open %s\n", zip_path);
        return -1;
    }

    struct stat zst;
    fstat(zfd, &zst);
    size_t file_size = zst.st_size;
    garlic_log("[Garlic] zip_extract: %s (%zu bytes)\n", zip_path, file_size);

    int count = 0;
    uint8_t hdr[30];

    while (1) {
        /* Read local file header */
        ssize_t n = read(zfd, hdr, 30);
        if (n < 30) break;
        if (hdr[0] != 0x50 || hdr[1] != 0x4b || hdr[2] != 0x03 || hdr[3] != 0x04) break;

        uint16_t compression = 0, dos_time = 0, dos_date = 0, name_len = 0, extra_len = 0;
        uint32_t comp_size = 0, uncomp_size = 0;
        memcpy(&compression, hdr + 8, 2);
        memcpy(&dos_time, hdr + 10, 2);
        memcpy(&dos_date, hdr + 12, 2);
        memcpy(&comp_size, hdr + 18, 4);
        memcpy(&uncomp_size, hdr + 22, 4);
        memcpy(&name_len, hdr + 26, 2);
        memcpy(&extra_len, hdr + 28, 2);

        char name[MAX_PATH_LEN] = {0};
        uint16_t copy_len = name_len < MAX_PATH_LEN - 1 ? name_len : (uint16_t)(MAX_PATH_LEN - 1);
        if (copy_len > 0 && read_exact(zfd, name, copy_len) < 0) break;
        if (name_len > copy_len) lseek(zfd, name_len - copy_len, SEEK_CUR);
        time_t ut_mtime = 0;
        if (extra_len > 0) {
            if (extra_len <= 512) {
                uint8_t extra_buf[512];
                if (read_exact(zfd, extra_buf, extra_len) < 0) break;
                ut_mtime = parse_ut_mtime(extra_buf, extra_len);
            } else {
                lseek(zfd, extra_len, SEEK_CUR);
            }
        }
        time_t mtime = ut_mtime > 0 ? ut_mtime : dos_to_unix_time(dos_time, dos_date);

        if (compression != 0) {
            garlic_log("[Garlic] Skipping compressed entry: %s\n", name);
            lseek(zfd, comp_size, SEEK_CUR);
            continue;
        }

        if (name[0] && name[strlen(name) - 1] == '/') {
            /* Directory entry */
            char dirpath[MAX_PATH_LEN];
            snprintf(dirpath, sizeof(dirpath), "%s/%s", dest_dir, name);
            mkdir_p(dirpath);
            if (comp_size > 0) lseek(zfd, comp_size, SEEK_CUR);
        } else {
            /* File entry — stream to disk */
            char filepath[MAX_PATH_LEN];
            snprintf(filepath, sizeof(filepath), "%s/%s", dest_dir, name);

            /* Create parent directories */
            char *slash = filepath;
            while ((slash = strchr(slash + 1, '/')) != NULL) {
                *slash = 0;
                mkdir(filepath, 0777);
                *slash = '/';
            }

            int fd = open(filepath, O_CREAT | O_WRONLY | O_TRUNC, 0644);
            if (fd >= 0) {
                uint8_t buf[65536];
                size_t remaining = uncomp_size;
                while (remaining > 0) {
                    size_t chunk = remaining > sizeof(buf) ? sizeof(buf) : remaining;
                    ssize_t r = read(zfd, buf, chunk);
                    if (r <= 0) break;
                    write(fd, buf, r);
                    remaining -= r;
                }
                if (mtime > 0) {
                    struct timeval tv[2];
                    tv[0].tv_sec = mtime;
                    tv[0].tv_usec = 0;
                    tv[1].tv_sec = mtime;
                    tv[1].tv_usec = 0;
                    (void)futimes(fd, tv);
                }
                close(fd);
                count++;
            } else {
                lseek(zfd, comp_size, SEEK_CUR);
            }
        }
    }

    close(zfd);
    garlic_log("[Garlic] Extracted %d files from %s\n", count, zip_path);
    return count;
}

/* ── ZIP create helpers ────────────────────────────────────────── */
typedef struct {
    char name[512];
    uint32_t crc;
    uint32_t size;
    uint32_t offset;
    time_t mtime;
} zip_entry_t;

#define MAX_ZIP_ENTRIES 4096

static void collect_files(const char *base, const char *prefix,
                          zip_entry_t *entries, int *count) {
    char dirpath[MAX_PATH_LEN];
    if (prefix[0])
        snprintf(dirpath, sizeof(dirpath), "%s/%s", base, prefix);
    else
        snprintf(dirpath, sizeof(dirpath), "%s", base);

    DIR *d = opendir(dirpath);
    if (!d) return;

    struct dirent *ent;
    while ((ent = readdir(d)) && *count < MAX_ZIP_ENTRIES) {
        if (ent->d_name[0] == '.') continue;
        char relpath[MAX_PATH_LEN];
        if (prefix[0])
            snprintf(relpath, sizeof(relpath), "%s/%s", prefix, ent->d_name);
        else
            snprintf(relpath, sizeof(relpath), "%s", ent->d_name);
        char fullpath[MAX_PATH_LEN];
        snprintf(fullpath, sizeof(fullpath), "%s/%s", base, relpath);
        struct stat st;
        if (stat(fullpath, &st) < 0) continue;
        if (S_ISDIR(st.st_mode)) {
            collect_files(base, relpath, entries, count);
        } else if (S_ISREG(st.st_mode)) {
            zip_entry_t *e = &entries[*count];
            snprintf(e->name, sizeof(e->name), "%s", relpath);
            e->size = (uint32_t)st.st_size;
            e->crc = 0;
            e->offset = 0;
            e->mtime = st.st_mtime;
            (*count)++;
        }
    }
    closedir(d);
}

int zip_create_from_dir(const char *src_dir, const char *zip_path) {
    zip_entry_t *entries = malloc(MAX_ZIP_ENTRIES * sizeof(zip_entry_t));
    if (!entries) return -1;

    int count = 0;
    collect_files(src_dir, "", entries, &count);
    if (count == 0) {
        free(entries);
        return -1;
    }

    int zfd = open(zip_path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
    if (zfd < 0) {
        free(entries);
        return -1;
    }

    uint8_t buf[65536];
    uint32_t offset = 0;

    for (int i = 0; i < count; i++) {
        zip_entry_t *e = &entries[i];
        e->offset = offset;
        uint16_t nlen = strlen(e->name);

        char fullpath[MAX_PATH_LEN];
        snprintf(fullpath, sizeof(fullpath), "%s/%s", src_dir, e->name);

        /* First pass: compute CRC by streaming */
        uint32_t crc = 0xFFFFFFFF;
        int fd = open(fullpath, O_RDONLY);
        if (fd >= 0 && e->size > 0) {
            size_t remaining = e->size;
            while (remaining > 0) {
                size_t chunk = remaining > sizeof(buf) ? sizeof(buf) : remaining;
                ssize_t r = read(fd, buf, chunk);
                if (r <= 0) break;
                for (ssize_t j = 0; j < r; j++)
                    crc = crc_tab[(crc ^ buf[j]) & 0xFF] ^ (crc >> 8);
                remaining -= r;
            }
            close(fd);
        } else if (fd >= 0) {
            close(fd);
        }
        e->crc = (e->size > 0) ? (crc ^ 0xFFFFFFFF) : 0;

        uint16_t dos_time = 0, dos_date = 0;
        unix_to_dos_time(e->mtime, &dos_time, &dos_date);
        uint8_t ut[9];
        uint16_t extra_len = build_ut_extra(e->mtime, ut);

        /* Write local file header */
        uint8_t lh[30];
        memset(lh, 0, 30);
        lh[0] = 0x50; lh[1] = 0x4b; lh[2] = 0x03; lh[3] = 0x04;
        lh[4] = 20; /* version needed */
        memcpy(lh + 10, &dos_time, 2);
        memcpy(lh + 12, &dos_date, 2);
        memcpy(lh + 14, &e->crc, 4);
        memcpy(lh + 18, &e->size, 4);
        memcpy(lh + 22, &e->size, 4);
        memcpy(lh + 26, &nlen, 2);
        memcpy(lh + 28, &extra_len, 2);
        write(zfd, lh, 30);
        write(zfd, e->name, nlen);
        if (extra_len > 0) write(zfd, ut, extra_len);

        /* Second pass: stream file data to zip */
        fd = open(fullpath, O_RDONLY);
        if (fd >= 0 && e->size > 0) {
            size_t remaining = e->size;
            while (remaining > 0) {
                size_t chunk = remaining > sizeof(buf) ? sizeof(buf) : remaining;
                ssize_t r = read(fd, buf, chunk);
                if (r <= 0) break;
                write(zfd, buf, r);
                remaining -= r;
            }
            close(fd);
        } else if (fd >= 0) {
            close(fd);
        }
        offset += 30 + nlen + extra_len + e->size;
    }

    /* Central directory */
    uint32_t cd_offset = offset;
    for (int i = 0; i < count; i++) {
        zip_entry_t *e = &entries[i];
        uint16_t nlen = strlen(e->name);
        uint16_t dos_time = 0, dos_date = 0;
        unix_to_dos_time(e->mtime, &dos_time, &dos_date);
        uint8_t ut[9];
        uint16_t extra_len = build_ut_extra(e->mtime, ut);
        uint8_t cd[46];
        memset(cd, 0, 46);
        cd[0] = 0x50; cd[1] = 0x4b; cd[2] = 0x01; cd[3] = 0x02;
        cd[4] = 20; cd[6] = 20;
        memcpy(cd + 12, &dos_time, 2);
        memcpy(cd + 14, &dos_date, 2);
        memcpy(cd + 16, &e->crc, 4);
        memcpy(cd + 20, &e->size, 4);
        memcpy(cd + 24, &e->size, 4);
        memcpy(cd + 28, &nlen, 2);
        memcpy(cd + 30, &extra_len, 2);
        memcpy(cd + 42, &e->offset, 4);
        write(zfd, cd, 46);
        write(zfd, e->name, nlen);
        if (extra_len > 0) write(zfd, ut, extra_len);
        offset += 46 + nlen + extra_len;
    }
    uint32_t cd_size = offset - cd_offset;

    /* End of central directory */
    uint8_t ecd[22];
    memset(ecd, 0, 22);
    ecd[0] = 0x50; ecd[1] = 0x4b; ecd[2] = 0x05; ecd[3] = 0x06;
    uint16_t cnt16 = (uint16_t)count;
    memcpy(ecd + 8, &cnt16, 2);
    memcpy(ecd + 10, &cnt16, 2);
    memcpy(ecd + 12, &cd_size, 4);
    memcpy(ecd + 16, &cd_offset, 4);
    write(zfd, ecd, 22);

    close(zfd);
    free(entries);
    garlic_log("[Garlic] Created ZIP %s (%d files)\n", zip_path, count);
    return 0;
}
