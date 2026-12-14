#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

typedef ssize_t (*read_function)(int, void *, size_t);
static read_function next_read;

__attribute__((constructor))
static void resolve_read(void) {
    int saved_errno = errno;
    next_read = (read_function)dlsym(RTLD_NEXT, "read");
    errno = saved_errno;
}

ssize_t read(int fd, void *buffer, size_t count) {
    int saved_errno = errno;
    const char *target = getenv("RUST_PROXY_STALLED_READ_TARGET");
    const char *armed = getenv("RUST_PROXY_STALLED_READ_ARMED");
    const char *entered = getenv("RUST_PROXY_STALLED_READ_ENTERED");
    const char *locked_directory = getenv("RUST_PROXY_STALLED_READ_LOCKED_DIRECTORY");
    const char *release = getenv("RUST_PROXY_STALLED_READ_RELEASE");
    struct stat actual;
    struct stat expected;
    if (count > 0 && target && armed && entered && access(armed, F_OK) == 0 &&
        fstat(fd, &actual) == 0 && S_ISREG(actual.st_mode) &&
        stat(target, &expected) == 0 && S_ISREG(expected.st_mode) &&
        actual.st_dev == expected.st_dev && actual.st_ino == expected.st_ino) {
        if (locked_directory) {
            // Select the post-staging reread by observing the real directory
            // transaction, not by guessing how many read syscalls TOML needs.
            int directory = open(locked_directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (directory < 0) {
                return -1;
            }
            int locked = flock(directory, LOCK_EX | LOCK_NB);
            int lock_errno = errno;
            if (locked == 0) {
                flock(directory, LOCK_UN);
            }
            close(directory);
            if (locked == 0 || lock_errno != EWOULDBLOCK) {
                errno = saved_errno;
                return next_read ? next_read(fd, buffer, count) : syscall(SYS_read, fd, buffer, count);
            }
        }
        int marker = open(entered, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (marker < 0 && errno != EEXIST) {
            return -1;
        }
        if (marker >= 0) {
            if (write(marker, "1", 1) != 1) {
                close(marker);
                errno = EIO;
                return -1;
            }
            close(marker);
        }
        if (release) {
            // The caller restores the filesystem without touching the
            // watched configuration or sending the daemon another signal.
            while (access(release, F_OK) != 0) {
                usleep(10000);
            }
            errno = saved_errno;
            return next_read ? next_read(fd, buffer, count) : syscall(SYS_read, fd, buffer, count);
        }
        errno = saved_errno;
        // Handled SIGTERM/SIGINT may interrupt pause, but cannot complete
        // this native read or supply a fixture deadline/EOF.
        for (;;) {
            pause();
        }
    }
    errno = saved_errno;
    // Preserve libc's ordinary read/cancellation behavior. The fallback is
    // needed only if a read occurs before this library's constructor runs.
    if (next_read) {
        return next_read(fd, buffer, count);
    }
    return syscall(SYS_read, fd, buffer, count);
}
