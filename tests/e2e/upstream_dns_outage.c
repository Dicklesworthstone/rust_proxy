#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Process-local resolver fault injection. Only the exact configured test
 * hostname is intercepted; no hosts, resolver or firewall state is changed.
 * A regular file switches native resolution from loopback to EAI_AGAIN after
 * startup, and the log proves that each connection still attempted live DNS. */
int getaddrinfo(const char *node, const char *service,
                const struct addrinfo *hints, struct addrinfo **result) {
    typedef int (*lookup_fn)(const char *, const char *,
                             const struct addrinfo *, struct addrinfo **);
    lookup_fn native = (lookup_fn)dlsym(RTLD_NEXT, "getaddrinfo");
    if (!native) {
        return EAI_SYSTEM;
    }
    const char *host = getenv("RUST_PROXY_TEST_DNS_HOST");
    const char *mode_path = getenv("RUST_PROXY_TEST_DNS_MODE");
    if (!node || !host || !mode_path || strcmp(node, host) != 0) {
        return native(node, service, hints, result);
    }

    char mode = 0;
    int fd = open(mode_path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        if (read(fd, &mode, 1) != 1) {
            mode = 0;
        }
        close(fd);
    }
    int ready = mode == 'r';
    const char *log_path = getenv("RUST_PROXY_TEST_DNS_LOG");
    if (log_path) {
        fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (fd >= 0) {
            char line[80];
            int size = snprintf(line, sizeof(line), "%s\n",
                                ready ? "ready" : "outage");
            if (size > 0 && (size_t)size < sizeof(line)) {
                ssize_t written = write(fd, line, (size_t)size);
                (void)written;
            }
            close(fd);
        }
    }
    if (!ready) {
        *result = NULL;
        return EAI_AGAIN;
    }
    return native("127.0.0.1", service, hints, result);
}
