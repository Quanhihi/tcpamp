#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <fcntl.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/select.h>

typedef struct {
    char host[128];
    uint16_t port;
} target_t;

static target_t *g_probe = NULL;
static size_t g_probe_n = 0;
static atomic_size_t g_probe_idx = 0;
static int g_probe_timeout = 800;
static FILE *g_probe_out = NULL;
static pthread_mutex_t g_probe_lock = PTHREAD_MUTEX_INITIALIZER;

static void *probe_worker(void *arg) {
    (void)arg;
    size_t i;
    while ((i = atomic_fetch_add(&g_probe_idx, 1)) < g_probe_n) {
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
        if (fd < 0) continue;
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_port = htons(g_probe[i].port);
        inet_aton(g_probe[i].host, &sa.sin_addr);
        int ok = 0;
        
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
            ok = 1;
        } else if (errno == EINPROGRESS) {
            fd_set wf; FD_ZERO(&wf); FD_SET(fd, &wf);
            struct timeval tv;
            tv.tv_sec = g_probe_timeout / 1000;
            tv.tv_usec = (g_probe_timeout % 1000) * 1000;
            int r = select(fd + 1, NULL, &wf, NULL, &tv);
            if (r > 0) {
                int err = 0; socklen_t el = sizeof(err);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
                if (err == 0) ok = 1;
            }
        }
        if (ok) {
            pthread_mutex_lock(&g_probe_lock);
            fprintf(g_probe_out, "%s:%u\n", g_probe[i].host, g_probe[i].port);
            fflush(g_probe_out);
            pthread_mutex_unlock(&g_probe_lock);
        }
        close(fd);
    }
    return NULL;
}

static void expand_targets(const char *spec) {
    FILE *f = fopen(spec, "r");
    if (f) {
        char line[128];
        size_t cap = 8192;
        g_probe = malloc(cap * sizeof(target_t));
        while (fgets(line, sizeof(line), f)) {
            char *c = strchr(line, ':');
            if (!c) continue;
            *c = 0;
            if (g_probe_n == cap) { cap *= 2; g_probe = realloc(g_probe, cap * sizeof(target_t)); }
            snprintf(g_probe[g_probe_n].host, sizeof(g_probe[0].host), "%s", line);
            g_probe[g_probe_n].port = (uint16_t)atoi(c + 1);
            g_probe_n++;
        }
        fclose(f);
        return;
    }
    
    char base[64]; int bits = 32;
    char *slash = strchr((char *)spec, '/');
    if (slash) { *slash = 0; bits = atoi(slash + 1); }
    snprintf(base, sizeof(base), "%s", spec);
    if (slash) *slash = '/';
    
    struct in_addr a;
    if (inet_aton(base, &a) == 0) { fprintf(stderr, "bad target spec\n"); exit(1); }
    uint32_t ip = ntohl(a.s_addr);
    uint32_t mask = bits >= 32 ? 0xffffffffu : ((0xffffffffu << (32 - bits)) & 0xffffffffu);
    uint32_t net = ip & mask;
    uint32_t cnt = ~mask + 1;
    
    if (bits >= 32) {
        g_probe = malloc(sizeof(target_t));
        snprintf(g_probe[0].host, sizeof(g_probe[0].host), "%s", base);
        g_probe[0].port = 0;
        g_probe_n = 1;
        return;
    }
    if (cnt > 262144) cnt = 262144;
    g_probe = malloc(cnt * sizeof(target_t));
    for (uint32_t i = 1; i < cnt - 1; i++) {
        uint32_t x = net + i;
        snprintf(g_probe[g_probe_n].host, sizeof(g_probe[0].host), "%u.%u.%u.%u",
                 (x >> 24) & 255, (x >> 16) & 255, (x >> 8) & 255, x & 255);
        g_probe[g_probe_n].port = 0;
        g_probe_n++;
    }
}

int main(int argc, char **argv) {
    if (argc < 5) {
        fprintf(stderr, "Usage: %s <spec: CIDR | IP | file_list> <ports: 80,443> <threads> <outfile> [timeout_ms]\n", argv[0]);
        return 1;
    }

    expand_targets(argv[1]);
    
    char ports[256];
    snprintf(ports, sizeof(ports), ",%s,", argv[2]);
    int th = atoi(argv[3]);
    if (argc > 5) g_probe_timeout = atoi(argv[5]);
    
    g_probe_out = fopen(argv[4], "w");
    if (!g_probe_out) { perror("open output"); return 1; }

    size_t base_n = g_probe_n;
    size_t cap = g_probe_n * 8 + 8;
    target_t *exp = malloc(cap * sizeof(target_t));
    size_t en = 0;
    
    for (size_t i = 0; i < base_n; i++) {
        if (g_probe[i].port) {
            exp[en++] = g_probe[i];
            continue;
        }
        char tmp[256]; snprintf(tmp, sizeof(tmp), "%s", ports);
        char *tok = strtok(tmp, ",");
        while (tok && en < cap) {
            if (*tok) {
                snprintf(exp[en].host, sizeof(exp[0].host), "%s", g_probe[i].host);
                exp[en].port = (uint16_t)atoi(tok);
                en++;
            }
            tok = strtok(NULL, ",");
        }
    }
    free(g_probe);
    g_probe = exp; g_probe_n = en;

    fprintf(stderr, "[*] probing %zu targets, %d threads, %d ms timeout\n", g_probe_n, th, g_probe_timeout);
    pthread_t *tids = calloc(th, sizeof(pthread_t));
    for (int i = 0; i < th; i++) pthread_create(&tids[i], NULL, probe_worker, NULL);
    for (int i = 0; i < th; i++) pthread_join(tids[i], NULL);
    fclose(g_probe_out);
    fprintf(stderr, "[+] done -> %s\n", argv[4]);
    return 0;
}
