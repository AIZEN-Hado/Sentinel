// Fires when any process starts a TCP connection (state CLOSE -> SYN_SENT).
// At that moment the kernel is still running inside the connecting process,
// so the pid and name are exactly right.
//
// Uses the stable tracepoint sock:inet_sock_set_state, so no kernel headers,
// BTF or libbpf are needed. Rebuild with: ebpf/build.sh
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;

struct bpf_map_def {
    u32 type, key_size, value_size, max_entries, map_flags;
};

#define SEC(name) __attribute__((section(name), used))
#define BPF_MAP_TYPE_RINGBUF 27
#define TCP_CLOSE 7
#define TCP_SYN_SENT 2
#define IPPROTO_TCP 6

static void *(*bpf_ringbuf_reserve)(void *ringbuf, u64 size, u64 flags) = (void *)131;
static void (*bpf_ringbuf_submit)(void *data, u64 flags) = (void *)132;
static u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static long (*bpf_get_current_comm)(void *buf, u32 size) = (void *)16;

struct bpf_map_def events SEC("maps") = {
    .type = BPF_MAP_TYPE_RINGBUF,
    .max_entries = 256 * 1024,
};

// Layout of the tracepoint record (see /sys/kernel/tracing/events/sock/inet_sock_set_state/format)
struct ctx {
    u8 common[8];
    u64 skaddr;
    int oldstate;
    int newstate;
    u16 sport;
    u16 dport;  // host byte order
    u16 family;
    u16 protocol;
    u8 saddr[4];
    u8 daddr[4];
    u8 saddr_v6[16];
    u8 daddr_v6[16];
};
_Static_assert(__builtin_offsetof(struct ctx, daddr_v6) == 56, "tracepoint layout changed");

struct event {  // mirrored in src/ebpf.rs
    u32 pid;
    u16 family;
    u16 dport;
    u8 comm[16];
    u8 daddr[16];
};

SEC("tracepoint/sock/inet_sock_set_state")
int on_state(struct ctx *c) {
    if (c->protocol != IPPROTO_TCP || c->oldstate != TCP_CLOSE || c->newstate != TCP_SYN_SENT)
        return 0;
    struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e)
        return 0;  // ring full: drop rather than block the kernel
    e->pid = bpf_get_current_pid_tgid() >> 32;
    e->family = c->family;
    e->dport = c->dport;
    bpf_get_current_comm(e->comm, sizeof(e->comm));
    if (c->family == 2) {
        for (int i = 0; i < 16; i++) e->daddr[i] = 0;
        for (int i = 0; i < 4; i++) e->daddr[i] = c->daddr[i];
    } else {
        for (int i = 0; i < 16; i++) e->daddr[i] = c->daddr_v6[i];
    }
    bpf_ringbuf_submit(e, 0);
    return 0;
}

char _license[] SEC("license") = "GPL";
