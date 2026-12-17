// SPDX-License-Identifier: GPL-2.0
// Differential CO-RE fixture for the Morrow oracle harness.
// Local layouts deliberately disagree with the target kernel BTF so that
// resolution must follow member names, not local offsets. Nothing here is
// executed; the fixture is only compiled and statically inspected.

#define __preserve __attribute__((preserve_access_index))

struct timespec64 {
    unsigned int tv_sec;   /* target: long @ bit 0  */
    unsigned int tv_nsec;  /* target: long @ bit 64 */
} __preserve;

struct task_struct {
    int definitely_not_a_real_member;
    unsigned int pid;
    char comm[16];
} __preserve;

struct tcphdr {
    unsigned short source;
    unsigned short dest;
    unsigned int seq;
    unsigned int ack_seq;
    unsigned short ack : 3;
    unsigned short doff : 4,   /* non-byte-aligned locally: forces shift relos */
                   reserved : 9;
} __preserve;

enum bpf_prog_type {
    MORROW_LOCAL_ZERO = 0,
    BPF_PROG_TYPE_KPROBE = 2,
};

#define SEC(name) __attribute__((section(name), used))

SEC("kprobe/morrow_differential")
int morrow_probe(void *ctx)
{
    struct timespec64 *ts = (struct timespec64 *)ctx;
    struct task_struct *t = (struct task_struct *)ctx;
    struct tcphdr *th = (struct tcphdr *)ctx;
    long acc = ts->tv_nsec;
    acc += t->pid;
    acc += t->comm[2];
    acc += th->doff;
    acc += __builtin_preserve_type_info(*(struct timespec64 *)0, 1);   /* TYPE_SIZE */
    acc += __builtin_preserve_type_info(*(struct timespec64 *)0, 0);   /* TYPE_EXISTS */
    acc += __builtin_btf_type_id(*(struct task_struct *)0, 0);         /* TYPE_ID_LOCAL */
    acc += __builtin_btf_type_id(*(struct task_struct *)0, 1);         /* TYPE_ID_TARGET */
    acc += __builtin_preserve_enum_value(*(enum bpf_prog_type *)BPF_PROG_TYPE_KPROBE, 0); /* ENUMVAL_EXISTS */
    acc += __builtin_preserve_enum_value(*(enum bpf_prog_type *)BPF_PROG_TYPE_KPROBE, 1); /* ENUMVAL_VALUE */
    return (int)acc;
}

char _license[] SEC("license") = "GPL";
