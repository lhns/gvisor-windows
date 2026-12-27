/* Shared by the two dumpers (ADR 0079 milestone 2): JSON records of the
 * selftest corpus, schema = pkg/ebpf/verifier/selftest.Case. Built against
 * the libbpf and uapi headers of the kernel tree the corpus comes from. */
#ifndef EBPF_SELFTESTS_COMMON_H
#define EBPF_SELFTESTS_COMMON_H

#define _GNU_SOURCE
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#ifndef __NR_bpf
#define __NR_bpf 321 /* x86-64 */
#endif

#define MAX_CASE_MAPS 64
#define MAX_RUNS 8
#define MAX_FEATURES 16
/* Programs longer than this are recorded without their instructions. */
#define EMIT_MAX_SLOTS 8192
/* Programs longer than this are not even loaded natively. */
#define LOAD_MAX_SLOTS 70000

struct mapspec {
	uint32_t type, key_size, value_size, max_entries, flags;
	char name[32];
	bool internal, special;
	int fd; /* the fd the program text refers to */
};

struct run {
	int32_t retval;
	bool any;
	uint8_t data[64];
	size_t dlen;
};

struct cs {
	char id[512];
	const char *source, *file, *name, *desc;
	uint32_t ptype, eat, pflags;
	const struct bpf_insn *insns; /* with real fds */
	size_t n;
	struct mapspec maps[MAX_CASE_MAPS];
	int nmaps;
	const char *expect, *expect_source; /* expect may be NULL */
	struct run runs[MAX_RUNS];
	int nruns;
	char features[MAX_FEATURES][128];
	int nfeat;
};

static FILE *jout;

static void add_feature(struct cs *c, const char *fmt, ...)
	__attribute__((format(printf, 2, 3)));
#include <stdarg.h>
static void add_feature(struct cs *c, const char *fmt, ...)
{
	va_list ap;

	if (c->nfeat >= MAX_FEATURES)
		return;
	va_start(ap, fmt);
	vsnprintf(c->features[c->nfeat++], sizeof(c->features[0]), fmt, ap);
	va_end(ap);
}

static void jstr(const char *s)
{
	putc('"', jout);
	for (; s && *s; s++) {
		unsigned char ch = *s;

		if (ch == '"' || ch == '\\')
			fprintf(jout, "\\%c", ch);
		else if (ch < 0x20 || ch >= 0x7f)
			fprintf(jout, "\\u%04x", ch);
		else
			putc(ch, jout);
	}
	putc('"', jout);
}

static void jb64(const void *p, size_t n)
{
	static const char t[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	const uint8_t *b = p;
	size_t i;

	putc('"', jout);
	for (i = 0; i + 2 < n; i += 3) {
		uint32_t v = b[i] << 16 | b[i + 1] << 8 | b[i + 2];

		putc(t[v >> 18], jout);
		putc(t[v >> 12 & 63], jout);
		putc(t[v >> 6 & 63], jout);
		putc(t[v & 63], jout);
	}
	if (n - i == 1) {
		uint32_t v = b[i] << 16;

		putc(t[v >> 18], jout);
		putc(t[v >> 12 & 63], jout);
		fputs("==", jout);
	} else if (n - i == 2) {
		uint32_t v = b[i] << 16 | b[i + 1] << 8;

		putc(t[v >> 18], jout);
		putc(t[v >> 12 & 63], jout);
		putc(t[v >> 6 & 63], jout);
		putc('=', jout);
	}
	putc('"', jout);
}

/* Privileged PROG_LOAD with log level 0 (a log that does not fit would turn
 * the errno into ENOSPC). Returns 0 or the errno. On failure a second load
 * with a log fetches the last line for humans. */
static int native_load(uint32_t type, uint32_t eat, uint32_t flags,
		       const struct bpf_insn *insns, size_t n,
		       char *msg, size_t msgsz)
{
	static char log[1 << 16];
	union bpf_attr a;
	int fd, e;
	char *p, *q;

	msg[0] = 0;
	memset(&a, 0, sizeof(a));
	a.prog_type = type;
	a.insn_cnt = n;
	a.insns = (uintptr_t)insns;
	a.license = (uintptr_t)"GPL";
	a.prog_flags = flags;
	a.expected_attach_type = eat;
	fd = syscall(__NR_bpf, BPF_PROG_LOAD, &a, sizeof(a));
	if (fd >= 0) {
		close(fd);
		return 0;
	}
	e = errno;
	log[0] = 0;
	a.log_level = 1;
	a.log_buf = (uintptr_t)log;
	a.log_size = sizeof(log);
	fd = syscall(__NR_bpf, BPF_PROG_LOAD, &a, sizeof(a));
	if (fd >= 0)
		close(fd);
	p = log + strlen(log);
	while (p > log && (p[-1] == '\n' || p[-1] == ' '))
		*--p = 0;
	q = strrchr(log, '\n');
	snprintf(msg, msgsz, "%s", q ? q + 1 : log);
	return e;
}

static int map_info(int fd, struct mapspec *m)
{
	struct bpf_map_info mi;
	__u32 len = sizeof(mi);

	memset(&mi, 0, sizeof(mi));
	if (bpf_obj_get_info_by_fd(fd, &mi, &len))
		return -1;
	m->type = mi.type;
	m->key_size = mi.key_size;
	m->value_size = mi.value_size;
	m->max_entries = mi.max_entries;
	m->flags = mi.map_flags;
	snprintf(m->name, sizeof(m->name), "%s", mi.name);
	m->fd = fd;
	return 0;
}

/* Index of the map behind fd in c->maps, adding it (via fill) when new. */
static int map_index(struct cs *c, int fd, int (*fill)(struct cs *, struct mapspec *, void *), void *arg)
{
	int i;

	for (i = 0; i < c->nmaps; i++)
		if (c->maps[i].fd == fd)
			return i;
	if (c->nmaps >= MAX_CASE_MAPS)
		return -1;
	memset(&c->maps[c->nmaps], 0, sizeof(c->maps[0]));
	if (map_info(fd, &c->maps[c->nmaps])) {
		add_feature(c, "build_failed:map info fd %d: %s", fd, strerror(errno));
		return -1;
	}
	if (fill)
		fill(c, &c->maps[c->nmaps], arg);
	return c->nmaps++;
}

/* Writes the record. Map immediates are rewritten to map indexes (the maps
 * are found by scanning the LD_IMM64 instructions; fill() may set the flags
 * the kernel does not report). */
static void emit_case(struct cs *c,
		      int (*fill)(struct cs *, struct mapspec *, void *), void *arg)
{
	struct bpf_insn *w = NULL;
	char msg[512] = "";
	bool emit_insns = c->n > 0 && c->n <= EMIT_MAX_SLOTS;
	int err = 0, i;
	size_t k;

	if (c->n > EMIT_MAX_SLOTS)
		add_feature(c, "oversized");
	if (c->n > 0) {
		w = malloc(c->n * sizeof(*w));
		memcpy(w, c->insns, c->n * sizeof(*w));
	}
	if (c->n > 0 && c->n <= LOAD_MAX_SLOTS)
		err = native_load(c->ptype, c->eat, c->pflags, c->insns, c->n,
				  msg, sizeof(msg));
	else
		err = -1; /* not loaded */
	for (k = 0; k < c->n; k++) {
		if (w[k].code != (BPF_LD | BPF_DW | BPF_IMM))
			continue;
		if (w[k].src_reg == BPF_PSEUDO_MAP_FD || w[k].src_reg == BPF_PSEUDO_MAP_VALUE) {
			int idx = map_index(c, w[k].imm, fill, arg);

			w[k].imm = idx < 0 ? 0x7fffffff : idx;
		}
		k++;
	}

	fputs("{\"id\":", jout);
	jstr(c->id);
	fprintf(jout, ",\"source\":\"%s\",\"file\":", c->source);
	jstr(c->file);
	fputs(",\"name\":", jout);
	jstr(c->name);
	if (c->desc && *c->desc) {
		fputs(",\"description\":", jout);
		jstr(c->desc);
	}
	fprintf(jout, ",\"prog_type\":%u", c->ptype);
	if (c->eat)
		fprintf(jout, ",\"expected_attach\":%u", c->eat);
	if (c->pflags)
		fprintf(jout, ",\"prog_flags\":%u", c->pflags);
	if (emit_insns) {
		fputs(",\"insns\":", jout);
		jb64(w, c->n * sizeof(*w));
	}
	if (c->n)
		fprintf(jout, ",\"ninsns\":%zu", c->n);
	if (c->nmaps) {
		fputs(",\"maps\":[", jout);
		for (i = 0; i < c->nmaps; i++) {
			struct mapspec *m = &c->maps[i];

			fprintf(jout, "%s{\"type\":%u,\"key_size\":%u,\"value_size\":%u,\"max_entries\":%u,\"flags\":%u",
				i ? "," : "", m->type, m->key_size, m->value_size,
				m->max_entries, m->flags);
			if (m->name[0]) {
				fputs(",\"name\":", jout);
				jstr(m->name);
			}
			if (m->internal)
				fputs(",\"internal\":true", jout);
			if (m->special)
				fputs(",\"special\":true", jout);
			putc('}', jout);
		}
		putc(']', jout);
	}
	if (c->expect)
		fprintf(jout, ",\"expect\":\"%s\",\"expect_source\":\"%s\"", c->expect, c->expect_source);
	if (err == -1) {
		fputs(",\"native\":{\"verdict\":\"\"}", jout);
	} else {
		fprintf(jout, ",\"native\":{\"verdict\":\"%s\"", err ? "reject" : "accept");
		if (err)
			fprintf(jout, ",\"errno\":%d", err);
		if (msg[0]) {
			fputs(",\"msg\":", jout);
			jstr(msg);
		}
		putc('}', jout);
	}
	if (c->nruns) {
		fputs(",\"runs\":[", jout);
		for (i = 0; i < c->nruns; i++) {
			fprintf(jout, "%s{\"retval\":%d", i ? "," : "", c->runs[i].retval);
			if (c->runs[i].any)
				fputs(",\"any\":true", jout);
			if (c->runs[i].dlen) {
				fputs(",\"data\":", jout);
				jb64(c->runs[i].data, c->runs[i].dlen);
			}
			putc('}', jout);
		}
		putc(']', jout);
	}
	if (c->nfeat) {
		fputs(",\"features\":[", jout);
		for (i = 0; i < c->nfeat; i++) {
			if (i)
				putc(',', jout);
			jstr(c->features[i]);
		}
		putc(']', jout);
	}
	fputs("}\n", jout);
	free(w);
}
#endif
