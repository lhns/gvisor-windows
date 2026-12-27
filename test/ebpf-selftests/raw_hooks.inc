/* Inserted by mkraw.py into a copy of test_verifier.c, after the tests[]
 * array: records a case where do_test_single() would load it. */
#include "common.h"

static const char *cur_file = "";
static int cur_idx;

static int raw_fill(struct cs *c, struct mapspec *ms, void *arg)
{
	int *map_fds = arg;

	/* fixup_map_spin_lock, fixup_map_timer, fixup_map_kptr */
	if (ms->fd == map_fds[13] || ms->fd == map_fds[21] || ms->fd == map_fds[22])
		ms->special = true;
	return 0;
}

static void dump_case(struct bpf_test *test, int prog_type, struct bpf_insn *prog,
		      int prog_len, __u32 pflags, int eat, int *map_fds)
{
	static struct cs c;
	int i, runs;

	memset(&c, 0, sizeof(c));
	snprintf(c.id, sizeof(c.id), "verifier/%s:%s#%d", cur_file, test->descr, cur_idx);
	c.source = "verifier";
	c.file = cur_file;
	c.name = test->descr;
	c.ptype = prog_type;
	c.eat = eat;
	c.pflags = pflags;
	c.insns = prog;
	c.n = prog_len;
	if (test->result == ACCEPT || test->result == VERBOSE_ACCEPT)
		c.expect = "accept";
	else if (test->result == REJECT)
		c.expect = "reject";
	c.expect_source = "table";
	if ((test->flags & F_NEEDS_JIT_ENABLED) && jit_disabled)
		add_feature(&c, "jit");
	if (test->btf_types[0] || test->kfunc)
		add_feature(&c, "btf");
	if (test->func_info_cnt)
		add_feature(&c, "func_info");
	if (test->fill_helper)
		add_feature(&c, "fill_helper");
	runs = test->runs ? test->runs : 1;
	if (c.expect && c.expect[0] == 'a' && test->runs >= 0 && runs <= MAX_RUNS) {
		for (i = 0; i < runs; i++) {
			c.runs[i].retval = test->retvals[i].retval;
			c.runs[i].any = test->retvals[i].retval == POINTER_VALUE;
			memcpy(c.runs[i].data, test->retvals[i].data, TEST_DATA_LEN);
			c.runs[i].dlen = TEST_DATA_LEN;
		}
		c.nruns = runs;
	}
	emit_case(&c, raw_fill, map_fds);
}
