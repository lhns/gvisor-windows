/* Appended by mkraw.py: stubs for the testing_helpers.c functions
 * test_verifier.c needs and the driver replacing do_test()/main(). */
int testing_prog_flags(void)
{
	return 0; /* the recorded flags are the test's own */
}

bool is_jit_enabled(void)
{
	FILE *f = fopen("/proc/sys/net/core/bpf_jit_enable", "r");
	int v = 0;

	if (f) {
		if (fscanf(f, "%d", &v) != 1)
			v = 0;
		fclose(f);
	}
	return v != 0;
}

int get_xlated_program(int fd_prog, struct bpf_insn **buf, __u32 *cnt)
{
	return -1;
}

int main(int argc, char **argv)
{
	unsigned int i;
	int passes = 0, errors = 0;

	if (argc != 2) {
		fprintf(stderr, "usage: %s out.jsonl\n", argv[0]);
		return 2;
	}
	jout = fopen(argv[1], "w");
	if (!jout) {
		perror(argv[1]);
		return 1;
	}
	jit_disabled = !is_jit_enabled();
	bpf_semi_rand_init();
	for (i = 0; i < ARRAY_SIZE(tests); i++) {
		struct bpf_test *t = &tests[i];

		if (t->descr && !strncmp(t->descr, "@@FILE ", 7)) {
			cur_file = t->descr + 7;
			cur_idx = 0;
			continue;
		}
		cur_idx++;
		do_test_single(t, false, &passes, &errors);
	}
	fclose(jout);
	fprintf(stderr, "raw tables: %zu entries, %d skipped\n", ARRAY_SIZE(tests), skips);
	return 0;
}
