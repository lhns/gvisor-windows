/* Dumps the test programs of one selftests progs/*.o as JSON lines.
 *
 * The test specs come from the BTF decl tags exactly as
 * tools/testing/selftests/bpf/test_loader.c parse_test_spec() reads them
 * (kernel tree of the build, v7.0 by default); only what decides a verdict
 * or an exclusion is kept (messages, xlated and jited patterns are not).
 * Each case gets a fresh object, as run_subtest() does: autoload only the
 * target (and auxiliary programs), bpf_object__prepare() creates the maps and
 * relocates, then the final instructions are loaded natively with raw
 * bpf(BPF_PROG_LOAD).
 *
 * usage: dump_progs <file.bpf.o> <name of the .c file> >> out.jsonl
 */
#include "common.h"
#include <limits.h>
#include <bpf/btf.h>
#include <elf.h>

enum { PRIV = 1, UNPRIV = 2 };
enum { JITED = 1, NO_JITED = 2 };
enum { ARCH_X86_64 = 0x2, ARCH_ANY_OTHER = 0x1 };
#define POINTER_VALUE 0xbadcafe
#define TEST_DATA_LEN 64

struct spec {
	const char *name;
	char *description;
	bool valid, auxiliary, expect_failure, execute, has_jited;
	int mode_mask, retval;
	int arch_mask, load_mask;
	uint32_t prog_flags;
	bool btf_path, linear_size, skip, retval_bad;
};

static const char *tag_body(const char *s)
{
	int n = 0;

	if (strncmp(s, "comment:", 8))
		return NULL;
	s += 8;
	/* a79543c1 encodes "comment:<counter>:<tag>", v7.0 "comment:<tag>" */
	if (sscanf(s, "%*d:%n", &n) >= 0 && n > 0)
		s += n;
	return s;
}

static int parse_int(const char *s, long *v)
{
	char *end;

	errno = 0;
	if (!strncmp(s, "0x", 2))
		*v = strtol(s + 2, &end, 16);
	else
		*v = strtol(s, &end, 10);
	return errno || *end ? -1 : 0;
}

static void update_flags(uint32_t *f, uint32_t flag, bool clear)
{
	if (clear)
		*f &= ~flag;
	else
		*f |= flag;
}

static int parse_spec(struct bpf_object *obj, struct bpf_program *prog, struct spec *sp)
{
	struct btf *btf = bpf_object__btf(obj);
	int func_id, i;
	bool jit_unpriv = false;

	memset(sp, 0, sizeof(*sp));
	sp->name = bpf_program__name(prog);
	if (!btf)
		return -EINVAL;
	func_id = btf__find_by_name_kind(btf, sp->name, BTF_KIND_FUNC);
	if (func_id < 0)
		return -EINVAL;
	for (i = 1; i < (int)btf__type_cnt(btf); i++) {
		const struct btf_type *t = btf__type_by_id(btf, i);
		const char *s, *body, *eq, *val;
		size_t kl;
		long v;

		if (!btf_is_decl_tag(t) || t->type != func_id ||
		    btf_decl_tag(t)->component_idx != -1)
			continue;
		s = btf__str_by_offset(btf, t->name_off);
		body = tag_body(s);
		if (!body)
			continue;
		eq = strchr(body, '=');
		kl = eq ? (size_t)(eq - body) : strlen(body);
		val = eq ? eq + 1 : "";
#define IS(k) (kl == strlen(k) && !strncmp(body, k, kl))
		if (IS("test_description")) {
			free(sp->description);
			sp->description = strdup(val);
		} else if (IS("test_expect_failure")) {
			sp->expect_failure = true;
			sp->mode_mask |= PRIV;
		} else if (IS("test_expect_success")) {
			sp->expect_failure = false;
			sp->mode_mask |= PRIV;
		} else if (IS("test_expect_failure_unpriv") || IS("test_expect_success_unpriv")) {
			sp->mode_mask |= UNPRIV;
		} else if (IS("test_auxiliary")) {
			sp->auxiliary = true;
			sp->mode_mask |= PRIV;
		} else if (IS("test_auxiliary_unpriv")) {
			sp->auxiliary = true;
			sp->mode_mask |= UNPRIV;
		} else if (IS("test_expect_msg") || IS("test_expect_not_msg") ||
			   IS("test_expect_msg_next") || IS("test_expect_xlated")) {
			sp->mode_mask |= PRIV;
		} else if (IS("test_expect_msg_unpriv") || IS("test_expect_not_msg_unpriv") ||
			   IS("test_expect_msg_next_unpriv") || IS("test_expect_xlated_unpriv")) {
			sp->mode_mask |= UNPRIV;
		} else if (IS("test_jited")) {
			sp->has_jited = true;
		} else if (IS("test_jited_unpriv")) {
			jit_unpriv = true;
		} else if (IS("test_retval")) {
			if (!strcmp(val, "_INT_MIN"))
				sp->retval = INT_MIN;
			else if (parse_int(val, &v))
				sp->retval_bad = true;
			else
				sp->retval = v;
			sp->execute = true;
			sp->mode_mask |= PRIV;
		} else if (IS("test_retval_unpriv")) {
			sp->mode_mask |= UNPRIV;
		} else if (IS("test_prog_flags")) {
			bool clear = val[0] == '!';
			uint32_t f = 0;

			if (clear)
				val++;
			if (!strcmp(val, "BPF_F_STRICT_ALIGNMENT"))
				f = BPF_F_STRICT_ALIGNMENT;
			else if (!strcmp(val, "BPF_F_ANY_ALIGNMENT"))
				f = BPF_F_ANY_ALIGNMENT;
			else if (!strcmp(val, "BPF_F_TEST_RND_HI32"))
				f = BPF_F_TEST_RND_HI32;
			else if (!strcmp(val, "BPF_F_TEST_STATE_FREQ"))
				f = BPF_F_TEST_STATE_FREQ;
			else if (!strcmp(val, "BPF_F_SLEEPABLE"))
				f = BPF_F_SLEEPABLE;
			else if (!strcmp(val, "BPF_F_XDP_HAS_FRAGS"))
				f = BPF_F_XDP_HAS_FRAGS;
			else if (!strcmp(val, "BPF_F_TEST_REG_INVARIANTS"))
				f = BPF_F_TEST_REG_INVARIANTS;
			else if (!parse_int(val, &v))
				f = v;
			update_flags(&sp->prog_flags, f, clear);
		} else if (IS("test_arch")) {
			sp->arch_mask |= !strcmp(val, "X86_64") ? ARCH_X86_64 : ARCH_ANY_OTHER << 2;
		} else if (IS("test_btf_path") || IS("test_btf_func_path")) {
			sp->btf_path = true;
		} else if (IS("test_caps_unpriv")) {
			sp->mode_mask |= UNPRIV;
		} else if (IS("load_mode")) {
			sp->load_mask = !strcmp(val, "jited") ? JITED : NO_JITED;
		} else if (IS("test_linear_size")) {
			sp->linear_size = true;
		} else if (IS("test_skip")) {
			sp->skip = true;
		}
#undef IS
	}
	/* __jited patterns set the mode only when collected (arch is ours). */
	if (sp->has_jited && (sp->arch_mask & ARCH_X86_64))
		sp->mode_mask |= PRIV;
	if (jit_unpriv && (sp->arch_mask & ARCH_X86_64))
		sp->mode_mask |= UNPRIV;
	if (!sp->mode_mask)
		sp->mode_mask = PRIV;
	sp->valid = true;
	return 0;
}

static bool jit_enabled(void)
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

struct fillarg {
	struct bpf_object *obj;
	struct btf *btf;
};

static bool type_is_special(struct btf *btf, int id, int depth)
{
	const struct btf_type *t;
	int i;

	if (depth > 4)
		return false;
	for (;;) {
		t = btf__type_by_id(btf, id);
		if (!t)
			return false;
		if (btf_is_typedef(t) || btf_is_mod(t) || btf_is_type_tag(t)) {
			if (btf_is_type_tag(t)) {
				const char *n = btf__str_by_offset(btf, t->name_off);

				if (n && (!strncmp(n, "kptr", 4) || !strncmp(n, "percpu_kptr", 11) ||
					  !strncmp(n, "uptr", 4)))
					return true;
			}
			id = t->type;
			continue;
		}
		break;
	}
	if (btf_is_ptr(t))
		return type_is_special(btf, t->type, depth + 1);
	if (btf_is_array(t))
		return type_is_special(btf, btf_array(t)->type, depth + 1);
	if (btf_is_struct(t) || btf_is_union(t)) {
		const char *n = btf__str_by_offset(btf, t->name_off);
		const struct btf_member *m = btf_members(t);
		static const char *const names[] = {
			"bpf_spin_lock", "bpf_res_spin_lock", "bpf_timer", "bpf_wq",
			"bpf_list_head", "bpf_list_node", "bpf_rb_root", "bpf_rb_node",
			"bpf_refcount", "bpf_task_work", NULL,
		};
		int j;

		for (j = 0; n && names[j]; j++)
			if (!strcmp(n, names[j]))
				return true;
		for (i = 0; i < btf_vlen(t); i++)
			if (type_is_special(btf, m[i].type, depth + 1))
				return true;
	}
	return false;
}

static int fill_map(struct cs *c, struct mapspec *ms, void *arg)
{
	struct fillarg *fa = arg;
	struct bpf_map *m;

	bpf_object__for_each_map(m, fa->obj) {
		if (bpf_map__fd(m) != ms->fd)
			continue;
		ms->internal = bpf_map__is_internal(m);
		if (fa->btf && bpf_map__btf_value_type_id(m) &&
		    type_is_special(fa->btf, bpf_map__btf_value_type_id(m), 0))
			ms->special = true;
		if (bpf_map__inner_map(m))
			ms->special = true;
	}
	return 0;
}

/* Undefined symbols are externs (kfuncs of bpf_testmod, ksyms). The judge
 * kernel has no test module, and libbpf fails the whole object on a strong
 * extern it cannot resolve; make them weak so each program is dumped, with
 * the extern poisoned. Cases that call them are excluded by Classify. */
static void weaken_externs(void *buf, size_t sz)
{
	Elf64_Ehdr *eh = buf;
	Elf64_Shdr *sh;
	int i;

	if (sz < sizeof(*eh) || memcmp(eh->e_ident, ELFMAG, SELFMAG) ||
	    eh->e_ident[EI_CLASS] != ELFCLASS64 || eh->e_shoff + (size_t)eh->e_shnum * sizeof(*sh) > sz)
		return;
	sh = (Elf64_Shdr *)((char *)buf + eh->e_shoff);
	for (i = 0; i < eh->e_shnum; i++) {
		Elf64_Sym *sym;
		size_t n, j;

		if (sh[i].sh_type != SHT_SYMTAB || sh[i].sh_offset + sh[i].sh_size > sz)
			continue;
		sym = (Elf64_Sym *)((char *)buf + sh[i].sh_offset);
		n = sh[i].sh_size / sizeof(*sym);
		for (j = 1; j < n; j++)
			if (sym[j].st_shndx == SHN_UNDEF && sym[j].st_name &&
			    ELF64_ST_BIND(sym[j].st_info) == STB_GLOBAL)
				sym[j].st_info = ELF64_ST_INFO(STB_WEAK, ELF64_ST_TYPE(sym[j].st_info));
	}
}

static struct bpf_object *open_obj(const void *buf, size_t sz, const char *oname)
{
	LIBBPF_OPTS(bpf_object_open_opts, oo, .object_name = oname);

	return bpf_object__open_mem(buf, sz, &oo);
}

static int print_fn(enum libbpf_print_level level, const char *fmt, va_list ap)
{
	if (level > LIBBPF_WARN && !getenv("EBPF_DUMP_DEBUG"))
		return 0;
	return vfprintf(stderr, fmt, ap);
}

int main(int argc, char **argv)
{
	libbpf_set_print(print_fn);
	char oname[128], *dot;
	struct bpf_object *obj;
	struct bpf_program *prog;
	struct spec *specs;
	void *buf;
	size_t sz = 0, cap = 1 << 20;
	FILE *f;
	int nprogs = 0, i, cur_jit = jit_enabled() ? JITED : NO_JITED;

	if (argc != 3) {
		fprintf(stderr, "usage: %s file.o srcname\n", argv[0]);
		return 2;
	}
	jout = stdout;
	f = fopen(argv[1], "rb");
	if (!f) {
		perror(argv[1]);
		return 1;
	}
	buf = malloc(cap);
	for (;;) {
		size_t r;

		if (sz == cap)
			buf = realloc(buf, cap *= 2);
		r = fread((char *)buf + sz, 1, cap - sz, f);
		if (!r)
			break;
		sz += r;
	}
	fclose(f);
	weaken_externs(buf, sz);
	snprintf(oname, sizeof(oname), "%s", argv[2]);
	if ((dot = strchr(oname, '.')))
		*dot = 0;

	obj = open_obj(buf, sz, oname);
	if (!obj) {
		fprintf(stderr, "%s: open failed: %s\n", argv[2], strerror(errno));
		return 1;
	}
	bpf_object__for_each_program(prog, obj)
		nprogs++;
	specs = calloc(nprogs, sizeof(*specs));
	i = 0;
	bpf_object__for_each_program(prog, obj) {
		if (parse_spec(obj, prog, &specs[i]))
			fprintf(stderr, "%s: no spec for %s\n", argv[2], bpf_program__name(prog));
		i++;
	}

	for (i = 0; i < nprogs; i++) {
		struct spec *sp = &specs[i];
		struct bpf_object *tobj;
		struct bpf_program *tprog = NULL, *it;
		struct cs c;
		struct fillarg fa;
		int j, err;

		if (!sp->valid || sp->auxiliary)
			continue;
		memset(&c, 0, sizeof(c));
		snprintf(c.id, sizeof(c.id), "progs/%s:%s", argv[2], sp->name);
		c.source = "progs";
		c.file = argv[2];
		c.name = sp->name;
		c.desc = sp->description;
		if (sp->mode_mask & PRIV) {
			c.expect = sp->expect_failure ? "reject" : "accept";
			c.expect_source = "annotation";
		}
		if (sp->arch_mask && !(sp->arch_mask & ARCH_X86_64))
			add_feature(&c, "arch");
		if (sp->load_mask && !(sp->load_mask & cur_jit))
			add_feature(&c, "jit");
		if (sp->btf_path)
			add_feature(&c, "btf");
		if (sp->linear_size)
			add_feature(&c, "linear_size");
		if (sp->skip)
			add_feature(&c, "skip:test_skip");
		if (sp->retval_bad)
			add_feature(&c, "retval_unparsed");

		tobj = open_obj(buf, sz, oname);
		if (!tobj) {
			add_feature(&c, "build_failed:reopen");
			emit_case(&c, NULL, NULL);
			continue;
		}
		j = 0;
		bpf_object__for_each_program(it, tobj) {
			struct spec *si = &specs[j++];
			bool load = false;

			if (si->valid && !strcmp(bpf_program__name(it), sp->name)) {
				tprog = it;
				load = true;
			}
			if (si->valid && si->auxiliary && (si->mode_mask & PRIV))
				load = true;
			bpf_program__set_autoload(it, load);
		}
		if (!tprog) {
			add_feature(&c, "build_failed:program not found");
			emit_case(&c, NULL, NULL);
			bpf_object__close(tobj);
			continue;
		}
		bpf_program__set_flags(tprog, bpf_program__flags(tprog) | sp->prog_flags);
		err = bpf_object__prepare(tobj);
		if (err) {
			add_feature(&c, "build_failed:prepare %d", err);
			emit_case(&c, NULL, NULL);
			bpf_object__close(tobj);
			continue;
		}
		c.ptype = bpf_program__type(tprog);
		c.eat = bpf_program__expected_attach_type(tprog);
		c.pflags = bpf_program__flags(tprog);
		c.insns = bpf_program__insns(tprog);
		c.n = bpf_program__insn_cnt(tprog);
		if (sp->execute && !sp->expect_failure && (sp->mode_mask & PRIV)) {
			c.nruns = 1;
			c.runs[0].retval = sp->retval;
			c.runs[0].any = sp->retval == POINTER_VALUE;
			c.runs[0].dlen = TEST_DATA_LEN; /* zeros, as do_prog_test_run */
		}
		fa.obj = tobj;
		fa.btf = bpf_object__btf(tobj);
		emit_case(&c, fill_map, &fa);
		bpf_object__close(tobj);
	}
	fflush(stdout);
	return 0;
}
