// Inputs that make an nf_tables dump need a netlink attribute over 65535 bytes are refused when they are set,
// like Linux's attribute policies and xt_check_match / nft_set_elem_expr_alloc do (ADR 0087 U1). runsc took
// them and then panicked in nlmsg.PutAttr on the dump:
//   - table, chain and set names and user data over the NFT_*_MAXNAMELEN / NFT_USERDATA_MAXLEN cap: ERANGE
//   - an xt tcp match whose NFTA_MATCH_INFO is not XT_ALIGN(sizeof(struct xt_tcp)) bytes: EINVAL
//   - a NEWSET expression with a name over the cap: ERANGE; unknown: ENOENT; not stateful: EOPNOTSUPP
#include <linux/netfilter/nf_tables_compat.h>

#include "nft.h"

#define A_TABLE(m, seq, tab)                                                                     \
  do {                                                                                           \
    int o_ = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWTABLE), NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, seq++, 0); \
    nfb_str(m, NFTA_TABLE_NAME, tab);                                                            \
    nfb_msg_end(m, o_);                                                                          \
  } while (0)

static void long_name(char *buf, int n) {
  memset(buf, 'a', n);
  buf[n] = 0;
}

// A batch with the table, then one thing built by f.
static int run(const char *tab, void (*f)(nfb *, const char *, uint32_t *)) {
  static nfb m;
  uint32_t seq = 1;
  nfb_init(&m);
  NFT_BATCH_BEGIN(&m, seq++);
  A_TABLE(&m, seq, tab);
  f(&m, tab, &seq);
  NFT_BATCH_END(&m, seq++);
  return nft_send(&m);
}

static void nothing(nfb *m, const char *tab, uint32_t *seq) {}

static void chain_300(nfb *m, const char *tab, uint32_t *seq) {
  char name[301];
  long_name(name, 300);
  int o = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWCHAIN), NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, (*seq)++, 0);
  nfb_str(m, NFTA_CHAIN_TABLE, tab);
  nfb_str(m, NFTA_CHAIN_NAME, name);
  nfb_msg_end(m, o);
}

static void table_userdata_300(nfb *m, const char *tab, uint32_t *seq) {
  char ud[300];
  memset(ud, 'u', sizeof ud);
  int o = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWTABLE), NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, (*seq)++, 0);
  nfb_str(m, NFTA_TABLE_NAME, tab);
  nfb_attr(m, NFTA_TABLE_USERDATA, ud, sizeof ud);
  nfb_msg_end(m, o);
}

static void tcp_match(nfb *m, const char *tab, uint32_t *seq, int info_len) {
  char info[256] = {0};
  int o = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWCHAIN), NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, (*seq)++, 0);
  nfb_str(m, NFTA_CHAIN_TABLE, tab);
  nfb_str(m, NFTA_CHAIN_NAME, "c");
  nfb_msg_end(m, o);

  o = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWRULE), NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK, NFPROTO_IPV4, (*seq)++, 0);
  nfb_str(m, NFTA_RULE_TABLE, tab);
  nfb_str(m, NFTA_RULE_CHAIN, "c");
  int ex = nfb_nest(m, NFTA_RULE_EXPRESSIONS);
  int e = nfb_nest(m, NFTA_LIST_ELEM);
  nfb_str(m, NFTA_EXPR_NAME, "match");
  int d = nfb_nest(m, NFTA_EXPR_DATA);
  nfb_str(m, NFTA_MATCH_NAME, "tcp");
  nfb_be32(m, NFTA_MATCH_REV, 0);
  nfb_attr(m, NFTA_MATCH_INFO, info, info_len);
  nfb_nest_end(m, d);
  nfb_nest_end(m, e);
  nfb_nest_end(m, ex);
  // The protocol the rule is for, as nft's compat code sends it: xt_check_match wants tcp for a tcp match.
  int c = nfb_nest(m, NFTA_RULE_COMPAT);
  nfb_be32(m, NFTA_RULE_COMPAT_PROTO, IPPROTO_TCP);
  nfb_be32(m, NFTA_RULE_COMPAT_FLAGS, 0);
  nfb_nest_end(m, c);
  nfb_msg_end(m, o);
}
static void tcp_match_200(nfb *m, const char *tab, uint32_t *seq) { tcp_match(m, tab, seq, 200); }
static void tcp_match_16(nfb *m, const char *tab, uint32_t *seq) { tcp_match(m, tab, seq, 16); }

static void set_expr(nfb *m, const char *tab, uint32_t *seq, const char *expr, int cmp) {
  int o = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWSET), NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, (*seq)++, 0);
  nfb_str(m, NFTA_SET_TABLE, tab);
  nfb_str(m, NFTA_SET_NAME, "s");
  nfb_be32(m, NFTA_SET_KEY_LEN, 4);
  nfb_be32(m, NFTA_SET_ID, 1);
  nfb_be32(m, NFTA_SET_FLAGS, NFT_SET_EVAL);
  int x = nfb_nest(m, NFTA_SET_EXPR);
  nfb_str(m, NFTA_EXPR_NAME, expr);
  if (cmp) {
    // A valid cmp: the stateful check comes after the expression's own init, which refuses a bare one.
    int d = nfb_nest(m, NFTA_EXPR_DATA);
    uint32_t v = 1;
    nfb_be32(m, NFTA_CMP_SREG, NFT_REG32_00);
    nfb_be32(m, NFTA_CMP_OP, NFT_CMP_EQ);
    int dd = nfb_nest(m, NFTA_CMP_DATA);
    nfb_attr(m, NFTA_DATA_VALUE, &v, 4);
    nfb_nest_end(m, dd);
    nfb_nest_end(m, d);
  }
  nfb_nest_end(m, x);
  nfb_msg_end(m, o);
}
static void set_expr_300(nfb *m, const char *tab, uint32_t *seq) {
  char name[301];
  long_name(name, 300);
  set_expr(m, tab, seq, name, 0);
}
static void set_expr_unknown(nfb *m, const char *tab, uint32_t *seq) { set_expr(m, tab, seq, "nosuchexpr", 0); }
static void set_expr_cmp(nfb *m, const char *tab, uint32_t *seq) { set_expr(m, tab, seq, "cmp", 1); }

#define EXPECT(what, rc, want)                                                                    \
  do {                                                                                            \
    int r_ = (rc);                                                                                \
    printf("%s: %d (%s)\n", what, r_, r_ ? strerror(-r_) : "accepted");                          \
    CHECK(r_ == -(want), "%s: %d (%s), want %s", what, r_, r_ ? strerror(-r_) : "accepted", #want); \
  } while (0)

int main(void) {
  static nfb m;
  uint32_t seq = 1;
  nfb_init(&m);
  NFT_BATCH_BEGIN(&m, seq++);
  A_TABLE(&m, seq, "probe");
  NFT_BATCH_END(&m, seq++);
  int rc = nft_send(&m);
  if (rc != 0) SKIP("nf_tables unavailable: %d (%s)", rc, strerror(-rc));

  EXPECT("300-byte chain name", run("o1", chain_300), ERANGE);

  char name[301];
  long_name(name, 300);
  EXPECT("300-byte table name", run(name, nothing), ERANGE);
  EXPECT("300-byte table user data", run("o3", table_userdata_300), ERANGE);
  EXPECT("xt tcp match with 200 bytes of info", run("o4", tcp_match_200), EINVAL);
  EXPECT("set expression with a 300-byte name", run("o5", set_expr_300), ERANGE);
  EXPECT("set expression that does not exist", run("o6", set_expr_unknown), ENOENT);
  EXPECT("set expression that is not stateful", run("o7", set_expr_cmp), EOPNOTSUPP);

  // Informational: the same match with the right size (12 bytes of xt_tcp, aligned to 16).
  rc = run("o8", tcp_match_16);
  printf("xt tcp match with 16 bytes of info: %d (%s)\n", rc, rc ? strerror(-rc) : "accepted");
  PARITY_DONE();
}
