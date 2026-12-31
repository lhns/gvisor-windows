// A verdict map whose element goes to a chain that goes back is refused at commit (net/netfilter/nf_tables_api.c
// nft_chain_validate through nft_lookup_validate: the jump depth exceeds NFT_JUMP_STACK_SIZE). runsc followed
// only the jump and goto rules and accepted the cycle, and evaluating a packet then overflowed the Sentry stack
// (ADR 0087 R4; upstream 325c756d1). Linux fails the batch with ELOOP or EMLINK depending on the check that
// trips first; both are accepted here and the errno is printed. A chain pair without the cycle is accepted.
#include "nft.h"

// batch builds: table tab; base chain in the input hook (filter) jumping to A; A: meta mark -> reg, lookup the
// verdict map "vm" {1: goto B}; B: goto A if cycle, else accept.
static void build(nfb *m, const char *tab, int cycle) {
  uint32_t seq = 1;
  nfb_init(m);
  NFT_BATCH_BEGIN(m, seq++);
  int o;

  o = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWTABLE), NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, seq++, 0);
  nfb_str(m, NFTA_TABLE_NAME, tab);
  nfb_msg_end(m, o);

  o = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWCHAIN), NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, seq++, 0);
  nfb_str(m, NFTA_CHAIN_TABLE, tab);
  nfb_str(m, NFTA_CHAIN_NAME, "base");
  int h = nfb_nest(m, NFTA_CHAIN_HOOK);
  nfb_be32(m, NFTA_HOOK_HOOKNUM, NF_INET_LOCAL_IN);
  nfb_be32(m, NFTA_HOOK_PRIORITY, 0);
  nfb_nest_end(m, h);
  nfb_str(m, NFTA_CHAIN_TYPE, "filter");
  nfb_be32(m, NFTA_CHAIN_POLICY, NF_ACCEPT);
  nfb_msg_end(m, o);

  const char *names[] = {"A", "B"};
  for (int i = 0; i < 2; i++) {
    o = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWCHAIN), NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, seq++, 0);
    nfb_str(m, NFTA_CHAIN_TABLE, tab);
    nfb_str(m, NFTA_CHAIN_NAME, names[i]);
    nfb_msg_end(m, o);
  }

  // Verdict map: 4 byte keys, verdict data.
  o = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWSET), NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, seq++, 0);
  nfb_str(m, NFTA_SET_TABLE, tab);
  nfb_str(m, NFTA_SET_NAME, "vm");
  nfb_be32(m, NFTA_SET_KEY_LEN, 4);
  nfb_be32(m, NFTA_SET_ID, 1);
  nfb_be32(m, NFTA_SET_FLAGS, NFT_SET_MAP);
  nfb_be32(m, NFTA_SET_DATA_TYPE, NFT_DATA_VERDICT);
  nfb_msg_end(m, o);

  // Element: key 1 -> goto B.
  o = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWSETELEM), NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, seq++, 0);
  nfb_str(m, NFTA_SET_ELEM_LIST_TABLE, tab);
  nfb_str(m, NFTA_SET_ELEM_LIST_SET, "vm");
  int els = nfb_nest(m, NFTA_SET_ELEM_LIST_ELEMENTS);
  int el = nfb_nest(m, NFTA_LIST_ELEM);
  int key = nfb_nest(m, NFTA_SET_ELEM_KEY);
  uint32_t k = 1;
  nfb_attr(m, NFTA_DATA_VALUE, &k, 4);
  nfb_nest_end(m, key);
  int data = nfb_nest(m, NFTA_SET_ELEM_DATA);
  int vd = nfb_nest(m, NFTA_DATA_VERDICT);
  nfb_be32(m, NFTA_VERDICT_CODE, NFT_GOTO);
  nfb_str(m, NFTA_VERDICT_CHAIN, "B");
  nfb_nest_end(m, vd);
  nfb_nest_end(m, data);
  nfb_nest_end(m, el);
  nfb_nest_end(m, els);
  nfb_msg_end(m, o);

  // A: meta load mark -> reg32_00; lookup vm reg32_00 -> verdict.
  o = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWRULE), NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK, NFPROTO_IPV4, seq++, 0);
  nfb_str(m, NFTA_RULE_TABLE, tab);
  nfb_str(m, NFTA_RULE_CHAIN, "A");
  int ex = nfb_nest(m, NFTA_RULE_EXPRESSIONS);
  int e = nfb_nest(m, NFTA_LIST_ELEM);
  nfb_str(m, NFTA_EXPR_NAME, "meta");
  int d = nfb_nest(m, NFTA_EXPR_DATA);
  nfb_be32(m, NFTA_META_KEY, NFT_META_MARK);
  nfb_be32(m, NFTA_META_DREG, NFT_REG32_00);
  nfb_nest_end(m, d);
  nfb_nest_end(m, e);
  e = nfb_nest(m, NFTA_LIST_ELEM);
  nfb_str(m, NFTA_EXPR_NAME, "lookup");
  d = nfb_nest(m, NFTA_EXPR_DATA);
  nfb_str(m, NFTA_LOOKUP_SET, "vm");
  nfb_be32(m, NFTA_LOOKUP_SREG, NFT_REG32_00);
  nfb_be32(m, NFTA_LOOKUP_DREG, NFT_REG_VERDICT);
  nfb_nest_end(m, d);
  nfb_nest_end(m, e);
  nfb_nest_end(m, ex);
  nfb_msg_end(m, o);

  // B and base: an immediate verdict each.
  struct {
    const char *chain;
    int code;
    const char *target;
  } imm[] = {
      {"B", cycle ? NFT_GOTO : NF_ACCEPT, cycle ? "A" : NULL},
      {"base", NFT_JUMP, "A"},
  };
  for (int i = 0; i < 2; i++) {
    o = nfb_msg(m, NFT_MSG_TYPE(NFT_MSG_NEWRULE), NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK, NFPROTO_IPV4, seq++, 0);
    nfb_str(m, NFTA_RULE_TABLE, tab);
    nfb_str(m, NFTA_RULE_CHAIN, imm[i].chain);
    ex = nfb_nest(m, NFTA_RULE_EXPRESSIONS);
    e = nfb_nest(m, NFTA_LIST_ELEM);
    nfb_str(m, NFTA_EXPR_NAME, "immediate");
    d = nfb_nest(m, NFTA_EXPR_DATA);
    nfb_be32(m, NFTA_IMMEDIATE_DREG, NFT_REG_VERDICT);
    data = nfb_nest(m, NFTA_IMMEDIATE_DATA);
    vd = nfb_nest(m, NFTA_DATA_VERDICT);
    nfb_be32(m, NFTA_VERDICT_CODE, imm[i].code);
    if (imm[i].target) nfb_str(m, NFTA_VERDICT_CHAIN, imm[i].target);
    nfb_nest_end(m, vd);
    nfb_nest_end(m, data);
    nfb_nest_end(m, d);
    nfb_nest_end(m, e);
    nfb_nest_end(m, ex);
    nfb_msg_end(m, o);
  }
  NFT_BATCH_END(m, seq++);
}

int main(void) {
  static nfb m;
  // Probe: is nf_tables there?
  nfb_init(&m);
  NFT_BATCH_BEGIN(&m, 1);
  int o = nfb_msg(&m, NFT_MSG_TYPE(NFT_MSG_NEWTABLE), NLM_F_CREATE | NLM_F_ACK, NFPROTO_IPV4, 2, 0);
  nfb_str(&m, NFTA_TABLE_NAME, "probe");
  nfb_msg_end(&m, o);
  o = nfb_msg(&m, NFT_MSG_TYPE(NFT_MSG_DELTABLE), NLM_F_ACK, NFPROTO_IPV4, 3, 0);
  nfb_str(&m, NFTA_TABLE_NAME, "probe");
  nfb_msg_end(&m, o);
  NFT_BATCH_END(&m, 4);
  int rc = nft_send(&m);
  if (rc != 0) SKIP("nf_tables unavailable: %d (%s)", rc, strerror(-rc));

  // Control: the same chains without the cycle commit.
  build(&m, "ok", 0);
  rc = nft_send(&m);
  CHECK(rc == 0, "acyclic verdict map batch: errno %d (%s)", -rc, strerror(-rc));

  // The cycle is refused.
  build(&m, "loop", 1);
  rc = nft_send(&m);
  printf("cyclic verdict map batch: %d (%s)\n", rc, rc ? strerror(-rc) : "accepted");
  CHECK(rc == -ELOOP || rc == -EMLINK, "cyclic verdict map batch: %d (%s), want ELOOP or EMLINK", rc, rc ? strerror(-rc) : "accepted");
  PARITY_DONE();
}
