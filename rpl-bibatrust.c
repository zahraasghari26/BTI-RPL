#include "contiki.h"
#include "net/routing/rpl-lite/rpl.h"
#include "net/routing/rpl-lite/rpl-dag.h"
#include "net/ipv6/uip.h"
#include "net/ipv6/uip-ds6.h"
#include "sys/log.h"

#define LOG_MODULE "BTI-RPL"
#define LOG_LEVEL LOG_LEVEL_DBG

#define BTI_TRUST_THRESHOLD 0.9
#define BTI_MAX_NODES 20
#define RPL_OCP_BIBATRUST 0xAB

/* Integrity levels */
#define INTEGRITY_UNVERIFIED 0
#define INTEGRITY_LOW 1
#define INTEGRITY_MEDIUM 2
#define INTEGRITY_HIGH 3

/* BTI node tracking */
typedef struct {
  const uip_ipaddr_t *ip;
  uint8_t integrity_level;
  float trust_score;
  uint16_t packets_forwarded;
  uint16_t packets_dropped;
  uint32_t parent_evaluations;
  uint32_t integrity_violations;
  uint32_t trust_rejections;
} bti_node_t;

static bti_node_t bti_table[BTI_MAX_NODES];
static int bti_count = 0;
static uint32_t total_evaluations = 0;
static uint32_t total_violations = 0;
static uint32_t total_rejections = 0;

/* Get node ID from IPv6 address */
static uint8_t ip_to_node_id(const uip_ipaddr_t *ip) {
  return ip->u8[15];
}

/* Assign static integrity level based on node ID */
static uint8_t get_integrity_level(const uip_ipaddr_t *ip) {
  uint8_t node_id = ip_to_node_id(ip);
  
  if(node_id == 1) return INTEGRITY_HIGH;        /* Root node */
  if(node_id == 2) return INTEGRITY_LOW;         /* Malicious */
  if(node_id == 3) return INTEGRITY_LOW;         /* Malicious */
  if(node_id == 4) return INTEGRITY_LOW;         /* Malicious */
  return INTEGRITY_MEDIUM;                        /* Legitimate nodes */
}

/* Assign static trust score based on node ID */
static float get_trust_score(const uip_ipaddr_t *ip) {
  uint8_t node_id = ip_to_node_id(ip);
  
  if(node_id == 2) return 0.4;  /* Low trust */
  if(node_id == 3) return 0.4;  /* Low trust */
  if(node_id == 4) return 0.4;  /* Low trust */
  return 0.9;                   /* High trust */
}

/* Get self integrity level */
static uint8_t get_self_integrity_level(void) {
  /* Get the node's own link-local address */
  uip_ds6_addr_t *addr = uip_ds6_get_link_local(-1);
  if(addr != NULL) {
    return get_integrity_level(&addr->ipaddr);
  }
  /* Fallback: return medium integrity if can't determine */
  return INTEGRITY_MEDIUM;
}

/* Find or create BTI table entry */
static bti_node_t* get_bti_entry(const uip_ipaddr_t *ip) {
  int i;
  
  /* Search existing entries */
  for(i = 0; i < bti_count; i++) {
    if(uip_ipaddr_cmp(bti_table[i].ip, ip)) {
      return &bti_table[i];
    }
  }
  
  /* Create new entry if space available */
  if(bti_count < BTI_MAX_NODES) {
    bti_table[bti_count].ip = ip;
    bti_table[bti_count].integrity_level = get_integrity_level(ip);
    bti_table[bti_count].trust_score = get_trust_score(ip);
    bti_table[bti_count].packets_forwarded = 0;
    bti_table[bti_count].packets_dropped = 0;
    bti_table[bti_count].parent_evaluations = 0;
    bti_table[bti_count].integrity_violations = 0;
    bti_table[bti_count].trust_rejections = 0;
    bti_count++;
    LOG_INFO("BTI-RPL: Created entry for Node %u (Integrity=L%u, Trust=%.2f)\n",
             ip_to_node_id(ip), 
             bti_table[bti_count - 1].integrity_level,
             bti_table[bti_count - 1].trust_score);
    return &bti_table[bti_count - 1];
  }
  
  LOG_WARN("BTI-RPL: Table full, cannot track more nodes\n");
  return NULL;
}

/* Log integrity violation */
static void log_integrity_violation(const uip_ipaddr_t *nbr_ip, 
                                     uint8_t self_level, 
                                     uint8_t nbr_level) {
  total_violations++;
  uip_ds6_addr_t *addr = uip_ds6_get_link_local(-1);
  if(addr != NULL) {
    LOG_WARN("BTI-RPL: INTEGRITY VIOLATION - Self(Node %u, L%u) attempted read-down to Neighbor(Node %u, L%u)\n",
             ip_to_node_id(&addr->ipaddr), self_level,
             ip_to_node_id(nbr_ip), nbr_level);
  }
}

/* Log trust rejection */
static void log_trust_rejection(const uip_ipaddr_t *nbr_ip, float trust) {
  total_rejections++;
  LOG_WARN("BTI-RPL: TRUST REJECTION - Node %u has insufficient trust (%.2f < %.2f)\n",
           ip_to_node_id(nbr_ip), trust, BTI_TRUST_THRESHOLD);
}

/* Log statistics periodically */
void bti_print_stats(void) {
  LOG_INFO("BTI-RPL: === Statistics ===\n");
  LOG_INFO("BTI-RPL: Total parent evaluations: %lu\n", (unsigned long)total_evaluations);
  LOG_INFO("BTI-RPL: Integrity violations: %lu (%.2f%%)\n", 
           (unsigned long)total_violations,
           total_evaluations > 0 ? (100.0 * total_violations / total_evaluations) : 0.0);
  LOG_INFO("BTI-RPL: Trust rejections: %lu (%.2f%%)\n",
           (unsigned long)total_rejections,
           total_evaluations > 0 ? (100.0 * total_rejections / total_evaluations) : 0.0);
  LOG_INFO("BTI-RPL: Tracked nodes: %d\n", bti_count);
  
  int i;
  for(i = 0; i < bti_count; i++) {
    LOG_INFO("BTI-RPL:   Node %u: Integrity=L%u, Trust=%.2f, Evals=%lu\n",
             ip_to_node_id(bti_table[i].ip),
             bti_table[i].integrity_level,
             bti_table[i].trust_score,
             (unsigned long)bti_table[i].parent_evaluations);
  }
}

/*---------------------------------------------------------------------------*/
/* RPL OBJECTIVE FUNCTION IMPLEMENTATION */
/*---------------------------------------------------------------------------*/

static void reset(void) {
  LOG_DBG("BTI-RPL: reset() called\n");
  LOG_INFO("BTI-RPL: Objective function RESET\n");
  bti_count = 0;
  total_evaluations = 0;
  total_violations = 0;
  total_rejections = 0;
}

static uint16_t nbr_link_metric(rpl_nbr_t *nbr) {
  const uip_ipaddr_t *ip = rpl_neighbor_get_ipaddr(nbr);
  LOG_DBG("BTI-RPL: nbr_link_metric() called for Node %u\n", ip_to_node_id(ip));
  return 128;
}

static int nbr_has_usable_link(rpl_nbr_t *nbr) {
  const uip_ipaddr_t *ip = rpl_neighbor_get_ipaddr(nbr);
  LOG_DBG("BTI-RPL: nbr_has_usable_link() called for Node %u\n", ip_to_node_id(ip));
  return 1;
}

static int nbr_is_acceptable_parent(rpl_nbr_t *nbr) {
  const uip_ipaddr_t *nbr_ip = rpl_neighbor_get_ipaddr(nbr);
  
  LOG_INFO("BTI-RPL: *** nbr_is_acceptable_parent() CALLED for Node %u ***\n", ip_to_node_id(nbr_ip));
  
  bti_node_t *entry = get_bti_entry(nbr_ip);
  
  if(entry == NULL) {
    LOG_WARN("BTI-RPL: Cannot track neighbor, table full - REJECTING\n");
    return 0;
  }
  
  /* Increment evaluation counter */
  entry->parent_evaluations++;
  total_evaluations++;
  
  /* Get integrity levels */
  uint8_t self_level = get_self_integrity_level();
  uint8_t nbr_level = entry->integrity_level;
  
  LOG_INFO("BTI-RPL: Evaluating Node %u as parent | Self: L%u | Neighbor: L%u | Trust: %.2f\n",
           ip_to_node_id(nbr_ip), self_level, nbr_level, entry->trust_score);
  
  /* BIBA RULE: No read-down - reject if neighbor has lower integrity */
  if(self_level > nbr_level) {
    entry->integrity_violations++;
    log_integrity_violation(nbr_ip, self_level, nbr_level);
    LOG_INFO("BTI-RPL: Node %u REJECTED (integrity: L%u < L%u) *** BIBA VIOLATION ***\n",
             ip_to_node_id(nbr_ip), nbr_level, self_level);
    return 0;  /* NOT ACCEPTABLE */
  }
  
  /* TRUST CHECK: Reject if trust below threshold */
  if(entry->trust_score < BTI_TRUST_THRESHOLD) {
    entry->trust_rejections++;
    log_trust_rejection(nbr_ip, entry->trust_score);
    LOG_INFO("BTI-RPL: Node %u REJECTED (trust: %.2f < %.2f) *** LOW TRUST ***\n",
             ip_to_node_id(nbr_ip), entry->trust_score, BTI_TRUST_THRESHOLD);
    return 0;  /* NOT ACCEPTABLE */
  }
  
  /* Parent passes all integrity and trust checks */
  LOG_INFO("BTI-RPL: Node %u ACCEPTED as parent *** PASSED ALL CHECKS ***\n", ip_to_node_id(nbr_ip));
  return 1;  /* ACCEPTABLE */
}

static uint16_t nbr_path_cost(rpl_nbr_t *nbr) {
  const uip_ipaddr_t *ip = rpl_neighbor_get_ipaddr(nbr);
  LOG_DBG("BTI-RPL: nbr_path_cost() called for Node %u\n", ip_to_node_id(ip));
  return nbr_link_metric(nbr);
}

static rpl_rank_t rank_via_nbr(rpl_nbr_t *nbr) {
  if(nbr == NULL) {
    LOG_DBG("BTI-RPL: rank_via_nbr() called with NULL neighbor\n");
    return RPL_INFINITE_RANK;
  }
  const uip_ipaddr_t *ip = rpl_neighbor_get_ipaddr(nbr);
  LOG_DBG("BTI-RPL: rank_via_nbr() called for Node %u\n", ip_to_node_id(ip));
  return nbr->rank + nbr_path_cost(nbr);
}

static rpl_nbr_t *best_parent(rpl_nbr_t *nbr1, rpl_nbr_t *nbr2) {
  LOG_DBG("BTI-RPL: best_parent() called\n");
  rpl_rank_t r1 = rank_via_nbr(nbr1);
  rpl_rank_t r2 = rank_via_nbr(nbr2);
  
  rpl_nbr_t *selected = (r1 < r2) ? nbr1 : nbr2;
  if(selected != NULL) {
    const uip_ipaddr_t *ip = rpl_neighbor_get_ipaddr(selected);
    LOG_INFO("BTI-RPL: best_parent() selected Node %u\n", ip_to_node_id(ip));
  }
  return selected;
}

static void update_metric_container(void) {
  LOG_DBG("BTI-RPL: update_metric_container() called\n");
  curr_instance.mc.type = RPL_DAG_MC_NONE;
}

/* Objective function structure */
const rpl_of_t rpl_of_bibatrust = {
  reset,
  nbr_link_metric,
  nbr_has_usable_link,
  nbr_is_acceptable_parent,
  nbr_path_cost,
  rank_via_nbr,
  best_parent,
  update_metric_container,
  RPL_OCP_BIBATRUST
};
