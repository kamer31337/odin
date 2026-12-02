#ifndef DIN_P2P_H
#define DIN_P2P_H

#include "din_types.h"

#define DIN_P2P_MAX_PEERS 32
#define DIN_P2P_MAX_TOPICS 16
#define DIN_P2P_MAX_QUEUE 64
#define DIN_P2P_PEER_ID_LEN 64
#define DIN_P2P_MULTIADDR_LEN 96
#define DIN_P2P_TOPIC_LEN 48
#define DIN_P2P_PAYLOAD_MAX 512

typedef struct
{
    char peer_id[DIN_P2P_PEER_ID_LEN];
    char multiaddr[DIN_P2P_MULTIADDR_LEN];
    din_role_t role;
    bool connected;
    uint64_t last_seen_ms;
} din_p2p_peer_t;

typedef struct
{
    char sender_id[DIN_P2P_PEER_ID_LEN];
    char topic[DIN_P2P_TOPIC_LEN];
    uint8_t payload[DIN_P2P_PAYLOAD_MAX];
    size_t payload_len;
    din_hash256_t msg_id;
    uint64_t seq_no;
} din_p2p_message_t;

typedef struct
{
    char local_peer_id[DIN_P2P_PEER_ID_LEN];
    char listen_multiaddr[DIN_P2P_MULTIADDR_LEN];
    din_role_t local_role;
    bool running;
    uint32_t num_peers;
    din_p2p_peer_t peers[DIN_P2P_MAX_PEERS];
    uint32_t num_topics;
    char topics[DIN_P2P_MAX_TOPICS][DIN_P2P_TOPIC_LEN];
    uint32_t inbox_count;
    din_p2p_message_t inbox[DIN_P2P_MAX_QUEUE];
    uint64_t tx_seq;
} din_p2p_node_t;

din_error_t din_p2p_init(din_p2p_node_t *node, const char *listen_ip, uint16_t port, din_role_t role, const uint8_t *pub_key, size_t key_len);
din_error_t din_p2p_connect_peer(din_p2p_node_t *node, const char *peer_id, const char *multiaddr, din_role_t role);
din_error_t din_p2p_subscribe(din_p2p_node_t *node, const char *topic);
din_error_t din_p2p_publish(din_p2p_node_t *sender, din_p2p_node_t *network_nodes, uint32_t num_nodes, const char *topic, const uint8_t *payload, size_t len);
din_error_t din_p2p_poll_message(din_p2p_node_t *node, din_p2p_message_t *out_msg);
void din_p2p_shutdown(din_p2p_node_t *node);

#endif
