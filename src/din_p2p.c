#include "din/din_p2p.h"
#include "din/din_crypto.h"
#include <stdio.h>
#include <string.h>

static bool din_p2p_is_subscribed(const din_p2p_node_t *node, const char *topic)
{
    for (uint32_t i = 0; i < node->num_topics; ++i)
    {
        if (strcmp(node->topics[i], topic) == 0) return true;
    }
    return false;
}

din_error_t din_p2p_init(din_p2p_node_t *node, const char *listen_ip, uint16_t port, din_role_t role, const uint8_t *pub_key, size_t key_len)
{
    if (!node || !listen_ip || !pub_key || key_len == 0) return DIN_ERR_INVALID_PARAM;
    memset(node, 0, sizeof(din_p2p_node_t));

    din_hash256_t h;
    char hex[65];
    din_sha256(pub_key, key_len, &h);
    din_hash_to_hex(&h, hex);

    snprintf(node->local_peer_id, DIN_P2P_PEER_ID_LEN, "12D3KooW%.24s", hex);
    snprintf(node->listen_multiaddr, DIN_P2P_MULTIADDR_LEN, "/ip4/%s/tcp/%u/p2p/%s", listen_ip, (unsigned int)port, node->local_peer_id);
    node->local_role = role;
    node->running = true;
    node->tx_seq = 1ULL;
    return DIN_OK;
}

din_error_t din_p2p_connect_peer(din_p2p_node_t *node, const char *peer_id, const char *multiaddr, din_role_t role)
{
    if (!node || !peer_id || !multiaddr) return DIN_ERR_INVALID_PARAM;
    if (!node->running) return DIN_ERR_INVALID_STATE;
    if (node->num_peers >= DIN_P2P_MAX_PEERS) return DIN_ERR_OUT_OF_MEMORY;

    for (uint32_t i = 0; i < node->num_peers; ++i)
    {
        if (strcmp(node->peers[i].peer_id, peer_id) == 0)
        {
            node->peers[i].connected = true;
            return DIN_OK;
        }
    }

    din_p2p_peer_t *p = &node->peers[node->num_peers++];
    snprintf(p->peer_id, DIN_P2P_PEER_ID_LEN, "%s", peer_id);
    snprintf(p->multiaddr, DIN_P2P_MULTIADDR_LEN, "%s", multiaddr);
    p->role = role;
    p->connected = true;
    p->last_seen_ms = 1000ULL;
    return DIN_OK;
}

din_error_t din_p2p_subscribe(din_p2p_node_t *node, const char *topic)
{
    if (!node || !topic) return DIN_ERR_INVALID_PARAM;
    if (!node->running) return DIN_ERR_INVALID_STATE;
    if (din_p2p_is_subscribed(node, topic)) return DIN_OK;
    if (node->num_topics >= DIN_P2P_MAX_TOPICS) return DIN_ERR_OUT_OF_MEMORY;

    snprintf(node->topics[node->num_topics++], DIN_P2P_TOPIC_LEN, "%s", topic);
    return DIN_OK;
}

din_error_t din_p2p_publish(din_p2p_node_t *sender, din_p2p_node_t *network_nodes, uint32_t num_nodes, const char *topic, const uint8_t *payload, size_t len)
{
    if (!sender || !network_nodes || !topic || !payload) return DIN_ERR_INVALID_PARAM;
    if (!sender->running || len > DIN_P2P_PAYLOAD_MAX) return DIN_ERR_INVALID_PARAM;

    din_p2p_message_t msg;
    memset(&msg, 0, sizeof(din_p2p_message_t));
    snprintf(msg.sender_id, DIN_P2P_PEER_ID_LEN, "%s", sender->local_peer_id);
    snprintf(msg.topic, DIN_P2P_TOPIC_LEN, "%s", topic);
    memcpy(msg.payload, payload, len);
    msg.payload_len = len;
    msg.seq_no = sender->tx_seq++;
    din_sha256(payload, len, &msg.msg_id);

    for (uint32_t i = 0; i < num_nodes; ++i)
    {
        din_p2p_node_t *target = &network_nodes[i];
        if (!target->running) continue;
        if (strcmp(target->local_peer_id, sender->local_peer_id) == 0) continue;
        if (!din_p2p_is_subscribed(target, topic)) continue;
        if (target->inbox_count < DIN_P2P_MAX_QUEUE)
        {
            target->inbox[target->inbox_count++] = msg;
        }
    }
    return DIN_OK;
}

din_error_t din_p2p_poll_message(din_p2p_node_t *node, din_p2p_message_t *out_msg)
{
    if (!node || !out_msg) return DIN_ERR_INVALID_PARAM;
    if (node->inbox_count == 0) return DIN_ERR_NOT_FOUND;

    *out_msg = node->inbox[0];
    for (uint32_t i = 1; i < node->inbox_count; ++i)
    {
        node->inbox[i - 1] = node->inbox[i];
    }
    node->inbox_count--;
    return DIN_OK;
}

void din_p2p_shutdown(din_p2p_node_t *node)
{
    if (!node) return;
    memset(node, 0, sizeof(din_p2p_node_t));
}
