#include "din/din_rpc.h"
#include "din/din_crypto.h"
#include <stdio.h>
#include <string.h>

din_error_t din_rpc_init(din_rpc_client_t *client, const char *endpoint_url, uint64_t chain_id)
{
    if (!client || !endpoint_url) return DIN_ERR_INVALID_PARAM;
    memset(client, 0, sizeof(din_rpc_client_t));
    snprintf(client->endpoint_url, DIN_RPC_URL_MAX, "%s", endpoint_url);
    client->chain_id = chain_id;
    client->next_nonce = 0ULL;
    client->gas_price_wei = 20000000000ULL;
    client->block_number = 6500000ULL;
    client->connected = true;
    return DIN_OK;
}

din_error_t din_rpc_build_json_request(uint32_t req_id, const char *method, const char *params_json, char *out_json, size_t out_max)
{
    if (!method || !params_json || !out_json || out_max == 0) return DIN_ERR_INVALID_PARAM;
    int written = snprintf(out_json, out_max, "{\"jsonrpc\":\"2.0\",\"id\":%u,\"method\":\"%s\",\"params\":%s}", (unsigned int)req_id, method, params_json);
    if (written < 0 || (size_t)written >= out_max) return DIN_ERR_OUT_OF_MEMORY;
    return DIN_OK;
}

din_error_t din_rpc_sign_and_send_tx(din_rpc_client_t *client, const din_wallet_t *signer, const char *to_contract, uint64_t value_wei, const uint8_t *call_data, size_t data_len, din_rpc_tx_t *out_tx)
{
    if (!client || !signer || !to_contract || !out_tx) return DIN_ERR_INVALID_PARAM;
    if (!client->connected || data_len > sizeof(out_tx->call_data)) return DIN_ERR_INVALID_STATE;

    memset(out_tx, 0, sizeof(din_rpc_tx_t));
    out_tx->from = signer->address;
    snprintf(out_tx->to.str, DIN_ADDR_MAX_LEN, "%s", to_contract);
    out_tx->value_wei = value_wei;
    out_tx->nonce = client->next_nonce++;
    out_tx->gas_limit = 150000ULL;
    if (call_data && data_len > 0)
    {
        memcpy(out_tx->call_data, call_data, data_len);
        out_tx->call_data_len = data_len;
    }

    uint8_t raw_buf[256];
    size_t offset = 0;
    memcpy(raw_buf + offset, out_tx->from.str, DIN_ADDR_MAX_LEN);
    offset += DIN_ADDR_MAX_LEN;
    memcpy(raw_buf + offset, out_tx->to.str, DIN_ADDR_MAX_LEN);
    offset += DIN_ADDR_MAX_LEN;
    memcpy(raw_buf + offset, &client->chain_id, sizeof(uint64_t));
    offset += sizeof(uint64_t);
    memcpy(raw_buf + offset, &out_tx->nonce, sizeof(uint64_t));
    offset += sizeof(uint64_t);
    memcpy(raw_buf + offset, &out_tx->value_wei, sizeof(uint64_t));
    offset += sizeof(uint64_t);
    if (data_len > 0)
    {
        memcpy(raw_buf + offset, out_tx->call_data, data_len);
        offset += data_len;
    }

    din_error_t err = din_wallet_sign_data(signer, raw_buf, offset, &out_tx->signature);
    if (err != DIN_OK) return err;

    din_hash256_t tx_digest;
    char hex[65];
    din_sha256(out_tx->signature.bytes, DIN_HASH_LEN, &tx_digest);
    din_hash_to_hex(&tx_digest, hex);
    snprintf(out_tx->tx_hash, DIN_RPC_TX_HASH_LEN, "0x%s", hex);
    client->block_number++;
    out_tx->confirmed = true;
    return DIN_OK;
}

din_error_t din_rpc_submit_cid_onchain(din_rpc_client_t *client, const din_wallet_t *signer, const char *coordinator_contract, uint32_t round_num, const din_cid_t *model_cid, din_rpc_tx_t *out_tx)
{
    if (!client || !signer || !coordinator_contract || !model_cid || !out_tx) return DIN_ERR_INVALID_PARAM;
    uint8_t abi_payload[72];
    memset(abi_payload, 0, sizeof(abi_payload));
    abi_payload[0] = 0xa9;
    abi_payload[1] = 0x05;
    abi_payload[2] = 0x9c;
    abi_payload[3] = 0xbb;
    memcpy(abi_payload + 4, &round_num, sizeof(uint32_t));
    memcpy(abi_payload + 8, model_cid->str, DIN_CID_MAX_LEN);
    return din_rpc_sign_and_send_tx(client, signer, coordinator_contract, 0ULL, abi_payload, sizeof(abi_payload), out_tx);
}
