#ifndef DIN_RPC_H
#define DIN_RPC_H

#include "din_types.h"
#include "din_wallet.h"

#define DIN_RPC_URL_MAX 128
#define DIN_RPC_JSON_MAX 512
#define DIN_RPC_TX_HASH_LEN 68

typedef struct
{
    char endpoint_url[DIN_RPC_URL_MAX];
    uint64_t chain_id;
    uint64_t next_nonce;
    uint64_t gas_price_wei;
    uint64_t block_number;
    bool connected;
} din_rpc_client_t;

typedef struct
{
    din_addr_t from;
    din_addr_t to;
    uint64_t value_wei;
    uint64_t nonce;
    uint64_t gas_limit;
    uint8_t call_data[128];
    size_t call_data_len;
    din_hash256_t signature;
    char tx_hash[DIN_RPC_TX_HASH_LEN];
    bool confirmed;
} din_rpc_tx_t;

din_error_t din_rpc_init(din_rpc_client_t *client, const char *endpoint_url, uint64_t chain_id);
din_error_t din_rpc_build_json_request(uint32_t req_id, const char *method, const char *params_json, char *out_json, size_t out_max);
din_error_t din_rpc_sign_and_send_tx(din_rpc_client_t *client, const din_wallet_t *signer, const char *to_contract, uint64_t value_wei, const uint8_t *call_data, size_t data_len, din_rpc_tx_t *out_tx);
din_error_t din_rpc_submit_cid_onchain(din_rpc_client_t *client, const din_wallet_t *signer, const char *coordinator_contract, uint32_t round_num, const din_cid_t *model_cid, din_rpc_tx_t *out_tx);

#endif
