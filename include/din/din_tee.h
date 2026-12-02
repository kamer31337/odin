#ifndef DIN_TEE_H
#define DIN_TEE_H

#include "din_types.h"
#include "din_model.h"
#include "din_auditing.h"

typedef enum
{
    DIN_TEE_BACKEND_SIM = 0,
    DIN_TEE_BACKEND_SGX = 1,
    DIN_TEE_BACKEND_SEV = 2
} din_tee_backend_t;

typedef struct
{
    din_tee_backend_t backend;
    uint32_t enclave_id;
    din_hash256_t mr_enclave;
    din_hash256_t mr_signer;
    din_hash256_t sealing_key;
    bool initialized;
    bool attested;
    bool dataset_sealed;
    din_control_dataset_t sealed_dataset;
} din_tee_enclave_t;

typedef struct
{
    din_tee_backend_t backend;
    uint32_t enclave_id;
    din_hash256_t mr_enclave;
    din_hash256_t mr_signer;
    din_hash256_t report_data;
    din_hash256_t nonce;
    din_hash256_t quote_signature;
    float evaluated_score;
    bool valid;
} din_tee_quote_t;

din_error_t din_tee_init_enclave(din_tee_enclave_t *enclave, din_tee_backend_t backend, uint32_t enclave_id);
din_error_t din_tee_seal_control_dataset(din_tee_enclave_t *enclave, const din_control_dataset_t *cds);
din_error_t din_tee_evaluate_in_enclave(const din_tee_enclave_t *enclave, const din_model_t *model, const din_hash256_t *nonce, din_tee_quote_t *out_quote);
bool din_tee_verify_quote(const din_tee_quote_t *quote, const din_hash256_t *expected_mr_enclave, const din_hash256_t *expected_nonce);
void din_tee_destroy_enclave(din_tee_enclave_t *enclave);

#endif
