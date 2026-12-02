#include "din/din_tee.h"
#include "din/din_crypto.h"
#include <string.h>

static void din_tee_derive_measurement(din_tee_backend_t backend, uint32_t enclave_id, const char *tag, din_hash256_t *out_hash)
{
    uint8_t buf[64];
    size_t tag_len = strlen(tag);
    if (tag_len > 48) tag_len = 48;
    memset(buf, 0, sizeof(buf));
    buf[0] = (uint8_t)backend;
    memcpy(buf + 4, &enclave_id, sizeof(uint32_t));
    memcpy(buf + 8, tag, tag_len);
    din_sha256(buf, 8 + tag_len, out_hash);
}

static void din_tee_sign_quote(const din_tee_quote_t *quote, din_hash256_t *out_sig)
{
    uint8_t payload[144];
    memset(payload, 0, sizeof(payload));
    payload[0] = (uint8_t)quote->backend;
    memcpy(payload + 4, &quote->enclave_id, sizeof(uint32_t));
    memcpy(payload + 8, quote->mr_enclave.bytes, DIN_HASH_LEN);
    memcpy(payload + 40, quote->mr_signer.bytes, DIN_HASH_LEN);
    memcpy(payload + 72, quote->report_data.bytes, DIN_HASH_LEN);
    memcpy(payload + 104, quote->nonce.bytes, DIN_HASH_LEN);
    memcpy(payload + 136, &quote->evaluated_score, sizeof(float));
    din_sha256(payload, sizeof(payload), out_sig);
}

din_error_t din_tee_init_enclave(din_tee_enclave_t *enclave, din_tee_backend_t backend, uint32_t enclave_id)
{
    if (!enclave) return DIN_ERR_INVALID_PARAM;
    memset(enclave, 0, sizeof(din_tee_enclave_t));
    enclave->backend = backend;
    enclave->enclave_id = enclave_id;
    din_tee_derive_measurement(backend, enclave_id, "DIN_MR_ENCLAVE_V1", &enclave->mr_enclave);
    din_tee_derive_measurement(backend, enclave_id, "DIN_MR_SIGNER_V1", &enclave->mr_signer);
    din_tee_derive_measurement(backend, enclave_id, "DIN_SEALING_KEY_V1", &enclave->sealing_key);
    enclave->initialized = true;
    enclave->attested = true;
    enclave->dataset_sealed = false;
    return DIN_OK;
}

din_error_t din_tee_seal_control_dataset(din_tee_enclave_t *enclave, const din_control_dataset_t *cds)
{
    if (!enclave || !cds) return DIN_ERR_INVALID_PARAM;
    if (!enclave->initialized) return DIN_ERR_INVALID_STATE;
    memcpy(&enclave->sealed_dataset, cds, sizeof(din_control_dataset_t));
    enclave->sealed_dataset.is_encrypted = true;
    enclave->dataset_sealed = true;
    return DIN_OK;
}

din_error_t din_tee_evaluate_in_enclave(const din_tee_enclave_t *enclave, const din_model_t *model, const din_hash256_t *nonce, din_tee_quote_t *out_quote)
{
    if (!enclave || !model || !nonce || !out_quote) return DIN_ERR_INVALID_PARAM;
    if (!enclave->initialized || !enclave->dataset_sealed) return DIN_ERR_INVALID_STATE;

    float score = 0.0f;
    din_error_t err = din_auditing_evaluate_model(model, &enclave->sealed_dataset, &score);
    if (err != DIN_OK) return err;

    memset(out_quote, 0, sizeof(din_tee_quote_t));
    out_quote->backend = enclave->backend;
    out_quote->enclave_id = enclave->enclave_id;
    out_quote->mr_enclave = enclave->mr_enclave;
    out_quote->mr_signer = enclave->mr_signer;
    out_quote->nonce = *nonce;
    out_quote->evaluated_score = score;

    uint8_t report_buf[sizeof(float) + DIN_HASH_LEN];
    memcpy(report_buf, &score, sizeof(float));
    memcpy(report_buf + sizeof(float), enclave->sealing_key.bytes, DIN_HASH_LEN);
    din_sha256(report_buf, sizeof(report_buf), &out_quote->report_data);

    din_tee_sign_quote(out_quote, &out_quote->quote_signature);
    out_quote->valid = true;
    return DIN_OK;
}

bool din_tee_verify_quote(const din_tee_quote_t *quote, const din_hash256_t *expected_mr_enclave, const din_hash256_t *expected_nonce)
{
    if (!quote || !quote->valid) return false;
    if (expected_mr_enclave && memcmp(quote->mr_enclave.bytes, expected_mr_enclave->bytes, DIN_HASH_LEN) != 0) return false;
    if (expected_nonce && memcmp(quote->nonce.bytes, expected_nonce->bytes, DIN_HASH_LEN) != 0) return false;
    din_hash256_t expected_sig;
    din_tee_sign_quote(quote, &expected_sig);
    return memcmp(expected_sig.bytes, quote->quote_signature.bytes, DIN_HASH_LEN) == 0;
}

void din_tee_destroy_enclave(din_tee_enclave_t *enclave)
{
    if (!enclave) return;
    memset(enclave, 0, sizeof(din_tee_enclave_t));
}
