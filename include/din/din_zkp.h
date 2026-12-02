#ifndef DIN_ZKP_H
#define DIN_ZKP_H

#include "din_types.h"

typedef struct
{
    din_hash256_t circuit_id;
    uint64_t generator;
    uint64_t modulus;
    din_hash256_t vk_hash;
} din_zkp_verifying_key_t;

typedef struct
{
    uint32_t evaluator_id;
    uint32_t participant_id;
    uint32_t round_num;
    din_hash256_t score_commitment;
    float claimed_score;
    uint64_t pi_a;
    uint64_t pi_b;
    uint64_t pi_c;
    din_hash256_t challenge;
    bool verified;
} din_zkp_proof_t;

din_error_t din_zkp_setup(din_zkp_verifying_key_t *vk, const char *circuit_name);
din_error_t din_zkp_prove_score(const din_zkp_verifying_key_t *vk, uint32_t evaluator_id, uint32_t participant_id, uint32_t round_num, float score, uint32_t salt, din_zkp_proof_t *out_proof);
bool din_zkp_verify_proof(const din_zkp_verifying_key_t *vk, din_zkp_proof_t *proof);

#endif
