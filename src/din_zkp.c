#include "din/din_zkp.h"
#include "din/din_crypto.h"
#include <string.h>

#define DIN_ZKP_PRIME 2147483647ULL
#define DIN_ZKP_GEN 7ULL

static uint64_t din_zkp_mod_pow(uint64_t base, uint64_t exp, uint64_t mod)
{
    uint64_t res = 1ULL;
    base %= mod;
    while (exp > 0ULL)
    {
        if (exp & 1ULL) res = (res * base) % mod;
        base = (base * base) % mod;
        exp >>= 1;
    }
    return res;
}

static uint64_t din_zkp_hash_to_scalar(const din_hash256_t *h)
{
    uint64_t val = 0ULL;
    memcpy(&val, h->bytes, sizeof(uint64_t));
    return (val % (DIN_ZKP_PRIME - 2ULL)) + 1ULL;
}

static void din_zkp_compute_challenge(const din_zkp_verifying_key_t *vk, const din_zkp_proof_t *proof, din_hash256_t *out_challenge)
{
    uint8_t buf[96];
    memset(buf, 0, sizeof(buf));
    memcpy(buf, vk->vk_hash.bytes, DIN_HASH_LEN);
    memcpy(buf + 32, proof->score_commitment.bytes, DIN_HASH_LEN);
    memcpy(buf + 64, &proof->evaluator_id, sizeof(uint32_t));
    memcpy(buf + 68, &proof->participant_id, sizeof(uint32_t));
    memcpy(buf + 72, &proof->round_num, sizeof(uint32_t));
    memcpy(buf + 76, &proof->pi_a, sizeof(uint64_t));
    memcpy(buf + 84, &proof->pi_b, sizeof(uint64_t));
    din_sha256(buf, 92, out_challenge);
}

din_error_t din_zkp_setup(din_zkp_verifying_key_t *vk, const char *circuit_name)
{
    if (!vk || !circuit_name) return DIN_ERR_INVALID_PARAM;
    memset(vk, 0, sizeof(din_zkp_verifying_key_t));
    size_t len = strlen(circuit_name);
    din_sha256((const uint8_t *)circuit_name, len, &vk->circuit_id);
    vk->generator = DIN_ZKP_GEN;
    vk->modulus = DIN_ZKP_PRIME;
    uint8_t buf[DIN_HASH_LEN + 16];
    memcpy(buf, vk->circuit_id.bytes, DIN_HASH_LEN);
    memcpy(buf + DIN_HASH_LEN, &vk->generator, sizeof(uint64_t));
    memcpy(buf + DIN_HASH_LEN + 8, &vk->modulus, sizeof(uint64_t));
    din_sha256(buf, sizeof(buf), &vk->vk_hash);
    return DIN_OK;
}

din_error_t din_zkp_prove_score(const din_zkp_verifying_key_t *vk, uint32_t evaluator_id, uint32_t participant_id, uint32_t round_num, float score, uint32_t salt, din_zkp_proof_t *out_proof)
{
    if (!vk || !out_proof) return DIN_ERR_INVALID_PARAM;
    if (score < 0.0f) return DIN_ERR_INVALID_PARAM;

    memset(out_proof, 0, sizeof(din_zkp_proof_t));
    out_proof->evaluator_id = evaluator_id;
    out_proof->participant_id = participant_id;
    out_proof->round_num = round_num;
    out_proof->claimed_score = score;
    din_commit_score(score, salt, &out_proof->score_commitment);

    uint64_t witness = ((uint64_t)salt ^ (uint64_t)(score * 10000.0f)) % (vk->modulus - 1ULL);
    if (witness == 0ULL) witness = 1ULL;

    uint8_t nonce_seed[40];
    memcpy(nonce_seed, out_proof->score_commitment.bytes, DIN_HASH_LEN);
    memcpy(nonce_seed + DIN_HASH_LEN, &salt, sizeof(uint32_t));
    memcpy(nonce_seed + DIN_HASH_LEN + 4, &round_num, sizeof(uint32_t));
    din_hash256_t nonce_hash;
    din_sha256(nonce_seed, sizeof(nonce_seed), &nonce_hash);
    uint64_t r = din_zkp_hash_to_scalar(&nonce_hash) % (vk->modulus - 1ULL);

    out_proof->pi_a = din_zkp_mod_pow(vk->generator, witness, vk->modulus);
    out_proof->pi_b = din_zkp_mod_pow(vk->generator, r, vk->modulus);
    din_zkp_compute_challenge(vk, out_proof, &out_proof->challenge);
    uint64_t c = din_zkp_hash_to_scalar(&out_proof->challenge) % (vk->modulus - 1ULL);
    out_proof->pi_c = (r + (c * witness) % (vk->modulus - 1ULL)) % (vk->modulus - 1ULL);
    out_proof->verified = false;
    return DIN_OK;
}

bool din_zkp_verify_proof(const din_zkp_verifying_key_t *vk, din_zkp_proof_t *proof)
{
    if (!vk || !proof) return false;
    if (proof->claimed_score < 0.0f) return false;

    din_hash256_t expected_challenge;
    din_zkp_compute_challenge(vk, proof, &expected_challenge);
    if (memcmp(expected_challenge.bytes, proof->challenge.bytes, DIN_HASH_LEN) != 0)
    {
        proof->verified = false;
        return false;
    }

    uint64_t c = din_zkp_hash_to_scalar(&proof->challenge) % (vk->modulus - 1ULL);
    uint64_t lhs = din_zkp_mod_pow(vk->generator, proof->pi_c, vk->modulus);
    uint64_t rhs_term = din_zkp_mod_pow(proof->pi_a, c, vk->modulus);
    uint64_t rhs = (proof->pi_b * rhs_term) % vk->modulus;

    proof->verified = (lhs == rhs);
    return proof->verified;
}
