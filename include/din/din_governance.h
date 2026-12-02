#ifndef DIN_GOVERNANCE_H
#define DIN_GOVERNANCE_H

#include "din_types.h"

#define DIN_GOV_MAX_PROPOSALS 16
#define DIN_GOV_MAX_VOTERS 64
#define DIN_GOV_TITLE_MAX 64

typedef enum
{
    DIN_DPP_OPEN = 0,
    DIN_DPP_PASSED = 1,
    DIN_DPP_REJECTED = 2,
    DIN_DPP_EXECUTED = 3
} din_dpp_status_t;

typedef struct
{
    uint32_t proposal_id;
    char title[DIN_GOV_TITLE_MAX];
    din_addr_t proposer;
    din_hash256_t git_commit_hash;
    float votes_for;
    float votes_against;
    float total_credits_spent;
    float quorum_threshold;
    din_dpp_status_t status;
} din_dpp_proposal_t;

typedef struct
{
    din_addr_t address;
    float voice_credits;
    bool registered;
} din_gov_voter_t;

typedef struct
{
    uint32_t num_proposals;
    din_dpp_proposal_t proposals[DIN_GOV_MAX_PROPOSALS];
    uint32_t num_voters;
    din_gov_voter_t voters[DIN_GOV_MAX_VOTERS];
} din_governance_engine_t;

din_error_t din_gov_init(din_governance_engine_t *gov);
din_error_t din_gov_register_voter(din_governance_engine_t *gov, const char *voter_addr, float voice_credits);
din_error_t din_gov_create_dpp(din_governance_engine_t *gov, const char *proposer_addr, const char *title, const char *git_diff_ref, float quorum_threshold, uint32_t *out_proposal_id);
din_error_t din_gov_cast_quadratic_vote(din_governance_engine_t *gov, uint32_t proposal_id, const char *voter_addr, float credits_to_spend, bool support);
din_error_t din_gov_finalize_proposal(din_governance_engine_t *gov, uint32_t proposal_id, din_dpp_status_t *out_status);

#endif
