#include "din/din_governance.h"
#include "din/din_crypto.h"
#include <math.h>
#include <stdio.h>
#include <string.h>

static din_gov_voter_t *din_gov_find_voter(din_governance_engine_t *gov, const char *addr)
{
    for (uint32_t i = 0; i < gov->num_voters; ++i)
    {
        if (strcmp(gov->voters[i].address.str, addr) == 0) return &gov->voters[i];
    }
    return NULL;
}

static din_dpp_proposal_t *din_gov_find_proposal(din_governance_engine_t *gov, uint32_t proposal_id)
{
    for (uint32_t i = 0; i < gov->num_proposals; ++i)
    {
        if (gov->proposals[i].proposal_id == proposal_id) return &gov->proposals[i];
    }
    return NULL;
}

din_error_t din_gov_init(din_governance_engine_t *gov)
{
    if (!gov) return DIN_ERR_INVALID_PARAM;
    memset(gov, 0, sizeof(din_governance_engine_t));
    return DIN_OK;
}

din_error_t din_gov_register_voter(din_governance_engine_t *gov, const char *voter_addr, float voice_credits)
{
    if (!gov || !voter_addr || voice_credits < 0.0f) return DIN_ERR_INVALID_PARAM;
    if (din_gov_find_voter(gov, voter_addr) != NULL) return DIN_OK;
    if (gov->num_voters >= DIN_GOV_MAX_VOTERS) return DIN_ERR_OUT_OF_MEMORY;

    din_gov_voter_t *v = &gov->voters[gov->num_voters++];
    snprintf(v->address.str, DIN_ADDR_MAX_LEN, "%s", voter_addr);
    v->voice_credits = voice_credits;
    v->registered = true;
    return DIN_OK;
}

din_error_t din_gov_create_dpp(din_governance_engine_t *gov, const char *proposer_addr, const char *title, const char *git_diff_ref, float quorum_threshold, uint32_t *out_proposal_id)
{
    if (!gov || !proposer_addr || !title || !git_diff_ref || quorum_threshold <= 0.0f) return DIN_ERR_INVALID_PARAM;
    if (gov->num_proposals >= DIN_GOV_MAX_PROPOSALS) return DIN_ERR_OUT_OF_MEMORY;

    din_dpp_proposal_t *p = &gov->proposals[gov->num_proposals];
    memset(p, 0, sizeof(din_dpp_proposal_t));
    p->proposal_id = gov->num_proposals + 1;
    snprintf(p->title, DIN_GOV_TITLE_MAX, "%s", title);
    snprintf(p->proposer.str, DIN_ADDR_MAX_LEN, "%s", proposer_addr);
    din_sha256((const uint8_t *)git_diff_ref, strlen(git_diff_ref), &p->git_commit_hash);
    p->quorum_threshold = quorum_threshold;
    p->status = DIN_DPP_OPEN;
    gov->num_proposals++;

    if (out_proposal_id) *out_proposal_id = p->proposal_id;
    return DIN_OK;
}

din_error_t din_gov_cast_quadratic_vote(din_governance_engine_t *gov, uint32_t proposal_id, const char *voter_addr, float credits_to_spend, bool support)
{
    if (!gov || !voter_addr || credits_to_spend <= 0.0f) return DIN_ERR_INVALID_PARAM;
    din_dpp_proposal_t *p = din_gov_find_proposal(gov, proposal_id);
    if (!p) return DIN_ERR_NOT_FOUND;
    if (p->status != DIN_DPP_OPEN) return DIN_ERR_INVALID_STATE;

    din_gov_voter_t *v = din_gov_find_voter(gov, voter_addr);
    if (!v || !v->registered) return DIN_ERR_UNAUTHORIZED;
    if (v->voice_credits < credits_to_spend) return DIN_ERR_INSUFFICIENT_FUNDS;

    float quadratic_votes = sqrtf(credits_to_spend);
    v->voice_credits -= credits_to_spend;
    p->total_credits_spent += credits_to_spend;

    if (support) p->votes_for += quadratic_votes;
    else p->votes_against += quadratic_votes;

    return DIN_OK;
}

din_error_t din_gov_finalize_proposal(din_governance_engine_t *gov, uint32_t proposal_id, din_dpp_status_t *out_status)
{
    if (!gov) return DIN_ERR_INVALID_PARAM;
    din_dpp_proposal_t *p = din_gov_find_proposal(gov, proposal_id);
    if (!p) return DIN_ERR_NOT_FOUND;

    float total_votes = p->votes_for + p->votes_against;
    if (total_votes >= p->quorum_threshold && p->votes_for > p->votes_against)
    {
        p->status = DIN_DPP_PASSED;
    }
    else
    {
        p->status = DIN_DPP_REJECTED;
    }

    if (out_status) *out_status = p->status;
    return DIN_OK;
}
