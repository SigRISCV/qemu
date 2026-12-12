/*
 * CrypDom ISA Extension (xcrypdom0p1) runtime helpers
 */

#include "qemu/osdep.h"
#include "cpu.h"
#include "exec/helper-proto.h"
#include "accel/tcg/cpu-ldst.h"
#include "target/riscv/cpu_bits.h"
#include "target/riscv/qarmav2.h"

static inline uint64_t crypdom_xoshiro_rotl(uint64_t x, int k)
{
    return (x << k) | (x >> (64 - k));
}

static uint64_t crypdom_xoshiro_next(CPURISCVState *env)
{
    uint64_t *s = env->cd_prng;
    if ((s[0] | s[1] | s[2] | s[3]) == 0) {
        s[0] = 0x517cc1b727220a95ULL;
        s[1] = 0x9e3779b97f4a7c15ULL;
        s[2] = 0xbf58476d1ce4e5b9ULL;
        s[3] = 0x94d049bb133111ebULL;
    }
    const uint64_t result = crypdom_xoshiro_rotl(s[1] * 5, 7) * 9;
    const uint64_t t = s[1] << 17;

    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = crypdom_xoshiro_rotl(s[3], 45);
    return result;
}

static uint32_t crypdom_sample_oid(CPURISCVState *env)
{
    uint32_t oid;
    do {
        oid = (uint32_t)(crypdom_xoshiro_next(env) & CRYPDOM_SR_OID_MASK);
    } while (oid == 0);
    return oid;
}

static G_NORETURN void crypdom_raise_fault(CPURISCVState *env,
                                           target_ulong tval,
                                           uintptr_t ra,
                                           const char *reason)
{
    const RISCVCPUConfig *cfg = riscv_cpu_cfg(env);
    if (cfg->crypdom_trace_faults) {
        fprintf(stderr,
                "[CRYPDOM FAULT] pc=0x%" PRIx64 " priv=%d cdcsr=0x%" PRIx64
                " tval=0x%" PRIx64 " reason=%s\n",
                (uint64_t)env->pc, (int)env->priv, (uint64_t)env->cdcsr,
                (uint64_t)tval, reason);
    }
    env->crypdom_fault_tval = tval;
    riscv_raise_exception(env, RISCV_EXCP_CRYPDOM_FAULT, ra);
}

static inline void crypdom_check_align8(CPURISCVState *env, target_ulong ea,
                                        bool is_store, uintptr_t ra)
{
    if ((ea & 7) != 0) {
        env->badaddr = ea;
        riscv_raise_exception(env,
                              is_store ? RISCV_EXCP_STORE_AMO_ADDR_MIS
                                       : RISCV_EXCP_LOAD_ADDR_MIS,
                              ra);
    }
}

static inline void crypdom_get_key_and_oid(CPURISCVState *env, uint32_t rs1_idx,
                                           target_ulong ea, uintptr_t ra,
                                           uint64_t *kh, uint64_t *kl,
                                           uint32_t *oid)
{
    if (env->priv == PRV_U) {
        if (!(env->cdcsr & CDCSR_EN)) {
            crypdom_raise_fault(env, ea, ra, "field-domain access with CDCSR.EN==0");
        }
        uint32_t base_sr = env->gpr_sr[rs1_idx];
        uint32_t base_oid = base_sr & CRYPDOM_SR_OID_MASK;
        if (!(base_sr & CRYPDOM_SR_VALID) || base_oid == 0) {
            crypdom_raise_fault(env, ea, ra, "invalid base ShadowReg (V==0 or OID==0)");
        }
        *oid = base_oid;
        *kl = env->skey[0];
        *kh = env->skey[1];
    } else {
        *oid = 0;
        *kl = env->mkey[0];
        *kh = env->mkey[1];
    }
}

static inline int crypdom_rounds(CPURISCVState *env)
{
    uint8_t r = riscv_cpu_cfg(env)->crypdom_rounds;
    return (r == 3 || r == 6 || r == 9) ? (int)r : 9;
}

static inline uint64_t crypdom_enc(CPURISCVState *env, uint64_t plain,
                                   uint8_t form_r, uint32_t oid, uint8_t fid,
                                   uint64_t ea, uint64_t kh, uint64_t kl)
{
    if (form_r == 1 && plain == 0) {
        return 0;
    }
    if (riscv_cpu_cfg(env)->crypdom_bypass_cipher) {
        return plain;
    }
    uint64_t th, tl;
    uint8_t tweak_r = riscv_cpu_cfg(env)->crypdom_no_r ? 0 : form_r;
    crypdom_build_tweak(tweak_r, oid, fid, ea, &th, &tl);
    return qarmav2_64_128(plain, kh, kl, th, tl, crypdom_rounds(env), 1);
}

static inline uint64_t crypdom_dec(CPURISCVState *env, uint64_t cipher,
                                   uint8_t form_r, uint32_t oid, uint8_t fid,
                                   uint64_t ea, uint64_t kh, uint64_t kl)
{
    if (form_r == 1 && cipher == 0) {
        return 0;
    }
    if (riscv_cpu_cfg(env)->crypdom_bypass_cipher) {
        return cipher;
    }
    uint64_t th, tl;
    uint8_t tweak_r = riscv_cpu_cfg(env)->crypdom_no_r ? 0 : form_r;
    crypdom_build_tweak(tweak_r, oid, fid, ea, &th, &tl);
    return qarmav2_64_128(cipher, kh, kl, th, tl, crypdom_rounds(env), 0);
}

static inline int64_t crypdom_decode_scaled_off(int32_t imm12)
{
    /* imm[11:3] is a 9-bit signed 8-byte scaled offset */
    int32_t off9 = imm12 >> 3;
    return ((int64_t)off9) << 3;
}

static inline target_ulong crypdom_sext39(uint64_t v)
{
    return (target_ulong)(((int64_t)(v << 25)) >> 25);
}

target_ulong HELPER(crypdom_lf_d)(CPURISCVState *env, target_ulong rs1_val,
                                  int32_t imm12, uint32_t rs1_idx,
                                  uint32_t rd_idx)
{
    uintptr_t ra = GETPC();
    uint8_t fid = (uint8_t)(imm12 & 0x7);
    target_ulong ea = rs1_val + crypdom_decode_scaled_off(imm12);

    crypdom_check_align8(env, ea, false, ra);

    uint64_t kh, kl;
    uint32_t oid;
    crypdom_get_key_and_oid(env, rs1_idx, ea, ra, &kh, &kl, &oid);

    uint64_t ct = cpu_ldq_data_ra(env, ea, ra);
    uint64_t pt = crypdom_dec(env, ct, 0, oid, fid, ea, kh, kl);

    if (env->priv == PRV_U && rd_idx != 0) {
        env->gpr_sr[rd_idx] = 0;
    }
    return (target_ulong)pt;
}

target_ulong HELPER(crypdom_lf_c)(CPURISCVState *env, target_ulong rs1_val,
                                  int32_t imm12, uint32_t rs1_idx,
                                  uint32_t rd_idx)
{
    uintptr_t ra = GETPC();
    uint8_t fid = (uint8_t)(imm12 & 0x7);
    target_ulong ea = rs1_val + crypdom_decode_scaled_off(imm12);

    crypdom_check_align8(env, ea, false, ra);

    uint64_t kh, kl;
    uint32_t oid;
    crypdom_get_key_and_oid(env, rs1_idx, ea, ra, &kh, &kl, &oid);

    uint64_t ct = cpu_ldq_data_ra(env, ea, ra);
    uint64_t pt = crypdom_dec(env, ct, 1, oid, fid, ea, kh, kl);

    if (env->priv == PRV_U) {
        uint32_t new_oid = (uint32_t)((pt >> CRYPDOM_VA_BITS) & CRYPDOM_SR_OID_MASK);
        target_ulong addr = crypdom_sext39(pt);
        if (rd_idx != 0) {
            env->gpr_sr[rd_idx] = (new_oid != 0) ? (CRYPDOM_SR_VALID | new_oid) : 0;
        }
        return addr;
    }
    return (target_ulong)pt;
}

void HELPER(crypdom_sf_d)(CPURISCVState *env, target_ulong rs1_val,
                          target_ulong rs2_val, int32_t imm12,
                          uint32_t rs1_idx, uint32_t rs2_idx)
{
    uintptr_t ra = GETPC();
    uint8_t fid = (uint8_t)(imm12 & 0x7);
    target_ulong ea = rs1_val + crypdom_decode_scaled_off(imm12);

    crypdom_check_align8(env, ea, true, ra);

    uint64_t kh, kl;
    uint32_t oid;
    crypdom_get_key_and_oid(env, rs1_idx, ea, ra, &kh, &kl, &oid);

    if (env->priv == PRV_U && (env->gpr_sr[rs2_idx] & CRYPDOM_SR_VALID)) {
        crypdom_raise_fault(env, ea, ra, "sf.d source register has V==1");
    }

    uint64_t ct = crypdom_enc(env, (uint64_t)rs2_val, 0, oid, fid, ea, kh, kl);
    cpu_stq_data_ra(env, ea, ct, ra);
}

void HELPER(crypdom_sf_c)(CPURISCVState *env, target_ulong rs1_val,
                          target_ulong rs2_val, int32_t imm12,
                          uint32_t rs1_idx, uint32_t rs2_idx)
{
    uintptr_t ra = GETPC();
    uint8_t fid = (uint8_t)(imm12 & 0x7);
    target_ulong ea = rs1_val + crypdom_decode_scaled_off(imm12);

    crypdom_check_align8(env, ea, true, ra);

    uint64_t kh, kl;
    uint32_t oid;
    crypdom_get_key_and_oid(env, rs1_idx, ea, ra, &kh, &kl, &oid);

    uint64_t plain;
    if (env->priv == PRV_U) {
        uint32_t val_sr = env->gpr_sr[rs2_idx];
        if (val_sr & CRYPDOM_SR_VALID) {
            uint32_t val_oid = val_sr & CRYPDOM_SR_OID_MASK;
            if (val_oid == 0) {
                crypdom_raise_fault(env, ea, ra, "sf.c source has V==1 with OID==0");
            }
            plain = (((uint64_t)val_oid) << CRYPDOM_VA_BITS) |
                    ((uint64_t)rs2_val & CRYPDOM_VA_MASK);
        } else if (rs2_val == 0) {
            plain = 0; /* Canonical NULL pointer */
        } else {
            crypdom_raise_fault(env, ea, ra, "sf.c source is non-null ordinary data (V==0)");
        }
    } else {
        plain = (uint64_t)rs2_val;
    }

    uint64_t ct = crypdom_enc(env, plain, 1, oid, fid, ea, kh, kl);
    cpu_stq_data_ra(env, ea, ct, ra);
}

void HELPER(crypdom_setoid)(CPURISCVState *env, uint32_t rd_idx)
{
    uintptr_t ra = GETPC();
    if (env->priv == PRV_U) {
        if (!(env->cdcsr & CDCSR_EN)) {
            crypdom_raise_fault(env, env->pc, ra, "setoid with CDCSR.EN==0");
        }
        if (rd_idx != 0) {
            env->gpr_sr[rd_idx] = CRYPDOM_SR_VALID | crypdom_sample_oid(env);
        }
    }
}

void HELPER(crypdom_rstoid)(CPURISCVState *env, uint32_t rd_idx)
{
    uintptr_t ra = GETPC();
    if (env->priv == PRV_U) {
        if (!(env->cdcsr & CDCSR_EN)) {
            crypdom_raise_fault(env, env->pc, ra, "rstoid with CDCSR.EN==0");
        }
        if (rd_idx != 0) {
            env->gpr_sr[rd_idx] = 0;
        }
    }
}

static inline int crypdom_callee_reg_index(unsigned k, bool has_ra)
{
    if (has_ra) {
        if (k == 0) {
            return 1; /* ra */
        }
        k -= 1;
    }
    if (k == 0) {
        return 8; /* s0 */
    }
    if (k == 1) {
        return 9; /* s1 */
    }
    return 18 + (int)(k - 2); /* s2..s11 */
}

void HELPER(crypdom_calleesave)(CPURISCVState *env, target_ulong rs1_val,
                                int32_t imm12, uint32_t rs1_idx, uint32_t seq)
{
    uintptr_t ra = GETPC();
    bool has_ra = (seq >> 4) & 1;
    unsigned s_count = seq & 0xF;
    unsigned n = (unsigned)has_ra + s_count;
    target_ulong ea0 = rs1_val + imm12;

    crypdom_check_align8(env, ea0, true, ra);

    uint64_t kh, kl;
    uint32_t base_oid;
    crypdom_get_key_and_oid(env, rs1_idx, ea0, ra, &kh, &kl, &base_oid);

    uint64_t vmap = 0;
    for (unsigned k = 0; k < n; k++) {
        int r_idx = crypdom_callee_reg_index(k, has_ra);
        uint32_t sr = (env->priv == PRV_U) ? env->gpr_sr[r_idx] : 0;
        uint8_t v = (sr & CRYPDOM_SR_VALID) ? 1 : 0;
        uint64_t plain;
        if (v) {
            uint32_t oid = sr & CRYPDOM_SR_OID_MASK;
            if (oid == 0) {
                crypdom_raise_fault(env, ea0, ra, "calleesave V==1 with OID==0");
            }
            vmap |= (1ULL << k);
            plain = (((uint64_t)oid) << CRYPDOM_VA_BITS) |
                    ((uint64_t)env->gpr[r_idx] & CRYPDOM_VA_MASK);
        } else {
            plain = (uint64_t)env->gpr[r_idx];
        }
        target_ulong ea_k = ea0 + (target_ulong)((k + 1) * 8);
        uint64_t ct_k = v ? crypdom_enc(env, plain, 1, base_oid, CRYPDOM_FID_CS,
                                        ea_k, kh, kl)
                          : plain;
        cpu_stq_data_ra(env, ea_k, ct_k, ra);
    }

    uint64_t ct_map = crypdom_enc(env, vmap, 0, base_oid, CRYPDOM_FID_CS,
                                  ea0, kh, kl);
    cpu_stq_data_ra(env, ea0, ct_map, ra);
}

void HELPER(crypdom_calleerestore)(CPURISCVState *env, target_ulong rs1_val,
                                   int32_t imm12, uint32_t rs1_idx, uint32_t seq)
{
    uintptr_t ra = GETPC();
    bool has_ra = (seq >> 4) & 1;
    unsigned s_count = seq & 0xF;
    unsigned n = (unsigned)has_ra + s_count;
    target_ulong ea0 = rs1_val + imm12;

    crypdom_check_align8(env, ea0, false, ra);

    uint64_t kh, kl;
    uint32_t base_oid;
    crypdom_get_key_and_oid(env, rs1_idx, ea0, ra, &kh, &kl, &base_oid);

    uint64_t ct_map = cpu_ldq_data_ra(env, ea0, ra);
    uint64_t vmap = crypdom_dec(env, ct_map, 0, base_oid, CRYPDOM_FID_CS,
                                ea0, kh, kl);

    /* 51-bit (up to 63-N bit) implicit V-bitmap integrity check */
    if ((vmap >> n) != 0) {
        crypdom_raise_fault(env, ea0, ra, "calleerestore tampered V-bitmap");
    }

    target_ulong restored_val[13];
    uint32_t restored_sr[13];

    for (unsigned k = 0; k < n; k++) {
        uint8_t v = (uint8_t)((vmap >> k) & 1ULL);
        target_ulong ea_k = ea0 + (target_ulong)((k + 1) * 8);
        uint64_t ct_k = cpu_ldq_data_ra(env, ea_k, ra);
        uint64_t pt = v ? crypdom_dec(env, ct_k, 1, base_oid, CRYPDOM_FID_CS,
                                      ea_k, kh, kl)
                        : ct_k;
        if (v && env->priv == PRV_U) {
            uint32_t oid = (uint32_t)((pt >> CRYPDOM_VA_BITS) & CRYPDOM_SR_OID_MASK);
            restored_val[k] = crypdom_sext39(pt);
            restored_sr[k] = (oid != 0) ? (CRYPDOM_SR_VALID | oid) : 0;
        } else {
            restored_val[k] = (target_ulong)pt;
            restored_sr[k] = 0;
        }
    }

    /* Commit atomically after all loads succeed */
    for (unsigned k = 0; k < n; k++) {
        int r_idx = crypdom_callee_reg_index(k, has_ra);
        env->gpr[r_idx] = restored_val[k];
        if (env->priv == PRV_U) {
            env->gpr_sr[r_idx] = restored_sr[k];
        }
    }
}

void HELPER(crypdom_switchs)(CPURISCVState *env, target_ulong next_pc)
{
    if (env->priv == PRV_U && (env->cdcsr & CDCSR_EN)) {
        env->cd_exit_pc = next_pc;
        env->cdcsr &= ~CDCSR_EN;
    }
}

void HELPER(crypdom_check_exit_pc)(CPURISCVState *env, target_ulong target_pc)
{
    if (env->priv == PRV_U && !(env->cdcsr & CDCSR_EN) &&
        target_pc == env->cd_exit_pc) {
        env->cdcsr |= CDCSR_EN;
    }
}

target_ulong HELPER(crypdom_debug)(CPURISCVState *env, int32_t imm,
                                   uint32_t rs1_idx, uint32_t rd_idx)
{
    target_ulong result = 0;
    switch (imm) {
    case 0:
        fprintf(stderr, "=== CrypDom State ===\n");
        fprintf(stderr, "PRIV=%d PC=0x%" PRIx64 " PC_SR=(V=%u,OID=0x%x) CDCSR=0x%" PRIx64
                " EXIT_PC=0x%" PRIx64 "\n",
                (int)env->priv, (uint64_t)env->pc,
                (env->pc_sr >> CRYPDOM_SR_VALID_SHIFT) & 1u,
                env->pc_sr & CRYPDOM_SR_OID_MASK,
                (uint64_t)env->cdcsr, (uint64_t)env->cd_exit_pc);
        for (int i = 0; i < 32; i++) {
            if (env->gpr[i] || env->gpr_sr[i]) {
                fprintf(stderr, "  x%-2d: val=0x%016" PRIx64 " V=%u OID=0x%07x\n",
                        i, (uint64_t)env->gpr[i],
                        (env->gpr_sr[i] >> CRYPDOM_SR_VALID_SHIFT) & 1u,
                        env->gpr_sr[i] & CRYPDOM_SR_OID_MASK);
            }
        }
        break;
    case 1:
        fputc((int)(env->gpr[rs1_idx] & 0xFF), stderr);
        break;
    case 2:
        fprintf(stderr, "%" PRId64, (int64_t)env->gpr[rs1_idx]);
        break;
    case 3:
        /* Return full 26-bit ShadowReg of rs1 into rd for unit tests */
        result = env->gpr_sr[rs1_idx];
        break;
    case 4:
        /* Return pc_sr into rd for unit tests */
        result = env->pc_sr;
        break;
    case 5:
        /* Clean test exit with status = gpr[rs1] */
        exit((int)(env->gpr[rs1_idx] & 0xFF));
        break;
    default:
        break;
    }
    return result;
}
