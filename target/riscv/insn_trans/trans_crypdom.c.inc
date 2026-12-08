/*
 * CrypDom ISA Extension (xcrypdom0p1) TCG translation
 */

static bool trans_lf_d(DisasContext *ctx, arg_lf_d *a)
{
    REQUIRE_64BIT(ctx);
    decode_save_opc(ctx, 0);

    TCGv base = get_gpr(ctx, a->cd_rs1, EXT_NONE);
    TCGv res = tcg_temp_new();
    gen_helper_crypdom_lf_d(res, tcg_env, base,
                            tcg_constant_i32(a->imm),
                            tcg_constant_i32(a->cd_rs1),
                            tcg_constant_i32(a->cd_rd));
    gen_set_gpr_preserve_sr(ctx, a->cd_rd, res);
    return true;
}

static bool trans_lf_c(DisasContext *ctx, arg_lf_c *a)
{
    REQUIRE_64BIT(ctx);
    decode_save_opc(ctx, 0);

    TCGv base = get_gpr(ctx, a->cd_rs1, EXT_NONE);
    TCGv res = tcg_temp_new();
    gen_helper_crypdom_lf_c(res, tcg_env, base,
                            tcg_constant_i32(a->imm),
                            tcg_constant_i32(a->cd_rs1),
                            tcg_constant_i32(a->cd_rd));
    gen_set_gpr_preserve_sr(ctx, a->cd_rd, res);
    return true;
}

static bool trans_sf_d(DisasContext *ctx, arg_sf_d *a)
{
    REQUIRE_64BIT(ctx);
    decode_save_opc(ctx, 0);

    TCGv base = get_gpr(ctx, a->cd_rs1, EXT_NONE);
    TCGv src = get_gpr(ctx, a->cd_rs2, EXT_NONE);
    gen_helper_crypdom_sf_d(tcg_env, base, src,
                            tcg_constant_i32(a->imm),
                            tcg_constant_i32(a->cd_rs1),
                            tcg_constant_i32(a->cd_rs2));
    return true;
}

static bool trans_sf_c(DisasContext *ctx, arg_sf_c *a)
{
    REQUIRE_64BIT(ctx);
    decode_save_opc(ctx, 0);

    TCGv base = get_gpr(ctx, a->cd_rs1, EXT_NONE);
    TCGv src = get_gpr(ctx, a->cd_rs2, EXT_NONE);
    gen_helper_crypdom_sf_c(tcg_env, base, src,
                            tcg_constant_i32(a->imm),
                            tcg_constant_i32(a->cd_rs1),
                            tcg_constant_i32(a->cd_rs2));
    return true;
}

static bool trans_setoid(DisasContext *ctx, arg_setoid *a)
{
    REQUIRE_64BIT(ctx);
    decode_save_opc(ctx, 0);

    TCGv src = get_gpr(ctx, a->cd_rs1, EXT_NONE);
    gen_helper_crypdom_setoid(tcg_env, tcg_constant_i32(a->cd_rd));
    gen_set_gpr_preserve_sr(ctx, a->cd_rd, src);
    return true;
}

static bool trans_rstoid(DisasContext *ctx, arg_rstoid *a)
{
    REQUIRE_64BIT(ctx);
    decode_save_opc(ctx, 0);

    TCGv src = get_gpr(ctx, a->cd_rs1, EXT_NONE);
    gen_helper_crypdom_rstoid(tcg_env, tcg_constant_i32(a->cd_rd));
    gen_set_gpr_preserve_sr(ctx, a->cd_rd, src);
    return true;
}

static bool trans_calleesave(DisasContext *ctx, arg_calleesave *a)
{
    unsigned seq = (unsigned)a->cd_rd;
    unsigned s_count = seq & 0xF;
    bool has_ra = (seq >> 4) & 1;

    if (s_count > 12 || (!has_ra && s_count == 0)) {
        return false;
    }

    REQUIRE_64BIT(ctx);
    decode_save_opc(ctx, 0);

    TCGv base = get_gpr(ctx, a->cd_rs1, EXT_NONE);
    gen_helper_crypdom_calleesave(tcg_env, base,
                                  tcg_constant_i32(a->imm),
                                  tcg_constant_i32(a->cd_rs1),
                                  tcg_constant_i32(seq));
    return true;
}

static bool trans_calleerestore(DisasContext *ctx, arg_calleerestore *a)
{
    unsigned seq = (unsigned)a->cd_rd;
    unsigned s_count = seq & 0xF;
    bool has_ra = (seq >> 4) & 1;

    if (s_count > 12 || (!has_ra && s_count == 0)) {
        return false;
    }

    REQUIRE_64BIT(ctx);
    decode_save_opc(ctx, 0);

    TCGv base = get_gpr(ctx, a->cd_rs1, EXT_NONE);
    gen_helper_crypdom_calleerestore(tcg_env, base,
                                     tcg_constant_i32(a->imm),
                                     tcg_constant_i32(a->cd_rs1),
                                     tcg_constant_i32(seq));
    return true;
}

static bool trans_switchs(DisasContext *ctx, arg_switchs *a)
{
    REQUIRE_64BIT(ctx);
    decode_save_opc(ctx, 0);

    TCGv next_pc;
    if (a->cd_rs2 == 0) {
        next_pc = tcg_temp_new();
        gen_pc_plus_diff(next_pc, ctx, ctx->cur_insn_len);
    } else {
        next_pc = get_gpr(ctx, a->cd_rs2, EXT_NONE);
    }
    gen_helper_crypdom_switchs(tcg_env, next_pc);

    arg_jalr jalr_arg = {
        .rs1 = a->cd_rs1,
        .rd  = a->cd_rd,
        .imm = 0,
    };
    return trans_jalr(ctx, &jalr_arg);
}

static bool trans_crypdebug(DisasContext *ctx, arg_crypdebug *a)
{
    decode_save_opc(ctx, 0);

    TCGv res = tcg_temp_new();
    gen_helper_crypdom_debug(res, tcg_env,
                             tcg_constant_i32(a->imm),
                             tcg_constant_i32(a->cd_rs1),
                             tcg_constant_i32(a->cd_rd));
    if (a->cd_rd != 0) {
        gen_set_gpr_preserve_sr(ctx, a->cd_rd, res);
    }
    return true;
}
