// arch_arm64_emul.c - instructions an arm64 host CPU may lack, emulated on the undefined-instruction trap
// Copyright (c) 2026 The PureDarwin Project, SPDX-License-Identifier: MPL-2.0 OR BSD-2-Clause OR Apache-2.0
// the same set the PureDarwin kernel emulates (osfmk/arm64/sleh.c): SHA3, FEAT_LSE atomics, FEAT_DotProd, half-precision FCMP and FMOV

#if defined(__aarch64__)
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <ucontext.h>

#include "arch.h"

static uint8_t (*vregs(ucontext_t *uc))[16]
{
	uint8_t *p = uc->uc_mcontext.__reserved;

	for (int n = 0; n < 8; n++) {
		struct _aarch64_ctx *h = (struct _aarch64_ctx *)p;

		if (h->magic == 0 || p + h->size > uc->uc_mcontext.__reserved + sizeof(uc->uc_mcontext.__reserved))
			return NULL;
		if (h->magic == FPSIMD_MAGIC)
			return (uint8_t (*)[16])((struct fpsimd_context *)p)->vregs;
		p += h->size;
	}
	return NULL;
}

static uint64_t xreg(ucontext_t *uc, uint32_t r)
{
	return r == 31 ? 0 : uc->uc_mcontext.regs[r];
}

static void set_xreg(ucontext_t *uc, uint32_t r, uint64_t v)
{
	if (r != 31)
		uc->uc_mcontext.regs[r] = v;
}

static int64_t sext(uint64_t v, uint32_t bytes)
{
	uint32_t sh = 64 - 8 * bytes;

	return (int64_t)(v << sh) >> sh;
}

// every emulated atomic on a 16-byte granule takes the same mutex, so they stay atomic among themselves within a process
static pthread_mutex_t lse_lock[64] = { [0 ... 63] = PTHREAD_MUTEX_INITIALIZER };

static int emulate_lse(ucontext_t *uc, uint32_t instr)
{
	uint32_t size = instr >> 30, bytes = 1u << size;
	uint32_t rs = (instr >> 16) & 0x1F, rn = (instr >> 5) & 0x1F, rt = instr & 0x1F;
	uint64_t mask = bytes == 8 ? ~0ULL : ((1ULL << (8 * bytes)) - 1);
	uint64_t addr = rn == 31 ? uc->uc_mcontext.sp : uc->uc_mcontext.regs[rn];
	uint64_t old = 0, nv, pair[2], opair[2];
	int atomic_op = (instr & 0x3F200C00U) == 0x38200000U;
	int cas = (instr & 0x3FA07C00U) == 0x08A07C00U;
	int casp = (instr & 0xBFA07C00U) == 0x08207C00U;
	uint32_t o3 = (instr >> 15) & 1, opc = (instr >> 12) & 7;
	pthread_mutex_t *m;

	if (!atomic_op && !cas && !casp)
		return 0;
	if (atomic_op && o3 && !(opc == 0 || (opc == 4 && rs == 31)))
		return 0; // only SWP and LDAPR live under o3=1
	if (atomic_op && o3 && opc == 4) { // LDAPR: an acquire load
		memcpy(&old, (void *)addr, bytes);
		__atomic_thread_fence(__ATOMIC_ACQUIRE);
		set_xreg(uc, rt, old & mask);
		goto done;
	}
	m = &lse_lock[(addr >> 4) & 63];
	pthread_mutex_lock(m);
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
	if (casp) {
		uint32_t eb = (instr >> 30) & 1 ? 8 : 4;
		uint64_t em = eb == 8 ? ~0ULL : 0xFFFFFFFFULL;

		bytes = 2 * eb;
		opair[0] = opair[1] = 0;
		memcpy(opair, (void *)addr, bytes);
		if (eb == 4) {
			opair[1] = opair[0] >> 32;
			opair[0] &= em;
		}
		if (opair[0] == (xreg(uc, rs) & em) && opair[1] == (xreg(uc, rs + 1) & em)) {
			pair[0] = xreg(uc, rt) & em;
			pair[1] = xreg(uc, rt + 1) & em;
			if (eb == 4)
				pair[0] |= pair[1] << 32;
			memcpy((void *)addr, pair, bytes);
		}
		set_xreg(uc, rs, opair[0]);
		set_xreg(uc, rs + 1, opair[1]);
	} else {
		memcpy(&old, (void *)addr, bytes);
		old &= mask;
		if (cas) {
			if (old == (xreg(uc, rs) & mask)) {
				nv = xreg(uc, rt) & mask;
				memcpy((void *)addr, &nv, bytes);
			}
			set_xreg(uc, rs, old);
		} else {
			uint64_t v = xreg(uc, rs) & mask;

			switch (o3 ? 8 : opc) {
			case 0: nv = old + v; break;                                          /* LDADD */
			case 1: nv = old & ~v; break;                                         /* LDCLR */
			case 2: nv = old ^ v; break;                                          /* LDEOR */
			case 3: nv = old | v; break;                                          /* LDSET */
			case 4: nv = sext(old, bytes) > sext(v, bytes) ? old : v; break;      /* LDSMAX */
			case 5: nv = sext(old, bytes) < sext(v, bytes) ? old : v; break;      /* LDSMIN */
			case 6: nv = old > v ? old : v; break;                                /* LDUMAX */
			case 7: nv = old < v ? old : v; break;                                /* LDUMIN */
			default: nv = v; break;                                               /* SWP */
			}
			nv &= mask;
			memcpy((void *)addr, &nv, bytes);
			set_xreg(uc, rt, old);
		}
	}
	__atomic_thread_fence(__ATOMIC_SEQ_CST);
	pthread_mutex_unlock(m);
done:
	uc->uc_mcontext.pc += 4;
	return 1;
}

int arch_emulate_cpu(ucontext_t *uc, uint32_t instr)
{
	uint8_t (*v)[16] = vregs(uc);

	// FEAT_SHA3: EOR3, BCAX, RAX1, XAR, which Apple-built libraries use unconditionally
	if (v && (instr & 0xFF000000U) == 0xCE000000U) {
		uint32_t rd = instr & 0x1F, rn = (instr >> 5) & 0x1F, ra = (instr >> 10) & 0x1F;
		uint32_t rm = (instr >> 16) & 0x1F, sh = (instr >> 10) & 0x3F;
		uint64_t n[2], m[2], a[2], d[2];
		int ok = 1;

		memcpy(n, v[rn], 16);
		memcpy(m, v[rm], 16);
		memcpy(a, v[ra], 16);
		for (int i = 0; i < 2; i++) {
			if ((instr & 0xFFE08000U) == 0xCE000000U)
				d[i] = n[i] ^ m[i] ^ a[i];
			else if ((instr & 0xFFE08000U) == 0xCE200000U)
				d[i] = n[i] ^ (m[i] & ~a[i]);
			else if ((instr & 0xFFE0FC00U) == 0xCE608C00U)
				d[i] = n[i] ^ ((m[i] << 1) | (m[i] >> 63));
			else if ((instr & 0xFFE00000U) == 0xCE800000U) {
				uint64_t x = n[i] ^ m[i];
				d[i] = sh ? ((x >> sh) | (x << (64 - sh))) : x;
			} else
				ok = 0;
		}
		if (ok) {
			memcpy(v[rd], d, 16);
			uc->uc_mcontext.pc += 4;
			return 1;
		}
	}
	// FEAT_FP16 FCMP/FCMPE Hn, Hm|#0.0: compared as integers
	if (v && (instr & 0xFFE0FC07U) == 0x1EE02000U) {
		uint32_t rn = (instr >> 5) & 0x1F, rm = (instr >> 16) & 0x1F, zero = (instr >> 3) & 1;
		uint16_t a16, b16 = 0;
		uint32_t nzcv;

		memcpy(&a16, v[rn], 2);
		if (!zero)
			memcpy(&b16, v[rm], 2);
		if (((a16 & 0x7C00) == 0x7C00 && (a16 & 0x3FF)) || ((b16 & 0x7C00) == 0x7C00 && (b16 & 0x3FF))) {
			nzcv = 0x3;
		} else if (((a16 | b16) & 0x7FFF) == 0 || a16 == b16) {
			nzcv = 0x6;
		} else {
			int32_t ka = (a16 & 0x8000) ? -(int32_t)(a16 & 0x7FFF) : (int32_t)a16;
			int32_t kb = (b16 & 0x8000) ? -(int32_t)(b16 & 0x7FFF) : (int32_t)b16;

			nzcv = ka < kb ? 0x8 : 0x2;
		}
		uc->uc_mcontext.pstate = (uc->uc_mcontext.pstate & ~0xF0000000ul) | ((unsigned long)nzcv << 28);
		uc->uc_mcontext.pc += 4;
		return 1;
	}
	// FEAT_DotProd (SDOT/UDOT) and FEAT_FP16's FMOV Hd,#imm
	if (v && ((instr & 0x9FE0FC00U) == 0x0E809400U || (instr & 0x9FC0F400U) == 0x0F80E000U ||
	          (instr & 0xFFE01FE0U) == 0x1EE01000U)) {
		uint32_t rd = instr & 0x1F, rn = (instr >> 5) & 0x1F;

		if ((instr & 0xFFE01FE0U) == 0x1EE01000U) {
			uint32_t imm8 = (instr >> 13) & 0xFF, b6 = (imm8 >> 6) & 1;
			uint16_t h = (uint16_t)(((imm8 >> 7) << 15) | ((b6 ^ 1) << 14) | (b6 << 13) | (b6 << 12) |
			                        (((imm8 >> 4) & 3) << 10) | ((imm8 & 0xF) << 6));
			uint64_t out[2] = { h, 0 };

			memcpy(v[rd], out, 16);
		} else {
			int q = (instr >> 30) & 1, u = (instr >> 29) & 1, elem = (instr & 0x9FC0F400U) == 0x0F80E000U;
			uint32_t rm = (instr >> 16) & 0x1F;
			uint32_t idx = elem ? ((((instr >> 11) & 1) << 1) | ((instr >> 21) & 1)) : 0;
			uint8_t n[16], m[16];
			uint32_t d[4];

			memcpy(n, v[rn], 16);
			memcpy(m, v[rm], 16);
			memcpy(d, v[rd], 16);
			for (uint32_t lane = 0; lane < (q ? 4u : 2u); lane++) {
				uint32_t mb = elem ? idx * 4 : lane * 4;
				int32_t acc = 0;

				for (uint32_t k = 0; k < 4; k++)
					acc += u ? (int32_t)n[lane * 4 + k] * (int32_t)m[mb + k] :
					           (int32_t)(int8_t)n[lane * 4 + k] * (int32_t)(int8_t)m[mb + k];
				d[lane] += (uint32_t)acc;
			}
			if (!q)
				d[2] = d[3] = 0;
			memcpy(v[rd], d, 16);
		}
		uc->uc_mcontext.pc += 4;
		return 1;
	}
	return emulate_lse(uc, instr);
}
#endif
