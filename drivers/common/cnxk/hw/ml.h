/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2022 Marvell.
 */

#ifndef __ML_HW_H__
#define __ML_HW_H__

#include <stdint.h>

#include "roc_platform.h"

/* Constants */
#define ML_ANBX_NR 0x3

/* Alignment size */
#define ML_ALIGN_SIZE 128

/* MLAB Block offsets */
#define MLAB_BLK_OFFSET_CNF10KB 0x20000000
#define MLAB_BLK_OFFSET_CNF20KA 0x230000000

/* MLAB Block address */
#define MLAB_BLK_ADDR(id, addr) PLT_PTR_ADD(addr, 0x80000000 * (id))

/* AXI start address */
#define ML_AXI_START_ADDR 0x800000000

/* MLW register offsets / CN10KA */
#define ML_CFG			 0x10000
#define ML_MLR_BASE		 0x10008
#define ML_AXI_BRIDGE_CTRLX(a)	 (0x10020 | (uint64_t)(a) << 3)
#define ML_JOB_MGR_CTRL		 0x10060
#define ML_CORE_INT_LO		 0x10140
#define ML_CORE_INT_HI		 0x10160
#define ML_JCMDQ_INX(a)		 (0x11000 | (uint64_t)(a) << 3)
#define ML_JCMDQ_STATUS		 0x11010
#define ML_ANBX_BACKP_DISABLE(a) (0x18000 | (uint64_t)(a) << 12)
#define ML_ANBX_NCBI_P_OVR(a)	 (0x18010 | (uint64_t)(a) << 12)
#define ML_ANBX_NCBI_NP_OVR(a)	 (0x18020 | (uint64_t)(a) << 12)

/* MLW register offsets / CNF10KB */
#define MLAB_CFG		 0x10000
#define MLAB_MLR_BASE		 0x10008
#define MLAB_AXI_BRIDGE_CTRLX(a) (0x10020 | (uint64_t)(a) << 3)
#define MLAB_JOB_MGR_CTRL	 0x10060
#define MLAB_STGX_STATUS(a)	 (0x11020 | (uint64_t)(a) << 3)
#define MLAB_STG_CONTROL	 0x11100
#define MLAB_PNB_CMD_TYPE	 0x113a0

/* MLW register offsets / CN20KA */
#define ML_AF_CFG		    0x10000
#define ML_AF_MLR_BASE		    0x10008
#define ML_AF_AXI_BRIDGE_CTRLX(a)   (0x10020 | (uint64_t)(a) << 3)
#define ML_AF_JOB_MGR_CTRL	    0x10060
#define ML_AF_LFX_JOB_IN_JMGR(a)    (0x10400 + 8 * ((a) & 0x3f))
#define ML_AF_LFX_MLR_BASE(a)	    (0x10e00 + 8 * ((a) & 0x3f))
#define ML_AF_LFX_MLR_SIZE(a)	    (0x11600 + 8 * ((a) & 0x3f))
#define ML_AF_LFX_ACC_CONTROL(a)    (0x11800 + 8 * ((a) & 0x3f))
#define ML_AF_MLR_SIZE		    0x10268
#define ML_AF_ANBX_BACKP_DISABLE(a) (0x18000 | (uint64_t)(a) << 12)
#define ML_AF_ANBX_NCBI_P_OVR(a)    (0x18010 | (uint64_t)(a) << 12)
#define ML_AF_ANBX_NCBI_NP_OVR(a)   (0x18020 | (uint64_t)(a) << 12)
#define ML_LF_JCMDQ_INX(a)	    (0x0 + 8 * (uint64_t)(a))
#define ML_LF_JCMDQ_STATUS	    (0x10)
#define ML_LF_ERR_INT		    (0x018)
#define ML_LF_ERR_INT_W1S	    (0x020)
#define ML_LF_ERR_INT_ENA_W1C	    (0x028)
#define ML_LF_ERR_INT_ENA_W1S	    (0x030)

#define ML_LF_INT_VEC_ERR_INT (0x0ull)

/* MLW register offsets / CNF20KA */
#define MLAB_AF_CFG		       0x18000
#define MLAB_AF_MLR_BASE	       0x1b200
#define MLAB_AF_MLR_SIZE	       0x1b240
#define MLAB_AF_JOB_MGR_CTRL	       0x18060
#define MLAB_AF_LFX_MLR_BASE(a)	       (0x1a200 + 8 * ((a) & 0x7f))
#define MLAB_AF_LFX_MLR_SIZE(a)	       (0x1a240 + 8 * ((a) & 0x7f))
#define MLAB_AF_LFX_MLR_ACC_CONTROL(a) (0x1a2c0 + 8 * ((a) & 0x7f))

/* ML Scratch register / All SoCs */
#define ML_SCRATCHX(a) (0x14000 | (uint64_t)(a) << 3)

/* MLW scratch register offsets */
#define ML_SCRATCH_WORK_PTR	      (ML_SCRATCHX(0))
#define ML_SCRATCH_FW_CTRL	      (ML_SCRATCHX(1))
#define ML_SCRATCH_DBG_BUFFER_HEAD_C0 (ML_SCRATCHX(2))
#define ML_SCRATCH_DBG_BUFFER_TAIL_C0 (ML_SCRATCHX(3))
#define ML_SCRATCH_DBG_BUFFER_HEAD_C1 (ML_SCRATCHX(4))
#define ML_SCRATCH_DBG_BUFFER_TAIL_C1 (ML_SCRATCHX(5))
#define ML_SCRATCH_EXCEPTION_SP_C0    (ML_SCRATCHX(6))
#define ML_SCRATCH_EXCEPTION_SP_C1    (ML_SCRATCHX(7))
#define ML_SCRATCH_CHIP_MODEL	      (ML_SCRATCHX(9))

/* MLIP Registers - CN10KA / CNF20KB */
#define ML_SW_RST_CTRL		      0x12084000
#define ML_A35_0_RST_VECTOR_BASE_W(a) (0x12084014 + (a) * (0x04))
#define ML_A35_1_RST_VECTOR_BASE_W(a) (0x1208401c + (a) * (0x04))

/* MLIP Registers - CN20KA */
#define ML_CN20KA_SW_RST_CTRL		     0xA084000
#define ML_CN20KA_A35_0_RST_VECTOR_BASE_W(a) (0xA084014 + (a) * (0x04))
#define ML_CN20KA_A35_1_RST_VECTOR_BASE_W(a) (0xA08401c + (a) * (0x04))

/* MLIP Registers - CNF20KA */
#define ML_CNF20KA_ML_SW_RST_CTRL		 0xa044000
#define ML_CNF20KA_ML_A35_0_RST_VECTOR_BASE_W(a) (0xa044014 + (a) * (0x04))
#define ML_CNF20KA_ML_A35_1_RST_VECTOR_BASE_W(a) (0xa04401c + (a) * (0x04))

/* ENGINES */
#define ML_NUM_ENGINES_MAX     2
#define ML_NUM_ENGINES_CN10K   1
#define ML_NUM_ENGINES_CN20KA  1
#define ML_NUM_ENGINES_CNF20KA 2

/* OCM */
#define ML_OCM_NUM_TILES_MAX	 0x8
#define ML_OCM_NUM_TILES_CN10K	 0x8
#define ML_OCM_NUM_TILES_CN20KA	 0x8
#define ML_OCM_NUM_TILES_CNF20KA 0x4
#define ML_OCM_TILE_SIZE	 0x100000

/* HW partitions */
#define ML_CN10K_NUM_PARTITIONS 0x1 /* Dummy value */
#define ML_CN20K_NUM_PARTITIONS 0x4

/* Instruction buffer size */
#define ML_CN10K_IBUF_BASE_ADDR 0x0 /* Dummy value */
#define ML_CN10K_IBUF_SIZE	0x0 /* Dummy value */
#define ML_CN20K_IBUF_BASE_ADDR 0x40000
#define ML_CN20K_IBUF_SIZE	0x10000

/* ML job completion structure */
struct ml_jce_s {
	/* WORD 0 */
	union ml_jce_w0 {
		struct {
			uint64_t rsvd_0_3 : 4;

			/* Reserved for future architecture */
			uint64_t ggrp_h : 2;

			/* Tag type */
			uint64_t ttype : 2;

			/* Physical function number */
			uint64_t pf_func : 16;

			/* Unused [7] + Guest Group [6:0] */
			uint64_t ggrp : 8;

			/* Tag */
			uint64_t tag : 32;
		} s;
		uint64_t u64;
	} w0;

	/* WORD 1 */
	union ml_jce_w1 {
		struct {
			/* Work queue pointer */
			uint64_t wqp : 53;
			uint64_t rsvd_53_63 : 11;

		} s;
		uint64_t u64;
	} w1;
};

/* ML job command structure */
struct ml_job_cmd_s {
	/* WORD 0 */
	union ml_job_cmd_w0 {
		struct {
			uint64_t pri : 2;
			uint64_t pid : 2;
			uint64_t rsvd_4_63 : 60;
		} s;
		uint64_t u64;
	} w0;

	/* WORD 1 */
	union ml_job_cmd_w1 {
		struct {
			/* Job pointer */
			uint64_t jobptr : 53;
			uint64_t rsvd_53_63 : 11;
		} s;
		uint64_t u64;
	} w1;
};

/* ML A35 0 RST vector base structure */
union ml_a35_0_rst_vector_base_s {
	struct {
		/* Base address */
		uint64_t addr : 37;
		uint64_t rsvd_37_63 : 27;
	} s;

	struct {
		/* WORD 0 */
		uint32_t w0;

		/* WORD 1 */
		uint32_t w1;
	} w;

	uint64_t u64;
};

/* ML A35 1 RST vector base structure */
union ml_a35_1_rst_vector_base_s {
	struct {
		/* Base address */
		uint64_t addr : 37;
		uint64_t rsvd_37_63 : 27;
	} s;

	struct {
		/* WORD 0 */
		uint32_t w0;

		/* WORD 1 */
		uint32_t w1;
	} w;

	uint64_t u64;
};

/* Work pointer scratch register */
union ml_scratch_work_ptr_s {
	struct {
		/* Work pointer */
		uint64_t work_ptr : 37;
		uint64_t rsvd_37_63 : 27;
	} s;
	uint64_t u64;
};

/* Firmware control scratch register */
union ml_scratch_fw_ctrl_s {
	struct {
		uint64_t rsvd_0_15 : 16;

		/* Valid job bit */
		uint64_t valid : 1;

		/* Done status bit */
		uint64_t done : 1;
		uint64_t rsvd_18_63 : 46;
	} s;
	uint64_t u64;
};

union ml_af_const {
	uint64_t u64;
	struct {
		uint64_t num_lf : 8;
		uint64_t num_partitions : 8;
		uint64_t jcmdq_depth : 8;
		uint64_t jceq_depth : 8;
		uint64_t reserved_32_63 : 32;
	};
};

#endif /* __ML_HW_H__ */
