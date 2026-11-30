// SPDX-License-Identifier: GPL-2.0-only
/*
 * ZTE zx279128s Ethernet switch and DMA driver
 *
 * Copyright (C) 2026 Navid Ghahremani <ghahramani.navid@gmail.com>
 *
 * The zx279128s has a five-port gigabit switch with a traffic manager (TM),
 * a buffer management unit (BMU) and a DMA engine that moves frames between
 * the switch and the CPU. Every port is its own net_device (lan1-lan4 and wan
 * on the ZTE ZXHN H3600). Ports in the same Linux bridge switch known unicast
 * in hardware (zx279128s-switch.c), and established flows can be offloaded to
 * the packet processor (zx279128s-ppe.c).
 *
 * All frames pass through buffers of the BMU pool, which lives in a 16 MiB
 * DMA arena that is allocated once at probe and kept. Received frames are
 * copied out of their buffer into an skb, frames to send are copied into a
 * buffer. The ingress port of a received frame is in its descriptor, and a
 * frame to send goes to the TM queue of its port. The hardware tables are
 * programmed from scratch, with the values of the vendor firmware.
 */

#include <linux/bitfield.h>
#include <linux/debugfs.h>
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/etherdevice.h>
#include <linux/fs.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/of.h>
#include <linux/of_net.h>
#include <linux/phy.h>
#include <linux/platform_device.h>
#include <linux/rtnetlink.h>
#include <linux/seq_file.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "zx279128s-eth.h"

/* ---- BMU helpers --------------------------------------------------- */

/*
 * Transmit buffer cache.  Buffer indices arrive here when the receive path
 * is done with them; transmit takes one, writes the frame into it and puts
 * it back once the engine reports the descriptor as consumed.  An index
 * that sits in this cache is not in the BMU free list, so the hardware
 * cannot hand it to receive at the same time.
 */
static bool zx_tx_bp_cache_put(struct zx_eth_adapter *adapter, u16 bp)
{
	unsigned long flags;
	bool ok = false;

	spin_lock_irqsave(&adapter->tx_bp_lock, flags);
	if (((adapter->tx_bp_head - adapter->tx_bp_tail) &
	     (ZX_TX_BP_CACHE - 1)) != ZX_TX_BP_CACHE - 1) {
		adapter->tx_bp_cache[adapter->tx_bp_head & (ZX_TX_BP_CACHE - 1)] = bp;
		adapter->tx_bp_head++;
		adapter->tx_bp_recycled++;
		ok = true;
	}
	spin_unlock_irqrestore(&adapter->tx_bp_lock, flags);
	return ok;
}

/* Returns the buffer index, or a negative value when the cache is empty. */
static int zx_tx_bp_cache_get(struct zx_eth_adapter *adapter)
{
	unsigned long flags;
	int bp = -1;

	spin_lock_irqsave(&adapter->tx_bp_lock, flags);
	if (adapter->tx_bp_head != adapter->tx_bp_tail) {
		bp = adapter->tx_bp_cache[adapter->tx_bp_tail &
					  (ZX_TX_BP_CACHE - 1)];
		adapter->tx_bp_tail++;
	}
	spin_unlock_irqrestore(&adapter->tx_bp_lock, flags);
	return bp;
}

/*
 * Allocate a buffer from the BMU (caller holds tx_lock).  A request that
 * does not complete in time stays with the BMU, which hands out its
 * buffer later: keep it pending and collect that buffer on the next call,
 * as the vendor driver does.  Starting a new request instead lost one
 * buffer for good with every timeout.
 *
 * Unused now: the handshake never completes on this part, transmit takes
 * its buffers from the receive free path instead.  Kept for the day the
 * right sequence is found.
 */
static int __maybe_unused zx_bmu_alloc_bp(struct zx_eth_adapter *adapter)
{
	void __iomem *base = adapter->base;
	u32 val;
	int ret;

	if (adapter->bmu_alloc_pending) {
		if (readl(base + ZX_BMU_BUF_ALLOC) & ZX_BMU_BUF_ALLOC_REQ) {
			adapter->bmu_alloc_fail++;
			return -EBUSY;
		}
		adapter->bmu_alloc_pending = false;
		val = readl(base + ZX_BMU_BUF_ID);
		if (val & ZX_BMU_BUF_ID_VALID) {
			adapter->bmu_alloc_late++;
			return FIELD_GET(ZX_BMU_BUF_ID_BP, val);
		}
	}

	val = readl(base + ZX_BMU_BUF_ALLOC);
	writel(val | ZX_BMU_BUF_ALLOC_REQ, base + ZX_BMU_BUF_ALLOC);
	ret = readl_poll_timeout_atomic(base + ZX_BMU_BUF_ALLOC, val,
					!(val & ZX_BMU_BUF_ALLOC_BUSY), 1, 1000);
	if (!ret) {
		val = readl(base + ZX_BMU_BUF_ID);
		if (val & ZX_BMU_BUF_ID_VALID)
			return FIELD_GET(ZX_BMU_BUF_ID_BP, val);
		ret = -ENOSPC;
	}

	adapter->bmu_alloc_pending = true;
	adapter->bmu_alloc_fail++;
	return ret;
}

static int zx_bmu_free_bp(struct zx_eth_adapter *adapter, u16 bp)
{
	u32 val;
	int ret = 0;

	/*
	 * Keep a handful of indices for transmit before handing the rest back
	 * to the BMU: this is the only working source of buffers on this part.
	 */
	if (bp < ZX_NUM_BUFFERS && zx_tx_bp_cache_put(adapter, bp))
		return 0;

	spin_lock_bh(&adapter->bmu_free_lock);
	if (!adapter->bmu_free_slots) {
		ret = readl_poll_timeout_atomic(adapter->base + ZX_BMU_FREE_STATUS,
						val, val & ZX_BMU_FREE_SLOTS, 1, 5000);
		if (ret) {
			adapter->bmu_free_fail++;
			goto out;
		}
		adapter->bmu_free_slots = FIELD_GET(ZX_BMU_FREE_SLOTS, val);
	}

	adapter->bmu_free_slots--;
	writel(bp, adapter->base + ZX_BMU_BUF_FREE);
out:
	spin_unlock_bh(&adapter->bmu_free_lock);
	return ret;
}

/* ---- RX descriptor release ----------------------------------------- */

/*
 * Hand @n consumed slots of RX queue @q back to the hardware with one
 * command, as the vendor driver does (count in bits 13:4, ring B), instead
 * of two register polls and two writes per frame.
 *
 * The traffic manager counts each frame it hands to the CPU against the
 * class in descriptor byte 6 bit 0, and a release only returns slots of the
 * class it names.  Releasing a class-1 slot as class 0 leaves the frame
 * counted in the CPU queue for good: after 1024 frames the queue's reserved
 * space is used up.  So count the slots per class and release each class
 * separately, as the vendor driver does.
 */
static int zx_rx_release(struct zx_eth_adapter *adapter, int q, int class,
			 u32 n)
{
	u32 val;
	int ret;

	ret = readl_poll_timeout_atomic(adapter->base + ZX_RX_REL_CTRL,
					val, !(val & ZX_RX_REL_BUSY), 1, 5000);
	if (ret)
		return ret;
	writel(FIELD_PREP(ZX_RX_REL_COUNT, n) | FIELD_PREP(ZX_RX_REL_CLASS, class) |
	       FIELD_PREP(ZX_RX_REL_QUEUE, q), adapter->base + ZX_RX_REL_DATA);
	writel(ZX_RX_REL_BUSY, adapter->base + ZX_RX_REL_CTRL);
	return 0;
}

/*
 * Clear a consumed descriptor.  All cleared descriptors must be visible
 * before their slots are released: with a full ring the hardware refills a
 * slot as soon as it is released, and clearing it afterwards would wipe
 * the new descriptor.
 */
static void zx_rx_clear_desc(__le32 *desc)
{
	desc[0] = 0; desc[1] = 0; desc[2] = 0; desc[3] = 0;
}

/* Count a consumed slot for its release class, then clear it. */
static void zx_rx_consume(__le32 *desc, u32 rel[2])
{
	rel[((u8 *)desc)[6] & 1]++;
	zx_rx_clear_desc(desc);
}

/* ---- MAC port helpers ---------------------------------------------- */

static void zx_port_set_speed(struct zx_eth_adapter *adapter, int port,
			      int speed, int duplex)
{
	void __iomem *reg = adapter->base + ZX_MAC_PORT(port) + ZX_MAC_CTRL;
	u32 val = readl(reg);

	if (speed == SPEED_1000) {
		val &= ~(ZX_MAC_CTRL_MII | ZX_MAC_CTRL_100);
		val |= ZX_MAC_CTRL_FD;
	} else {
		if (duplex == DUPLEX_FULL) {
			val |= ZX_MAC_CTRL_MII | ZX_MAC_CTRL_FD;
		} else {
			val &= ~ZX_MAC_CTRL_FD;
			val |= ZX_MAC_CTRL_MII;
		}
		if (speed == SPEED_100)
			val |= ZX_MAC_CTRL_100;
		else
			val &= ~ZX_MAC_CTRL_100;
	}
	writel(val, reg);
}

static void zx_port_enable(struct zx_eth_adapter *adapter, int port, bool enable)
{
	void __iomem *reg = adapter->base + ZX_MAC_PORT(port) + ZX_MAC_CTRL;
	u32 val = readl(reg);

	if (enable)
		val |= ZX_MAC_CTRL_EN;
	else
		val &= ~ZX_MAC_CTRL_EN;
	writel(val, reg);
}

/* ---- PHY link callbacks -------------------------------------------- */

static struct zx_eth_priv *zx_config_to_priv(struct phylink_config *config)
{
	return netdev_priv(to_net_dev(config->dev));
}

static void zx_mac_config(struct phylink_config *config, unsigned int mode,
			  const struct phylink_link_state *state)
{
	/* the MAC follows the link in zx_mac_link_up() only */
}

static void zx_mac_link_down(struct phylink_config *config, unsigned int mode,
			     phy_interface_t interface)
{
	struct zx_eth_priv *priv = zx_config_to_priv(config);

	zx_port_enable(priv->adapter, priv->port, false);
	zx_sw_port_down(priv->adapter, priv->port);
}

/*
 * Copper TX DAC drive.
 *
 * This SoC's internal gigabit PHY (ID 0x84b95031, OUI 0x212E54) links and
 * receives with its vendor default, but does not drive the line: the MAC and
 * the switch count nothing on transmit and the link partner sees no frame.
 * The vendor platform module enables the full ("force") TX DAC pattern from
 * gephy_tx_dac_drv_force_enable(), and arms the PHY's LDO first
 * (gephy_ldo_init()). Without the DAC pattern the port is receive-only.
 *
 * The extended registers are reached through the 0x10/0x11 address/data
 * pair, which is not a page select, so nothing has to be restored. A PHY
 * reset or resume clears them, so the sequence is replayed on every link up.
 * Arming the LDO again power-cycles the analog domain and the switch sees a
 * link bounce, so it is only armed when 0xb640 does not already read 0x001f.
 */
static const struct {
	u16 reg;
	u16 val;
} zx_phy_tx_dac[] = {
	{ 0xb676, 0x0003 }, { 0xb677, 0x0003 },
	{ 0xb667, 0x0003 }, { 0xb668, 0x0003 },
	{ 0xb6c2, 0x0003 }, { 0xb6c1, 0x0003 },
	{ 0xb678, 0x000f }, { 0xb669, 0x0000 },
};

#define ZX_PHY_EXT_ADDR	0x10
#define ZX_PHY_EXT_DATA	0x11
#define ZX_PHY_LDO_CTRL	0x17
#define ZX_PHY_LDO_CTRL_VAL	0x2448
#define ZX_PHY_EXT_LDO	0xb640
#define ZX_PHY_EXT_LDO_ON	0x001f

static int zx_phy_ext_write(struct phy_device *phy, u16 reg, u16 val)
{
	int ret = __phy_write(phy, ZX_PHY_EXT_ADDR, reg);

	if (ret < 0)
		return ret;
	return __phy_write(phy, ZX_PHY_EXT_DATA, val);
}

static void zx_phy_tx_dac_fixup(struct phy_device *phy)
{
	int ldo, dac0, i;

	phy_lock_mdio_bus(phy);

	if (__phy_write(phy, ZX_PHY_EXT_ADDR, ZX_PHY_EXT_LDO) < 0) {
		phy_unlock_mdio_bus(phy);
		return;
	}
	ldo = __phy_read(phy, ZX_PHY_EXT_DATA);
	if (__phy_write(phy, ZX_PHY_EXT_ADDR, zx_phy_tx_dac[0].reg) < 0) {
		phy_unlock_mdio_bus(phy);
		return;
	}
	dac0 = __phy_read(phy, ZX_PHY_EXT_DATA);

	if (ldo != ZX_PHY_EXT_LDO_ON) {
		__phy_write(phy, ZX_PHY_LDO_CTRL, ZX_PHY_LDO_CTRL_VAL);
		zx_phy_ext_write(phy, ZX_PHY_EXT_LDO, ZX_PHY_EXT_LDO_ON);
	}
	for (i = 0; i < ARRAY_SIZE(zx_phy_tx_dac); i++)
		zx_phy_ext_write(phy, zx_phy_tx_dac[i].reg,
				 zx_phy_tx_dac[i].val);

	phy_unlock_mdio_bus(phy);

	dev_info(&phy->mdio.dev,
		 "TX DAC: LDO %#06x, DAC0 %#06x (before fixup)\n", ldo, dac0);
}

static void zx_mac_link_up(struct phylink_config *config,
			   struct phy_device *phy, unsigned int mode,
			   phy_interface_t interface, int speed, int duplex,
			   bool tx_pause, bool rx_pause)
{
	struct zx_eth_priv *priv = zx_config_to_priv(config);

	zx_port_set_speed(priv->adapter, priv->port, speed, duplex);
	zx_port_enable(priv->adapter, priv->port, true);

	if (phy) {
		priv->adapter->phy = phy;
		zx_phy_tx_dac_fixup(phy);
	}
}

static const struct phylink_mac_ops zx_phylink_mac_ops = {
	.mac_config	= zx_mac_config,
	.mac_link_down	= zx_mac_link_down,
	.mac_link_up	= zx_mac_link_up,
};

/*
 * Frames addressed to one of our MAC addresses go to the CPU, whatever
 * their type (the ethertype traps below cover the common ones).
 */
void zx_set_trap_dmac(struct zx_eth_adapter *adapter, int idx, const u8 *mac)
{
	writel(mac[2] << 24 | mac[3] << 16 | mac[4] << 8 | mac[5],
	       adapter->base + ZX_SPA_TRAP_DMAC + idx * 8);
	writel(mac[0] << 8 | mac[1], adapter->base + ZX_SPA_TRAP_DMAC + idx * 8 + 4);
}

static void zx_dma_enable(struct zx_eth_adapter *adapter, bool enable)
{
	u32 val = readl(adapter->base + ZX_DMA_CTRL);

	val &= ~ZX_DMA_CTRL_EN;
	val |= ZX_DMA_CTRL_BIT21 | (enable ? ZX_DMA_CTRL_EN : 0);
	writel(val, adapter->base + ZX_DMA_CTRL);
	readl(adapter->base + ZX_DMA_CTRL);
}

static int zx_tm_write(struct zx_eth_adapter *adapter, u32 table, u32 index,
		       const u32 data[4])
{
	void __iomem *base = adapter->base;
	u32 val;
	int i, ret;

	ret = readl_poll_timeout(base + ZX_TM_IND_STATUS, val,
				 val & ZX_TM_IND_READY, 1, 1000);
	if (ret)
		return ret;
	writel(FIELD_PREP(ZX_TM_IND_INDEX, index) |
	       FIELD_PREP(ZX_TM_IND_TABLE, table), base + ZX_TM_IND_CMD);
	for (i = 3; i >= 0; i--)
		writel(data[i], base + ZX_TM_IND_DATA(i));
	return 0;
}

static int zx_tm_read0(struct zx_eth_adapter *adapter, u32 table, u32 index,
		       u32 *data)
{
	void __iomem *base = adapter->base;
	u32 val;
	int ret;

	ret = readl_poll_timeout(base + ZX_TM_IND_STATUS, val,
				 val & ZX_TM_IND_READY, 1, 1000);
	if (ret)
		return ret;
	writel(FIELD_PREP(ZX_TM_IND_INDEX, index) |
	       FIELD_PREP(ZX_TM_IND_TABLE, table) | ZX_TM_IND_READ,
	       base + ZX_TM_IND_CMD);
	ret = readl_poll_timeout(base + ZX_TM_IND_STATUS, val,
				 val & ZX_TM_IND_READY, 1, 1000);
	if (ret)
		return ret;
	*data = readl(base + ZX_TM_IND_DATA(0));
	return 0;
}

/* Queue, RED and scheduler tables.  The RED profiles use the vendor
 * pon_tm_red_init() value.
 *
 * Queue word 0 is the reserved space (bits 10:0) plus the shared space
 * (bits 25:11), in buffers.  Queues 0-15 feed the CPU.  They get 1023
 * reserved and no shared buffers, as in the stock firmware: a frame stays
 * counted in its queue until the driver releases its RX slot, so the
 * traffic manager never has more than 1023 frames in the 1024-slot RX
 * ring and drops the excess itself.  With more, a burst faster than the
 * driver drains the ring makes the DMA overwrite slots that were not read
 * yet, and those frames and their buffers are lost.
 *
 * The queue usage in table 1 survives the reset.  U-Boot receives a TFTP
 * download on CPU queue 0 and never returns the slots, so after a TFTP
 * boot the queue starts with up to 1024 frames counted that will never be
 * released, and a 1023 limit would drop every frame.  Raise the limit of
 * each CPU queue by what is left counted in it.
 */
static int zx_tm_init(struct zx_eth_adapter *adapter)
{
	static const u32 queue[4] = { 0x00800400, 0, 0, 0 };
	static const u32 red[4] = { 0x00200020, 0, 0, 0 };
	static const u32 scheduler[4] = {
		0xff803fff, 0x0100ff80, 0x00100200, 32
	};
	u32 cpu_queue[4] = { 0, 0, 0, 0 };
	u32 used, limit;
	int i, ret;

	for (i = 0; i < 16; i++) {
		ret = zx_tm_read0(adapter, ZX_TM_TABLE_QUEUE_USE, i, &used);
		if (ret)
			return ret;
		used = (used & 0x7ff) + ((used >> 11) & 0x7fff);
		if (used)
			dev_dbg(adapter->dev,
				"CPU queue %d: %u frames left counted by the boot loader\n",
				i, used);
		limit = 1023 + used;
		cpu_queue[0] = min(limit, 0x7ffU) | (limit - min(limit, 0x7ffU)) << 11;
		ret = zx_tm_write(adapter, ZX_TM_TABLE_QUEUE, i, cpu_queue);
		if (ret)
			return ret;
	}
	for (i = 16; i < 400; i++) {
		ret = zx_tm_write(adapter, ZX_TM_TABLE_QUEUE, i, queue);
		if (ret)
			return ret;
	}
	for (i = 0; i < 384; i++) {
		ret = zx_tm_write(adapter, ZX_TM_TABLE_RED, i, red);
		if (ret)
			return ret;
		ret = zx_tm_write(adapter, ZX_TM_TABLE_SCHED, i, scheduler);
		if (ret)
			return ret;
	}
	return 0;
}

/* ---- Hardware initialisation --------------------------------------- */

static void zx_pp_init(struct zx_eth_adapter *adapter)
{
	void __iomem *base = adapter->base;

	/* Mode-2 TX goes through the packet processor bridge.  The bootloader
	 * initializes it for TFTP, but not when booting directly from NAND.
	 * Initialize it ourselves, while DMA and the MACs are quiesced.  These
	 * are the H3600 bootloader's PP reset, bridge and classifier settings.
	 */
	writel(2, base + ZX_PP_RESET);
	usleep_range(1000, 2000);

	writel(0x000200ff, base + ZX_SBRG_PORT_CTRL);
	/* Stock firmware value.  With the reset value 0x00010000 the bridge
	 * steered IPv6 unicast arriving on WAN to a queue the driver never
	 * services, and each frame kept a BMU buffer: about one leaked
	 * buffer per background WAN frame on an IPv6 network.
	 */
	writel(0x0000dfdf, base + 0x388008);
	/* The bridge would forward a frame between ports only through VLAN
	 * table entries, which the driver does not program, so it drops what
	 * the traps leave.  Frames between two LAN ports must reach the Linux
	 * bridge instead.  Turn off source address learning, so that every
	 * unicast destination is unknown, and send unknown unicast arriving on
	 * a switch port (bridge ports 1-5) to the CPU.  Without this, lifting
	 * the IPv4 trap for flow offload loses IPv4 between two LAN hosts.
	 */
	writel(0x00000000, base + ZX_SBRG_LEARN);
	writel(0xff5ffdff, base + 0x388340);
	writel(0x0000003e, base + 0x388344);
	writel(0x0000003f, base + 0x388380);
	writel(0xaaaaaaaa, base + 0x38863c);
	writel(0x00005555, base + 0x3881c4);
	writel(0x000bf874, base + 0x388188);
	writel(0x000000ff, base + 0x3882c0);
	writel(0x0000ffff, base + 0x388300);
	writel(0x0000003e, base + 0x388304);

	writel(0x0000309a, base + 0x38c080);
	writel(0, base + 0x38c088);
	writel(1, base + 0x38c0cc);
	writel(0, base + 0x3a0010);
	writel(0, base + 0x3a0014);
}

/* Reset the switch and leave its ports and DMA stopped */
static void zx_hw_reset(struct zx_eth_adapter *adapter)
{
	void __iomem *base = adapter->base;
	int i;

	/* Master reset pulse */
	writel(0, base + ZX_GLB_RESET);
	fsleep(10);
	writel(0xffffffff, base + ZX_GLB_RESET);

	/* Quiesce all 5 ports */
	for (i = 0; i < ZX_NUM_PORTS; i++)
		zx_port_enable(adapter, i, false);
	zx_dma_enable(adapter, false);
	writel(0, base + ZX_BMU_CTRL);
}

static int zx_hw_init(struct zx_eth_adapter *adapter)
{
	void __iomem *base = adapter->base;
	static const int port_to_sw_idx[8] = { 0, 1, 2, 3, 4, -1, 5, 6 };
	__be16 *tab;
	u32 val;
	int i, ret;

	/* 0. Reset, interrupts off until a port is opened */
	zx_hw_reset(adapter);
	writel(~0, base + ZX_TM_INT_MASK);
	msleep(20);

	/* 1. Clock gating: enable the clocks of MAC ports 0-4 */
	writel(readl(base + ZX_GLB_CLK_CTRL) & ~ZX_GLB_CLK_CTRL_BITS,
	       base + ZX_GLB_CLK_CTRL);
	writel(GENMASK(ZX_NUM_PORTS - 1, 0), base + ZX_GLB_PORT_CLK_EN);
	zx_pp_init(adapter);

	/* 2. Free-buffer index tables */
	tab = adapter->tab0;
	for (i = 0; i < ZX_TAB0_ENTRIES; i++)
		tab[i] = cpu_to_be16(i);

	tab = adapter->tab1;
	for (i = 0; i < ZX_TAB1_ENTRIES; i++)
		tab[i] = cpu_to_be16(i);

	dma_wmb();
	ret = zx_tm_init(adapter);
	if (ret)
		return dev_err_probe(adapter->dev, ret, "TM table setup timed out\n");

	/* 3. Traffic Manager buffer pool */
	writel((u32)adapter->tab0_dma, base + ZX_TM_TAB0_ADDR);
	writel((u32)adapter->tab1_dma, base + ZX_TM_TAB1_ADDR);
	writel(0x08000800, base + ZX_TM_TAB_LIMIT);
	writel((u32)adapter->buf_pool_dma, base + ZX_TM_BUF_START);
	writel((u32)adapter->buf_pool_dma + ZX_BUF_POOL_SIZE, base + ZX_TM_BUF_END);
	/* This is the pair that matters, see ZX_TM_BUF_POOL: the engine builds
	 * every buffer address from 0xc8, and a stale value inherited from the
	 * boot loader is what made every received frame read back as garbage.
	 */
	writel((u32)adapter->buf_pool_dma, base + ZX_TM_BUF_POOL);
	writel((u32)adapter->buf_pool_dma + ZX_BUF_POOL_SIZE,
	       base + ZX_TM_BUF_POOL_END);
	writel((u32)adapter->rx_ring_dma, base + ZX_TM_BUF_F0);
	writel(16, base + ZX_TM_CONFIG_START);

	/* DMA and TM control values, taken from the boot loader while it was
	 * transmitting over TFTP (ub-regs.json, the only state on this board
	 * where the transmitter is known to work).
	 *
	 * 0x28 is not "1".  The boot loader runs with 0x1000 = 4096 there and
	 * the ported code wrote 1, which is a byte ceiling of one: the engine
	 * took every descriptor and put nothing on the wire.  MAC TX_FRAMES
	 * stayed at zero for the whole bring up because of this single word.
	 *
	 * 0x20 / 0x24 are 1 in the boot loader, not 32 (vendor init value) and
	 * not 0 (what this driver wrote until now).  Writing 42 into 0x24 by
	 * hand was the one thing that ever moved the transmitter, which is
	 * consistent with a bit per TX channel rather than an index.
	 */
	writel(0x1000, base + ZX_DMA_BASE + 0x28);
	writel(1,      base + ZX_DMA_BASE + 0x2c);
	writel(ZX_RX_IRQ_USECS * 50, base + ZX_DMA_RX_IRQ_TIMER);
	writel(ZX_RX_IRQ_FRAMES, base + ZX_DMA_RX_IRQ_FRAMES);
	writel(0x7f,   base + ZX_DMA_BASE + 0x04);
	/*
	 * The boot loader runs with 0x48 = 4 and the driver has always left it
	 * at 0.  Four is the descriptor size in 32 bit words, so the engine
	 * cannot have been stepping through the ring correctly, and it is the
	 * only TX register where the two differ and nothing explains the value.
	 * Nothing so far has made it writable from userspace; writing it here,
	 * before the engine is kicked, is the one place it can be done at all.
	 */
	writel(4,      base + ZX_DMA_BASE + 0x48);
	writel(1,      base + ZX_DMA_BASE + 0x20);
	writel(1,      base + ZX_DMA_BASE + 0x24);
	/* The bootloader leaves 0x00131213 here, the stock firmware runs with
	 * 0x00131217.
	 */
	writel(0x00131217, base + ZX_DMA_BASE + 0x388);
	writel(readl(base + ZX_TM_CTRL) | ZX_TM_CTRL_BIT6, base + ZX_TM_CTRL);

	/* 4. Buffer Management Unit */
	writel(0,          base + ZX_BMU_CTRL);
	writel(0x0104c040, base + ZX_BMU_CFG1);
	writel(0x0104c040, base + ZX_BMU_CFG2);
	/* Pool size in units of 32 buffers.  With a 2048-buffer pool the BMU
	 * never fills its external free list (BPPE) after a cold NAND boot and
	 * runs on its ~64-entry internal cache only.  4096 works.
	 */
	writel(ZX_NUM_BUFFERS / 32 - 1, base + ZX_BMU_LIMIT1);
	writel(15,         base + ZX_BMU_LIMIT2);
	writel(ZX_NUM_BUFFERS << 16, base + ZX_BMU_THRES1);
	writel(0x2000000,  base + ZX_BMU_THRES2);
	writel(0,          base + ZX_BMU_BUF_ALLOC);
	writel(ZX_BMU_CTRL_EN, base + ZX_BMU_CTRL);

	writel(17, base + 0x3a00e0);

	/* 5. DMA descriptor rings */
	memset(adapter->tx_ring, 0, ZX_NUM_TX_DESC * ZX_DESC_SIZE);
	memset(adapter->rx_ring, 0, ZX_RX_QUEUES * ZX_RX_QUEUE_STRIDE);
	/*
	 * Start the ring at slot 0 on the software side.  The old code seeded
	 * this from ZX_DMA_TX_POS == 0x5c, which is not a position at all: it
	 * returns both counters packed as (sent << 16) | done -- the boot
	 * loader read back 0x00090009 after nine TFTP frames -- so the driver
	 * started at slot 31 of a 64 entry ring and overwrote the wrong slots.
	 *
	 * 0x20 and 0x24 are the engine's consumer index and the software's
	 * producer index.  Reading them back from the boot loader after its
	 * nine TFTP frames gave 0x20 = 1 and 0x24 = 1 with 0x58 = 9 and
	 * 0x5c = 0x00090009, so the pair sits at the head of the ring while
	 * the finished count runs free: they are ring positions, not a bit
	 * map.  Both start at zero here, and every transmit publishes the new
	 * producer index to 0x24, which is the only write that has ever made
	 * this engine take a descriptor.
	 */
	/*
	 * 厂商 pon_tm_dma_init() 把 0x20/0x24 当**静态配置**写 32，就是 TM
	 * 队列号，每帧不再改它。本驱动原来每帧把 tx_cur_idx 写进 0x24，等于
	 * 每发一帧就换一次发送队列号。两种都保留：tx_kick_mode 决定 xmit
	 * 里到底写哪个寄存器。
	 */
	writel(32, base + ZX_DMA_TX_PTR0);
	writel(32, base + ZX_DMA_TX_PTR1);
	readl(base + ZX_DMA_TX_DONE);
	adapter->tx_hw_pos = 0;
	adapter->tx_done_total = 0;
	adapter->tx_cur_idx = 0;
	for (i = 0; i < ZX_RX_QUEUES; i++) {
		adapter->rx_cur_idx[i] = 0;
		adapter->rx_synced[i] = false;
	}
	adapter->tx_pending = 0;
	adapter->tx_complete_cnt = 0;
	adapter->tx_done_excess = 0;
	adapter->bmu_free_slots = 0;
	adapter->tx_bp_head = 0;
	adapter->tx_bp_tail = 0;
	adapter->tx_bp_starved = 0;
	adapter->tx_bp_recycled = 0;
	adapter->rx_bp_min = 0xffff;
	adapter->rx_bp_max = 0;
	memset(adapter->tx_bp_slot, 0xff, sizeof(adapter->tx_bp_slot));

	/*
	 * Hand transmit a fixed slice off the top of the pool.  Nothing else
	 * hands out buffer indices on this part: the BMU allocation handshake
	 * never returns a valid id, and the receive path keeps its indices
	 * inside its own ring (it only releases slots).  Without this the
	 * cache stayed empty and every transmit was dropped before a
	 * descriptor was written, so the ring never held a frame the engine
	 * could have fetched.
	 */
	for (i = 0; i < ZX_TX_BP_CACHE; i++)
		zx_tx_bp_cache_put(adapter, ZX_TX_BP_FIRST + i);

	/*
	 * 0x50 is not the ring base.  The reference driver writes
	 * "buffer pool + 0xb00000" here -- a 1 MiB descriptor area that sits
	 * between the buffer pool and the ring (the ring lives at pool +
	 * 0xc00000).  This driver used to write the ring address into 0x50,
	 * which is what the boot loader happens to have there on this board,
	 * so the mistake looked plausible for a long time.  The ring base
	 * register is 0x60, and it is write-only (it always reads back 0).
	 */
	writel((u32)adapter->buf_pool_dma + ZX_AREA50_OFFSET,
	       base + ZX_DMA_TX_RING_BASE);
	writel((u32)adapter->tx_ring_dma, base + ZX_DMA_TX_RING);
	writel(0x00400040,             base + ZX_DMA_RING_CFG);
	readl(base + ZX_DMA_TX_DONE);

	/*
	 * Read the transmit registers back once.  If 0x50 does not hold the
	 * ring just installed, the engine is still walking the ring the boot
	 * loader left in DRAM and nothing written here can ever be sent.
	 */
	dev_info(adapter->dev,
		 "tx ring dma %08x, readback 50=%08x 20=%08x 24=%08x 28=%08x 3c=%08x 48=%08x 04=%08x\n",
		 (u32)adapter->tx_ring_dma,
		 readl(base + ZX_DMA_TX_RING_BASE),
		 readl(base + ZX_DMA_TX_PTR0),
		 readl(base + ZX_DMA_TX_PTR1),
		 readl(base + ZX_DMA_BASE + 0x28),
		 readl(base + ZX_DMA_RING_CFG),
		 readl(base + ZX_DMA_BASE + 0x48),
		 readl(base + ZX_DMA_BASE + 0x04));

	dma_wmb();

	/* 6. Switch: enable forwarding */
	writel(ZX_SW_FWD_CTRL_ON, base + ZX_SW_FWD_CTRL);

	for (i = 0; i < 8; i++) {
		int idx = port_to_sw_idx[i];

		if (idx >= 0)
			writel(1, base + ZX_SPA_PORT_EN(idx));
	}

	/*
	 * Enable every class of packets the switch can hand to the CPU, up
	 * and down direction, as the stock firmware does.  With only a few
	 * classes enabled, IPv6 neighbour discovery never reached the CPU.
	 */
	writel(0xffffffff, base + ZX_SPA_UP_REG_PKT_EN);
	writel(0xffffffff, base + ZX_SPA_UP_REG_PKT_EN + 4);
	writel(0xffffffff, base + ZX_SPA_DN_REG_PKT_EN);
	writel(0xffffffff, base + ZX_SPA_DN_REG_PKT_EN + 4);

	/*
	 * The switch never forwards from port to port and hands the CPU only
	 * the frames a trap matches; the Linux bridge forwards between the
	 * port netdevs.  So trap the common ethertypes whatever their
	 * destination (IPv4, IPv6, ARP, VLAN tagged).  This also covers what
	 * the IPv4 protocol trap (TCP, UDP, ICMP) did, so clear that one.
	 */
	writel(ETH_P_IP << 16 | ETH_P_IPV6, base + ZX_SPA_TRAP_ETH_TYPE);
	writel(ETH_P_ARP << 16 | ETH_P_8021Q, base + ZX_SPA_TRAP_ETH_TYPE + 4);
	writel(0, base + ZX_SPA_TRAP_PROTO);

	/* Clear port filter bits for ports 0-4 */
	for (i = 0; i < ZX_NUM_PORTS; i++) {
		val = readl(base + ZX_SW_PORT_FILTER(i));
		val &= ~ZX_SW_PORT_FILTER_BITS;
		writel(val, base + ZX_SW_PORT_FILTER(i));
	}

	/* 7. MAC ports 0-4 */
	for (i = 0; i < ZX_NUM_PORTS; i++) {
		void __iomem *pb = base + ZX_MAC_PORT(i);

		writel(0x00bbe000, pb + ZX_MAC_CTRL);
		writel(0x80000001, pb + 0x08);
		writel(0x0000fffe, pb + 0x04);
		writel(0x00011200, pb + 0xe0);
		writel(50,         pb + 0xd00);
		writel(168,        pb + 0xd30);
		writel(0x00300002, pb + 0x70);
		writel(0x4000,     pb + 0xb4);
		writel(0x0010ff11, pb + 0xb00);

		zx_port_set_speed(adapter, i, SPEED_1000, DUPLEX_FULL);
		zx_port_enable(adapter, i, false);
	}

	return 0;
}

/*
 * No interrupt reports sent frames.  They are reclaimed on every transmit
 * and in the NAPI poll; while a full ring keeps the queues stopped, a timer
 * runs the poll until they can be woken again.  Called with tx_lock held.
 */
static void zx_tx_kick(struct zx_eth_adapter *adapter)
{
	if (!hrtimer_active(&adapter->tx_timer))
		hrtimer_start(&adapter->tx_timer, us_to_ktime(ZX_TX_POLL_US),
			      HRTIMER_MODE_REL);
}

static void zx_tx_reclaim(struct zx_eth_adapter *adapter)
{
	/*
	 * 0x58 holds counters, not a position: reading it returns the number of
	 * frames the engine finished since the previous read and clears that
	 * field, so the total has to be accumulated here.
	 *
	 * The previous version decoded a ring index out of 0x24 and treated the
	 * difference as progress.  But 0x24 is the producer tail the driver
	 * itself publishes, so reading it back just echoed the last write:
	 * tx_completed marched in lockstep with tx_submitted while MAC
	 * TX_FRAMES sat at zero.  Progress has to come from the hardware.
	 */
	u32 fin = readl(adapter->base + ZX_DMA_TX_DONE) & 0xffff;
	/*
	 * 厂商的完成数是 0x68，同样是读即清零。两个都收：哪一个真的动，
	 * dma_state 里 tx_completed / tx_completed68 分开看得见。0x68 恒读 0
	 * 时它贡献 0，不会把账算错。
	 */
	u32 finv = readl(adapter->base + ZX_DMA_TX_DONE_V) & 0xffff;
	u32 done, n, first, i;

	adapter->tx_done_v_total += finv;
	/*
	 * 取两者的大值而不是相加：如果两个寄存器都在动，它们数的是同一批
	 * 帧，相加会让 tx_hw_pos 跑成两倍、把还没发出去的槽的 buffer 提前
	 * 归还。
	 */
	if (finv > fin)
		fin = finv;
	adapter->tx_done_total += fin;
	done = (adapter->tx_done_total - adapter->tx_hw_pos) & 0xffff;
	if (done > adapter->tx_pending) {
		adapter->tx_done_excess += done - adapter->tx_pending;
		done = adapter->tx_pending;
	}
	n = done;
	first = (adapter->tx_hw_pos) & (ZX_NUM_TX_DESC - 1);

	for (i = 0; i < n; i++) {
		u32 slot = (first + i) & (ZX_NUM_TX_DESC - 1);

		if (adapter->tx_bp_slot[slot] != 0xffff) {
			zx_tx_bp_cache_put(adapter,
					   adapter->tx_bp_slot[slot]);
			adapter->tx_bp_slot[slot] = 0xffff;
		}
	}
	adapter->tx_hw_pos = adapter->tx_done_total;
	adapter->tx_complete_cnt += n;
	adapter->tx_pending -= n;
	if (adapter->tx_pending < ZX_TX_QUEUE_LIMIT) {
		int p;

		for (p = 0; p < ZX_NUM_PORTS; p++)
			if (adapter->ports[p] && netif_queue_stopped(adapter->ports[p]))
				netif_wake_queue(adapter->ports[p]);
	}
}

/*
 * 这台 SoC 没有实现 arch_dma_set_uncached()，dma_alloc_coherent() 交回来的
 * 整个 arena 是可缓存的线性映射（dma_state 里 seg=ARM-lowmem-cached），
 * 所以 cache 维护只能由驱动自己做 —— 光靠 dma_wmb()/dma_rmb() 挡不住
 * 脏 cache 行，硬件写进 DRAM 的描述符 CPU 根本看不见。
 */
#define ZX_POOL_DMA(a, p)						\
	((a)->buf_pool_dma + (dma_addr_t)((u8 *)(p) - (u8 *)(a)->buffer_pool))

/* ---- TX path ------------------------------------------------------- */

/*
 * Switch tag replayed in front of every transmitted frame (see txhdr in
 * the debug section far below).  Defined here because the transmit path
 * needs it; the debugfs knobs come later.
 */
static u32 zx_tx_hdr[4];
static bool zx_tx_hdr_arm;
static int zx_bufdump_bp = -1;
static char zx_memdump_buf[1024];
static char zx_txdump_buf[2048];
static char zx_txring_buf[8192];

static netdev_tx_t zx_eth_xmit(struct sk_buff *skb, struct net_device *netdev)
{
	struct zx_eth_priv *priv = netdev_priv(netdev);
	struct zx_eth_adapter *adapter = priv->adapter;
	void __iomem *base = adapter->base;
	unsigned int len = skb->len;
	__le32 *desc;
	u32 tx_idx;
	u32 queue;
	u8 *buf, *buf_ptr;
	int bp;

	if (len > 1536) {
		dev_kfree_skb_any(skb);
		dev_dstats_tx_dropped(netdev);
		return NETDEV_TX_OK;
	}

	spin_lock_bh(&adapter->tx_lock);
	zx_tx_reclaim(adapter);
	/*
	 * The ports share the ring.  The queues are stopped as soon as it is
	 * full, but another port's transmit may already be waiting for the
	 * lock: give its frame back to the stack.
	 */
	if (adapter->tx_pending >= ZX_TX_QUEUE_LIMIT) {
		netif_stop_queue(netdev);
		zx_tx_kick(adapter);
		spin_unlock_bh(&adapter->tx_lock);
		return NETDEV_TX_BUSY;
	}
	if (skb_put_padto(skb, ETH_ZLEN)) {
		spin_unlock_bh(&adapter->tx_lock);
		dev_dstats_tx_dropped(netdev);
		return NETDEV_TX_OK;
	}
	len = skb->len;
	bp = zx_tx_bp_cache_get(adapter);
	if (bp < 0) {
		/*
		 * Nothing to send from yet: the cache fills up as received
		 * frames are handed back.  Drop it; the stack retries.
		 */
		adapter->tx_bp_starved++;
		spin_unlock_bh(&adapter->tx_lock);
		dev_dstats_tx_dropped(netdev);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}

	buf = (u8 *)adapter->buffer_pool + (u32)bp * ZX_BUF_SIZE;
	buf_ptr = buf + ((adapter->tx_mode & ZX_TX_MODE_BUF0) ? 0 : 16);
	/*
	 * The switch reads the 16 byte tag in front of the frame.  This used
	 * to be left alone unless txhdr armed it, so the tag held whatever
	 * the previous receiver left there, or zeros -- FWD clear, every
	 * frame silently discarded by the switch.  Always fill it now; txhdr
	 * can still override any word for experiments.
	 *
	 * The boot loader's tag for a 42 byte ARP is f1230032: flow=120,
	 * FWD=1, bits 15-12 ZERO, low 16 bits 0x0032 = 50 = 42 + 8.  So the
	 * low half carries the frame length plus an 8 byte preamble, not an
	 * egress port.  Writing 3 into bits 15-12 (the old guess) put
	 * 0x3000 in the length field and every frame got dropped.
	 */
	if (!(adapter->tx_mode & ZX_TX_MODE_BUF0)) {
		u32 *h = (u32 *)buf;
		u32 w0 = zx_tx_hdr_arm ? zx_tx_hdr[0] : 0;

		if (!w0)
			w0 = ZX_CLA_W0_FWD | (((u32)len + 8) & 0xffff);
		h[0] = w0;
		h[1] = zx_tx_hdr_arm ? zx_tx_hdr[1] : 0;
		h[2] = zx_tx_hdr_arm ? zx_tx_hdr[2] : 0;
		h[3] = zx_tx_hdr_arm ? zx_tx_hdr[3] : 0;
	}
	if (skb_copy_bits(skb, 0, buf_ptr, len)) {
		zx_tx_bp_cache_put(adapter, bp);
		spin_unlock_bh(&adapter->tx_lock);
		dev_dstats_tx_dropped(netdev);
		dev_kfree_skb_any(skb);
		return NETDEV_TX_OK;
	}
	dma_sync_single_range_for_device(adapter->dev,
					 ZX_POOL_DMA(adapter, buf), 0,
					 ZX_BUF_SIZE, DMA_TO_DEVICE);

	/*
	 * The slot to fill is the driver's own tail, not the engine position:
	 * the engine position only moves when it takes a descriptor, so using
	 * it here would overwrite the same slot again whenever two frames are
	 * queued back to back.  tx_cur_idx is seeded with the engine position
	 * at probe time and wraps like the 16 bit counter it mirrors.
	 */
	tx_idx = adapter->tx_cur_idx % ZX_NUM_TX_DESC;
	adapter->tx_cur_idx = (adapter->tx_cur_idx + 1) & 0xffff;
	adapter->tx_bp_slot[tx_idx] = (u16)bp;
	desc = (__le32 *)adapter->tx_ring + tx_idx * (ZX_DESC_SIZE / sizeof(*desc));

	/*
	 * Directed egress to the port's TM queue: the switch does not forward
	 * between ports, the Linux bridge does, one netdev per port.
	 *
	 * Layout 0 is what the ported driver has always written; it never put
	 * anything on the wire.  Layouts 1 and 2 copy the boot loader, whose
	 * transmit is known to work on this board.  Dumping the ring while it
	 * pinged (rev48) gave, for a 42 byte ARP and a 74 byte ICMP:
	 *
	 *        d0 = 02000080            0x80 | queue << 20
	 *        d1 = 20010000            0x10000 | (bp & 0x7f) << 25
	 *        d2 = 80000000 / 80000200 0x80000000 (valid) |
	 *                                 (ceil(len / 64) - 1) << 9 |
	 *                                 bp >> 7
	 *        d3 = 000000aa / 0000012a  0x2 | len << 2
	 *
	 * So the length does live in d3 (<<2, low bits 0b10, not 0b11) and
	 * d2 carries a validity bit 31 that the ported layout never set.
	 *
	 * Layout 3 is the receive layout mirrored, kept for comparison.
	 */
	/*
	 * The queue id in d0 picks the traffic manager queue, and through it
	 * the port the frame leaves by.  If a queue is not wired to anything
	 * the engine takes the descriptor and never finishes it, which stalls
	 * the whole ring, so being able to sweep the value without a reboot
	 * is worth more than the two constants below.
	 */
	queue = adapter->txq_ovr < 64 ? adapter->txq_ovr :
		((adapter->tx_mode & 3) == 1 ? ZX_TX_QUEUE_BOOT :
		 ZX_PORT_TX_QUEUE(priv->port));

	switch (adapter->tx_mode & 3) {
	case 1:
	case 2:
		desc[0] = cpu_to_le32(0x80 | (queue << 20));
		desc[1] = cpu_to_le32(0x10000 | ((u32)(bp & 0x7f) << 25));
		desc[2] = cpu_to_le32(0x80000000 |
				      ((((u32)len - 1) >> 6) << 9) |
				      ((u32)bp >> 7));
		desc[3] = cpu_to_le32(0x2 | ((u32)len << 2));
		break;
	case 3:
		desc[0] = cpu_to_le32(0x80 | (queue << 20));
		desc[1] = cpu_to_le32(0x10000);
		desc[2] = cpu_to_le32(0x21000000 | ((len & 0x3fff) << 16));
		desc[3] = cpu_to_le32(0x3 | ((len & 0x3fff) << 2));
		((u8 *)desc)[7] = (u8)((bp & 0x7f) << 1);
		((u8 *)desc)[8] = (u8)(bp >> 7);
		break;
	default:
		desc[0] = cpu_to_le32(0x80 | (queue << 20));
		desc[3] = cpu_to_le32(0x3 | ((len & 0x3fff) << 2));
		desc[1] = cpu_to_le32(0x10000);
		desc[2] = cpu_to_le32(0x21000000 | ((len & 0x3fff) << 9));
		((u8 *)desc)[7] = (u8)((bp & 0x7f) << 1);
		((u8 *)desc)[8] = (u8)(bp >> 7);
		break;
	}

	dma_wmb();
	dma_sync_single_for_device(adapter->dev, ZX_POOL_DMA(adapter, desc),
				   ZX_DESC_SIZE, DMA_TO_DEVICE);
	/*
	 * 门铃有四种写法，运行时可切（debugfs txk），因为一口气试完比一次
	 * 编译 50 分钟强：
	 *   0  老写法：0x24 = 已入环总数，再写 0x54 = 1
	 *   1  厂商写法：0x24 保持 32（静态队列号），每帧只写 0x64 = 1
	 *   2  混合：0x24 = 总数 + 0x64 = 1
	 *   3  只写 0x54 = 1（0x24 不动）
	 */
	switch (adapter->tx_kick_mode) {
	case 1:
		writel(1, base + ZX_DMA_TX_KICK_V);
		break;
	case 2:
		writel(adapter->tx_cur_idx, base + ZX_DMA_TX_PTR1);
		writel(1, base + ZX_DMA_TX_KICK_V);
		break;
	case 3:
		writel(1, base + ZX_DMA_TX_KICK);
		break;
	default:
		writel(adapter->tx_cur_idx, base + ZX_DMA_TX_PTR1);
		writel(1, base + ZX_DMA_TX_KICK);
		break;
	}
	adapter->tx_pending++;
	if (adapter->tx_pending >= ZX_TX_QUEUE_LIMIT) {
		int p;

		for (p = 0; p < ZX_NUM_PORTS; p++)
			if (adapter->ports[p])
				netif_stop_queue(adapter->ports[p]);
		zx_tx_kick(adapter);
	}
	spin_unlock_bh(&adapter->tx_lock);
	dev_dstats_tx_add(netdev, len);
	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

/* ---- RX path ------------------------------------------------------- */

static bool zx_is_own_addr(struct zx_eth_adapter *adapter, const u8 *addr)
{
	int i;

	for (i = 0; i < ZX_NUM_PORTS; i++)
		if (adapter->ports[i] &&
		    ether_addr_equal(adapter->ports[i]->dev_addr, addr))
			return true;
	return false;
}

static int zx_eth_rx(struct zx_eth_adapter *adapter, int budget)
{
	int work_done = 0, q;

	for (q = ZX_RX_QUEUES - 1; q >= 0 && work_done < budget; q--) {
		u32 avail = readl(adapter->base + ZX_DMA_RX_QUEUE_CNT(q)) & 0xffff;
		u32 rel[2] = { 0, 0 };

		/* 只失效本队列 16KB，别在 1ms 定时器里刷整个 128KB 环 */
		dma_sync_single_for_cpu(adapter->dev,
				adapter->rx_ring_dma + q * ZX_RX_QUEUE_STRIDE,
				ZX_RX_QUEUE_STRIDE, DMA_FROM_DEVICE);

		/*
		 * The per-queue descriptor counter reads zero even while the
		 * engine is delivering - the boot loader polls its ring
		 * directly for that reason.  So when the counter says nothing
		 * is pending, look at the slot the read pointer is on: if it
		 * holds a descriptor with a sane buffer index and length, the
		 * frame is there and has to be picked up.
		 */
		if (!avail) {
			__le32 *probe = adapter->rx_ring +
					q * ZX_RX_QUEUE_STRIDE +
					(adapter->rx_cur_idx[q] % ZX_NUM_RX_DESC) *
					ZX_DESC_SIZE;
			u8 *pb = (u8 *)probe;
			u16 pbp = (u16)(pb[8] | (((u16)pb[9] & 0x0f) << 8));
			u16 plen = (le32_to_cpu(probe[3]) >> 2) & 0x3fff;

			dma_rmb();
			if ((probe[0] | probe[1] | probe[2] | probe[3]) &&
			    pbp < ZX_NUM_BUFFERS &&
			    plen >= ETH_HLEN && plen <= 1536)
				avail = 1;
		}

		while (avail && work_done < budget) {
			u32 idx = adapter->rx_cur_idx[q] % ZX_NUM_RX_DESC;
			__le32 *desc = adapter->rx_ring + q * ZX_RX_QUEUE_STRIDE +
				       idx * ZX_DESC_SIZE;
			u16 bp, len;
			int port;
			struct sk_buff *skb;
			struct net_device *dest_dev;

			dma_rmb();
			/*
			 * Buffer index: bytes 8/9 little endian, low twelve bits.
			 * Verified against the boot loader's own decoder on three
			 * independent descriptors (bp 68/1/2 with the matching
			 * frames found at pool + bp * 2048 + 16).  The earlier
			 * b7>>1 | (b8&0x1f)<<7 guess was off by one byte and
			 * produced indices past the end of the pool.
			 */
			bp = (u16)(((u8 *)desc)[8] |
				   (((u16)((u8 *)desc)[9] & 0x0f) << 8));
			len = (le32_to_cpu(desc[3]) >> 2) & 0x3fff;
			port = (((u8 *)desc)[6] >> 3) ? ((((u8 *)desc)[6] >> 3) - 1) : 0;
			if (bp < ZX_NUM_BUFFERS) {
				if (bp < adapter->rx_bp_min)
					adapter->rx_bp_min = bp;
				if (bp > adapter->rx_bp_max)
					adapter->rx_bp_max = bp;
			}

			if (bp >= ZX_NUM_BUFFERS || len < ETH_HLEN || len > 1536) {
				u32 scan, idx2, found = 0;

				if (adapter->rx_synced[q]) {
					/*
					 * The hardware counted this slot but it
					 * holds no frame: it can leave a slot
					 * empty (e.g. when it had no buffer).
					 * Consume it as the vendor driver does.
					 * Waiting for it would leave our index
					 * behind the hardware's for good.
					 */
					adapter->rx_bad_cnt++;
					if (net_ratelimit())
						dev_warn(adapter->dev,
							 "rxq%d: skipping slot %u (%08x %08x %08x %08x), %u pending\n",
							 q, idx, le32_to_cpu(desc[0]),
							 le32_to_cpu(desc[1]),
							 le32_to_cpu(desc[2]),
							 le32_to_cpu(desc[3]), avail);
					zx_rx_consume(desc, rel);
					adapter->rx_cur_idx[q]++;
					work_done++;
					avail--;
					if (bp && bp < ZX_NUM_BUFFERS &&
					    zx_bmu_free_bp(adapter, bp))
						adapter->bmu_free_fail++;
					continue;
				}

				for (scan = 1; scan < ZX_NUM_RX_DESC; scan++) {
					__le32 *d2;
					u16 bp2, len2;

					idx2 = (idx + scan) % ZX_NUM_RX_DESC;
					d2 = adapter->rx_ring + q * ZX_RX_QUEUE_STRIDE +
					     idx2 * ZX_DESC_SIZE;
					dma_rmb();
					bp2 = (u16)(((u8 *)d2)[8] |
						    (((u16)((u8 *)d2)[9] & 0x0f)
						     << 8));
					len2 = (le32_to_cpu(d2[3]) >> 2) & 0x3fff;
					if (bp2 < ZX_NUM_BUFFERS &&
					    len2 >= ETH_HLEN && len2 <= 1536) {
						found = 1;
						break;
					}
				}
				if (!found)
					break;
				adapter->rx_cur_idx[q] = idx2;
				adapter->rx_resync_cnt++;
				continue;
			}
			adapter->rx_synced[q] = true;

			if (bp == 0) {
				adapter->rx_nobuf_cnt++;
				zx_rx_consume(desc, rel);
				adapter->rx_cur_idx[q]++;
				work_done++;
				avail--;
				continue;
			}

			/* Aliasing detector: frames from one of our own addresses */
			if (len >= ETH_HLEN) {
				u8 *d = adapter->buffer_pool + bp * ZX_BUF_SIZE + 16;

				if (zx_is_own_addr(adapter, d + ETH_ALEN)) {
					adapter->rx_alias_cnt++;
					zx_rx_consume(desc, rel);
					adapter->rx_cur_idx[q]++;
					work_done++;
					avail--;
					/*
					 * A frame of our own that the switch
					 * sent back still has an RX buffer of
					 * its own: return it, or every such
					 * frame leaks one BMU buffer.
					 */
					if (zx_bmu_free_bp(adapter, bp))
						adapter->bmu_free_fail++;
					continue;
				}
			}

			/* Deliver to the netdev of the ingress port */
			dest_dev = port < ZX_NUM_PORTS ? adapter->ports[port] : NULL;

			dma_sync_single_range_for_cpu(adapter->dev,
				ZX_POOL_DMA(adapter,
					    adapter->buffer_pool + bp * ZX_BUF_SIZE),
				0, ZX_BUF_SIZE, DMA_FROM_DEVICE);
			skb = napi_alloc_skb(&adapter->napi, len);
			if (skb && dest_dev && (dest_dev->flags & IFF_UP)) {
				dma_rmb();
				memcpy(skb_put(skb, len), adapter->buffer_pool +
				       bp * ZX_BUF_SIZE + 16, len);
				skb->dev = dest_dev;
				skb->protocol = eth_type_trans(skb, dest_dev);
				napi_gro_receive(&adapter->napi, skb);
				dev_dstats_rx_add(dest_dev, len);
			} else {
				if (skb)
					dev_kfree_skb_any(skb);
				if (dest_dev)
					dev_dstats_rx_dropped(dest_dev);
			}

			zx_rx_consume(desc, rel);
			adapter->rx_cur_idx[q]++;
			work_done++;
			avail--;
			if (zx_bmu_free_bp(adapter, bp))
				adapter->bmu_free_fail++;
		}
		if (rel[0] || rel[1]) {
			dma_wmb();
			dma_sync_single_for_device(adapter->dev,
				adapter->rx_ring_dma + q * ZX_RX_QUEUE_STRIDE,
				ZX_RX_QUEUE_STRIDE, DMA_FROM_DEVICE);
		}
		if (rel[0] && zx_rx_release(adapter, q, 0, rel[0]))
			adapter->rx_rel_fail++;
		if (rel[1] && zx_rx_release(adapter, q, 1, rel[1]))
			adapter->rx_rel_fail++;
	}
	return work_done;
}

/* ---- interrupt and NAPI poll -------------------------------------- */

static irqreturn_t zx_eth_isr(int irq, void *dev_id)
{
	struct zx_eth_adapter *adapter = dev_id;

	adapter->irq_hits++;
	if (!(readl(adapter->base + ZX_TM_INT_STATUS) & ZX_TM_INT_RX))
		return IRQ_NONE;

	writel(~0, adapter->base + ZX_TM_INT_MASK);
	napi_schedule(&adapter->napi);
	return IRQ_HANDLED;
}

static int zx_eth_poll(struct napi_struct *napi, int budget)
{
	struct zx_eth_adapter *adapter =
		container_of(napi, struct zx_eth_adapter, napi);
	int work_done;

	spin_lock_bh(&adapter->tx_lock);
	zx_tx_reclaim(adapter);
	if (adapter->tx_pending >= ZX_TX_QUEUE_LIMIT)
		zx_tx_kick(adapter);
	spin_unlock_bh(&adapter->tx_lock);
	work_done = budget ? zx_eth_rx(adapter, budget) : 0;

	/*
	 * TM_INT_STATUS 的 RX 位是电平式的、而且没人清它：这里一解开
	 * (mask=~ZX_TM_INT_RX) 就会立刻再进 ISR，ISR 又屏蔽、poll 又解开，
	 * 1ms 定时器把这个过程变成 IRQ 活锁，整机硬挂死。
	 * 所以中断全程保持屏蔽，收包完全由 zx_eth_poll_timer() 驱动。
	 */
	if (work_done < budget)
		napi_complete_done(napi, work_done);

	return work_done;
}

static enum hrtimer_restart zx_eth_tx_timer(struct hrtimer *timer)
{
	struct zx_eth_adapter *adapter =
		container_of(timer, struct zx_eth_adapter, tx_timer);

	napi_schedule(&adapter->napi);
	return HRTIMER_NORESTART;
}

/*
 * Bring-up fallback.  On this board the TM interrupt is raised (the status
 * register says so) but it never shows up as pending in the GIC, so the ISR
 * is never entered.  Without an ISR the TX completion is never reclaimed,
 * the BMU runs out of buffers and every packet is dropped.  Polling NAPI
 * from a timer keeps both directions alive, and costs one short poll per
 * millisecond while a port is up.
 */
static enum hrtimer_restart zx_eth_poll_timer(struct hrtimer *timer)
{
	struct zx_eth_adapter *adapter =
		container_of(timer, struct zx_eth_adapter, poll_timer);

	/*
	 * 无条件续期。以前 open_count<=0 时返回 NORESTART，而 open() 里
	 * 启定时器时计数还是 0，回调一到期就把自己停了（轮询从此不再发生，
	 * 表现为 rxq 有描述符但 consumed 永远是 0）。停止由 zx_eth_stop()
	 * 里的 hrtimer_cancel() 负责，这里不需要提前退出。
	 */
	adapter->poll_ticks++;
	if (adapter->open_count > 0)
		napi_schedule(&adapter->napi);
	hrtimer_forward_now(timer, us_to_ktime(ZX_POLL_US));
	return HRTIMER_RESTART;
}

/* ---- ndo_open / ndo_stop ------------------------------------------- */

static int zx_eth_open(struct net_device *netdev)
{
	struct zx_eth_priv *priv = netdev_priv(netdev);
	struct zx_eth_adapter *adapter = priv->adapter;
	bool first = (adapter->open_count == 0);

	/*
	 * 关键顺序：先把 open_count 加一，再启动 1ms 定时器。
	 * 反过来的话，pr_info 往 115200 串口写一行要好几毫秒，定时器就在
	 * 这段时间里到期，回调看到 open_count==0 直接返回 NORESTART，
	 * 轮询定时器从此永久消失 —— 环里堆着描述符但 consumed 永远是 0。
	 */
	adapter->open_count++;
	if (first) {
		napi_enable(&adapter->napi);
		/* 1: masked —— 保持全屏蔽，见 zx_eth_poll() 中的活锁说明 */
		writel(~0, adapter->base + ZX_TM_INT_MASK);
		hrtimer_start(&adapter->poll_timer, us_to_ktime(ZX_POLL_US),
			      HRTIMER_MODE_REL);
	}

	phylink_start(priv->phylink);
	netif_start_queue(netdev);

	if (first)
		pr_info("zx_eth: open: poll timer started, IRQ kept masked\n");
	return 0;
}

static int zx_eth_stop(struct net_device *netdev)
{
	struct zx_eth_priv *priv = netdev_priv(netdev);
	struct zx_eth_adapter *adapter = priv->adapter;

	netif_tx_disable(netdev);
	phylink_stop(priv->phylink);
	adapter->open_count--;

	if (adapter->open_count == 0) {
		writel(~0, adapter->base + ZX_TM_INT_MASK);
		hrtimer_cancel(&adapter->poll_timer);
		hrtimer_cancel(&adapter->tx_timer);
		napi_disable(&adapter->napi);
		/* a last poll may have unmasked it again */
		writel(~0, adapter->base + ZX_TM_INT_MASK);
		synchronize_irq(adapter->irq);
	}

	return 0;
}

/* ---- net_device_ops ------------------------------------------------ */

static int zx_eth_set_mac_address(struct net_device *netdev, void *p)
{
	struct zx_eth_priv *priv = netdev_priv(netdev);
	struct zx_eth_adapter *adapter = priv->adapter;
	int ret;

	ret = eth_mac_addr(netdev, p);
	if (ret)
		return ret;

	mutex_lock(&adapter->ppe_lock);
	zx_update_mac_tables(adapter);
	mutex_unlock(&adapter->ppe_lock);
	return 0;
}

static int zx_eth_ioctl(struct net_device *netdev, struct ifreq *ifr, int cmd)
{
	struct zx_eth_priv *priv = netdev_priv(netdev);

	return phylink_mii_ioctl(priv->phylink, ifr, cmd);
}

static const struct net_device_ops zx_netdev_ops = {
	.ndo_open		= zx_eth_open,
	.ndo_stop		= zx_eth_stop,
	.ndo_start_xmit		= zx_eth_xmit,
	.ndo_set_mac_address	= zx_eth_set_mac_address,
	.ndo_validate_addr	= eth_validate_addr,
	.ndo_eth_ioctl		= zx_eth_ioctl,
	.ndo_setup_tc		= zx_eth_setup_tc,
};

bool zx_eth_is_port(const struct net_device *dev)
{
	return dev->netdev_ops == &zx_netdev_ops;
}

/* ---- MAC counters -------------------------------------------------- */

/*
 * The offsets are from the vendor's statistics table, and the vendor driver
 * picks the same counters.  The MACs have more (errors, collisions, pause
 * frames), but these are the ones checked against known traffic.
 */
static const u16 zx_mib_regs[ZX_MIB_NUM] = {
	[ZX_MIB_TX_OCTETS]	= ZX_MAC_TX_OCTETS,
	[ZX_MIB_TX_FRAMES]	= ZX_MAC_TX_FRAMES,
	[ZX_MIB_TX_MCAST]	= ZX_MAC_TX_MCAST,
	[ZX_MIB_TX_BCAST]	= ZX_MAC_TX_BCAST,
	[ZX_MIB_TX_HIST + 0]	= ZX_MAC_TX_HIST(0),
	[ZX_MIB_TX_HIST + 1]	= ZX_MAC_TX_HIST(1),
	[ZX_MIB_TX_HIST + 2]	= ZX_MAC_TX_HIST(2),
	[ZX_MIB_TX_HIST + 3]	= ZX_MAC_TX_HIST(3),
	[ZX_MIB_TX_HIST + 4]	= ZX_MAC_TX_HIST(4),
	[ZX_MIB_TX_HIST + 5]	= ZX_MAC_TX_HIST(5),
	[ZX_MIB_RX_OCTETS]	= ZX_MAC_RX_OCTETS,
	[ZX_MIB_RX_UCAST]	= ZX_MAC_RX_UCAST,
	[ZX_MIB_RX_MCAST]	= ZX_MAC_RX_MCAST,
	[ZX_MIB_RX_BCAST]	= ZX_MAC_RX_BCAST,
	[ZX_MIB_RX_HIST + 0]	= ZX_MAC_RX_HIST(0),
	[ZX_MIB_RX_HIST + 1]	= ZX_MAC_RX_HIST(1),
	[ZX_MIB_RX_HIST + 2]	= ZX_MAC_RX_HIST(2),
	[ZX_MIB_RX_HIST + 3]	= ZX_MAC_RX_HIST(3),
	[ZX_MIB_RX_HIST + 4]	= ZX_MAC_RX_HIST(4),
	[ZX_MIB_RX_HIST + 5]	= ZX_MAC_RX_HIST(5),
};

/*
 * The counters are 32 bits wide and keep running.  At 1 Gbit/s the byte
 * counters wrap after 34 s, so they are read every few seconds, and what
 * they grew by since the last read is added to 64-bit sums.
 */
#define ZX_MIB_INTERVAL		(5 * HZ)

static void zx_mib_update(struct zx_eth_priv *priv)
{
	void __iomem *base = priv->adapter->base + ZX_MAC_PORT(priv->port);
	int i;

	lockdep_assert_held(&priv->adapter->mib_lock);

	for (i = 0; i < ZX_MIB_NUM; i++) {
		u32 val = readl(base + zx_mib_regs[i]);

		priv->mib[i] += val - priv->mib_last[i];	/* modulo 2^32 */
		priv->mib_last[i] = val;
	}
}

static void zx_mib_work(struct work_struct *work)
{
	struct zx_eth_adapter *adapter =
		container_of(to_delayed_work(work), struct zx_eth_adapter,
			     mib_work);
	int i;

	mutex_lock(&adapter->mib_lock);
	for (i = 0; i < ZX_NUM_PORTS; i++)
		if (adapter->ports[i])
			zx_mib_update(netdev_priv(adapter->ports[i]));
	mutex_unlock(&adapter->mib_lock);

	schedule_delayed_work(&adapter->mib_work, ZX_MIB_INTERVAL);
}

/* ---- ethtool_ops --------------------------------------------------- */

static int zx_eth_get_link_ksettings(struct net_device *netdev,
				     struct ethtool_link_ksettings *cmd)
{
	struct zx_eth_priv *priv = netdev_priv(netdev);

	return phylink_ethtool_ksettings_get(priv->phylink, cmd);
}

static int zx_eth_set_link_ksettings(struct net_device *netdev,
				     const struct ethtool_link_ksettings *cmd)
{
	struct zx_eth_priv *priv = netdev_priv(netdev);

	return phylink_ethtool_ksettings_set(priv->phylink, cmd);
}

static int zx_eth_nway_reset(struct net_device *netdev)
{
	struct zx_eth_priv *priv = netdev_priv(netdev);

	return phylink_ethtool_nway_reset(priv->phylink);
}

static void zx_eth_get_eth_mac_stats(struct net_device *netdev,
				     struct ethtool_eth_mac_stats *mac_stats)
{
	struct zx_eth_priv *priv = netdev_priv(netdev);
	const u64 *mib = priv->mib;

	mutex_lock(&priv->adapter->mib_lock);
	zx_mib_update(priv);

	mac_stats->FramesTransmittedOK = mib[ZX_MIB_TX_FRAMES];
	mac_stats->OctetsTransmittedOK = mib[ZX_MIB_TX_OCTETS];
	mac_stats->MulticastFramesXmittedOK = mib[ZX_MIB_TX_MCAST];
	mac_stats->BroadcastFramesXmittedOK = mib[ZX_MIB_TX_BCAST];
	/* there is a total, but the vendor driver adds up these three */
	mac_stats->FramesReceivedOK = mib[ZX_MIB_RX_UCAST] +
				      mib[ZX_MIB_RX_MCAST] +
				      mib[ZX_MIB_RX_BCAST];
	mac_stats->OctetsReceivedOK = mib[ZX_MIB_RX_OCTETS];
	mac_stats->MulticastFramesReceivedOK = mib[ZX_MIB_RX_MCAST];
	mac_stats->BroadcastFramesReceivedOK = mib[ZX_MIB_RX_BCAST];

	mutex_unlock(&priv->adapter->mib_lock);
}

/* The last bin also counts 1522-byte (VLAN-tagged) frames */
static const struct ethtool_rmon_hist_range zx_rmon_ranges[] = {
	{   64,   64 },
	{   65,  127 },
	{  128,  255 },
	{  256,  511 },
	{  512, 1023 },
	{ 1024, 1522 },
	{}
};

static void zx_eth_get_rmon_stats(struct net_device *netdev,
				  struct ethtool_rmon_stats *rmon_stats,
				  const struct ethtool_rmon_hist_range **ranges)
{
	struct zx_eth_priv *priv = netdev_priv(netdev);
	int i;

	BUILD_BUG_ON(ARRAY_SIZE(zx_rmon_ranges) != ZX_MAC_HIST_BINS + 1);

	mutex_lock(&priv->adapter->mib_lock);
	zx_mib_update(priv);
	for (i = 0; i < ZX_MAC_HIST_BINS; i++) {
		rmon_stats->hist[i] = priv->mib[ZX_MIB_RX_HIST + i];
		rmon_stats->hist_tx[i] = priv->mib[ZX_MIB_TX_HIST + i];
	}
	mutex_unlock(&priv->adapter->mib_lock);

	*ranges = zx_rmon_ranges;
}

static const struct ethtool_ops zx_ethtool_ops = {
	.get_link		= ethtool_op_get_link,
	.get_link_ksettings	= zx_eth_get_link_ksettings,
	.set_link_ksettings	= zx_eth_set_link_ksettings,
	.nway_reset		= zx_eth_nway_reset,
	.get_eth_mac_stats	= zx_eth_get_eth_mac_stats,
	.get_rmon_stats		= zx_eth_get_rmon_stats,
};

/* ---- debugfs ------------------------------------------------------- */

/* Driver counters and the main DMA, BMU and switch registers */
static int zx_eth_dma_state_show(struct seq_file *s, void *data)
{
	struct zx_eth_adapter *adapter = dev_get_drvdata(s->private);
	static const u32 regs[] = {
		ZX_TM_TAB0_ADDR, ZX_TM_TAB1_ADDR, ZX_TM_BUF_F0,
		ZX_TM_BUF_START, ZX_TM_BUF_END,
		ZX_TM_BUF_POOL, ZX_TM_BUF_POOL_END, ZX_BMU_CTRL,
		ZX_BMU_FREE_STATUS,
		ZX_DMA_CTRL, ZX_DMA_RING_CFG,
		ZX_DMA_TX_RING_BASE, ZX_DMA_TX_RING,
		ZX_DMA_TX_KICK, ZX_DMA_TX_KICK_V, ZX_DMA_TX_DONE_V,
		ZX_RX_REL_CTRL, ZX_RX_REL_DATA,
		ZX_MAC_PORT(0), ZX_MAC_PORT(1), ZX_MAC_PORT(2),
		ZX_MAC_PORT(3), ZX_MAC_PORT(4),
		ZX_SW_FWD_CTRL,
		ZX_SPA_UP_REG_PKT_EN, ZX_SPA_UP_REG_PKT_EN + 4,
		ZX_SPA_DN_REG_PKT_EN, ZX_SPA_DN_REG_PKT_EN + 4,
		0x1d4080, 0x1d4084,
		0x1d40c0, 0x1d40c4,
		0x1d4100, 0x1d4104,
		ZX_SPA_TRAP_PROTO,
		ZX_SPA_PORT_EN(0), ZX_SPA_PORT_EN(1), ZX_SPA_PORT_EN(2),
		ZX_SPA_PORT_EN(3), ZX_SPA_PORT_EN(4), ZX_SPA_PORT_EN(6),
	};
	int i;

	rtnl_lock();
	seq_printf(s, "arena=%pad open_count=%d poll_ticks=%u\n",
		   &adapter->buf_pool_dma, adapter->open_count,
		   adapter->poll_ticks);
	seq_printf(s, "tx_submitted=%u tx_completed=%u tx_pending=%u tx_done_excess=%u rx_resync=%u\n",
		   adapter->tx_cur_idx, adapter->tx_complete_cnt,
		   adapter->tx_pending, adapter->tx_done_excess,
		   adapter->rx_resync_cnt);
	seq_printf(s, "txk=%u txr60=%u tx_done58=%u tx_done68=%u tx_hw_pos=%u\n",
		   adapter->tx_kick_mode, adapter->tx_ring_60,
		   adapter->tx_done_total & 0xffff,
		   adapter->tx_done_v_total, adapter->tx_hw_pos);
	seq_printf(s, "rx_alias=%u rx_nobuf=%u rx_rel_fail=%u rx_bad=%u\n",
		   adapter->rx_alias_cnt, adapter->rx_nobuf_cnt,
		   adapter->rx_rel_fail, adapter->rx_bad_cnt);
	seq_printf(s, "ppe_active=%u ppe_flows=%u ppe_add_skip=%u ppe_add_fail=%u\n",
		   adapter->ppe_active, adapter->ppe_count,
		   adapter->ppe_add_skip, adapter->ppe_add_fail);
	seq_printf(s, "sw_members=%#x sw_fdb_deleted=%u\n",
		   adapter->sw_members,
		   adapter->sw_fdb_deleted);
	seq_printf(s, "bmu_alloc_fail=%u bmu_alloc_late=%u bmu_free_fail=%u bmu_free_slots=%u\n",
		   adapter->bmu_alloc_fail, adapter->bmu_alloc_late,
		   adapter->bmu_free_fail, adapter->bmu_free_slots);
	seq_printf(s, "tx_bp_free=%u tx_bp_starved=%u tx_bp_recycled=%u rx_bp=%u..%u tx_slot=%u\n",
		   (adapter->tx_bp_head - adapter->tx_bp_tail) &
		   (ZX_TX_BP_CACHE - 1),
		   adapter->tx_bp_starved, adapter->tx_bp_recycled,
		   adapter->rx_bp_min, adapter->rx_bp_max,
		   adapter->tx_cur_idx % ZX_NUM_TX_DESC);

	for (i = 0; i < 0x100; i += 4)
		seq_printf(s, "bmu+%03x=%08x\n", i,
			   readl(adapter->base + ZX_BMU_BASE + i));
	/* Reading the frame counter clears it, so skip it in the sweep.
	 * The range reaches 0x1c0: the boot loader leaves a block of queue
	 * configuration at 0x13c..0x1ac that this driver never writes.
	 */
	for (i = 0; i < 0x1c0; i += 4) {
		if (i == ZX_DMA_TX_DONE - ZX_DMA_BASE)
			continue;
		seq_printf(s, "dma+%03x=%08x\n", i,
			   readl(adapter->base + ZX_DMA_BASE + i));
	}

	/* Descriptor rings, so it is visible whether the hardware consumed
	 * them: the first word of a used TX slot loses its 0x80 status bit.
	 * The eight slots printed are the ones transmit used last, not the
	 * first eight, so the frame that is stuck is always in the output.
	 */
	for (i = 0; i < 8; i++) {
		u32 slot = (adapter->tx_cur_idx - 8 + i) & (ZX_NUM_TX_DESC - 1);
		__le32 *d = (__le32 *)adapter->tx_ring +
			    slot * (ZX_DESC_SIZE / sizeof(__le32));

		seq_printf(s, "txd%d=%08x %08x %08x %08x\n", slot,
			   le32_to_cpu(d[0]), le32_to_cpu(d[1]),
			   le32_to_cpu(d[2]), le32_to_cpu(d[3]));
	}
	/*
	 * The TM side of the transmit queues: what the hardware has as the
	 * budget for a queue, what it currently has counted in it, and where
	 * the buffer window points.  A limit of zero means the TM has no
	 * buffers to put the frame in and has to drop it; a queue that does
	 * not exist at all reads back the same way, which is exactly the
	 * difference between "the frame leaves by the wrong port" and "the
	 * engine waits forever on a queue nobody drains".
	 */
	{
		static const u8 qset[] = { 32, 40, 41, 42, 43, 44 };
		u32 lim, use;
		int q;

		for (q = 0; q < ARRAY_SIZE(qset); q++) {
			lim = 0;
			use = 0;
			zx_tm_read0(adapter, ZX_TM_TABLE_QUEUE, qset[q], &lim);
			zx_tm_read0(adapter, ZX_TM_TABLE_QUEUE_USE, qset[q],
				    &use);
			seq_printf(s, "tmq%u=limit:%08x use:%08x\n",
				   qset[q], lim, use);
		}
		seq_printf(s, "tmbuf pool:%08x end:%08x\n",
			   readl(adapter->base + ZX_TM_BUF_POOL),
			   readl(adapter->base + ZX_TM_BUF_POOL_END));
	}
	/*
	 * The engine turns a buffer index into an address with
	 *
	 *	phys = TM_BUF_POOL + bp * ZX_BUF_SIZE + 16
	 *
	 * so dump the raw contents of that very location for every slot the
	 * transmit path used.  This is the only way to tell "the frame is
	 * there and the TM drops it" apart from "the frame was never written
	 * where the engine looks".  A correct frame starts with the
	 * destination MAC; an IPv4 one has 0800 at byte 12.
	 */
	for (i = 0; i < 8; i++) {
		u32 slot = (adapter->tx_cur_idx - 8 + i) & (ZX_NUM_TX_DESC - 1);
		__le32 *d = (__le32 *)adapter->tx_ring +
			    slot * (ZX_DESC_SIZE / sizeof(__le32));
		u32 d1 = le32_to_cpu(d[1]);
		u32 d2 = le32_to_cpu(d[2]);
		u32 bp = ((d1 >> 25) & 0x7f) | ((d2 & 0x1ff) << 7);
		__le32 *b;
		int k;

		if (bp >= ZX_NUM_BUFFERS) {
			seq_printf(s, "txb%d=bp%u out-of-range\n", slot, bp);
			continue;
		}
		b = (__le32 *)((u8 *)adapter->buffer_pool + bp * ZX_BUF_SIZE);
		seq_printf(s, "txb%d=bp%u", slot, bp);
		for (k = 0; k < 16; k++)
			seq_printf(s, " %08x", le32_to_cpu(b[k]));
		seq_printf(s, "\n");
	}
	for (i = 0; i < 4; i++) {
		__le32 *d = (__le32 *)adapter->rx_ring +
			    i * (ZX_DESC_SIZE / sizeof(__le32));

		seq_printf(s, "rxd%d=%08x %08x %08x %08x\n", i,
			   le32_to_cpu(d[0]), le32_to_cpu(d[1]),
			   le32_to_cpu(d[2]), le32_to_cpu(d[3]));
	}
	/*
	 * Which slots does the hardware actually fill?  rx_bad > 0 with every
	 * printed slot zero means the engine counts frames but the slot the
	 * driver looks at is empty, i.e. the two do not agree about where the
	 * ring starts.  Scanning the whole ring separates that from "the
	 * engine never wrote anything at all" (n=0).
	 */
	{
		__le32 *d = (__le32 *)adapter->rx_ring;
		int q, k, first = -1, last = -1, n = 0;

		for (q = 0; q < ZX_RX_QUEUES; q++)
			for (k = 0; k < ZX_NUM_RX_DESC; k++) {
				__le32 *e = d + ((q * ZX_NUM_RX_DESC + k) *
						 (ZX_DESC_SIZE / sizeof(__le32)));

				if (e[0] | e[1] | e[2] | e[3]) {
					if (first < 0)
						first = q * ZX_NUM_RX_DESC + k;
					last = q * ZX_NUM_RX_DESC + k;
					n++;
				}
			}
		seq_printf(s, "rx_nonzero first=%d last=%d n=%d ring=%pad\n",
			   first, last, n, &adapter->rx_ring_dma);

		/*
		 * Decode the first few non-zero slots so a single read tells
		 * whether the bp/len bit fields line up with what the engine
		 * actually wrote: bp has to stay below 4096 and len inside
		 * 14..1536 for a frame to be accepted.
		 */
		{
			int shown = 0;

			for (q = 0; q < ZX_RX_QUEUES && shown < 6; q++)
				for (k = 0; k < ZX_NUM_RX_DESC && shown < 6; k++) {
					__le32 *e = d + ((q * ZX_NUM_RX_DESC + k) *
							 (ZX_DESC_SIZE / sizeof(__le32)));
					u8 *by = (u8 *)e;
					u16 bp3, len3;

					if (!(e[0] | e[1] | e[2] | e[3]))
						continue;
					bp3 = (u16)(by[8] |
						    (((u16)by[9] & 0x0f) << 8));
					len3 = (le32_to_cpu(e[3]) >> 2) & 0x3fff;
					seq_printf(s, "rxd@%d bp=%u len=%u ok=%d\n",
						   q * ZX_NUM_RX_DESC + k, bp3, len3,
						   bp3 < ZX_NUM_BUFFERS &&
						   len3 >= ETH_HLEN && len3 <= 1536);
					shown++;
				}
		}
	}

	/*
	 * dma_alloc_coherent() on this platform hands back *cached* linear
	 * memory (arch_dma_set_uncached() is not implemented for this SoC),
	 * so the driver is on the hook for dma_sync_*().  Compare the ring
	 * before and after a sync: if the engine is writing correct
	 * descriptors that the CPU cannot see, the difference pins it on
	 * cache coherency rather than on the engine never writing at all.
	 */
	{
		const u32 span = 0x1000;
		__le32 *d = (__le32 *)adapter->rx_ring;
		unsigned long pa = (unsigned long)adapter->rx_ring;
		int k, n_cpu = 0, n_sync = 0, shown = 0;
		const char *seg;

		if ((pa >> 29) == 4)
			seg = "KSEG0-cached";
		else if ((pa >> 29) == 5)
			seg = "KSEG1-uncached";
		else if ((pa >> 28) == 0xc || (pa >> 28) == 0xd ||
			 (pa >> 28) == 0xe)
			seg = "ARM-lowmem-cached";
		else
			seg = "other";

		seq_printf(s, "rxring virt=%px dma=%pad seg=%s\n",
			   adapter->rx_ring, &adapter->rx_ring_dma, seg);

		for (k = 0; k < span / ZX_DESC_SIZE; k++)
			if (d[k * 4] | d[k * 4 + 1] | d[k * 4 + 2] | d[k * 4 + 3])
				n_cpu++;

		dma_sync_single_for_cpu(adapter->dev, adapter->rx_ring_dma,
					span, DMA_FROM_DEVICE);

		for (k = 0; k < span / ZX_DESC_SIZE; k++) {
			u32 a = le32_to_cpu(d[k * 4]);
			u32 b = le32_to_cpu(d[k * 4 + 1]);
			u32 c = le32_to_cpu(d[k * 4 + 2]);
			u32 e = le32_to_cpu(d[k * 4 + 3]);

			if (a | b | c | e) {
				n_sync++;
				if (shown < 6) {
					seq_printf(s, "sdesc%d %08x %08x %08x %08x\n",
						   k, a, b, c, e);
					shown++;
				}
			}
		}
		seq_printf(s, "rxring before_sync=%d after_sync=%d\n",
			   n_cpu, n_sync);

		/*
		 * Second opinion: the ring address the boot loader parks its own
		 * descriptors at.  If the engine were still writing there these
		 * would be live, which would mean the new address never took.
		 */
		{
			__le32 *ub = (__le32 *)__va((phys_addr_t)0x41a00000);
			int nd = 0;

			for (k = 0; k < span / ZX_DESC_SIZE; k++)
				if (le32_to_cpu(ub[k * 4]) ||
				    le32_to_cpu(ub[k * 4 + 1]) ||
				    le32_to_cpu(ub[k * 4 + 2]) ||
				    le32_to_cpu(ub[k * 4 + 3]))
					nd++;
			seq_printf(s, "ubootring@41a00000 n=%d\n", nd);
		}
	}

	for (i = 0; i < ARRAY_SIZE(regs); i++)
		seq_printf(s, "%06x=%08x\n", regs[i],
			   readl(adapter->base + regs[i]));

	for (i = 0; i < ZX_RX_QUEUES; i++)
		seq_printf(s, "rxq%d count=%u consumed=%u\n", i,
			   readl(adapter->base + ZX_DMA_RX_QUEUE_CNT(i)) & 0xffff,
			   READ_ONCE(adapter->rx_cur_idx[i]));
	rtnl_unlock();

	return 0;
}

/*
 * RX descriptor forensics.  Read-only, never touches the data path.
 *
 * The engine writes something into our ring, but which bytes carry the
 * buffer index is still unproven: the samples seen so far are identical
 * in d0/d1/byte8 and only differ in the length field, so three candidate
 * decodings all stay plausible.  This file prints, for the first few
 * non-zero slots, the first 16 bytes found at every candidate buffer, so
 * one read decides the layout.  It also scans the pool by content for
 * ethertype-marked frames: the offset that shows up there *is* the
 * buffer the engine actually filled, independent of any register theory.
 */
static int zx_eth_rxdig_show(struct seq_file *s, void *data)
{
	struct zx_eth_adapter *adapter = dev_get_drvdata(s->private);
	__le32 *ring = adapter->rx_ring;
	u8 *pool = adapter->buffer_pool;
	int q, k, shown = 0;
	int hits = 0;
	u32 off;

	rtnl_lock();
	seq_printf(s, "pool=%pad ring=%pad bufsz=%u\n",
		   &adapter->buf_pool_dma, &adapter->rx_ring_dma, ZX_BUF_SIZE);
	if (!ring || !pool) {
		seq_puts(s, "ring or pool not allocated\n");
		rtnl_unlock();
		return 0;
	}

	for (q = 0; q < ZX_RX_QUEUES && shown < 3; q++)
		for (k = 0; k < ZX_NUM_RX_DESC && shown < 3; k++) {
			__le32 *e = ring + (q * ZX_NUM_RX_DESC + k) *
				    (ZX_DESC_SIZE / sizeof(__le32));
			u8 *by = (u8 *)e;
			u32 d0 = le32_to_cpu(e[0]), d1 = le32_to_cpu(e[1]);
			u32 d2 = le32_to_cpu(e[2]), d3 = le32_to_cpu(e[3]);
			u16 cand[3];
			int c, o;

			if (!(d0 | d1 | d2 | d3))
				continue;
			cand[0] = (u16)(((by[7] >> 1) |
					(((u16)by[8] & 0x1f) << 7)) & 0xfff);
			cand[1] = (u16)(d0 & 0xfff);
			cand[2] = (u16)((d1 & 0xfffff) / ZX_BUF_SIZE);
			seq_printf(s, "slot=%d raw=%08x %08x %08x %08x len=%u\n",
				   q * ZX_NUM_RX_DESC + k, d0, d1, d2, d3,
				   (d3 >> 2) & 0x3fff);
			seq_printf(s, "  cand b7b8=%u d0lo=%u d1f=%u\n",
				   cand[0], cand[1], cand[2]);
			for (c = 0; c < 3; c++) {
				if (cand[c] >= ZX_NUM_BUFFERS) {
					seq_printf(s, "  c%d=%u out-of-range\n",
						   c, cand[c]);
					continue;
				}
				for (o = 0; o <= 16; o += 16) {
					u8 *p = pool + (u32)cand[c] * ZX_BUF_SIZE + o;
					char hex[33];
					int i;

					for (i = 0; i < 16; i++)
						snprintf(hex + i * 2, 3, "%02x",
							 p[i]);
					seq_printf(s, "  c%d+%d %s\n", c, o, hex);
				}
			}
			shown++;
		}

	if (!shown)
		seq_puts(s, "ring is all-zero\n");

	for (off = 0; off + 32 <= ZX_BUF_POOL_SIZE && hits < 4; off += 16) {
		u8 *p = pool + off;

		if (p[12] != 0x08 || (p[13] != 0x00 && p[13] != 0x06))
			continue;
		seq_printf(s, "poolhit off=%u bp=%u type=%02x%02x "
			   "dst=%02x%02x%02x%02x%02x%02x src=%02x%02x%02x%02x%02x%02x\n",
			   off, off / ZX_BUF_SIZE, p[12], p[13],
			   p[0], p[1], p[2], p[3], p[4], p[5],
			   p[6], p[7], p[8], p[9], p[10], p[11]);
		hits++;
	}
	if (!hits)
		seq_puts(s, "no ethertype frame found in pool\n");
	rtnl_unlock();

	return 0;
}

/*
 * Register poke/peek.  Bring-up aid: there is no /dev/mem on this target, so
 * this is the only way to find out which register the DMA engine is missing.
 *
 *   echo "r 350060" > reg      read offset and remember it
 *   cat reg                    print the last value
 *   echo "w 350064 1" > reg    write, then read back into reg
 *
 * Offsets are from the block base and are capped at 0x800000 so a typo
 * cannot scribble over unrelated MMIO.
 */
static u32 zx_dbg_reg_val;

static ssize_t zx_eth_reg_read(struct file *f, char __user *ubuf,
			       size_t len, loff_t *off)
{
	char buf[16];
	int n = scnprintf(buf, sizeof(buf), "%08x\n", zx_dbg_reg_val);

	return simple_read_from_buffer(ubuf, len, off, buf, n);
}

static ssize_t zx_eth_reg_write(struct file *f, const char __user *ubuf,
				size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	char buf[64];
	unsigned int reg, val;

	if (len == 0 || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';

	if (sscanf(buf, "w %x %x", &reg, &val) == 2) {
		if (reg > 0x7fffff)
			return -EINVAL;
		writel(val, adapter->base + reg);
		zx_dbg_reg_val = readl(adapter->base + reg);
	} else if (sscanf(buf, "r %x", &reg) == 1) {
		if (reg > 0x7fffff)
			return -EINVAL;
		zx_dbg_reg_val = readl(adapter->base + reg);
	} else {
		return -EINVAL;
	}

	return len;
}

static const struct file_operations zx_eth_reg_fops = {
	.owner	= THIS_MODULE,
	.read	= zx_eth_reg_read,
	.write	= zx_eth_reg_write,
	.open	= simple_open,
	.llseek	= default_llseek,
};

/*
 * Transmit descriptor layout.  The engine only started reading the ring
 * after the base register was corrected, so the layout has never been
 * confirmed against the hardware; this lets one boot try them all.
 *
 *   cat tx_mode                 print the layout in use
 *   echo 1 > tx_mode            use the boot loader's layout
 */
static ssize_t zx_eth_txmode_read(struct file *f, char __user *ubuf,
				  size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	char buf[8];
	int n = scnprintf(buf, sizeof(buf), "%u\n", adapter->tx_mode);

	return simple_read_from_buffer(ubuf, len, off, buf, n);
}

static ssize_t zx_eth_txmode_write(struct file *f, const char __user *ubuf,
				   size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	char buf[8];
	unsigned int mode;

	if (len == 0 || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';
	if (kstrtouint(buf, 0, &mode) || mode > 15)
		return -EINVAL;
	adapter->tx_mode = mode;
	return len;
}

static const struct file_operations zx_eth_txmode_fops = {
	.owner	= THIS_MODULE,
	.read	= zx_eth_txmode_read,
	.write	= zx_eth_txmode_write,
	.open	= simple_open,
	.llseek	= default_llseek,
};

/*
 * 门铃变体 / 第二个环基址，都做成运行时可写，一次上电扫完：
 *
 *   echo 0 > txk    写 0x24=总入环数 + 0x54=1（老写法）
 *   echo 1 > txk    0x24 保持 32，每帧只写 0x64=1（厂商写法）
 *   echo 2 > txk    0x24=总入环数 + 0x64=1
 *   echo 3 > txk    只写 0x54=1
 *   echo 1 > txr60  同时把环基址写进 0x60
 */
static ssize_t zx_eth_txk_read(struct file *f, char __user *ubuf,
			       size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	char buf[8];
	int n = scnprintf(buf, sizeof(buf), "%u\n", adapter->tx_kick_mode);

	return simple_read_from_buffer(ubuf, len, off, buf, n);
}

static ssize_t zx_eth_txk_write(struct file *f, const char __user *ubuf,
				size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	char buf[8];
	unsigned int v;

	if (len == 0 || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';
	if (kstrtouint(buf, 0, &v) || v > 3)
		return -EINVAL;
	adapter->tx_kick_mode = v;
	return len;
}

static const struct file_operations zx_eth_txk_fops = {
	.owner	= THIS_MODULE,
	.read	= zx_eth_txk_read,
	.write	= zx_eth_txk_write,
	.open	= simple_open,
	.llseek	= default_llseek,
};

static ssize_t zx_eth_txr60_read(struct file *f, char __user *ubuf,
				 size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	char buf[8];
	int n = scnprintf(buf, sizeof(buf), "%u\n", adapter->tx_ring_60);

	return simple_read_from_buffer(ubuf, len, off, buf, n);
}

static ssize_t zx_eth_txr60_write(struct file *f, const char __user *ubuf,
				  size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	char buf[8];
	unsigned int v;

	if (len == 0 || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';
	if (kstrtouint(buf, 0, &v) || v > 1)
		return -EINVAL;
	adapter->tx_ring_60 = v;
	/* 立刻生效，不用重新 open */
	writel((u32)adapter->tx_ring_dma,
	       adapter->base + (v ? ZX_DMA_TX_RING : ZX_DMA_TX_RING_BASE));
	return len;
}

static const struct file_operations zx_eth_txr60_fops = {
	.owner	= THIS_MODULE,
	.read	= zx_eth_txr60_read,
	.write	= zx_eth_txr60_write,
	.open	= simple_open,
	.llseek	= default_llseek,
};

/*
 * Every frame the switch handles carries a 16 byte header in front of the
 * MAC header (the receive pool shows frames at buffer offset 16).  Receive
 * shows the tag the hardware wrote; transmit has always been handed zeros,
 * and word 0 is where the switch reads "forward to this port" from
 * (ZX_CLA_W0_FWD bit 24, ZX_CLA_W0_EGRESS bits 15-12).  A zero tag may
 * simply mean "drop".
 *
 *   cat txhdr                    print the four words and the arm state
 *   echo "on" > txhdr            put the tag in front of every frame
 *   echo "off" > txhdr           leave the headroom alone (default)
 *   echo "w0 01003032" > txhdr   set one word (w0..w3)
 *   echo "<bp>" > bufdump        pick a buffer
 *   cat bufdump                  show its 16 header bytes and the frame
 */
static ssize_t zx_eth_txhdr_read(struct file *f, char __user *ubuf,
				 size_t len, loff_t *off)
{
	char buf[64];
	int n = scnprintf(buf, sizeof(buf), "armed=%u %08x %08x %08x %08x\n",
			  zx_tx_hdr_arm ? 1 : 0,
			  zx_tx_hdr[0], zx_tx_hdr[1], zx_tx_hdr[2], zx_tx_hdr[3]);

	return simple_read_from_buffer(ubuf, len, off, buf, n);
}

static ssize_t zx_eth_txhdr_write(struct file *f, const char __user *ubuf,
				  size_t len, loff_t *off)
{
	char buf[32];
	unsigned int idx, val;

	if (len == 0 || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';

	if (buf[0] == 'o' && buf[1] == 'n') {
		zx_tx_hdr_arm = true;
	} else if (buf[0] == 'o' && buf[1] == 'f' && buf[2] == 'f') {
		zx_tx_hdr_arm = false;
	} else if (sscanf(buf, "w%u %x", &idx, &val) == 2 && idx < 4) {
		zx_tx_hdr[idx] = val;
	} else {
		return -EINVAL;
	}

	return len;
}

static const struct file_operations zx_eth_txhdr_fops = {
	.owner	= THIS_MODULE,
	.read	= zx_eth_txhdr_read,
	.write	= zx_eth_txhdr_write,
	.open	= simple_open,
	.llseek	= default_llseek,
};

static ssize_t zx_eth_bufdump_read(struct file *f, char __user *ubuf,
				   size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	char out[320];
	int n, i;
	u32 v[16];

	if (zx_bufdump_bp < 0 || zx_bufdump_bp >= ZX_NUM_BUFFERS)
		return -EINVAL;

	/*
	 * The arena is a *cached* linear map (see ZX_POOL_DMA), so the tags the
	 * hardware wrote into this buffer sit in DRAM while the CPU still holds
	 * stale lines.  Hand the range back to the CPU before looking at it.
	 */
	dma_sync_single_for_cpu(adapter->dev,
				ZX_POOL_DMA(adapter, (u8 *)adapter->buffer_pool +
					    (u32)zx_bufdump_bp * ZX_BUF_SIZE),
				ZX_BUF_SIZE, DMA_FROM_DEVICE);
	for (i = 0; i < 16; i++)
		v[i] = readl((void __iomem *)((u8 *)adapter->buffer_pool +
					      (u32)zx_bufdump_bp * ZX_BUF_SIZE +
					      4 * i));
	dma_sync_single_for_device(adapter->dev,
				   ZX_POOL_DMA(adapter, (u8 *)adapter->buffer_pool +
					       (u32)zx_bufdump_bp * ZX_BUF_SIZE),
				   ZX_BUF_SIZE, DMA_FROM_DEVICE);

	n = scnprintf(out, sizeof(out), "bp=%d", zx_bufdump_bp);
	for (i = 0; i < 16; i++)
		n += scnprintf(out + n, sizeof(out) - n, " %08x", v[i]);
	n += scnprintf(out + n, sizeof(out) - n, "\n");

	return simple_read_from_buffer(ubuf, len, off, out, n);
}

static ssize_t zx_eth_bufdump_write(struct file *f, const char __user *ubuf,
				    size_t len, loff_t *off)
{
	char buf[16];
	int bp;

	if (len == 0 || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';
	if (kstrtoint(buf, 0, &bp) || bp < 0 || bp >= ZX_NUM_BUFFERS)
		return -EINVAL;
	zx_bufdump_bp = bp;

	return len;
}

static const struct file_operations zx_eth_bufdump_fops = {
	.owner	= THIS_MODULE,
	.read	= zx_eth_bufdump_read,
	.write	= zx_eth_bufdump_write,
	.open	= simple_open,
	.llseek	= default_llseek,
};

/*
 * memdump: peek at any physical address, 32 bit words.
 *
 *   echo "0x429c0000 32" > memdump
 *   cat memdump
 *
 * There is no /dev/mem on this target, and the descriptor ring the boot
 * loader built is the only sample of a transmit descriptor that is known
 * to have worked.  Reading it back after Linux has booted is how the
 * valid bit and the queue field can be confirmed against real hardware
 * instead of inferred from a register dump.
 */
static u32 zx_memdump_addr;
static u32 zx_memdump_words = 16;

static ssize_t zx_eth_memdump_read(struct file *f, char __user *ubuf,
				   size_t len, loff_t *off)
{
	void __iomem *map;
	u32 base, words, i, off_in_page;
	size_t n = 0;
	int ret;

	words = min(zx_memdump_words, 64u);
	base = zx_memdump_addr & 0xfffff000u;
	off_in_page = zx_memdump_addr - base;

	n = scnprintf(zx_memdump_buf, sizeof(zx_memdump_buf),
		      "phys %08x (%u words)\n", zx_memdump_addr, words);

	if (zx_memdump_addr < 0x90000000u) {
		/*
		 * DRAM.  It is already in the linear map, so ioremap() on it
		 * fails with "Out of memory" (the page is mapped and cannot be
		 * remapped) -- that is why reading the descriptor ring used to
		 * return -ENOMEM.  Walk the linear map instead.  The DMA pool
		 * is allocated coherent, so these reads see what the engine
		 * wrote.
		 */
		const u32 *p = (const u32 *)phys_to_virt(base);

		for (i = 0; i < words && n < sizeof(zx_memdump_buf) - 32; i++) {
			if (off_in_page + 4 * i >= 0x1000)
				break;
			n += scnprintf(zx_memdump_buf + n,
				       sizeof(zx_memdump_buf) - n,
				       "%08x %08x\n", zx_memdump_addr + 4 * i,
				       p[(off_in_page + 4 * i) / 4]);
		}
	} else {
		map = ioremap(base, 0x1000);
		if (!map)
			return -ENOMEM;

		for (i = 0; i < words && n < sizeof(zx_memdump_buf) - 32; i++) {
			u32 v;

			if (off_in_page + 4 * i >= 0x1000)
				break;
			v = readl((u8 __iomem *)map + off_in_page + 4 * i);
			n += scnprintf(zx_memdump_buf + n,
				       sizeof(zx_memdump_buf) - n,
				       "%08x %08x\n", zx_memdump_addr + 4 * i, v);
		}
		iounmap(map);
	}

	ret = simple_read_from_buffer(ubuf, len, off, zx_memdump_buf, n);
	return ret;
}

static ssize_t zx_eth_memdump_write(struct file *f, const char __user *ubuf,
				    size_t len, loff_t *off)
{
	char buf[40];
	char *sep;
	u32 addr, words = 16;

	if (len == 0 || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';

	sep = strchr(buf, ' ');
	if (sep) {
		*sep = '\0';
		if (kstrtou32(sep + 1, 0, &words))
			words = 16;
	}
	if (kstrtou32(buf, 0, &addr))
		return -EINVAL;

	zx_memdump_addr = addr;
	zx_memdump_words = words;

	return len;
}

static const struct file_operations zx_eth_memdump_fops = {
	.owner	= THIS_MODULE,
	.read	= zx_eth_memdump_read,
	.write	= zx_eth_memdump_write,
	.open	= simple_open,
	.llseek	= default_llseek,
};

/*
 * txdump: the ring the driver fills, next to the frames in it.
 *
 *   cat txdump
 *
 * A transmit descriptor is 16 bytes.  Printing the eight slots the driver
 * last filled together with the first 32 bytes of the buffer each one
 * points at is the only way to tell whether what the driver writes is what
 * the engine expects.  The decoded sample of a ring that did transmit
 * (rev48, captured while the boot loader was pinging) is:
 *
 *     d0 = 02000080   0x80 | queue << 20, queue = 32
 *     d1 = 20010000   0x10000 | (bp & 0x7f) << 25, bp = 16
 *     d2 = 80000000   0x80000000 (valid) | bp >> 7 | blk << 9
 *     d3 = 000000aa   0x2 | len << 2, len = 42
 *
 * The 16 bytes before the frame are the switch tag; word 0 has to carry
 * ZX_CLA_W0_FWD (bit 24) and the egress port in bits 15-12, or the switch
 * drops the frame without telling the MAC counters anything.
 */
static ssize_t zx_eth_txdump_read(struct file *f, char __user *ubuf,
				  size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	size_t n = 0;
	int i;

	n += scnprintf(zx_txdump_buf + n, sizeof(zx_txdump_buf) - n,
		       "mode=%u cur=%u pending=%u starved=%u done=%u "
		       "ptr0=%08x ptr1=%08x c58=%08x c54=%08x txk=%u r60=%u\n",
		       adapter->tx_mode, adapter->tx_cur_idx,
		       adapter->tx_pending, adapter->tx_bp_starved,
		       adapter->tx_done_total,
		       readl(adapter->base + ZX_DMA_TX_PTR0),
		       readl(adapter->base + ZX_DMA_TX_PTR1),
		       readl(adapter->base + ZX_DMA_TX_DONE),
		       readl(adapter->base + ZX_DMA_TX_KICK),
		       adapter->tx_kick_mode, adapter->tx_ring_60);

	/*
	 * The slots that matter are the ones just behind the driver's tail:
	 * those are the frames the engine is chewing on right now, and the
	 * one it gave up on is always among them.
	 */
	for (i = 0; i < 8 && n < sizeof(zx_txdump_buf) - 240; i++) {
		int slot = ((int)adapter->tx_cur_idx - 8 + i +
			    ZX_NUM_TX_DESC) & (ZX_NUM_TX_DESC - 1);
		__le32 *d = (__le32 *)adapter->tx_ring +
			    slot * (ZX_DESC_SIZE / sizeof(__le32));
		int bp = adapter->tx_bp_slot[slot];
		u8 *buf;
		u32 *w;

		if (bp >= ZX_NUM_BUFFERS)
			continue;
		buf = (u8 *)adapter->buffer_pool + (u32)bp * ZX_BUF_SIZE;
		dma_sync_single_for_cpu(adapter->dev, ZX_POOL_DMA(adapter, buf),
					ZX_BUF_SIZE, DMA_FROM_DEVICE);
		w = (u32 *)buf;
		n += scnprintf(zx_txdump_buf + n, sizeof(zx_txdump_buf) - n,
			       "s%-2d %08x %08x %08x %08x bp=%d\n"
			       "  %08x %08x %08x %08x %08x %08x %08x %08x\n",
			       slot, le32_to_cpu(d[0]), le32_to_cpu(d[1]),
			       le32_to_cpu(d[2]), le32_to_cpu(d[3]), bp,
			       w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
		dma_sync_single_for_device(adapter->dev,
					   ZX_POOL_DMA(adapter, buf),
					   ZX_BUF_SIZE, DMA_FROM_DEVICE);
	}

	return simple_read_from_buffer(ubuf, len, off, zx_txdump_buf, n);
}

static const struct file_operations zx_eth_txdump_fops = {
	.owner	= THIS_MODULE,
	.read	= zx_eth_txdump_read,
	.open	= simple_open,
	.llseek	= default_llseek,
};

/*
 * txring: all 64 descriptors, nothing else.
 *
 * The engine stops after some dozens of frames, and the descriptor it gave
 * up on is by definition the one just past the last one it finished, not
 * necessarily one of the eight behind the tail that txdump shows.  Reading
 * the whole ring costs four lines per slot and settles which slot carries
 * the bad queue, buffer or length.
 */
static ssize_t zx_eth_txring_read(struct file *f, char __user *ubuf,
				  size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	size_t n = 0;
	int i;

	for (i = 0; i < ZX_NUM_TX_DESC && n < sizeof(zx_txring_buf) - 64; i++) {
		__le32 *d = (__le32 *)adapter->tx_ring +
			    i * (ZX_DESC_SIZE / sizeof(__le32));

		n += scnprintf(zx_txring_buf + n, sizeof(zx_txring_buf) - n,
			       "%02d %08x %08x %08x %08x bp=%d\n",
			       i, le32_to_cpu(d[0]), le32_to_cpu(d[1]),
			       le32_to_cpu(d[2]), le32_to_cpu(d[3]),
			       adapter->tx_bp_slot[i]);
	}
	return simple_read_from_buffer(ubuf, len, off, zx_txring_buf, n);
}

static const struct file_operations zx_eth_txring_fops = {
	.owner	= THIS_MODULE,
	.read	= zx_eth_txring_read,
	.open	= simple_open,
	.llseek	= default_llseek,
};

/*
 * txreset: start the transmit ring over from slot 0.
 *
 * A few dozen frames after boot the engine stops reporting completions while
 * 0x58 keeps counting whatever the driver publishes, so every queue ends up
 * stopped and no descriptor layout can be compared without rebooting the
 * board first -- and booting this kernel costs a power cycle plus a TFTP
 * session.  Writing 1 here empties the ring, zeroes both pointers and clears
 * the driver's own bookkeeping, so the next frame is descriptor 0.
 */
static ssize_t zx_eth_txreset_write(struct file *f, const char __user *ubuf,
				    size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	unsigned long flags;
	int i;

	spin_lock_irqsave(&adapter->tx_lock, flags);
	for (i = 0; i < ZX_NUM_TX_DESC; i++)
		adapter->tx_bp_slot[i] = 0xffff;
	memset(adapter->tx_ring, 0, ZX_NUM_TX_DESC * ZX_DESC_SIZE);
	adapter->tx_cur_idx = 0;
	adapter->tx_hw_pos = 0;
	adapter->tx_done_total = 0;
	adapter->tx_pending = 0;
	adapter->tx_complete_cnt = 0;
	/*
	 * Re-arm the transmit side the way the reference driver does: the
	 * 1 MiB area at pool+0xb00000 in 0x50, the ring in 0x60 (write-only),
	 * 4 KiB per descriptor, one transfer per descriptor, and the queue
	 * number the reference leaves in 0x20/0x24.
	 */
	writel((u32)adapter->buf_pool_dma + ZX_AREA50_OFFSET,
	       adapter->base + ZX_DMA_TX_RING_BASE);
	writel((u32)adapter->tx_ring_dma, adapter->base + ZX_DMA_TX_RING);
	writel(0x1000, adapter->base + ZX_DMA_BASE + 0x28);
	writel(1, adapter->base + ZX_DMA_BASE + 0x2c);
	writel(0x00400040, adapter->base + ZX_DMA_RING_CFG);
	writel(32, adapter->base + ZX_DMA_TX_PTR0);
	writel(32, adapter->base + ZX_DMA_TX_PTR1);
	readl(adapter->base + ZX_DMA_TX_DONE_V);
	adapter->tx_done_v_total = 0;
	if (adapter->tx_kick_mode == 1 || adapter->tx_kick_mode == 2)
		writel(1, adapter->base + ZX_DMA_TX_KICK_V);
	else
		writel(1, adapter->base + ZX_DMA_TX_KICK);
	spin_unlock_irqrestore(&adapter->tx_lock, flags);

	for (i = 0; i < ZX_NUM_PORTS; i++)
		if (adapter->ports[i])
			netif_wake_queue(adapter->ports[i]);
	return len;
}

static const struct file_operations zx_eth_txreset_fops = {
	.owner	= THIS_MODULE,
	.write	= zx_eth_txreset_write,
	.open	= simple_open,
	.llseek	= default_llseek,
};

/*
 * txw: poke one word of a transmit descriptor, or one DMA register.
 *
 *   echo "d <slot> <word 0-3> <value>" > txw
 *   echo "r <dma offset> <value>"      > txw
 */
static ssize_t zx_eth_txw_write(struct file *f, const char __user *ubuf,
				size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	char buf[64];
	unsigned int a, b;
	u32 val;
	char op;

	if (len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';
	if (sscanf(buf, " %c %i %i %x", &op, &a, &b, &val) != 4)
		return -EINVAL;

	if (op == 'd') {
		__le32 *d;

		if (a >= ZX_NUM_TX_DESC || b > 3)
			return -EINVAL;
		d = (__le32 *)adapter->tx_ring +
		    a * (ZX_DESC_SIZE / sizeof(__le32));
		d[b] = cpu_to_le32(val);
		dma_wmb();
		dma_sync_single_for_device(adapter->dev,
					   ZX_POOL_DMA(adapter, d),
					   ZX_DESC_SIZE, DMA_TO_DEVICE);
	} else if (op == 'r') {
		writel(val, adapter->base + ZX_DMA_BASE + (a & 0xfff));
	} else {
		return -EINVAL;
	}
	return len;
}

static const struct file_operations zx_eth_txw_fops = {
	.owner	= THIS_MODULE,
	.write	= zx_eth_txw_write,
	.open	= simple_open,
	.llseek	= default_llseek,
};

/*
 * phyrw: read or write a register of the port's PHY, extended ones included.
 *
 *   echo "r 0"     > phyrw; cat phyrw     standard register 0
 *   echo "r 0xb676" > phyrw; cat phyrw    extended, through 0x10/0x11
 *   echo "w 0xb676 0x0007" > phyrw
 *
 * Whether the copper transmitter of this PHY is armed at all is the one
 * question the register window cannot answer, and it decides between "the
 * switch drops our frames" and "the wire never sees them".
 */
static char zx_phyrw_buf[128];

static ssize_t zx_eth_phyrw_write(struct file *f, const char __user *ubuf,
				  size_t len, loff_t *off)
{
	struct zx_eth_adapter *adapter = f->private_data;
	struct phy_device *phy = adapter->phy;
	char buf[64];
	unsigned int reg, val = 0;
	char op;
	int ret;

	if (!phy)
		return -ENODEV;
	if (len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';
	if (sscanf(buf, " %c %i %i", &op, &reg, &val) < 2)
		return -EINVAL;

	if (reg > 0x1f) {
		ret = phy_write(phy, 0x10, reg);
		if (ret < 0)
			return ret;
		reg = 0x11;
	}

	if (op == 'r') {
		ret = phy_read(phy, reg);
		if (ret < 0)
			return ret;
		scnprintf(zx_phyrw_buf, sizeof(zx_phyrw_buf), "%04x\n",
			  (u16)ret);
	} else if (op == 'w') {
		ret = phy_write(phy, reg, val);
		if (ret < 0)
			return ret;
		scnprintf(zx_phyrw_buf, sizeof(zx_phyrw_buf), "ok\n");
	} else {
		return -EINVAL;
	}
	return len;
}

static ssize_t zx_eth_phyrw_read(struct file *f, char __user *ubuf,
				 size_t len, loff_t *off)
{
	return simple_read_from_buffer(ubuf, len, off, zx_phyrw_buf,
				       strlen(zx_phyrw_buf));
}

static const struct file_operations zx_eth_phyrw_fops = {
	.owner	= THIS_MODULE,
	.read	= zx_eth_phyrw_read,
	.write	= zx_eth_phyrw_write,
	.open	= simple_open,
	.llseek	= default_llseek,
};

/*
 * The board DTS inherited its ethernet interrupt number from a different
 * SoC, and on this board the TM interrupt is raised but never becomes
 * pending in the GIC, which is why this driver currently polls.  The
 * distributor is the only place that can settle the question: unmask the
 * TM sources, generate traffic, and see which ISPENDR bit lights up.
 *
 *   cat irq_probe       scan the distributor for 200 ms
 *
 * Reading the file unmasks the TM interrupt for the duration of the scan
 * and puts the mask back afterwards.
 */
#define ZX_GIC_DIST_BASE	0x00801000

static void zx_gic_print_irqs(struct seq_file *s, const char *tag,
			      const u32 *w)
{
	int i, b;

	seq_printf(s, "%s:", tag);
	for (i = 0; i < 4; i++)
		for (b = 0; b < 32; b++)
			if (w[i] & BIT(b))
				seq_printf(s, " %d", i * 32 + b);
	seq_putc(s, '\n');
}

static int zx_eth_irq_probe_show(struct seq_file *s, void *data)
{
	struct zx_eth_adapter *adapter = dev_get_drvdata(s->private);
	void __iomem *gicd = adapter->gicd;
	u32 en[4], acc[4] = { 0, 0, 0, 0 }, cur[4];
	int i, j, loops, tm_seen = 0;

	if (!gicd)
		return -ENODEV;

	seq_printf(s, "gicd=%08x CTLR=%08x TYPER=%08x IIDR=%08x\n",
		   ZX_GIC_DIST_BASE, readl(gicd + 0x000), readl(gicd + 0x004),
		   readl(gicd + 0x008));
	for (i = 0; i < 4; i++) {
		en[i] = readl(gicd + 0x100 + 4 * i);
		seq_printf(s, "ISENABLER%d=%08x\n", i, en[i]);
	}
	zx_gic_print_irqs(s, "enabled", en);
	seq_printf(s, "irq_hits=%u poll_ticks=%u\n", adapter->irq_hits,
		   adapter->poll_ticks);

	writel(0, adapter->base + ZX_TM_INT_MASK);
	for (loops = 0; loops < 100000; loops++) {
		if (readl(adapter->base + ZX_TM_INT_STATUS) & ZX_TM_INT_RX)
			tm_seen++;
		for (j = 0; j < 4; j++) {
			cur[j] = readl(gicd + 0x200 + 4 * j);
			acc[j] |= cur[j];
		}
		if (acc[0] | acc[1] | acc[2] | acc[3])
			break;
		udelay(2);
	}
	writel(~0, adapter->base + ZX_TM_INT_MASK);

	seq_printf(s, "tm_rx_pending_seen=%d loops=%d\n", tm_seen, loops);
	zx_gic_print_irqs(s, "pending", acc);

	/* ITARGETSR of SPI 32..127: a zero target means "no CPU" */
	for (i = 8; i < 32; i++)
		seq_printf(s, "ITARGETSR[%d..%d]=%08x\n", i * 4, i * 4 + 3,
			   readl(gicd + 0x800 + 4 * i));

	return 0;
}

/*
 * The driver cannot be unbound (suppress_bind_attrs) and has no remove
 * function, so the directory stays until reboot.
 */
static void zx_eth_debugfs_init(struct zx_eth_adapter *adapter)
{
	struct dentry *dir = debugfs_create_dir(dev_name(adapter->dev), NULL);

	debugfs_create_devm_seqfile(adapter->dev, "dma_state", dir,
				    zx_eth_dma_state_show);
	debugfs_create_file("reg", 0600, dir, adapter, &zx_eth_reg_fops);
	debugfs_create_devm_seqfile(adapter->dev, "rxdig", dir,
				    zx_eth_rxdig_show);
	debugfs_create_file("tx_mode", 0600, dir, adapter, &zx_eth_txmode_fops);
	debugfs_create_file("txk", 0600, dir, adapter, &zx_eth_txk_fops);
	debugfs_create_file("txr60", 0600, dir, adapter, &zx_eth_txr60_fops);
	debugfs_create_file("txhdr", 0600, dir, adapter, &zx_eth_txhdr_fops);
	debugfs_create_file("bufdump", 0600, dir, adapter, &zx_eth_bufdump_fops);
	debugfs_create_file("memdump", 0600, dir, adapter, &zx_eth_memdump_fops);
	debugfs_create_file("txdump", 0400, dir, adapter, &zx_eth_txdump_fops);
	debugfs_create_file("txring", 0400, dir, adapter, &zx_eth_txring_fops);
	debugfs_create_file("txreset", 0200, dir, adapter,
			    &zx_eth_txreset_fops);
	debugfs_create_file("txw", 0200, dir, adapter, &zx_eth_txw_fops);
	debugfs_create_u32("txq", 0600, dir, &adapter->txq_ovr);
	debugfs_create_file("phyrw", 0600, dir, adapter, &zx_eth_phyrw_fops);
	adapter->gicd = devm_ioremap(adapter->dev, ZX_GIC_DIST_BASE, 0x1000);
	if (adapter->gicd)
		debugfs_create_devm_seqfile(adapter->dev, "irq_probe", dir,
					    zx_eth_irq_probe_show);
}

static int zx_eth_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct zx_eth_adapter *adapter;
	struct device_node *np;
	u8 addrs[ZX_NUM_PORTS][ETH_ALEN];
	unsigned long have_addr = 0;
	int i, ret;

	struct device_node *ports_np __free(device_node) =
		of_get_child_by_name(dev->of_node, "ethernet-ports");
	if (!ports_np)
		return dev_err_probe(dev, -ENODEV, "no ethernet-ports node\n");

	/*
	 * The MAC addresses can come from nvmem cells on a flash partition
	 * that is not registered yet.  Get them before the hardware is set
	 * up, so that deferring the probe leaves no DMA running.
	 */
	for_each_available_child_of_node_scoped(ports_np, port_np) {
		u32 port;

		if (of_property_read_u32(port_np, "reg", &port) ||
		    port >= ZX_NUM_PORTS)
			continue;
		ret = of_get_mac_address(port_np, addrs[port]);
		if (ret == -EPROBE_DEFER)
			return ret;
		if (!ret)
			__set_bit(port, &have_addr);
	}

	ret = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(32));
	if (ret)
		return dev_err_probe(dev, ret, "failed to set the DMA mask\n");

	adapter = devm_kzalloc(dev, sizeof(*adapter), GFP_KERNEL);
	if (!adapter)
		return -ENOMEM;

	adapter->irq = platform_get_irq(pdev, 0);
	if (adapter->irq < 0)
		return adapter->irq;

	adapter->dev = dev;
	/*
	 * Default to the reference driver's transmit path, because it is the
	 * only one known to move frames on this SoC family: layout 0 (the
	 * 0x21000000 descriptor), the port's own egress queue (40 + port),
	 * and the 0x64 doorbell.  Every piece can be overridden from debugfs
	 * (tx_mode / txq / txk / txr60) without a reboot.
	 */
	adapter->tx_mode = 0;
	adapter->txq_ovr = 0xffffffff;
	adapter->tx_kick_mode = 1;
	adapter->tx_ring_60 = 1;
	spin_lock_init(&adapter->tx_lock);
	spin_lock_init(&adapter->tx_bp_lock);
	spin_lock_init(&adapter->bmu_free_lock);
	mutex_init(&adapter->ppe_lock);
	spin_lock_init(&adapter->trap_lock);
	mutex_init(&adapter->sw_lock);
	spin_lock_init(&adapter->sw_fdb_lock);
	INIT_WORK(&adapter->sw_work, zx_sw_work);
	mutex_init(&adapter->mib_lock);
	INIT_DELAYED_WORK(&adapter->mib_work, zx_mib_work);
	adapter->base = devm_platform_ioremap_resource(pdev, 0);
	if (IS_ERR(adapter->base))
		return PTR_ERR(adapter->base);

	ret = rhashtable_init(&adapter->ppe_flows, &zx_ppe_ht_params);
	if (ret)
		return ret;

	adapter->buffer_pool = dma_alloc_coherent(dev, ZX_DMA_ARENA_SIZE,
						  &adapter->buf_pool_dma, GFP_KERNEL);
	if (!adapter->buffer_pool) {
		ret = -ENOMEM;
		goto err_hashtable;
	}
	adapter->tab0 = adapter->buffer_pool + ZX_TAB0_OFFSET;
	adapter->tab0_dma = adapter->buf_pool_dma + ZX_TAB0_OFFSET;
	adapter->tab1 = adapter->buffer_pool + ZX_TAB1_OFFSET;
	adapter->tab1_dma = adapter->buf_pool_dma + ZX_TAB1_OFFSET;
	adapter->rx_ring = adapter->buffer_pool + ZX_RX_OFFSET;
	adapter->rx_ring_dma = adapter->buf_pool_dma + ZX_RX_OFFSET;
	adapter->tx_ring = adapter->buffer_pool + ZX_TX_OFFSET;
	adapter->tx_ring_dma = adapter->buf_pool_dma + ZX_TX_OFFSET;

	ret = zx_hw_init(adapter);
	if (ret)
		goto err_dma;

	/* One netdev per port, named by the port's label */
	for_each_available_child_of_node(ports_np, np) {
		struct net_device *netdev;
		struct zx_eth_priv *priv;
		phy_interface_t interface;
		const char *label;
		u32 port;

		if (of_property_read_u32(np, "reg", &port) || port >= ZX_NUM_PORTS ||
		    adapter->ports[port]) {
			dev_warn(dev, "%pOF: bad or duplicate reg\n", np);
			continue;
		}

		netdev = devm_alloc_etherdev(dev, sizeof(struct zx_eth_priv));
		if (!netdev) {
			ret = -ENOMEM;
			of_node_put(np);
			goto err_disconnect;
		}
		SET_NETDEV_DEV(netdev, dev);
		if (!of_property_read_string(np, "label", &label)) {
			strscpy(netdev->name, label, IFNAMSIZ);
			netdev->name_assign_type = NET_NAME_PREDICTABLE;
		}
		if (test_bit(port, &have_addr))
			eth_hw_addr_set(netdev, addrs[port]);
		else
			eth_hw_addr_random(netdev);
		netdev->priv_flags |= IFF_LIVE_ADDR_CHANGE;
		netdev->netdev_ops = &zx_netdev_ops;
		netdev->ethtool_ops = &zx_ethtool_ops;
		netdev->pcpu_stat_type = NETDEV_PCPU_STAT_DSTATS;
		netdev->hw_features |= NETIF_F_HW_TC;
		netdev->features |= NETIF_F_HW_TC;
		netdev->min_mtu    = 68;
		netdev->max_mtu    = 1500;
		priv = netdev_priv(netdev);
		priv->netdev  = netdev;
		priv->adapter = adapter;
		priv->port    = port;
		adapter->ports[port] = netdev;

		ret = of_get_phy_mode(np, &interface);
		if (ret) {
			dev_err_probe(dev, ret, "%pOF: no valid phy-mode\n", np);
			of_node_put(np);
			goto err_disconnect;
		}
		priv->phylink_config.dev = &netdev->dev;
		priv->phylink_config.type = PHYLINK_NETDEV;
		priv->phylink_config.mac_capabilities = MAC_10 | MAC_100 |
							MAC_1000FD;
		__set_bit(PHY_INTERFACE_MODE_INTERNAL,
			  priv->phylink_config.supported_interfaces);
		__set_bit(PHY_INTERFACE_MODE_GMII,
			  priv->phylink_config.supported_interfaces);
		priv->phylink = phylink_create(&priv->phylink_config,
					       of_fwnode_handle(np), interface,
					       &zx_phylink_mac_ops);
		if (IS_ERR(priv->phylink)) {
			ret = dev_err_probe(dev, PTR_ERR(priv->phylink),
					    "port %u: phylink\n", port);
			priv->phylink = NULL;
			of_node_put(np);
			goto err_disconnect;
		}
		ret = phylink_of_phy_connect(priv->phylink, np, 0);
		if (ret) {
			dev_err_probe(dev, ret, "port %u: PHY connect failed\n", port);
			of_node_put(np);
			goto err_disconnect;
		}
	}

	/* The MAC counters start from zero, whatever the registers hold */
	mutex_lock(&adapter->mib_lock);
	for (i = 0; i < ZX_NUM_PORTS; i++) {
		struct zx_eth_priv *priv;

		if (!adapter->ports[i])
			continue;
		priv = netdev_priv(adapter->ports[i]);
		zx_mib_update(priv);
		memset(priv->mib, 0, sizeof(priv->mib));
	}
	mutex_unlock(&adapter->mib_lock);

	for (i = 0; i < ZX_NUM_PORTS; i++)
		if (adapter->ports[i])
			break;
	if (i == ZX_NUM_PORTS) {
		ret = dev_err_probe(dev, -ENODEV, "no usable port\n");
		goto err_disconnect;
	}

	mutex_lock(&adapter->ppe_lock);
	zx_update_mac_tables(adapter);
	mutex_unlock(&adapter->ppe_lock);

	/* One NAPI context serves all ports */
	netif_napi_add(adapter->ports[i], &adapter->napi, zx_eth_poll);
	hrtimer_setup(&adapter->tx_timer, zx_eth_tx_timer,
		      CLOCK_MONOTONIC, HRTIMER_MODE_REL);
	hrtimer_setup(&adapter->poll_timer, zx_eth_poll_timer,
		      CLOCK_MONOTONIC, HRTIMER_MODE_REL);

	/* zx_hw_init() masked the interrupt, a port's open enables it */
	ret = devm_request_irq(dev, adapter->irq, zx_eth_isr, 0, dev_name(dev),
			       adapter);
	if (ret)
		goto err_napi;

	/* Start DMA only after every port, NAPI and the interrupt are ready. */
	zx_dma_enable(adapter, true);

	for (i = 0; i < ZX_NUM_PORTS; i++) {
		if (!adapter->ports[i])
			continue;
		ret = register_netdev(adapter->ports[i]);
		if (ret) {
			dev_err(dev, "port %d: register_netdev failed: %d\n", i, ret);
			while (--i >= 0)
				if (adapter->ports[i])
					unregister_netdev(adapter->ports[i]);
			goto err_irq;
		}
	}

	platform_set_drvdata(pdev, adapter);

	zx_sw_init(adapter);
	schedule_delayed_work(&adapter->mib_work, ZX_MIB_INTERVAL);

	zx_eth_debugfs_init(adapter);
	return 0;

err_irq:
	writel(~0, adapter->base + ZX_TM_INT_MASK);
	devm_free_irq(dev, adapter->irq, adapter);
err_napi:
	netif_napi_del(&adapter->napi);
err_disconnect:
	for (i = 0; i < ZX_NUM_PORTS; i++) {
		struct zx_eth_priv *priv;

		if (!adapter->ports[i])
			continue;
		priv = netdev_priv(adapter->ports[i]);
		if (priv->phylink) {
			phylink_disconnect_phy(priv->phylink);
			phylink_destroy(priv->phylink);
		}
	}
err_dma:
	/* A failed or deferred probe must leave no DMA targeting this arena. */
	zx_hw_reset(adapter);
	dma_free_coherent(dev, ZX_DMA_ARENA_SIZE, adapter->buffer_pool,
			  adapter->buf_pool_dma);
err_hashtable:
	rhashtable_destroy(&adapter->ppe_flows);
	return ret;
}

/* ---- module glue --------------------------------------------------- */

/*
 * The switch writes received frames, and frames of offloaded flows, into
 * the buffer pool without the CPU.  Stop it before a reboot or kexec: after
 * kexec, that memory belongs to the next kernel.
 */
static void zx_eth_shutdown(struct platform_device *pdev)
{
	struct zx_eth_adapter *adapter = platform_get_drvdata(pdev);
	int i;

	if (!adapter)
		return;

	rtnl_lock();
	for (i = 0; i < ZX_NUM_PORTS; i++) {
		if (!adapter->ports[i])
			continue;
		netif_device_detach(adapter->ports[i]);
		dev_close(adapter->ports[i]);
	}
	rtnl_unlock();
	cancel_work_sync(&adapter->sw_work);
	cancel_delayed_work_sync(&adapter->mib_work);

	zx_hw_reset(adapter);
}

static const struct of_device_id zx_eth_dt_ids[] = {
	{ .compatible = "zte,zx279128s-gmac" },
	{ }
};
MODULE_DEVICE_TABLE(of, zx_eth_dt_ids);

static struct platform_driver zx_eth_driver = {
	.probe  = zx_eth_probe,
	.shutdown = zx_eth_shutdown,
	.driver = {
		.name           = DRV_NAME,
		.of_match_table = zx_eth_dt_ids,
		.suppress_bind_attrs = true,
	},
};
module_platform_driver(zx_eth_driver);

MODULE_AUTHOR("Navid Ghahremani <ghahramani.navid@gmail.com>");
MODULE_DESCRIPTION("ZTE zx279128s Ethernet switch and DMA driver");
MODULE_LICENSE("GPL");
