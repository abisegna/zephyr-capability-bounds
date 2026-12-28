/*
 * Bounds of the network buffers of FreeRTOS-Plus-TCP on a pure-capability target (R25).
 * Dynamic scheme: the allocation that BufferAllocation_2.c performs, pvPortMalloc(size + ipBUFFER_PADDING)
 * and then + ipBUFFER_PADDING, on the unmodified heap_4.c of the CHERI branch of FreeRTOS-Kernel.
 * Static scheme: the assignment of vNetworkInterfaceAllocateRAMToBuffers() of the STM32Fxx driver, reproduced
 * here on one array, with 4 buffers of 1536 bytes. The FreeRTOS kernel and the rest of the stack are not built.
 */
#include <zephyr/kernel.h>
#include "FreeRTOS.h"

#define BASE(p) ((unsigned long)__builtin_cheri_base_get(p))
#define LEN(p)  ((unsigned long)__builtin_cheri_length_get(p))
#define ADDR(p) ((unsigned long)__builtin_cheri_address_get(p))
#define ipBUFFER_PADDING 10U              /* 8 + ipconfigPACKET_FILLER_SIZE (2), the defaults of FreeRTOS_IP.h */
#define NUM_BUFFERS 4
#define ETH_MAX_PACKET_SIZE 1536

void k_sys_fatal_error_handler(unsigned int reason, const struct arch_esf *esf)
{
	ARG_UNUSED(esf); printk("FATAL|exception, reason=%u\n", reason); for (;;) { }
}
static __noinline void row(const char *scheme, unsigned long area, unsigned long req, uint8_t *p, uint8_t *q)
{
	unsigned long head = ADDR(p) - BASE(p);

	printk("FREERTOS|%s|area=%lu|requested=%lu|cap_len=%lu|head=%lu|after_address=%lu|tag=%d|second_same_base=%d\n",
	       scheme, area, req, LEN(p), head, LEN(p) - head, (int)__builtin_cheri_tag_get(p), BASE(q) == BASE(p));
}

typedef struct { uint8_t *pucEthernetBuffer; } NetworkBufferDescriptor_t;
static NetworkBufferDescriptor_t descriptors[NUM_BUFFERS];
static void vNetworkInterfaceAllocateRAMToBuffers(NetworkBufferDescriptor_t pxNetworkBuffers[NUM_BUFFERS])
{
	static uint8_t ucNetworkPackets[NUM_BUFFERS * ETH_MAX_PACKET_SIZE] __attribute__((aligned(32)));
	uint8_t *ucRAMBuffer = ucNetworkPackets;
	uint32_t ul;

	for (ul = 0; ul < NUM_BUFFERS; ul++) {
		pxNetworkBuffers[ul].pucEthernetBuffer = ucRAMBuffer + ipBUFFER_PADDING;
		ucRAMBuffer += ETH_MAX_PACKET_SIZE;
	}
}

int main(void)
{
	static const size_t sizes[] = { 60, 100, 590, 1514 };
	uint8_t *p, *q;

	for (int i = 0; i < 4; i++) {
		p = pvPortMalloc(sizes[i] + ipBUFFER_PADDING); q = pvPortMalloc(sizes[i] + ipBUFFER_PADDING);
		p += ipBUFFER_PADDING; q += ipBUFFER_PADDING;
		row("dynamic scheme, heap_4 of the CHERI branch", configTOTAL_HEAP_SIZE, sizes[i], p, q);
	}
	vNetworkInterfaceAllocateRAMToBuffers(descriptors);
	row("static scheme, pattern of the STM32Fxx driver", NUM_BUFFERS * ETH_MAX_PACKET_SIZE, ETH_MAX_PACKET_SIZE - ipBUFFER_PADDING,
	    descriptors[0].pucEthernetBuffer, descriptors[1].pucEthernetBuffer);
	printk("END|freertos buffers complete\n");
	return 0;
}
