/* Shim, written for this experiment: the definitions that heap_4.c of FreeRTOS needs, without the FreeRTOS kernel. */
#ifndef SHIM_FREERTOS_H
#define SHIM_FREERTOS_H
#include <stddef.h>
#include <stdint.h>
typedef long BaseType_t;
typedef unsigned long UBaseType_t;
#define pdFALSE 0
#define pdTRUE 1
#define configSUPPORT_DYNAMIC_ALLOCATION 1
#define configTOTAL_HEAP_SIZE ((size_t)65536)
#define configAPPLICATION_ALLOCATED_HEAP 0
#define configUSE_MALLOC_FAILED_HOOK 0
#define portBYTE_ALIGNMENT 16
#define portBYTE_ALIGNMENT_MASK 0x000f
#define configASSERT(x)
#define PRIVILEGED_FUNCTION
#define PRIVILEGED_DATA
#define PRIVILEGED_HEAP
#define portMAX_DELAY ((size_t)-1)
#define mtCOVERAGE_TEST_MARKER()
#define traceMALLOC(p, s)
#define traceFREE(p, s)
typedef struct xHeapStats {
	size_t xAvailableHeapSpaceInBytes, xSizeOfLargestFreeBlockInBytes, xSizeOfSmallestFreeBlockInBytes,
	       xNumberOfFreeBlocks, xMinimumEverFreeBytesRemaining, xNumberOfSuccessfulAllocations, xNumberOfSuccessfulFrees;
} HeapStats_t;
void *pvPortMalloc(size_t xWantedSize);
void vPortFree(void *pv);
#endif
