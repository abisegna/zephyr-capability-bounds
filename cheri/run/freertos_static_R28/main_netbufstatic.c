/*
 * R28. Static buffer scheme of FreeRTOS-Plus-TCP (BufferAllocation_1.c, unmodified, compiled into this program) on CHERI
 * FreeRTOS (CTSRD), pure-capability build, RISC-V-Generic demo on the QEMU virt machine.
 * In this scheme the network driver assigns the memory of the buffers in vNetworkInterfaceAllocateRAMToBuffers(). The
 * function below repeats the assignment of the STM32Fxx driver of the stack (portable/NetworkInterface/STM32Fxx/
 * NetworkInterface.c, lines 1214-1230): one static array, one slice of ETH_MAX_PACKET_SIZE bytes per descriptor. Two
 * differences from the driver: the array is at file scope, so that the test can print its address, and the back pointer
 * to the descriptor is stored as a pointer (the driver stores it as a 32-bit integer).
 * With R28_BOUNDS the slice goes through the bounds-setting builtin: this is the only change of the second build.
 * A CHERI exception is recorded by a handler that skips the faulting instruction, so that the task continues.
 */
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include "FreeRTOS.h"
#include "task.h"
#include "FreeRTOS_IP.h"
#include "FreeRTOS_IP_Private.h"
#include "NetworkBufferManagement.h"

#define ETH_MAX_PACKET_SIZE    1536U
#ifdef R28_BOUNDS
    #define VARIANT            "bounds"
#else
    #define VARIANT            "as_assigned"
#endif

static uint8_t ucNetworkPackets[ ipconfigNUM_NETWORK_BUFFER_DESCRIPTORS * ETH_MAX_PACKET_SIZE ] __attribute__( ( aligned( 32 ) ) );

void vNetworkInterfaceAllocateRAMToBuffers( NetworkBufferDescriptor_t pxNetworkBuffers[ ipconfigNUM_NETWORK_BUFFER_DESCRIPTORS ] )
{
    uint8_t * ucRAMBuffer = ucNetworkPackets;
    uint32_t ul;

    for( ul = 0; ul < ipconfigNUM_NETWORK_BUFFER_DESCRIPTORS; ul++ )
    {
        #ifdef R28_BOUNDS
            uint8_t * pucSlice = __builtin_cheri_bounds_set( ucRAMBuffer, ETH_MAX_PACKET_SIZE );
        #else
            uint8_t * pucSlice = ucRAMBuffer;
        #endif

        pxNetworkBuffers[ ul ].pucEthernetBuffer = pucSlice + ipBUFFER_PADDING;
        *( ( uintptr_t * ) pucSlice ) = ( uintptr_t ) ( &( pxNetworkBuffers[ ul ] ) );
        ucRAMBuffer += ETH_MAX_PACKET_SIZE;
    }
}

static volatile unsigned long trap_cause, trap_tval, trap_epc, traps;

static uint32_t on_exception( uintptr_t * frame )
{
    unsigned long cause = 0, tval = 0, epc = 0;
    void * mepcc;

    asm volatile ( "csrr %0, mcause" : "=r" ( cause ) : : );
    asm volatile ( "csrr %0, mtval" : "=r" ( tval ) : : );
    asm volatile ( "csrr %0, mepc" : "=r" ( epc ) : : );
    asm volatile ( "cspecialr %0, mepcc" : "=C" ( mepcc ) : : );
    trap_cause = cause;
    trap_tval = tval;
    trap_epc = epc;
    traps++;
    frame[ 0 ] = ( uintptr_t ) ( ( char * ) frame[ 0 ] + ( ( ( *( uint16_t * ) mepcc ) & 3U ) == 3U ? 4 : 2 ) );
    return 1;
}

static void access( const char * what, volatile uint8_t * p, long off )
{
    unsigned long before = traps;

    trap_cause = trap_tval = trap_epc = 0;
    p[ off ] = 0x5a;
    printf( "ACCESS|%s|%s|offset=%ld|outcome=%s|mcause=%lx|mtval=%lx|cheri_cause=%lx|mepc=%lx\r\n", VARIANT, what, off,
            traps == before ? "completes" : "trap", ( unsigned long ) trap_cause, ( unsigned long ) trap_tval,
            ( unsigned long ) ( trap_tval & 0x1f ), ( unsigned long ) trap_epc );
}

static NetworkBufferDescriptor_t * held[ ipconfigNUM_NETWORK_BUFFER_DESCRIPTORS ];

void main_netbufstatic( void * arg )
{
    NetworkBufferDescriptor_t * d = NULL;
    unsigned long array = __builtin_cheri_address_get( ucNetworkPackets ), size = sizeof( ucNetworkPackets );
    unsigned k, n;

    ( void ) arg;
    for( int i = 0; i < 64; i++ )
    {
        vPortSetExceptionHandler( i, on_exception );
    }
    printf( "START|netbufstatic_R28|%s|ipBUFFER_PADDING=%u|descriptors=%u|slice=%u|array_bytes=%lu|array_cap_length=%lu|init=%d|free=%u\r\n",
            VARIANT, ( unsigned ) ipBUFFER_PADDING, ( unsigned ) ipconfigNUM_NETWORK_BUFFER_DESCRIPTORS, ( unsigned ) ETH_MAX_PACKET_SIZE,
            size, ( unsigned long ) __builtin_cheri_length_get( ucNetworkPackets ), ( int ) xNetworkBuffersInitialise(),
            ( unsigned ) uxGetNumberOfFreeNetworkBuffers() );

    /* Take descriptors until one whose slice is neither the first nor the last of the array. */
    for( n = 0; n < 4; n++ )
    {
        held[ n ] = pxGetNetworkBufferWithDescriptor( 1200, 0 );
        if( held[ n ] != NULL )
        {
            unsigned long idx = ( __builtin_cheri_address_get( held[ n ]->pucEthernetBuffer ) - array ) / ETH_MAX_PACKET_SIZE;

            if( ( d == NULL ) && ( idx >= 1 ) && ( idx + 1 < ipconfigNUM_NETWORK_BUFFER_DESCRIPTORS ) )
            {
                d = held[ n ];
            }
        }
    }
    if( d == NULL )
    {
        printf( "FAIL|%s|no buffer\r\n", VARIANT );
    }
    else
    {
        uint8_t * p = d->pucEthernetBuffer;
        unsigned long base = __builtin_cheri_base_get( p ), len = __builtin_cheri_length_get( p ), addr = __builtin_cheri_address_get( p );
        long slice_end = ( long ) ( ETH_MAX_PACKET_SIZE - ipBUFFER_PADDING ); /* first offset past the slice of this buffer */
        long array_end = ( long ) ( array + size - addr );                 /* first offset past the array */

        printf( "BUF|%s|tag=%d|slice_index=%lu|length=%lu|before_pointer=%lu|after_pointer=%ld|base_is_array_start=%d|base_is_slice_start=%d\r\n",
                VARIANT, ( int ) __builtin_cheri_tag_get( p ), ( addr - array ) / ETH_MAX_PACKET_SIZE, len, addr - base,
                ( long ) ( base + len - addr ), ( int ) ( base == array ), ( int ) ( base == addr - ipBUFFER_PADDING ) );
        access( "last byte of the slice", p, slice_end - 1 );
        access( "first byte past the slice", p, slice_end );
        access( "first byte of the next buffer", p, ( long ) ETH_MAX_PACKET_SIZE );
        access( "one byte before the slice", p, -( long ) ipBUFFER_PADDING - 1 );
        access( "last byte of the array", p, array_end - 1 );
        access( "first byte past the array", p, array_end );
    }
    for( k = 0; k < n; k++ )
    {
        if( held[ k ] != NULL )
        {
            vReleaseNetworkBufferAndDescriptor( held[ k ] );
        }
    }

    for( unsigned c = 1; c <= 3; c++ )
    {
        unsigned long before = traps;
        unsigned taken = 0, after_take, written = 0;

        for( k = 0; k < ipconfigNUM_NETWORK_BUFFER_DESCRIPTORS; k++ )
        {
            held[ k ] = pxGetNetworkBufferWithDescriptor( 1200, 0 );
            if( held[ k ] != NULL )
            {
                taken++;
                held[ k ]->pucEthernetBuffer[ 0 ] = ( uint8_t ) k;                                             /* first byte of the buffer */
                held[ k ]->pucEthernetBuffer[ ETH_MAX_PACKET_SIZE - ipBUFFER_PADDING - 1 ] = ( uint8_t ) k;    /* last byte of its slice */
                written += 2;
            }
        }
        after_take = ( unsigned ) uxGetNumberOfFreeNetworkBuffers();
        for( k = 0; k < ipconfigNUM_NETWORK_BUFFER_DESCRIPTORS; k++ )
        {
            if( held[ k ] != NULL )
            {
                vReleaseNetworkBufferAndDescriptor( held[ k ] );
            }
        }
        printf( "CYCLE|%s|cycle=%u|taken=%u|free_after_take=%u|free_after_release=%u|writes_inside=%u|exceptions=%lu\r\n", VARIANT, c, taken,
                after_take, ( unsigned ) uxGetNumberOfFreeNetworkBuffers(), written, ( unsigned long ) ( traps - before ) );
    }
    printf( "DONE|netbufstatic_R28|%s|traps=%lu\r\n", VARIANT, ( unsigned long ) traps );
    for( ; ; )
    {
        vTaskDelay( 1000 );
    }
}
