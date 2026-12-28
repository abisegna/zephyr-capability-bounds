/*
 * R27. Network buffers of FreeRTOS-Plus-TCP on CHERI FreeRTOS (CTSRD), pure-capability build, RISC-V-Generic demo on the
 * QEMU virt machine. The task asks pxGetNetworkBufferWithDescriptor() of the demo (BufferAllocation_2.c, unmodified) for
 * buffers of three sizes, prints the bounds of the capability pucEthernetBuffer, writes inside it and past its end.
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
    /* Skip the faulting instruction: 2 bytes if compressed, 4 otherwise. */
    frame[ 0 ] = ( uintptr_t ) ( ( char * ) frame[ 0 ] + ( ( ( *( uint16_t * ) mepcc ) & 3U ) == 3U ? 4 : 2 ) );
    /* Non-zero: the port then restores the task from its saved frame; with zero it stops at a breakpoint. */
    return 1;
}

static void access( const char * what, size_t n, volatile uint8_t * p, long off )
{
    unsigned long before = traps;

    trap_cause = trap_tval = trap_epc = 0;
    p[ off ] = 0x5a;
    printf( "ACCESS|n=%u|%s|offset=%ld|outcome=%s|mcause=%lx|mtval=%lx|cheri_cause=%lx|mepc=%lx\r\n", ( unsigned ) n, what, off,
            traps == before ? "completes" : "trap", ( unsigned long ) trap_cause, ( unsigned long ) trap_tval,
            ( unsigned long ) ( trap_tval & 0x1f ), ( unsigned long ) trap_epc );
}

void main_netbuf( void * arg )
{
    static const size_t sizes[] = { 64, 256, 1500 };
    NetworkBufferDescriptor_t * a, * b;

    ( void ) arg;
    for( int i = 0; i < 64; i++ )
    {
        vPortSetExceptionHandler( i, on_exception );
    }
    printf( "START|netbuf_R27|ipBUFFER_PADDING=%u|sizeof_size_t=%u|init=%d\r\n", ( unsigned ) ipBUFFER_PADDING,
            ( unsigned ) sizeof( size_t ), ( int ) xNetworkBuffersInitialise() );

    for( unsigned k = 0; k < sizeof( sizes ) / sizeof( sizes[ 0 ] ); k++ )
    {
        size_t n = sizes[ k ];

        a = pxGetNetworkBufferWithDescriptor( n, 0 );
        b = pxGetNetworkBufferWithDescriptor( n, 0 );
        if( ( a == NULL ) || ( b == NULL ) )
        {
            printf( "FAIL|n=%u|no buffer\r\n", ( unsigned ) n );
            continue;
        }
        {
            uint8_t * p = a->pucEthernetBuffer;
            unsigned long base = __builtin_cheri_base_get( p ), len = __builtin_cheri_length_get( p ),
                          addr = __builtin_cheri_address_get( p );
            long end = ( long ) ( base + len - addr ); /* first offset past the capability */

            printf( "BUF|n=%u|tag=%d|address=%lx|base=%lx|length=%lu|before_pointer=%lu|after_pointer=%ld|xDataLength=%u|next_buffer_at=%ld\r\n",
                    ( unsigned ) n, ( int ) __builtin_cheri_tag_get( p ), addr, base, len, addr - base, end,
                    ( unsigned ) a->xDataLength,
                    ( long ) ( __builtin_cheri_address_get( b->pucEthernetBuffer ) - addr ) );
            access( "last requested byte", n, p, ( long ) n - 1 );
            access( "first byte past the request", n, p, ( long ) n );
            access( "last byte of the capability", n, p, end - 1 );
            access( "first byte past the capability", n, p, end );
            access( "first byte of the next buffer", n, p, ( long ) ( __builtin_cheri_address_get( b->pucEthernetBuffer ) - addr ) );
            access( "one byte before the capability", n, p, -( long ) ( addr - base ) - 1 );
        }
        vReleaseNetworkBufferAndDescriptor( a );
        vReleaseNetworkBufferAndDescriptor( b );
    }
    printf( "DONE|netbuf_R27|traps=%lu\r\n", ( unsigned long ) traps );
    for( ; ; )
    {
        vTaskDelay( 1000 );
    }
}
