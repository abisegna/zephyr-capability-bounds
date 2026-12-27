/* Common workload for defense-overhead measurements. Deterministic under QEMU icount. */
#include <zephyr/kernel.h>
#include <string.h>

#define N_COMPUTE 2000
#define N_KOBJ    2000
#define N_PING    1000
#ifdef CONFIG_USERSPACE
#define TFLAGS K_USER
#else
#define TFLAGS 0
#endif
#ifndef CONFIG_QEMU_ICOUNT_SHIFT
#define CONFIG_QEMU_ICOUNT_SHIFT -1
#endif

K_SEM_DEFINE(sem_a, 0, 1); K_SEM_DEFINE(sem_b, 0, 1); K_SEM_DEFINE(sem_l, 1, 1); K_SEM_DEFINE(done, 0, 2);
K_THREAD_STACK_DEFINE(st1, 4096); K_THREAD_STACK_DEFINE(st2, 4096);
static struct k_thread t1, t2;

static __noinline uint32_t work_once(uint32_t seed)
{
	uint8_t in[64], out[64]; uint32_t crc = seed;

	for (int i = 0; i < 64; i++) { in[i] = (uint8_t)(seed + i); }
	memcpy(out, in, sizeof(out));
	for (int i = 0; i < 64; i++) { crc = (crc << 5) + crc + out[i]; }
	return crc;
}
static void w_compute(void *d, void *b, void *c)
{
	volatile uint32_t acc = 0;

	for (uint32_t i = 0; i < N_COMPUTE; i++) { acc += work_once(i); }
	k_sem_give(d);
}
/* No libc: array fill and checksum; the empty asm stops the compiler from turning the loops into memset/memcpy calls. */
static __noinline uint32_t loop_once(uint32_t seed)
{
	uint8_t a[64], b[64]; uint32_t crc = seed;

	for (int i = 0; i < 64; i++) { a[i] = (uint8_t)(seed + i); __asm__ volatile(""); }
	for (int i = 0; i < 64; i++) { b[i] = a[i]; __asm__ volatile(""); }
	for (int i = 0; i < 64; i++) { crc = (crc << 5) + crc + b[i]; }
	return crc;
}
static void w_loop(void *d, void *b, void *c)
{
	volatile uint32_t acc = 0;

	for (uint32_t i = 0; i < N_COMPUTE; i++) { acc += loop_once(i); }
	k_sem_give(d);
}
/* Pointer-heavy: build and walk a 64-node linked list. */
struct node { struct node *next; uint32_t v; };
static __noinline uint32_t list_once(uint32_t seed)
{
	struct node n[64]; uint32_t sum = 0;

	for (int i = 0; i < 64; i++) { n[i].v = seed + i; n[i].next = (i < 63) ? &n[i + 1] : NULL; __asm__ volatile(""); }
	for (struct node *p = &n[0]; p != NULL; p = p->next) { sum += p->v; }
	return sum;
}
static void w_list(void *d, void *b, void *c)
{
	volatile uint32_t acc = 0;

	for (uint32_t i = 0; i < N_COMPUTE; i++) { acc += list_once(i); }
	k_sem_give(d);
}
static void w_kobj(void *d, void *l, void *c)
{
	for (int i = 0; i < N_KOBJ; i++) { k_sem_take(l, K_FOREVER); k_sem_give(l); }
	k_sem_give(d);
}
static void w_ping(void *a, void *b, void *d)
{
	for (int i = 0; i < N_PING; i++) { k_sem_take(a, K_FOREVER); k_sem_give(b); }
	k_sem_give(d);
}
static void w_pong(void *a, void *b, void *d)
{
	for (int i = 0; i < N_PING; i++) { k_sem_give(a); k_sem_take(b, K_FOREVER); }
	k_sem_give(d);
}
static void spawn(struct k_thread *t, k_thread_stack_t *s, k_thread_entry_t fn, void *p1, void *p2, void *p3)
{
	k_thread_create(t, s, 4096, fn, p1, p2, p3, 5, TFLAGS, K_FOREVER);
	k_thread_access_grant(t, &sem_a, &sem_b, &sem_l, &done);
	k_thread_start(t);
}

int main(void)
{
	uint32_t c0, c1, c2, c3, c4, c5;

	c0 = k_cycle_get_32();
	spawn(&t1, st1, w_compute, &done, NULL, NULL); k_sem_take(&done, K_FOREVER); k_thread_join(&t1, K_FOREVER);
	c1 = k_cycle_get_32();
	spawn(&t1, st1, w_kobj, &done, &sem_l, NULL); k_sem_take(&done, K_FOREVER); k_thread_join(&t1, K_FOREVER);
	c2 = k_cycle_get_32();
	spawn(&t1, st1, w_ping, &sem_a, &sem_b, &done); spawn(&t2, st2, w_pong, &sem_a, &sem_b, &done);
	k_sem_take(&done, K_FOREVER); k_sem_take(&done, K_FOREVER); k_thread_join(&t1, K_FOREVER); k_thread_join(&t2, K_FOREVER);
	c3 = k_cycle_get_32();
	spawn(&t1, st1, w_loop, &done, NULL, NULL); k_sem_take(&done, K_FOREVER); k_thread_join(&t1, K_FOREVER);
	c4 = k_cycle_get_32();
	spawn(&t1, st1, w_list, &done, NULL, NULL); k_sem_take(&done, K_FOREVER); k_thread_join(&t1, K_FOREVER);
	c5 = k_cycle_get_32();
	printk("RESULT|compute=%u|kobj=%u|ping=%u|loop=%u|list=%u|hz=%u|shift=%d\n", c1 - c0, c2 - c1, c3 - c2, c4 - c3, c5 - c4,
	       (unsigned int)sys_clock_hw_cycles_per_sec(), CONFIG_QEMU_ICOUNT_SHIFT);
	return 0;
}
