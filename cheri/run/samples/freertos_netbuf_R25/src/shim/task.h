/* Shim: the scheduler calls of heap_4.c do nothing in this single-thread program. */
#ifndef SHIM_TASK_H
#define SHIM_TASK_H
static inline void vTaskSuspendAll(void) { }
static inline BaseType_t xTaskResumeAll(void) { return 0; }
#define taskENTER_CRITICAL()
#define taskEXIT_CRITICAL()
#endif
