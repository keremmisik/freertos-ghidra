#include <stdlib.h>
typedef void* TaskHandle_t;
typedef void (*TaskFunction_t)(void*);
typedef int BaseType_t;

BaseType_t xTaskCreate(TaskFunction_t fn, const char* name,
    unsigned short stack, void* params, unsigned int prio, TaskHandle_t* handle) {
    (void)fn; (void)name; (void)stack; (void)params; (void)prio;
    if (handle) *handle = malloc(64);
    return 1;
}
void vTaskStartScheduler(void) { for(;;); }
void vTaskDelay(unsigned int t) { (void)t; }
