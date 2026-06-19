#include <stdint.h>
#include <stdio.h>
typedef void* TaskHandle_t;
typedef void (*TaskFunction_t)(void*);
typedef unsigned int UBaseType_t;
typedef int BaseType_t;
#define pdTRUE 1

/* External symbol -- linker resolves, compiler cannot inline or eliminate */
extern BaseType_t xTaskCreate(TaskFunction_t, const char*, uint16_t,
                               void*, UBaseType_t, TaskHandle_t*);
extern void vTaskStartScheduler(void);
extern void vTaskDelay(unsigned int);

/* Task entry functions */
void wifi_task_entry(void* p)    { for(;;) vTaskDelay(100); }
void sensor_task_entry(void* p)  { for(;;) vTaskDelay(50);  }
void logger_task_entry(void* p)  { for(;;) vTaskDelay(500); }
void monitor_task_entry(void* p) { for(;;) vTaskDelay(200); }
void backup_task_entry(void* p)  { for(;;) vTaskDelay(300); }

/* SENARYO 1: Wrapper */
__attribute__((noinline))
static void create_task(TaskFunction_t fn, const char* name,
                         uint16_t stack, UBaseType_t prio) {
    TaskHandle_t h = NULL;
    xTaskCreate(fn, name, stack, NULL, prio, &h);
}
void scenario1_wrapper(void) {
    create_task(wifi_task_entry,   "wifi_manager", 2048, 5);
    create_task(sensor_task_entry, "sensor_read",   512, 3);
}

/* SENARYO 2: Const global pointer */
static const char LOGGER_NAME[]  = "data_logger";
static const char MONITOR_NAME[] = "sys_monitor";
void scenario2_const_ptr(void) {
    xTaskCreate(logger_task_entry,  LOGGER_NAME,  1024, NULL, 2, NULL);
    xTaskCreate(monitor_task_entry, MONITOR_NAME,  768, NULL, 4, NULL);
}

/* SCENARIO 3: Dynamic name -- unresolvable at analysis time */
void scenario3_dynamic(int id) {
    char name[16];
    snprintf(name, sizeof(name), "sensor_%d", id);
    xTaskCreate(sensor_task_entry, name, 512, NULL, 3, NULL);
}

/* SCENARIO 4: Conditional creation */
void scenario4_conditional(int enable) {
    xTaskCreate(wifi_task_entry, "wifi_primary", 2048, NULL, 5, NULL);
    if (enable)
        xTaskCreate(backup_task_entry, "wifi_backup", 1024, NULL, 3, NULL);
}

/* SCENARIO 5: Multiple tasks from one function */
void scenario5_multi(void) {
    xTaskCreate(wifi_task_entry,    "net_wifi",    2048, NULL, 5, NULL);
    xTaskCreate(sensor_task_entry,  "net_sensor",   512, NULL, 3, NULL);
    xTaskCreate(logger_task_entry,  "net_logger",  1024, NULL, 2, NULL);
    xTaskCreate(monitor_task_entry, "net_monitor",  768, NULL, 4, NULL);
}

int main(void) {
    scenario1_wrapper();
    scenario2_const_ptr();
    scenario3_dynamic(0);
    scenario4_conditional(1);
    scenario5_multi();
    vTaskStartScheduler();
    return 0;
}
