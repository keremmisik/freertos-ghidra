package freertosghidra;

import ghidra.program.model.address.Address;

/**
 * Holds information extracted from a single xTaskCreate call site.
 */
public class TaskInfo {

    /** Address of the xTaskCreate / xTaskCreateStatic call instruction. */
    public Address callSite;

    /** Name of the function that contains the call. */
    public String callerName;

    /** Address of the task entry function (first argument to xTaskCreate). */
    public Address taskFuncAddr;

    /** Task name string extracted from the pcName argument. Null if not resolvable. */
    public String taskName;

    /** Stack depth in words (third argument). Null if not a compile-time constant. */
    public Long stackDepth;

    /** Task priority (fifth argument, uxPriority). Null if not a compile-time constant. */
    public Long priority;

    @Override
    public String toString() {
        return String.format("TaskInfo{name='%s', func=%s, prio=%s, stack=%s, caller=%s}",
            taskName, taskFuncAddr, priority, stackDepth, callerName);
    }
}
