/* ###
 * FreeRTOS Analyzer -- Ghidra Extension
 *
 * Detects FreeRTOS tasks via xTaskCreate/xTaskCreateStatic call sites,
 * extracts task names from string arguments, renames entry functions,
 * defines TCB_t / List_t / ListItem_t / QueueDefinition_t data types,
 * and annotates queue/semaphore creation call sites.
 *
 * Runs automatically as part of Ghidra's analysis pipeline.
 * Can also be invoked manually: Analysis -> Analyze All / One Shot.
 *
 * Author : community
 * License: Apache 2.0
 */
package freertosghidra;

import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.services.AbstractAnalyzer;
import ghidra.app.services.AnalysisPriority;
import ghidra.app.services.AnalyzerType;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.pcode.VarnodeAST;
import ghidra.program.model.symbol.*;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.util.exception.CancelledException;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;
import ghidra.util.task.TaskMonitor;

public class FreeRTOSAnalyzer extends AbstractAnalyzer {

    // -----------------------------------------------------------------------
    // Constants
    // -----------------------------------------------------------------------

    private static final String NAME = "FreeRTOS Analyzer";
    private static final String DESC =
        "RTOS-aware analysis for FreeRTOS firmware. Detects tasks, defines " +
        "TCB_t/List_t structs, renames task entry functions, and annotates " +
        "xTaskCreate / xQueueCreate / xSemaphoreCreate call sites.";

    /** xTaskCreate argument indices in High PCode CALL inputs.
     *  input[0] = callee address, so arguments start at index 1. */
    private static final int ARG_TASK_FUNC  = 1;   // pvTaskCode
    private static final int ARG_TASK_NAME  = 2;   // pcName
    private static final int ARG_STACK_SIZE = 3;   // usStackDepth
    private static final int ARG_PARAMS     = 4;   // pvParameters
    private static final int ARG_PRIORITY   = 5;   // uxPriority

    private static final int TASK_NAME_MAX  = 32;
    private static final int DECOMPILE_TIMEOUT_SEC = 60;

    /** Addresses below this are treated as scalar values, not code pointers. */
    private static final long MIN_VALID_CODE_ADDR = 0x1000L;

    private static final Set<String> TASK_CREATE_NAMES = Set.of(
        "xTaskCreate", "xTaskCreateStatic", "xTaskCreateRestricted",
        "xTaskCreateRestrictedStatic"
    );

    private static final Set<String> QUEUE_CREATE_NAMES = Set.of(
        "xQueueCreate", "xQueueCreateStatic",
        "xQueueGenericCreate", "xQueueGenericCreateStatic"
    );

    private static final Set<String> SEM_CREATE_NAMES = Set.of(
        "xSemaphoreCreateBinary",        "xSemaphoreCreateBinaryStatic",
        "xSemaphoreCreateMutex",         "xSemaphoreCreateMutexStatic",
        "xSemaphoreCreateRecursiveMutex","xSemaphoreCreateRecursiveMutexStatic",
        "xSemaphoreCreateCounting",      "xSemaphoreCreateCountingStatic"
    );

    /** Union of all known FreeRTOS symbols -- used for detection. */
    private static final Set<String> ALL_RTOS_SYMBOLS;
    static {
        Set<String> s = new HashSet<>();
        s.addAll(TASK_CREATE_NAMES);
        s.addAll(QUEUE_CREATE_NAMES);
        s.addAll(SEM_CREATE_NAMES);
        s.addAll(Set.of(
            "vTaskDelay", "vTaskDelayUntil", "vTaskSuspend", "vTaskResume",
            "vTaskStartScheduler", "xTaskGetCurrentTaskHandle", "pxCurrentTCB"
        ));
        ALL_RTOS_SYMBOLS = Collections.unmodifiableSet(s);
    }

    private static final CategoryPath CATEGORY = new CategoryPath("/FreeRTOS");

    // -----------------------------------------------------------------------
    // Constructor
    // -----------------------------------------------------------------------

    public FreeRTOSAnalyzer() {
        super(NAME, DESC, AnalyzerType.FUNCTION_ANALYZER);
        // Run after data-type propagation so the decompiler has mature results;
        // resolving constant function pointers requires completed analysis.
        setPriority(AnalysisPriority.DATA_TYPE_PROPOGATION.after());
        setDefaultEnablement(false);   // user opts in explicitly
        setSupportsOneTimeAnalysis();
    }

    // -----------------------------------------------------------------------
    // AbstractAnalyzer overrides
    // -----------------------------------------------------------------------

    @Override
    public boolean canAnalyze(Program program) {
        // Only proceed when at least one FreeRTOS symbol is present
        SymbolTable st = program.getSymbolTable();
        for (String sym : ALL_RTOS_SYMBOLS) {
            if (st.getSymbols(sym).hasNext()) {
                return true;
            }
        }
        return false;
    }

    @Override
    public boolean added(Program program, AddressSetView set,
                         TaskMonitor monitor, MessageLog log)
            throws CancelledException {

        monitor.setMessage("FreeRTOS: starting analysis...");
        log.appendMsg(NAME, "Starting analysis");

        // 1. Define data types
        monitor.setMessage("FreeRTOS: defining data types...");
        defineDataTypes(program, log);

        // 2. Analyze xTaskCreate call sites
        monitor.setMessage("FreeRTOS: analyzing task creation calls...");
        int taskCount = analyzeTaskCreateCalls(program, monitor, log);

        // 3. Annotate queue / semaphore call sites
        monitor.setMessage("FreeRTOS: annotating queue/semaphore calls...");
        int queueCount = annotateCallSites(program, QUEUE_CREATE_NAMES, "Queue", log);
        int semCount   = annotateCallSites(program, SEM_CREATE_NAMES,   "Semaphore", log);

        log.appendMsg(NAME,
            String.format("Done. Tasks: %d, Queues: %d, Semaphores: %d",
                          taskCount, queueCount, semCount));
        return true;
    }

    // -----------------------------------------------------------------------
    // Data type definitions
    // -----------------------------------------------------------------------

    private void defineDataTypes(Program program, MessageLog log) {
        DataTypeManager dtm = program.getDataTypeManager();
        int ptrSize = program.getDefaultPointerSize();

        try {
            // ---- ListItem_t ----
            StructureDataType listItem = new StructureDataType(CATEGORY, "ListItem_t", 0);
            listItem.add(uintType(ptrSize),       ptrSize, "xItemValue",  "Ordering value");
            listItem.add(ptr(dtm, VoidDataType.dataType, ptrSize), ptrSize, "pxNext",      "Next item");
            listItem.add(ptr(dtm, VoidDataType.dataType, ptrSize), ptrSize, "pxPrevious",  "Previous item");
            listItem.add(ptr(dtm, VoidDataType.dataType, ptrSize), ptrSize, "pvOwner",     "Owning object");
            listItem.add(ptr(dtm, VoidDataType.dataType, ptrSize), ptrSize, "pxContainer", "Containing list");
            dtm.addDataType(listItem, DataTypeConflictHandler.REPLACE_HANDLER);

            // ---- List_t ----
            DataType listItemRef = dtm.getDataType(CATEGORY, "ListItem_t");
            StructureDataType list = new StructureDataType(CATEGORY, "List_t", 0);
            list.add(uintType(ptrSize),       ptrSize, "uxNumberOfItems", "Item count");
            list.add(ptr(dtm, VoidDataType.dataType, ptrSize), ptrSize, "pxIndex", "Current index");
            list.add(listItemRef != null ? listItemRef : listItem, -1, "xListEnd", "Sentinel list end");
            dtm.addDataType(list, DataTypeConflictHandler.REPLACE_HANDLER);

            // ---- TCB_t ----
            DataType listItemRefFinal = dtm.getDataType(CATEGORY, "ListItem_t");
            if (listItemRefFinal == null) listItemRefFinal = listItem;

            StructureDataType tcb = new StructureDataType(CATEGORY, "TCB_t", 0);
            tcb.add(ptr(dtm, uintType(ptrSize), ptrSize), ptrSize, "pxTopOfStack",    "Stack pointer");
            tcb.add(listItemRefFinal, -1, "xStateListItem",  "State list membership");
            tcb.add(listItemRefFinal, -1, "xEventListItem",  "Event list membership");
            tcb.add(uintType(ptrSize),    ptrSize, "uxPriority",      "Task priority");
            tcb.add(ptr(dtm, uintType(ptrSize), ptrSize), ptrSize, "pxStack", "Stack base");
            tcb.add(new ArrayDataType(CharDataType.dataType, 16, 1), -1, "pcTaskName", "Task name string");
            tcb.add(uintType(ptrSize),    ptrSize, "uxCriticalNesting", "Critical section depth");
            dtm.addDataType(tcb, DataTypeConflictHandler.REPLACE_HANDLER);

            // ---- QueueDefinition_t ----
            DataType charPtr = ptr(dtm, CharDataType.dataType, ptrSize);
            StructureDataType queue = new StructureDataType(CATEGORY, "QueueDefinition_t", 0);
            queue.add(charPtr,          ptrSize, "pcHead",            "Storage start");
            queue.add(charPtr,          ptrSize, "pcWriteTo",         "Next write position");
            queue.add(uintType(ptrSize), ptrSize, "uxMessagesWaiting","Queued items");
            queue.add(uintType(ptrSize), ptrSize, "uxLength",          "Max items");
            queue.add(uintType(ptrSize), ptrSize, "uxItemSize",         "Item size in bytes");
            dtm.addDataType(queue, DataTypeConflictHandler.REPLACE_HANDLER);

            log.appendMsg(NAME, "Data types defined: ListItem_t, List_t, TCB_t, QueueDefinition_t");

        } catch (Exception e) {
            log.appendException(e);
        }
    }

    // -----------------------------------------------------------------------
    // xTaskCreate call-site analysis
    // -----------------------------------------------------------------------

    private int analyzeTaskCreateCalls(Program program, TaskMonitor monitor,
                                        MessageLog log) throws CancelledException {
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(program);

        Set<Address> renamedFunctions = new HashSet<>();
        int taskCount = 0;

        try {
            for (String symName : TASK_CREATE_NAMES) {
                monitor.checkCancelled();
                Address targetAddr = resolveSymbolAddress(program, symName);
                if (targetAddr == null) continue;

                log.appendMsg(NAME, "Found symbol: " + symName + " @ " + targetAddr);

                ReferenceIterator refs =
                    program.getReferenceManager().getReferencesTo(targetAddr);

                while (refs.hasNext()) {
                    monitor.checkCancelled();
                    Reference ref = refs.next();
                    Address callSite = ref.getFromAddress();

                    Function caller = program.getFunctionManager()
                                             .getFunctionContaining(callSite);
                    if (caller == null) continue;

                    TaskInfo info = extractTaskInfo(
                        program, decomp, caller, callSite, symName, log);
                    if (info == null) continue;

                    taskCount++;

                    // Rename the task entry function
                    if (info.taskFuncAddr != null && info.taskName != null
                            && !renamedFunctions.contains(info.taskFuncAddr)) {
                        renameTaskFunction(program, info, log);
                        renamedFunctions.add(info.taskFuncAddr);
                    }

                    // Annotate call site with EOL comment
                    annotateCallSite(program, callSite,
                        String.format("%s: '%s'  prio=%s  stack=%s",
                            symName,
                            info.taskName != null ? info.taskName : "?",
                            info.priority != null ? info.priority : "?",
                            info.stackDepth != null ? info.stackDepth : "?"));

                    log.appendMsg(NAME, String.format(
                        "  Task %-24s  func=%s  prio=%s",
                        info.taskName != null ? "'" + info.taskName + "'" : "(unnamed)",
                        info.taskFuncAddr != null ? info.taskFuncAddr : "?",
                        info.priority != null ? info.priority : "?"));
                }
            }
        } finally {
            decomp.dispose();
        }

        return taskCount;
    }

    /** Decompile the caller function and extract task arguments from the CALL
     *  PCode op at the given call site address. */
    private TaskInfo extractTaskInfo(Program program, DecompInterface decomp,
                                     Function caller, Address callSite,
                                     String symName, MessageLog log) {
        DecompileResults result =
            decomp.decompileFunction(caller, DECOMPILE_TIMEOUT_SEC, null);

        if (result == null || !result.decompileCompleted()) {
            log.appendMsg(NAME, "  Decompile failed for: " + caller.getName());
            return null;
        }

        HighFunction hf = result.getHighFunction();
        if (hf == null) return null;

        // Find the CALL pcode op at this address
        Iterator<PcodeOpAST> ops = hf.getPcodeOps(callSite);
        while (ops.hasNext()) {
            PcodeOpAST op = ops.next();
            int opcode = op.getOpcode();
            if (opcode != PcodeOp.CALL && opcode != PcodeOp.CALLIND) continue;

            int numInputs = op.getNumInputs();
            TaskInfo info = new TaskInfo();
            info.callSite = callSite;
            info.callerName = caller.getName();

            // ARG_TASK_FUNC  = input[1]
            if (numInputs > ARG_TASK_FUNC) {
                Long addr = resolveConstant(op.getInput(ARG_TASK_FUNC));
                // Reject null and small scalar values that are not code pointers
                if (addr != null && addr >= MIN_VALID_CODE_ADDR) {
                    info.taskFuncAddr =
                        program.getAddressFactory().getDefaultAddressSpace().getAddress(addr);
                }
            }

            // ARG_TASK_NAME  = input[2] -- pointer to string literal
            if (numInputs > ARG_TASK_NAME) {
                Long namePtr = resolveConstant(op.getInput(ARG_TASK_NAME));
                if (namePtr != null) {
                    Address na = program.getAddressFactory()
                                       .getDefaultAddressSpace().getAddress(namePtr);
                    info.taskName = readCString(program.getMemory(), na);
                }
            }

            // ARG_STACK_SIZE = input[3]
            if (numInputs > ARG_STACK_SIZE) {
                info.stackDepth = resolveConstant(op.getInput(ARG_STACK_SIZE));
            }

            // ARG_PRIORITY   = input[5]
            if (numInputs > ARG_PRIORITY) {
                info.priority = resolveConstant(op.getInput(ARG_PRIORITY));
            }

            return info;
        }

        return null;
    }

    // -----------------------------------------------------------------------
    // Queue / semaphore annotation (no argument extraction needed)
    // -----------------------------------------------------------------------

    private int annotateCallSites(Program program, Set<String> symNames,
                                   String label, MessageLog log) {
        int count = 0;
        for (String symName : symNames) {
            Address targetAddr = resolveSymbolAddress(program, symName);
            if (targetAddr == null) continue;

            ReferenceIterator refs =
                program.getReferenceManager().getReferencesTo(targetAddr);
            while (refs.hasNext()) {
                annotateCallSite(program, refs.next().getFromAddress(),
                    label + ": " + symName + "()");
                count++;
            }
        }
        return count;
    }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    /** Rename a task entry function to task_<safeName>. */
    private void renameTaskFunction(Program program, TaskInfo info, MessageLog log) {
        Function f = program.getFunctionManager().getFunctionAt(info.taskFuncAddr);
        if (f == null) return;

        String safeName = info.taskName
            .replaceAll("[^A-Za-z0-9_]", "_")   // sanitize
            .replaceAll("_+", "_")                // collapse runs
            .replaceAll("^_|_$", "");             // trim leading/trailing

        String newName = "task_" + safeName;
        try {
            f.setName(newName, SourceType.ANALYSIS);
            log.appendMsg(NAME, "  Renamed " + f.getName() + " -> " + newName);
        } catch (DuplicateNameException | InvalidInputException e) {
            log.appendMsg(NAME, "  Rename failed for " + f.getName() + ": " + e.getMessage());
        }
    }

    /** Add an end-of-line comment at the given address. */
    private void annotateCallSite(Program program, Address addr, String text) {
        Listing listing = program.getListing();
        CodeUnit cu = listing.getCodeUnitAt(addr);
        if (cu != null) {
            cu.setComment(CommentType.EOL, text);
        }
    }

    /** Return the first address for a named symbol, or null if not found. */
    private Address resolveSymbolAddress(Program program, String name) {
        SymbolIterator it = program.getSymbolTable().getSymbols(name);
        return it.hasNext() ? it.next().getAddress() : null;
    }

    /**
     * Recursively trace back through copy/cast/zext PCode ops to find the
     * underlying constant value of a varnode.
     * Returns null if the varnode is not constant-foldable.
     */
    private Long resolveConstant(Varnode varnode) {
        return resolveConstant(varnode, 0);
    }

    private Long resolveConstant(Varnode varnode, int depth) {
        if (varnode == null || depth > 8) return null;

        // Direct constant (value stored as offset in "constant" space)
        if (varnode.isConstant()) return varnode.getOffset();

        // Address-space varnode (e.g. ROM pointer in const_ptr representation)
        if (varnode.isAddress()) return varnode.getAddress().getOffset();

        // Try to follow the defining PCode op
        if (varnode instanceof VarnodeAST) {
            PcodeOp def = ((VarnodeAST) varnode).getDef();
            if (def != null) {
                int numInputs = def.getNumInputs();
                switch (def.getOpcode()) {
                    case PcodeOp.COPY:
                    case PcodeOp.CAST:
                    case PcodeOp.INT_ZEXT:
                    case PcodeOp.INT_SEXT:
                        return numInputs > 0
                            ? resolveConstant(def.getInput(0), depth + 1) : null;
                    case PcodeOp.PTRSUB:
                    case PcodeOp.LOAD:
                        // PTRSUB base+offset and LOAD addr both carry the
                        // constant pointer in input[1].
                        return numInputs > 1
                            ? resolveConstant(def.getInput(1), depth + 1) : null;
                    default:
                        break;
                }
            }
        }

        return null;
    }

    /**
     * Read a null-terminated ASCII string from program memory.
     * Returns null if the address is invalid or the content is not printable ASCII.
     */
    private String readCString(Memory memory, Address addr) {
        if (addr == null) return null;
        byte[] buf = new byte[TASK_NAME_MAX];
        try {
            memory.getBytes(addr, buf);
        } catch (MemoryAccessException e) {
            return null;
        }

        int len = 0;
        while (len < buf.length && buf[len] != 0) {
            if (buf[len] < 0x20 || buf[len] > 0x7E) return null; // non-printable
            len++;
        }
        if (len == 0) return null;

        return new String(buf, 0, len, StandardCharsets.US_ASCII);
    }

    // ---- Type construction helpers ----------------------------------------

    private static DataType uintType(int size) {
        return switch (size) {
            case 1 -> ByteDataType.dataType;
            case 2 -> WordDataType.dataType;
            case 8 -> QWordDataType.dataType;
            default -> DWordDataType.dataType;
        };
    }

    private static DataType ptr(DataTypeManager dtm, DataType pointee, int ptrSize) {
        return new PointerDataType(pointee, ptrSize, dtm);
    }
}