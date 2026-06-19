/* FreeRTOS task-recovery script for Ghidra.
 *
 * Recovers FreeRTOS task metadata from a stripped or symbol-bearing binary by
 * analyzing xTaskCreate() call sites. For each task it:
 *   - extracts the task name, entry-function pointer, stack depth and priority
 *   - renames the entry function to task_<name>
 *   - adds an end-of-line comment at the call site
 * It also defines the core FreeRTOS data types (ListItem_t, List_t, TCB_t).
 *
 * Two passes are performed:
 *   Pass 1 - direct xTaskCreate() calls with a constant task name.
 *   Pass 2 - calls routed through a user wrapper (e.g. create_task()) that
 *            forwards a constant name from its own caller.
 *
 * Headless usage:
 *   analyzeHeadless <project_dir> <project_name> \
 *     -import firmware.elf \
 *     -postScript FreeRTOSScript.java
 *
 * GUI usage:
 *   Script Manager -> FreeRTOSScript.java -> Run
 *
 * @author  community
 * @category FreeRTOS
 * @menupath Analysis.FreeRTOS Analyzer
 * @toolbar
 */

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.ByteDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.PointerDataType;
import ghidra.program.model.data.QWordDataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.data.WordDataType;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryAccessException;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.PcodeOpAST;
import ghidra.program.model.pcode.Varnode;
import ghidra.program.model.pcode.VarnodeAST;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.util.exception.DuplicateNameException;
import ghidra.util.exception.InvalidInputException;

public class FreeRTOSScript extends GhidraScript {

    // ---- Configuration ----------------------------------------------------

    private static final String LOG_PREFIX = "[FreeRTOS] ";

    /** Maximum task-name length to read (configMAX_TASK_NAME_LEN upper bound). */
    private static final int MAX_TASK_NAME_LEN = 32;

    /** Decompiler timeout per function, in seconds. */
    private static final int DECOMPILE_TIMEOUT = 60;

    /** Max depth when tracing a varnode back to a constant. */
    private static final int MAX_TRACE_DEPTH = 8;

    /** Addresses below this are treated as scalar values, not code pointers. */
    private static final long MIN_VALID_CODE_ADDR = 0x1000L;

    /** Category under which FreeRTOS data types are created. */
    private static final CategoryPath FREERTOS_CATEGORY = new CategoryPath("/FreeRTOS");

    /*
     * xTaskCreate() argument positions, expressed as indices into a high-PCode
     * CALL op's inputs. input[0] is the call target, so arguments begin at 1:
     *   BaseType_t xTaskCreate(
     *       TaskFunction_t pvTaskCode,    // input[1]
     *       const char *   pcName,        // input[2]
     *       uint16_t       usStackDepth,  // input[3]
     *       void *         pvParameters,  // input[4]
     *       UBaseType_t    uxPriority,    // input[5]
     *       TaskHandle_t * pxCreatedTask) // input[6]
     */
    private static final int ARG_TASK_FUNC  = 1;
    private static final int ARG_TASK_NAME  = 2;
    private static final int ARG_STACK_SIZE = 3;
    private static final int ARG_PRIORITY   = 5;

    /*
     * A common user wrapper drops xTaskCreate's pvParameters and pxCreatedTask
     * slots, e.g. create_task(fn, name, stack, prio). Its CALL op therefore
     * keeps func/name/stack at the same indices but shifts priority to 4.
     * These indices are best-effort; an atypical wrapper may report no priority.
     */
    private static final int WRAP_TASK_FUNC  = 1;
    private static final int WRAP_TASK_NAME  = 2;
    private static final int WRAP_STACK_SIZE = 3;
    private static final int WRAP_PRIORITY   = 4;

    /** Functions whose direct call sites are analyzed in pass 1. */
    private static final Set<String> TASK_CREATE_NAMES = new HashSet<String>(Arrays.asList(
        "xTaskCreate", "xTaskCreateStatic",
        "xTaskCreateRestricted", "xTaskCreateRestrictedStatic"
    ));

    /** Symbols whose presence indicates the binary uses FreeRTOS. */
    private static final String[] DETECTION_SYMBOLS = {
        "xTaskCreate", "vTaskDelay", "vTaskStartScheduler",
        "pxCurrentTCB", "xQueueCreate"
    };

    // ---- Shared state -----------------------------------------------------

    private DecompInterface decompiler;

    /** Cache of decompiled functions to avoid re-decompiling the same body. */
    private final Map<Function, HighFunction> decompileCache =
        new HashMap<Function, HighFunction>();

    /** Entry-function addresses already renamed, to avoid duplicate work. */
    private final Set<Address> renamedFunctions = new HashSet<Address>();

    // ---- Entry point ------------------------------------------------------

    @Override
    public void run() throws Exception {
        log("Starting analysis on: " + currentProgram.getName());

        if (!detectFreeRTOS()) {
            warn("No FreeRTOS symbols found. "
                + "Ensure imports are resolved or debug symbols are loaded.");
        }

        defineDataTypes();

        decompiler = new DecompInterface();
        decompiler.openProgram(currentProgram);
        try {
            int direct  = analyzeDirectCalls();
            int wrapped = analyzeWrapperCalls();
            log("Done. " + (direct + wrapped) + " task(s) processed.");
        } finally {
            decompiler.dispose();
        }
    }

    // ---- Detection --------------------------------------------------------

    private boolean detectFreeRTOS() {
        List<String> found = new ArrayList<String>();
        for (String name : DETECTION_SYMBOLS) {
            if (currentProgram.getSymbolTable().getSymbols(name).hasNext()) {
                found.add(name);
            }
        }
        if (found.isEmpty()) {
            return false;
        }
        log("Detected. Found: " + found);
        return true;
    }

    // ---- Data type definitions --------------------------------------------

    private void defineDataTypes() {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        int ptr = currentProgram.getDefaultPointerSize();

        int tx = currentProgram.startTransaction("FreeRTOS: define types");
        try {
            DataType voidPtr = new PointerDataType(VoidDataType.dataType, ptr, dtm);
            DataType uint    = unsignedIntType(ptr);

            StructureDataType listItem = new StructureDataType(FREERTOS_CATEGORY, "ListItem_t", 0);
            listItem.add(uint,    ptr, "xItemValue",  "Ordering value");
            listItem.add(voidPtr, ptr, "pxNext",      "Next item");
            listItem.add(voidPtr, ptr, "pxPrevious",  "Previous item");
            listItem.add(voidPtr, ptr, "pvOwner",     "Owning object");
            listItem.add(voidPtr, ptr, "pxContainer", "Containing list");
            dtm.addDataType(listItem, DataTypeConflictHandler.REPLACE_HANDLER);

            DataType listItemRef = resolveOrFallback(dtm, "ListItem_t", listItem);

            StructureDataType list = new StructureDataType(FREERTOS_CATEGORY, "List_t", 0);
            list.add(uint,        ptr, "uxNumberOfItems", "Item count");
            list.add(voidPtr,     ptr, "pxIndex",         "Current index");
            list.add(listItemRef, -1,  "xListEnd",        "Sentinel");
            dtm.addDataType(list, DataTypeConflictHandler.REPLACE_HANDLER);

            StructureDataType tcb = new StructureDataType(FREERTOS_CATEGORY, "TCB_t", 0);
            tcb.add(new PointerDataType(uint, ptr, dtm), ptr, "pxTopOfStack",      "Stack pointer");
            tcb.add(listItemRef, -1,  "xStateListItem",   "State list membership");
            tcb.add(listItemRef, -1,  "xEventListItem",   "Event list membership");
            tcb.add(uint,        ptr, "uxPriority",        "Task priority");
            tcb.add(new PointerDataType(uint, ptr, dtm), ptr, "pxStack",           "Stack base");
            tcb.add(new ArrayDataType(CharDataType.dataType, 16, 1), -1, "pcTaskName", "Task name");
            tcb.add(uint,        ptr, "uxCriticalNesting", "Critical section depth");
            dtm.addDataType(tcb, DataTypeConflictHandler.REPLACE_HANDLER);

            log("Defined types: ListItem_t, List_t, TCB_t");
        } catch (Exception e) {
            err("Type definition failed: " + e.getMessage());
        } finally {
            currentProgram.endTransaction(tx, true);
        }
    }

    // ---- Pass 1: direct xTaskCreate calls ---------------------------------

    private int analyzeDirectCalls() throws Exception {
        int count = 0;
        for (String symbol : TASK_CREATE_NAMES) {
            Address target = resolveSymbol(symbol);
            if (target == null) {
                continue;
            }
            log("Found symbol: " + symbol + " @ " + target);

            for (Address callSite : callSitesOf(target)) {
                monitor.checkCancelled();
                TaskInfo task = extractTaskInfo(callSite, ARG_TASK_FUNC,
                                                ARG_TASK_NAME, ARG_STACK_SIZE, ARG_PRIORITY);
                if (task == null || task.isEmpty()) {
                    continue;   // unresolved args - pass 2 may recover via wrapper
                }
                applyTask(task, callSite, symbol);
                count++;
            }
        }
        return count;
    }

    // ---- Pass 2: wrapper functions ----------------------------------------

    private int analyzeWrapperCalls() throws Exception {
        Address xTaskCreate = resolveSymbol("xTaskCreate");
        if (xTaskCreate == null) {
            return 0;
        }

        int count = 0;
        for (Function wrapper : findWrappers(xTaskCreate)) {
            log("Wrapper: " + wrapper.getName() + " -> analyzing call sites...");

            for (Address callSite : callSitesOf(wrapper.getEntryPoint())) {
                monitor.checkCancelled();
                // The call to the wrapper is itself a CALL op with the same
                // input layout (input[0] is the call target). Wrapper signatures
                // often omit pvParameters/pxCreatedTask, so priority shifts.
                TaskInfo task = extractTaskInfo(callSite,
                    WRAP_TASK_FUNC, WRAP_TASK_NAME, WRAP_STACK_SIZE, WRAP_PRIORITY);
                if (task == null || task.isEmpty()) {
                    continue;
                }
                applyTask(task, callSite, wrapper.getName() + "->xTaskCreate");
                count++;
            }
        }
        return count;
    }

    /**
     * A function is a genuine wrapper if it calls xTaskCreate with a non-constant
     * pcName (i.e. forwarded from its own parameters). Functions that pass a
     * constant name are direct callers and were already handled in pass 1.
     */
    private Set<Function> findWrappers(Address xTaskCreate) throws Exception {
        Set<Function> wrappers = new HashSet<Function>();
        for (Address callSite : callSitesOf(xTaskCreate)) {
            Function caller = getFunctionContaining(callSite);
            if (caller == null || TASK_CREATE_NAMES.contains(caller.getName())) {
                continue;
            }
            PcodeOpAST call = findCallOp(caller, callSite);
            if (call == null || call.getNumInputs() <= ARG_TASK_NAME) {
                continue;
            }
            if (resolveConstant(call.getInput(ARG_TASK_NAME)) == null) {
                wrappers.add(caller);   // name not constant -> real wrapper
            }
        }
        return wrappers;
    }

    // ---- Task extraction and application ----------------------------------

    /**
     * Extract task metadata from the CALL op at the given call site.
     * Returns null if no CALL op is found.
     */
    private TaskInfo extractTaskInfo(Address callSite, int funcArg, int nameArg,
                                     int stackArg, int prioArg) {
        Function caller = getFunctionContaining(callSite);
        if (caller == null) {
            return null;
        }
        PcodeOpAST call = findCallOp(caller, callSite);
        if (call == null) {
            return null;
        }

        TaskInfo task = new TaskInfo();
        int n = call.getNumInputs();

        if (n > funcArg) {
            Long addr = resolveConstant(call.getInput(funcArg));
            if (addr != null && addr >= MIN_VALID_CODE_ADDR) {
                task.entry = toAddr(addr);
            }
        }
        if (n > nameArg) {
            Long namePtr = resolveConstant(call.getInput(nameArg));
            if (namePtr != null) {
                task.name = readCString(toAddr(namePtr));
            }
        }
        if (n > stackArg) {
            task.stackDepth = resolveConstant(call.getInput(stackArg));
        }
        if (n > prioArg) {
            task.priority = resolveConstant(call.getInput(prioArg));
        }
        return task;
    }

    /** Rename the entry function and annotate the call site for one task. */
    private void applyTask(TaskInfo task, Address callSite, String source) {
        log(String.format("  [%s] %-24s -> %s  stack=%s",
            str(task.priority),
            task.name != null ? "'" + task.name + "'" : "(unnamed)",
            task.entry != null ? task.entry : "?",
            str(task.stackDepth)));

        int tx = currentProgram.startTransaction("FreeRTOS: annotate");
        try {
            renameEntry(task);
            annotate(callSite, source, task);
        } finally {
            currentProgram.endTransaction(tx, true);
        }
    }

    private void renameEntry(TaskInfo task) {
        if (task.entry == null || task.name == null
                || renamedFunctions.contains(task.entry)) {
            return;
        }
        Function entry = getFunctionAt(task.entry);
        if (entry == null) {
            return;
        }
        String newName = "task_" + sanitize(task.name);
        try {
            entry.setName(newName, SourceType.ANALYSIS);
            renamedFunctions.add(task.entry);
            log("  Renamed -> " + newName);
        } catch (DuplicateNameException e) {
            err("  Duplicate name: " + newName);
        } catch (InvalidInputException e) {
            err("  Invalid name: " + e.getMessage());
        }
    }

    private void annotate(Address callSite, String source, TaskInfo task) {
        CodeUnit cu = currentProgram.getListing().getCodeUnitAt(callSite);
        if (cu != null) {
            cu.setComment(CommentType.EOL, String.format("%s: '%s'  prio=%s  stack=%s",
                source,
                task.name != null ? task.name : "?",
                str(task.priority), str(task.stackDepth)));
        }
    }

    // ---- PCode / decompiler helpers ---------------------------------------

    /** Return the decompiled HighFunction for a function, using the cache. */
    private HighFunction highFunctionOf(Function function) {
        HighFunction cached = decompileCache.get(function);
        if (cached != null) {
            return cached;
        }
        DecompileResults result =
            decompiler.decompileFunction(function, DECOMPILE_TIMEOUT, monitor);
        if (result == null || !result.decompileCompleted()) {
            return null;
        }
        HighFunction hf = result.getHighFunction();
        if (hf != null) {
            decompileCache.put(function, hf);
        }
        return hf;
    }

    /** Find the CALL / CALLIND PCode op at a specific address. */
    private PcodeOpAST findCallOp(Function caller, Address callSite) {
        HighFunction hf = highFunctionOf(caller);
        if (hf == null) {
            return null;
        }
        Iterator<PcodeOpAST> ops = hf.getPcodeOps(callSite);
        while (ops.hasNext()) {
            PcodeOpAST op = ops.next();
            if (op.getOpcode() == PcodeOp.CALL || op.getOpcode() == PcodeOp.CALLIND) {
                return op;
            }
        }
        return null;
    }

    /**
     * Trace a varnode back to its underlying constant, following copy/cast/
     * extend chains. Returns null if the value is not a compile-time constant.
     */
    private Long resolveConstant(Varnode vn) {
        return resolveConstant(vn, 0);
    }

    private Long resolveConstant(Varnode vn, int depth) {
        if (vn == null || depth > MAX_TRACE_DEPTH) {
            return null;
        }
        if (vn.isConstant()) {
            return vn.getOffset();
        }
        if (vn.isAddress()) {
            return vn.getAddress().getOffset();
        }
        if (!(vn instanceof VarnodeAST)) {
            return null;
        }
        PcodeOp def = ((VarnodeAST) vn).getDef();
        if (def == null) {
            return null;
        }
        int in = def.getNumInputs();
        switch (def.getOpcode()) {
            case PcodeOp.COPY:
            case PcodeOp.CAST:
            case PcodeOp.INT_ZEXT:
            case PcodeOp.INT_SEXT:
                return in > 0 ? resolveConstant(def.getInput(0), depth + 1) : null;
            case PcodeOp.PTRSUB:
            case PcodeOp.LOAD:
                return in > 1 ? resolveConstant(def.getInput(1), depth + 1) : null;
            default:
                return null;
        }
    }

    // ---- Memory / symbol helpers ------------------------------------------

    private Address resolveSymbol(String name) {
        SymbolIterator it = currentProgram.getSymbolTable().getSymbols(name);
        return it.hasNext() ? it.next().getAddress() : null;
    }

    /** Collect all addresses that reference the given target. */
    private List<Address> callSitesOf(Address target) {
        List<Address> sites = new ArrayList<Address>();
        ReferenceIterator refs =
            currentProgram.getReferenceManager().getReferencesTo(target);
        while (refs.hasNext()) {
            Reference ref = refs.next();
            sites.add(ref.getFromAddress());
        }
        return sites;
    }

    /** Read a printable, null-terminated ASCII string, or null if invalid. */
    private String readCString(Address addr) {
        if (addr == null) {
            return null;
        }
        byte[] buf = new byte[MAX_TASK_NAME_LEN];
        try {
            currentProgram.getMemory().getBytes(addr, buf);
        } catch (MemoryAccessException e) {
            return null;
        }
        int len = 0;
        while (len < buf.length && buf[len] != 0) {
            if (buf[len] < 0x20 || buf[len] > 0x7E) {
                return null;   // non-printable -> not a real name
            }
            len++;
        }
        return len > 0 ? new String(buf, 0, len, StandardCharsets.US_ASCII) : null;
    }

    // ---- Small utilities --------------------------------------------------

    /** Convert a task name into a valid identifier suffix. */
    private static String sanitize(String name) {
        String s = name.replaceAll("[^A-Za-z0-9_]", "_").replaceAll("_+", "_");
        if (s.startsWith("_")) {
            s = s.substring(1);
        }
        if (s.endsWith("_")) {
            s = s.substring(0, s.length() - 1);
        }
        return s.isEmpty() ? "unnamed" : s;
    }

    private static DataType unsignedIntType(int size) {
        if (size == 1) return ByteDataType.dataType;
        if (size == 2) return WordDataType.dataType;
        if (size == 8) return QWordDataType.dataType;
        return DWordDataType.dataType;
    }

    private static DataType resolveOrFallback(DataTypeManager dtm, String name,
                                              DataType fallback) {
        DataType dt = dtm.getDataType(FREERTOS_CATEGORY, name);
        return dt != null ? dt : fallback;
    }

    private static String str(Long value) {
        return value != null ? value.toString() : "?";
    }

    private void log(String msg)  { println(LOG_PREFIX + msg); }
    private void warn(String msg) { printerr(LOG_PREFIX + "WARNING: " + msg); }
    private void err(String msg)  { printerr(LOG_PREFIX + msg); }

    // ---- Value object -----------------------------------------------------

    /** Metadata recovered from a single task-creation call. */
    private static final class TaskInfo {
        Address entry;
        String  name;
        Long    stackDepth;
        Long    priority;

        boolean isEmpty() {
            return entry == null && name == null;
        }
    }
}
