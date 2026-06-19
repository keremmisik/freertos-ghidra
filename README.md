# freertos-ghidra

Ghidra tooling that brings **FreeRTOS-aware static analysis** to any binary —
stripped or not. It recovers task metadata from `xTaskCreate` call sites,
renames entry functions, defines the core FreeRTOS data types, and annotates
every creation call.

Ships as **two interchangeable forms**: a standalone script (full feature set,
no build step) and a Ghidra Extension/Analyzer (auto-runs during analysis,
core feature set). See [Installation](#installation) for the difference.

> **Tested on Ghidra 12.1.2 · Java 21 · x86-64 binaries**

---

## Features

| Feature | Script | Extension |
|---|---|---|
| **Task recovery** — name, entry address, stack depth, priority from `xTaskCreate` / `xTaskCreateStatic` | ✅ | ✅ |
| **Automatic rename** — `sub_XXXXXXXX` → `task_<name>` | ✅ | ✅ |
| **Call-site annotation** — EOL comment with full task metadata | ✅ | ✅ |
| **Data type injection** — `TCB_t`, `List_t`, `ListItem_t` under `/FreeRTOS` | ✅ | ✅ |
| **Wrapper detection** — tasks created through a helper (e.g. `create_task()`) | ✅ | — |
| **Auto-run** — fires automatically during `Analysis -> Auto Analyze` | — | ✅ |
| **Headless support** — usable in `analyzeHeadless` pipelines | ✅ | ✅ |

Use the **script** for maximum coverage on a single binary. Use the
**extension** when you want FreeRTOS analysis to run automatically every time
you import a binary, and don't need wrapper-function detection.

---

## How it works

Ghidra's decompiler represents every `xTaskCreate` call as a high-PCode `CALL`
operation whose inputs map directly to the C arguments:

```
CALL  <xTaskCreate>,  pvTaskCode,   pcName,   usStackDepth,  pvParameters,  uxPriority,  ...
       input[0]        input[1]     input[2]   input[3]        input[4]       input[5]
```

The script reads each input varnode and traces it back to its underlying
constant through `COPY` / `CAST` / `INT_ZEXT` / `PTRSUB` chains
(`resolveConstant`). When a constant pointer is found for `pcName`, it reads
the null-terminated string directly from program memory.

The **script** performs two passes for broad coverage:

1. **Direct pass** — analyzes every call site that references `xTaskCreate`
   with a compile-time-constant task name.
2. **Wrapper pass** — detects helper functions that forward a non-constant name
   to `xTaskCreate` (i.e. they receive the name from *their own* caller).
   Those callers are then analyzed to recover the original literal name.

The **extension** runs only the direct pass — see
[Known limitations](#known-limitations).

Dynamic task names built at runtime (e.g. via `snprintf`) are logged as
`(unnamed)` — an expected limitation of static analysis.

---

## Verified test scenarios

Both the script and the extension were validated against a purpose-built
binary covering five real-world patterns.

| Scenario | Pattern | Script | Extension |
|---|---|---|---|
| Direct literal | `xTaskCreate(fn, "wifi", ...)` | Recovered | Recovered |
| `const` global pointer | `static const char NAME[] = "..."` | Recovered | Recovered |
| Runtime-built name | `snprintf(buf, ...); xTaskCreate(fn, buf, ...)` | `(unnamed)` — expected | `(unnamed)` — expected |
| Conditional creation | `xTaskCreate` inside an `if` block | Both branches recovered | Both branches recovered |
| Multiple tasks, one function | Four `xTaskCreate` calls in sequence | All recovered | All recovered |
| User wrapper | `create_task(fn, "name", stack, prio)` calls `xTaskCreate` | Recovered via wrapper pass | Not detected (no wrapper pass) |

**Script: 11/11** statically resolvable tasks recovered (includes 2 tasks via
the wrapper pass).
**Extension: 8/8** statically resolvable tasks recovered via the direct pass
(wrapper-forwarded tasks are out of scope, see
[Known limitations](#known-limitations)).

---

## Supported targets

The PCode-based analysis is architecture-independent, so any target Ghidra's
decompiler supports should work:

- ARM Cortex-M (32-bit)
- ARM64 / AArch64
- x86 / x86-64
- RISC-V 32/64
- MIPS

Only **x86-64 has been empirically validated** so far (see
[Known limitations](#known-limitations)). Reports confirming other
architectures are welcome.

---

## Installation

### Option 1 — Script (recommended, no build required)

Copy `FreeRTOSScript.java` to your Ghidra scripts directory:

```bash
# Linux / macOS
cp ghidra_scripts/FreeRTOSScript.java ~/ghidra_scripts/

# Windows
copy ghidra_scripts\FreeRTOSScript.java %USERPROFILE%\ghidra_scripts\
```

Then in Ghidra:

```
Window -> Script Manager -> [refresh] -> search "FreeRTOS" -> Run
```

### Option 2 — Headless (CI / automated pipelines)

```bash
$GHIDRA_INSTALL_DIR/support/analyzeHeadless \
    /tmp/myproject MyProject          \
    -import firmware.elf              \
    -postScript FreeRTOSScript.java   \
    -scriptPath ./ghidra_scripts
```

### Option 3 — Ghidra Extension (auto-runs during analysis)

Build and install as a first-class Ghidra extension that appears in
*Analysis -> Auto Analyze*:

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra_PUBLIC
gradle buildExtension
# produces dist/<name>.zip
```

Then in Ghidra: `File -> Install Extensions -> [+] -> <name>.zip`. If a
version-mismatch dialog appears, click **Install Anyway** — this is expected
and harmless (the extension's own version field doesn't match Ghidra's
release string). Restart, then enable **FreeRTOS Analyzer** in the Auto
Analyze dialog.

> The extension covers direct calls, const-pointer names, conditional
> creation, and multi-task functions, but does **not** include wrapper-function
> detection (script-only feature). See [Features](#features) for the full
> comparison.

---

## Sample output

**Script** (`FreeRTOSScript.java`):

```
[FreeRTOS] Starting analysis on: firmware.elf
[FreeRTOS] Detected. Found: [xTaskCreate, vTaskDelay, vTaskStartScheduler]
[FreeRTOS] Defined types: ListItem_t, List_t, TCB_t
[FreeRTOS] Found symbol: xTaskCreate @ 001014af
[FreeRTOS]   [2] 'data_logger'     -> 001011b5  stack=1024
[FreeRTOS]   Renamed -> task_data_logger
[FreeRTOS]   [4] 'sys_monitor'     -> 001011cb  stack=768
[FreeRTOS]   Renamed -> task_sys_monitor
[FreeRTOS]   [5] 'wifi_primary'    -> 00101189  stack=2048
[FreeRTOS]   Renamed -> task_wifi_primary
[FreeRTOS] Wrapper: create_task -> analyzing call sites...
[FreeRTOS]   [5] 'wifi_manager'    -> 00101189  stack=2048
[FreeRTOS]   Renamed -> task_wifi_manager
[FreeRTOS]   [3] 'sensor_read'     -> 0010119f  stack=512
[FreeRTOS]   Renamed -> task_sensor_read
[FreeRTOS] Done. 11 task(s) processed.
```

**Extension** (`FreeRTOS Analyzer`, during Auto Analyze):

```
FreeRTOS Analyzer> Starting analysis
FreeRTOS Analyzer> Data types defined: ListItem_t, List_t, TCB_t, QueueDefinition_t
FreeRTOS Analyzer> Found symbol: xTaskCreate @ 001014af
FreeRTOS Analyzer>   Task (unnamed)                       func=?         prio=?
FreeRTOS Analyzer>   Renamed sub_001011b5 -> task_data_logger
FreeRTOS Analyzer>   Task 'data_logger'                   func=001011b5  prio=2
FreeRTOS Analyzer>   Renamed sub_001011cb -> task_sys_monitor
FreeRTOS Analyzer>   Task 'sys_monitor'                   func=001011cb  prio=4
FreeRTOS Analyzer>   Task (unnamed)                       func=0010119f  prio=3
FreeRTOS Analyzer>   Renamed sub_00101189 -> task_wifi_primary
FreeRTOS Analyzer>   Task 'wifi_primary'                  func=00101189  prio=5
FreeRTOS Analyzer>   Renamed sub_001011e1 -> task_wifi_backup
FreeRTOS Analyzer>   Task 'wifi_backup'                   func=001011e1  prio=3
FreeRTOS Analyzer>   Task 'net_wifi'                      func=00101189  prio=5
FreeRTOS Analyzer>   Renamed sub_0010119f -> task_net_sensor
FreeRTOS Analyzer>   Task 'net_sensor'                    func=0010119f  prio=3
FreeRTOS Analyzer>   Task 'net_logger'                    func=001011b5  prio=2
FreeRTOS Analyzer>   Task 'net_monitor'                   func=001011cb  prio=4
FreeRTOS Analyzer> Done. Tasks: 10, Queues: 0, Semaphores: 0
```

The direct pass visits every call site that references `xTaskCreate`,
including the one *inside* `create_task()` itself. Since that call forwards
its own (non-constant) parameters, it is logged as `Task (unnamed)
func=? prio=?` — this is expected noise from a wrapper, not a missed task.
The second `(unnamed)` entry corresponds to `scenario3_dynamic`'s
`snprintf`-built name (func resolved, name not — also expected). Excluding
both `(unnamed)` lines, **8 of 8** directly-nameable tasks were renamed
correctly.

---

## Building the test binary

To reproduce the validated results locally:

```bash
git clone https://github.com/keremmisik/freertos-ghidra.git
cd freertos-ghidra/test
make
# produces freertos_hard (with symbols) and freertos_hard_stripped
```

Import either binary into Ghidra, run the script, and compare the output
against the table above.

Alternatively, build the official FreeRTOS demo with debug symbols:

```bash
git clone https://github.com/FreeRTOS/FreeRTOS
cd FreeRTOS/FreeRTOS/Demo/CORTEX_M3_MPS2_QEMU_GCC
make
# -> build/RTOSDemo.axf  (known tasks: IDLE, Tmr Svc, etc.)
```

---

## Known limitations

| Limitation | Reason | Affects |
|---|---|---|
| Runtime task names | Names built with `snprintf` are unresolvable by any static analysis tool | Both |
| No wrapper-function detection | The extension only runs the direct pass; wrapper detection is implemented in the script only | Extension only |
| Deeply nested wrappers | Only one level of indirection is followed in the script's wrapper pass | Script |
| Atypical wrapper signatures | Priority detection assumes `(fn, name, stack, prio)`; different layouts may miss the priority field | Script |
| Inlined `xTaskCreate` | If the compiler fully inlines the FreeRTOS call, no symbol reference exists to follow | Both |
| ARM Cortex-M / other architectures | Only validated on x86-64 so far; should work on other Ghidra-supported architectures via PCode, but not yet confirmed | Both |

---

## Contributing

Contributions are welcome. To extend coverage or add RTOS support:

1. Fork the repository and create a feature branch.
2. Edit `ghidra_scripts/FreeRTOSScript.java`.
3. Test against the included test binary (`make` in `test/`) and a real
   firmware image.
4. Open a pull request with a clear description of what was added and why.

**Good first contributions:**

- **Port wrapper detection to the extension** — `analyzeWrapperCalls` /
  `isTrueWrapper` exist in `FreeRTOSScript.java`; porting them to
  `FreeRTOSAnalyzer.java` would close the only feature gap between the two
- **Zephyr RTOS** — detect `k_thread_create`, define kernel structs
- **VxWorks** — detect `taskSpawn`, define `WIND_TCB`
- **Multi-level wrapper detection** — follow two or more levels of indirection
- **FreeRTOS heap analysis** — annotate `pvPortMalloc` call sites with sizes
- **ARM Cortex-M validation** — confirm both script and extension against a
  real ARM firmware image and report results

---

## Project structure

```
freertos-ghidra/
├── ghidra_scripts/
│   └── FreeRTOSScript.java        # Standalone script — no build needed
├── src/main/java/freertosghidra/
│   ├── FreeRTOSAnalyzer.java      # AbstractAnalyzer extension
│   └── TaskInfo.java              # Value object
├── test/
│   ├── freertos_app.c             # Test binary source (5 scenarios)
│   └── Makefile
├── build.gradle
├── extension.properties
├── Module.manifest
├── LICENSE
└── README.md
```

---

## License

[MIT](LICENSE) — Copyright (c) 2026 Kerem Işık