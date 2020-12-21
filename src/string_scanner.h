// string_scanner.h -- runtime string / IOC scanner extracted from Emulator.h
// in PR3.3.
//
// Hosts the five detection layers that comb the emulator's memory image for
// indicators of compromise:
//
//   1. DetectStringsInBuffer  -- regex sweep over a raw byte slice (delegates
//                                to malemu::ioc::Extract and dedupes hits).
//   2. ScanStackForStrings    -- walks a 512-byte slice of the guest stack,
//                                following pointer-sized DWORDs into nearby
//                                strings.
//   3. ScanMemoryRegion       -- exhaustive printable-character pass over a
//                                single allocation (called per-malloc on the
//                                heap-tracker path).
//   4. ScanAllMemoryForStrings-- foreground "scan every Unicorn region" pass
//                                used at emulation start.
//   5. BackgroundMemoryScan   -- WinAPI thread proc that re-runs (4) on a
//                                background thread.
//
// PR3.3 is a pure-extraction step: signatures and behavior match Emulator.h
// byte for byte. The struct below still carries `HWND richEditHandle` and
// `HWND counterLabelHandle`, and the implementation still talks directly to
// `g_AutoSaveFileHandle`, `AppendToAutoSave`, `UpdateDetectionLayerStatus`,
// `g_APICallCount`, and `FormatNumber` (the externs are listed in the cpp
// file). PR3.4 replaces all of that with a `PolyEngine::EventCallback` so
// the engine can be linked into a headless test without touching `user32.dll`
// or stubbing UI helpers.
//
// Tests live in tests/string_scanner_test.cpp and supply stub definitions
// for those externs so the scanner can run without a GUI.

#pragma once

#include <cstddef>
#include <cstdint>
#include <set>
#include <string>
#include <vector>

#include <Windows.h>
#include <unicorn/unicorn.h>

#include "event.h"   // PR4.4: Arch enum -- string_scanner now needs it for
                     // arch-aware stack-walk stride/threshold.

namespace malemu::engine {

class IocCollector;    // PR3.5: optional back-pointer for cross-feed into PolyEngine.
class AttackDetector;  // PR5.2: optional back-pointer for ATT&CK auto-mapping.
class CapaDetector;    // v0.7.0-rc.1: optional back-pointer for capa capability detection.

// Single hit reported by the scanner. `address` is the guest VA where the
// string was first observed; `type` is the IOC kind label coming out of
// malemu::ioc::Match::label() (e.g. "URL", "RegistryKey", "FilePath").
struct DetectedString {
    std::string value;
    std::string type;
    uint64_t    address = 0;
};

// Aggregate the scanner reads/writes during a run.
//
// The HWND fields and `counter` are vestigial: they let the legacy Emulator.h
// scanner push hits straight into the GUI's RichEdit. Tests pass nullptr for
// the HWNDs and ignore the counter -- the structured `detectedStrings` /
// `uniqueStrings` collections are the source of truth. PR3.4 retires the
// HWNDs and routes hits through PolyEngine's EventCallback instead.
//
// PR3.5: `ioc_collector` is an optional back-pointer to a PolyEngine-owned
// IocCollector. When set, every DetectStringsInBuffer hit is mirrored into
// it via accept(value, type, address). This is the bridge that lets the
// headless smoke test (tests/engine_smoke.cpp) assert on engine.iocs()
// instead of poking at the legacy uniqueStrings set, and lets the GUI
// migrate to the IocCollector incrementally without the scanner's signature
// changing again.
struct StringDetectionData {
    std::vector<DetectedString> detectedStrings;
    std::set<std::string>       uniqueStrings;        // dedupe key
    HWND                        richEditHandle      = nullptr;
    HWND                        counterLabelHandle  = nullptr;
    int                         counter             = 0;
    uint64_t                    hookCallCount       = 0;
    uint64_t                    lastProcessedAddress = 0;
    IocCollector*               ioc_collector       = nullptr;
    // PR5.2: optional back-pointer to a PolyEngine-owned AttackDetector.
    // When set, every newly-accepted IOC also fires through
    // `attack_detector->on_string_detected(...)` via a synthesized
    // EngineEvent so the scanner stays decoupled from PolyEngine while
    // still feeding the ATT&CK auto-mapper. nullptr means "skip"; tests
    // that don't care about ATT&CK leave this at the default.
    AttackDetector*             attack_detector     = nullptr;
    // v0.7.0-rc.1: optional back-pointer to the engine-owned CapaDetector.
    // Same shape + lifetime contract as `attack_detector` above; nullptr
    // means "skip" so the headless tests don't have to know about capa.
    CapaDetector*               capa_detector       = nullptr;
};

// Layer 1.
void DetectStringsInBuffer(uint8_t* buffer, size_t size, uint64_t baseAddress,
                           StringDetectionData* data);

// Layer 2 -- guest stack walker.
//
// PR4.4: parameterized by Arch so x64 guests get an 8-byte slot stride and
// the wider userland-pointer threshold (0x00007FFFFFFFFFFF). The legacy
// x86-only behavior is preserved when Arch::X86 is passed; the default
// argument is Arch::X86 to keep the legacy unqualified call sites in
// Emulator.h compiling unchanged until they're updated.
void ScanStackForStrings(uc_engine* uc, uint64_t stackPointer,
                         StringDetectionData* data,
                         Arch arch = Arch::X86);

// Layer 3 -- one Unicorn region.
void ScanMemoryRegion(uc_engine* uc, uint64_t address, size_t size,
                      StringDetectionData* data);

// Layer 4 -- every Unicorn region, called from the foreground.
void ScanAllMemoryForStrings(uc_engine* uc, StringDetectionData* data);

// Background scan thread payload + entrypoint (Layer 5).
struct BackgroundScanData {
    uc_engine*           uc;
    StringDetectionData* stringData;
};

DWORD WINAPI BackgroundMemoryScan(LPVOID lpParam);

} // namespace malemu::engine

// ---- Legacy unqualified aliases ---------------------------------------------
// Emulator.h still references `DetectedString`, `StringDetectionData`, etc.
// without a namespace. PR3.4 will move all call sites into the `malemu::engine`
// namespace; until then, these aliases keep the old code compiling.
using DetectedString       = malemu::engine::DetectedString;
using StringDetectionData  = malemu::engine::StringDetectionData;
using BackgroundScanData   = malemu::engine::BackgroundScanData;

// And the free functions, since Emulator.h's hook code (hook_mem_access_enhanced,
// SetupHooks, TestNewEmu) calls them unqualified. Keep them in the global
// namespace via using-declarations so the linker resolves them.
using malemu::engine::DetectStringsInBuffer;
using malemu::engine::ScanStackForStrings;
using malemu::engine::ScanMemoryRegion;
using malemu::engine::ScanAllMemoryForStrings;
using malemu::engine::BackgroundMemoryScan;
