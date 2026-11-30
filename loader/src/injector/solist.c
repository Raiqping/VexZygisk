#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "elf_util.h"
#include "logging.h"
#include "solist.h"

/* INFO: Android names some linker symbols with a version suffix. */
#ifdef __LP64__
  static size_t solist_size_offset = 0x18;
#else
  static size_t solist_size_offset = 0xc;
#endif

/* A failed probe must remain retryable; never publish a partial setup. */
static bool heuristics_done = false;
static SoInfo *(*find_containing_library)(const void *) = NULL;
static size_t *g_module_load_counter = NULL;
static size_t *g_module_unload_counter = NULL;

struct pdg {
  /* C++ member functions receive the object address as their first argument. */
  void (*ctor)(void *);
  void (*dtor)(void *);
};

static struct pdg pdg = { 0 };

static bool pdg_setup(ElfImg *linker) {
  pdg.ctor = (void (*)(void *))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuardC2Ev");
  if (!pdg.ctor) pdg.ctor = (void (*)(void *))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuardC1Ev");

  pdg.dtor = (void (*)(void *))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuardD2Ev");
  if (!pdg.dtor) pdg.dtor = (void (*)(void *))getSymbAddress(linker, "__dl__ZN18ProtectedDataGuardD1Ev");

  return pdg.ctor != NULL && pdg.dtor != NULL;
}

static bool solist_init(void) {
#ifdef __LP64__
  ElfImg *linker = ElfImg_create("/system/bin/linker64", NULL);
#else
  ElfImg *linker = ElfImg_create("/system/bin/linker", NULL);
#endif

  if (!linker) {
    LOGE("Failed to load linker");
    return false;
  }

  bool ok = false;
  void *somain = NULL;
  size_t discovered_size_offset = 0;

  do {
    if (!pdg_setup(linker)) {
      LOGE("Failed to set up ProtectedDataGuard");
      break;
    }

    /* This symbol is a data object: read it to obtain the main soinfo. */
    somain = getSymbValueByPrefix(linker, "__dl__ZL6somain");
    if (!somain) {
      LOGE("Failed to find somain in the linker");
      break;
    }

    find_containing_library =
        (SoInfo *(*)(const void *))getSymbAddress(linker, "__dl__Z23find_containing_libraryPKv");
    if (!find_containing_library) {
      LOGE("Failed to find find_containing_library in the linker");
      break;
    }

    g_module_load_counter = (size_t *)getSymbAddress(linker, "__dl__ZL21g_module_load_counter");
    g_module_unload_counter = (size_t *)getSymbAddress(linker, "__dl__ZL23g_module_unload_counter");

    /*
     * Locate the size field from the live main-executable soinfo. If no
     * plausible field is found, fail closed instead of writing through the
     * architecture fallback at an unverified offset.
     */
    for (size_t i = 0; i < 1024 / sizeof(void *); i++) {
      size_t candidate = *(size_t *)((uintptr_t)somain + i * sizeof(void *));
      if (candidate > 0x100 && candidate < 0x100000 &&
          candidate % sizeof(void *) == 0) {
        discovered_size_offset = i * sizeof(void *);
        break;
      }
    }

    if (discovered_size_offset == 0) {
      LOGE("Could not validate the soinfo size field offset");
      break;
    }

    solist_size_offset = discovered_size_offset;
    LOGD("solist size offset %zu", solist_size_offset);
    ok = true;
  } while (false);

  ElfImg_destroy(linker);

  /* Publish initialized state only after every required symbol was validated. */
  heuristics_done = ok;
  if (!ok) {
    find_containing_library = NULL;
    g_module_load_counter = NULL;
    g_module_unload_counter = NULL;
    pdg.ctor = NULL;
    pdg.dtor = NULL;
  }

  return ok;
}

bool solist_drop_so_path(void *lib_memory) {
  if (!heuristics_done && !solist_init()) {
    LOGE("Failed to initialize solist");
    return false;
  }

  if (!find_containing_library || !pdg.ctor || !pdg.dtor) {
    LOGE("solist is not safely initialized");
    return false;
  }

  SoInfo *found = find_containing_library(lib_memory);
  if (!found) {
    LOGE("Could not find the containing soinfo for %p", lib_memory);
    return false;
  }

  size_t *size_field = (size_t *)((uintptr_t)found + solist_size_offset);
  size_t original_size = *size_field;
  if (original_size == 0 || original_size >= 0x100000) {
    LOGE("Refusing to alter an implausible soinfo size: %zu", original_size);
    return false;
  }

  /*
   * ProtectedDataGuard is a C++ class with an implicit this argument.
   * Its current implementation is stateless per instance, but provide valid
   * aligned storage rather than relying on an ABI-undefined zero-argument call.
   */
  uintptr_t guard_storage[2] = { 0, 0 };
  pdg.ctor(guard_storage);
  *size_field = 0;
  pdg.dtor(guard_storage);

  (void)dlerror(); /* Clear any prior linker error before checking dlclose. */
  int close_result = dlclose(found);
  if (close_result != 0) {
    const char *error = dlerror();
    LOGE("Failed to drop the injector soinfo: %s", error ? error : "unknown dlclose error");

    /* The handle was not released; restore its metadata before returning. */
    uintptr_t restore_guard[2] = { 0, 0 };
    pdg.ctor(restore_guard);
    *size_field = original_size;
    pdg.dtor(restore_guard);
    return false;
  }

  LOGD("Dropped the injector soinfo at %p", (void *)found);
  return true;
}

void solist_reset_counters(size_t libs_loaded) {
  if (!heuristics_done && !solist_init()) {
    LOGE("Failed to initialize solist");
    return;
  }

  /* Not every Android release exports these counters. */
  if (!g_module_load_counter || !g_module_unload_counter) return;

  if (*g_module_load_counter >= libs_loaded) *g_module_load_counter -= libs_loaded;
  if (*g_module_unload_counter >= libs_loaded) *g_module_unload_counter -= libs_loaded;
}
