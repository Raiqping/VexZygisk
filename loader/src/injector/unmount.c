#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include <errno.h>
#include <mntent.h>
#include <stdio.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

#include "logging.h"

#include "root_mounts.h"
#include "unmount.h"
#include "zygisk_paths.h"

#define PRODUCT_MOUNT "/product"

/* INFO: The fields of one mountinfo line live in root_mounts.h. */
struct mount_list {
  struct mount_entry *items;
  size_t len;
  size_t cap;
};

static void mount_list_free(struct mount_list *list) {
  for (size_t i = 0; i < list->len; i++) {
    free(list->items[i].root);
    free(list->items[i].target);
    free(list->items[i].source);
  }

  free(list->items);

  list->items = NULL;
  list->len = 0;
  list->cap = 0;
}

static bool mount_list_reserve(struct mount_list *list, size_t wanted) {
  if (list->cap >= wanted) return true;
  if (wanted > SIZE_MAX / sizeof(struct mount_entry)) {
    LOGE("Mount list size overflow: %zu entries", wanted);
    return false;
  }

  size_t cap = list->cap ? list->cap : 16;
  while (cap < wanted) {
    if (cap > SIZE_MAX / 2) {
      cap = wanted;
      break;
    }
    cap *= 2;
  }

  if (cap > SIZE_MAX / sizeof(struct mount_entry)) {
    LOGE("Mount list allocation size overflow: %zu entries", cap);
    return false;
  }

  struct mount_entry *items = realloc(list->items, cap * sizeof(struct mount_entry));
  if (items == NULL) {
    LOGE("Failed growing the mount list to %zu entries", cap);
    return false;
  }

  list->items = items;
  list->cap = cap;
  return true;
}

/* INFO: One mountinfo line. False means malformed input or allocation failure;
   errno distinguishes ENOMEM so the caller never treats an incomplete table
   as a complete one. */
static bool mount_info_parse(char *line, struct mount_entry *out) {
  unsigned int id = 0;
  char root[MOUNT_FIELD_MAX], target[MOUNT_FIELD_MAX];
  char source[MOUNT_FIELD_MAX], type[MOUNT_TYPE_MAX];

  if (!mount_entry_split(line, &id, root, target, type, source)) {
    LOGV("Skipping malformed mountinfo line: %s", line);
    return false;
  }

  out->id = id;
  out->root = strdup(root);
  out->target = strdup(target);
  out->source = strdup(source);

  if (out->root == NULL || out->target == NULL || out->source == NULL) {
    free(out->root);
    free(out->target);
    free(out->source);

    out->root = NULL;
    out->target = NULL;
    out->source = NULL;

    errno = ENOMEM;
    LOGE("Failed copying a mountinfo entry");
    return false;
  }

  return true;
}

/* A partial mountinfo snapshot must never drive unmount decisions. In
   particular, getline() returning -1 means either EOF or an I/O/allocation
   failure; checking only its return value silently accepted truncated tables. */
static bool mount_list_parse(const char *path, struct mount_list *out) {
  FILE *file = fopen(path, "re");
  if (file == NULL) {
    PLOGE("Failed opening %s", path);
    return false;
  }

  char *line = NULL;
  size_t capacity = 0;
  bool ok = true;

  for (;;) {
    errno = 0;
    ssize_t length = getline(&line, &capacity, file);
    if (length < 0) {
      if (ferror(file) || errno == ENOMEM) {
        PLOGE("Failed reading complete mount table %s", path);
        ok = false;
      }
      break;
    }

    if (length > 0 && line[length - 1] == '\n') line[length - 1] = '\0';

    if (!mount_list_reserve(out, out->len + 1)) {
      ok = false;
      break;
    }

    struct mount_entry info = { 0 };
    errno = 0;
    if (mount_info_parse(line, &info)) {
      out->items[out->len++] = info;
    } else if (errno == ENOMEM) {
      ok = false;
      break;
    }
  }

  free(line);
  fclose(file);
  return ok;
}

static const char *find_module_loop_source(const struct mount_list *all) {
  const char *source = mount_find_loop_source(all->items, all->len);
  if (source == NULL) return NULL;

  LOGV("Detected the KernelSU module loop source: %s", source);
  return source;
}

/* The daemon and this process must select exactly the same root traces. */
static bool carries_root_trace(const struct mount_entry *info, const char *loop_source) {
  return mount_carries_root_trace(info->root, info->target, info->source, loop_source);
}

static int compare_by_id_descending(const void *a, const void *b) {
  const struct mount_entry *left = (const struct mount_entry *)a;
  const struct mount_entry *right = (const struct mount_entry *)b;

  if (left->id == right->id) return 0;
  return left->id > right->id ? -1 : 1;
}

/* Refuse to unmount when /product is among the traces: system resource
   overlays may be stacked there and removing them can break zygote children. */
static bool abort_zygote_unmount(const struct mount_list *traces) {
  if (traces->len == 0) {
    LOGV("Nothing to revert from zygote");
    return true;
  }

  for (size_t i = 0; i < traces->len; i++) {
    const char *target = traces->items[i].target;
    if (strcmp(target, PRODUCT_MOUNT) != 0) continue;

    LOGW("Refusing to revert zygote, %s is mounted", target);
    return true;
  }

  return false;
}

bool revert_mode_enabled(void) {
  static int enabled = -1;

  if (enabled == -1) {
    struct stat st;
    enabled = !(stat(ZYGISK_TMP_PATH "/disable-revert", &st) == 0 ||
                stat(ZYGISK_MODULE_DIR "/disable-revert", &st) == 0);
  }

  return enabled == 1;
}

bool revert_root_traces_here(void) {
  struct mount_list all = { 0 };
  if (!mount_list_parse("/proc/self/mountinfo", &all)) {
    mount_list_free(&all);
    return false;
  }

  struct mount_list traces = { 0 };
  /* loop_source borrows storage owned by all; consume it before freeing all. */
  const char *loop_source = find_module_loop_source(&all);

  bool selection_complete = true;
  for (size_t i = 0; i < all.len; i++) {
    if (!carries_root_trace(&all.items[i], loop_source)) continue;

    if (!mount_list_reserve(&traces, traces.len + 1)) {
      selection_complete = false;
      break;
    }

    traces.items[traces.len++] = all.items[i];
    all.items[i].root = NULL;
    all.items[i].target = NULL;
    all.items[i].source = NULL;
  }

  mount_list_free(&all);

  if (!selection_complete) {
    LOGE("Could not collect the complete root-mount trace list; refusing partial unmount");
    mount_list_free(&traces);
    return false;
  }

  if (abort_zygote_unmount(&traces)) {
    mount_list_free(&traces);
    return false;
  }

  qsort(traces.items, traces.len, sizeof(struct mount_entry), compare_by_id_descending);

  bool complete = true;
  for (size_t i = 0; i < traces.len; i++) {
    const char *target = traces.items[i].target;

    /* MNT_DETACH removes the mount from this namespace while preserving
       references held by processes already using the mounted filesystem. */
    if (umount2(target, MNT_DETACH) == 0) {
      LOGV("Reverted %s (mount id %u)", target, traces.items[i].id);
      continue;
    }

    LOGW("Failed reverting %s: %s", target, strerror(errno));
    complete = false;
  }

  mount_list_free(&traces);
  return complete;
}

/* Refresh bionic's inherited static mount-line buffer after the namespace
   has been cleaned, before application code can observe its stale contents. */
bool refresh_mount_line(void) {
  FILE *mounts = setmntent("/proc/self/mounts", "r");
  if (mounts == NULL) {
    PLOGE("open /proc/self/mounts");
    return false;
  }

  size_t lines = 0;
  while (getmntent(mounts) != NULL) lines++;

  endmntent(mounts);

  if (lines == 0) {
    LOGE("/proc/self/mounts has no entries");
    return false;
  }

  return true;
}
