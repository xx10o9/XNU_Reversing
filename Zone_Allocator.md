# Reversing the XNU Zone Allocator — Part 1: Fast Path and Type Safety

*An investigation against [`xnu-11215.41.3`](https://github.com/apple-oss-distributions/xnu/tree/xnu-11215.41.3) (iOS 18.1 / macOS 15.1). Every claim below is grounded in specific lines of Apple's published source.*

> **Disclaimer.** These notes were produced with the help of AI. I've cross-checked the code citations against the XNU tree and the empirical claims against a shipping IPSW, but mistakes can still slip through — misread line numbers, stale details from earlier XNU versions, or inference presented more confidently than the source warrants. If something here doesn't match what you see in the code, trust the code. Corrections are welcome.

> **Scope.** This post covers the core zone allocator: the fast path, the (a)/(f) magazine split, the tiered refill, the 16-byte per-page metadata that encodes zone identity, the `zfree` validation chain, how zones get new pages from VM, and how garbage collection returns them. The `kalloc` / `kalloc_type` routing layer, the hardening internals (PGZ, SMR, permanent zones, quarantine), and the page-level cross-cache attack class are adjacent topics — referenced briefly here when they matter but not walked in depth.

---

## Table of contents

1. [What is zone Allocator?](#1-what-the-zone-allocator-is)
2. [`zone_map`, submaps, and how the VA is carved](#2-zone_map-submaps-and-how-the-va-is-carved)
3. [`zone_t`: the fields that survive scrutiny](#3-zone_t-the-fields-that-survive-scrutiny)
4. [Freelist pop: the three-instruction fast path](#4-freelist-pop-the-three-instruction-fast-path)
5. [Two magazines per CPU, and why](#5-two-magazines-per-cpu-and-why)
6. [Fast-path miss: the tiered refill](#6-fast-path-miss-the-tiered-refill)
7. [`zone_page_metadata`: the 10-bit identity](#7-zone_page_metadata-the-10-bit-identity)
8. [Page-layer allocator: `vm_page_grab_options`](#8-page-layer-allocator-vm_page_grab_options)
9. [Zone expansion: how an exhausted zone gets new pages](#9-zone-expansion-how-an-exhausted-zone-gets-new-pages)
10. [`zfree()`: poisoning, validation, freelist return](#10-zfree-poisoning-validation-freelist-return)
11. [Cross-cache attacks: object-level vs page-level](#11-cross-cache-attacks-object-level-vs-page-level)
12. [Garbage collection and how pages leave](#12-garbage-collection-and-how-pages-leave)
13. [Exploitation surface: what the allocator does and doesn't give an attacker](#13-exploitation-surface-what-the-allocator-does-and-doesnt-give-an-attacker)
14. [Two worked traces: `struct ipc_port` and `struct socket` from userland to `zalloc_ext`](#14-two-worked-traces-struct-ipc_port-and-struct-socket-from-userland-to-zalloc_ext)

---

## 1. What is zone Allocator?

The zone allocator is XNU's kernel object pool.

When the kernel needs a small fixed-size object — a `struct ipc_port`, a `struct vm_map_entry`, a `struct thread` — it calls `zalloc(zone)` and gets one. `zfree(zone, ptr)` gives it back.

Each *zone* is a pool for one object type (or size class). It owns some pages, carves each page into fixed-size slots, keeps a freelist of empty slots, and hands them out. Allocation is a pop, free is a push — usually no lock, no VM call.

That's the whole idea. The rest of this post unpacks how it works: how zones are laid out in VA (section 2), how the fast path pops an element in a handful of instructions (section 4), how each page knows which zone it belongs to (section 7), how a zone gets new pages when it runs out (section 9), and how the allocator enforces type identity to block cross-type use-after-free (sections 10-11).

## 2. `zone_map`, submaps, and how the VA is carved

XNU reserves a dedicated VA region at boot called `zone_map`. Every zone allocation comes from there — nothing else. The region is sliced into *submaps* defined in `osfmk/kern/zalloc_internal.h`.

> **File: [`osfmk/kern/zalloc_internal.h:555-567`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc_internal.h#L555-L567)**
>
> ```c
> __enum_decl(zone_submap_idx_t, uint32_t, {
>     Z_SUBMAP_IDX_VM,
>     Z_SUBMAP_IDX_READ_ONLY,
>     Z_SUBMAP_IDX_GENERAL_0,
> #if ZSECURITY_CONFIG(SAD_FENG_SHUI)
>     Z_SUBMAP_IDX_GENERAL_1,
>     Z_SUBMAP_IDX_GENERAL_2,
>     Z_SUBMAP_IDX_GENERAL_3,
> #endif
>     Z_SUBMAP_IDX_DATA,
>     Z_SUBMAP_IDX_COUNT,
> });
> ```

Three baseline submaps (VM, read-only, data) plus four "GEN" submaps when `SAD_FENG_SHUI` is enabled. Every zone stores a `z_submap_idx` that picks which submap its pages come from. The backing array itself is declared in read-only-late memory:

> **File: [`osfmk/kern/zalloc.c:632-633`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L632-L633)**
>
> ```c
> static SECURITY_READ_ONLY_LATE(size_t)    zone_pages_wired_max;
> static SECURITY_READ_ONLY_LATE(vm_map_t)  zone_submaps[Z_SUBMAP_IDX_COUNT];
> ```

The `SECURITY_READ_ONLY_LATE` macro puts the array in a section that becomes read-only after the `STARTUP_SUB_LOCKDOWN` phase. The phase is defined at [`startup.h:81`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/startup.h#L81), and the transition is driven by `kernel_bootstrap_thread` in `startup.c`:

> **File: [`osfmk/kern/startup.c:769-789`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/startup.c#L769-L789)** (excerpt)
>
> ```c
>     kernel_startup_initialize_upto(STARTUP_SUB_LOCKDOWN);
>
>     /* ... OSKextRemoveKextBootstrap, mbuf_tag_init ... */
>
>     /* No changes to kernel text and rodata beyond this point. */
>     kernel_bootstrap_log("machine_lockdown");
>     machine_lockdown();
> ```

Before this point, boot code populates `zone_submaps[]` in `zone_init` during `STARTUP_SUB_ZALLOC` (several phases earlier, see the enum at [`startup.h:62-80`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/startup.h#L62-L80)). After `machine_lockdown()` returns, the memory is read-only for the life of the kernel.

On modern M-series, `machine_lockdown()` hands enforcement to SPTM (Secure Page Table Monitor), a separate signed binary that iBoot loads alongside XNU and that mediates all pagetable writes once `sptm_lockdown_xnu()` runs. On older M-series the equivalent role is played by KTRR/CTRR hardware range registers; on some A-series hardware it's PPL. For the zone allocator's purposes the mechanism doesn't matter — what matters is that after `machine_lockdown()` returns, `zone_submaps[]` cannot be rewritten from EL1. That's the only property the rest of this post depends on.

The submaps get created in `zone_init`, one after another out of a single boot-randomized `zone_map_range`:

> **File: [`osfmk/kern/zalloc.c:10477-10515`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L10477-L10515)** (excerpt)
>
> ```c
> zone_init(void)
> {
>     vm_size_t           remaining_size = ZONE_MAP_VA_SIZE;
>     mach_vm_offset_t    submap_min = 0;
>     uint64_t            denom = zone_submap_ratios_denom();
>
>     submap_min = zone_map_range.min_address;   /* ASLR'd upstream */
>
> #if CONFIG_PROB_GZALLOC
>     /* PGZ gets the first slice */
>     submap_min     += pgz_size;
>     remaining_size -= pgz_size;
> #endif
>
>     for (zone_submap_idx_t idx = 0; idx < Z_SUBMAP_IDX_COUNT; idx++) {
>         if (submap_ratios[idx] == 0) {
>             zone_submaps[idx] = VM_MAP_NULL;
>         } else {
>             zone_submap_init(&submap_min, idx, submap_ratios[idx],
>                 &denom, &remaining_size);
>         }
>     }
> }
> ```

Each `zone_submap_init` call carves out a contiguous region at `*submap_min`, creates a `vm_map_t` with `kmem_suballoc`, installs it into `zone_submaps[idx]`, and advances `*submap_min` for the next iteration:

> **File: [`osfmk/kern/zalloc.c:10129-10165`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L10129-L10165)** (excerpt)
>
> ```c
> submap = kmem_suballoc(kernel_map, submap_min, submap_size, vmco,
>     VM_FLAGS_FIXED | VM_FLAGS_OVERWRITE, KMS_PERMANENT | KMS_NOFAIL,
>     VM_KERN_MEMORY_ZONE).kmr_submap;
> /* ... install guard entries at both ends ... */
> zone_submaps[idx] = submap;
> *submap_min       = submap_end;
> *remaining_size  -= submap_size;
> ```

There is **one** randomization source for the whole array — `zone_map_range.min_address`, which gets its ASLR during earlier kernel-map initialization. The submaps themselves are laid out sequentially in a fixed order derived from the enum and `submap_ratios[]`. Each submap's absolute base address is unique (different every boot), but once an attacker leaks any one of them, every other submap's base is computable: sizes come from fixed ratios, ordering is compile-time. This is a meaningful constraint on the defense — a single KASLR leak into one submap effectively discloses the whole layout.

Zones live inside these submaps. A modern kernel has around 400-500 baseline zones and more as `kalloc_type` creates variants on demand.

```
      kernel_map
          │
          ▼
      zone_map_range.min_address  (ASLR'd at boot — the single entropy source)
          │
          ▼   (contiguous, fixed order, fixed ratios)
    ┌─────────────────────────────────────────────────────────────────┐
    │ PGZ │ VM │ RO │ GEN0 │ GEN1 │ GEN2 │ GEN3 │ DATA │ zone_meta_map│
    └─────────────────────────────────────────────────────────────────┘
      │     │    │     │      │                          │
      │     │    │     └──────┴─── (GEN1..3 exist only when SAD_FENG_SHUI)
      │     │    │
      │     │    └── proc_ro, cs_blob, AMFI entitlements
      │     │
      │     └── vm_map, vm_map_entry, vm_object
      │
      └── probabilistic-gzalloc slots (if CONFIG_PROB_GZALLOC)
```

## 3. `zone_t`: the fields that survive scrutiny

`struct zone` is several cachelines wide — the exact size varies by config (debug kernels and `ZALLOC_FEATURE_*` knobs pad it further). You don't need to memorize the fields, but you do need to know the struct is split across **four** cacheline-aligned regions — three hot ones plus a debug/KASan tail. The three that matter for normal operation are config/readonly, caching/recirc, and page accounting; the fourth is for KASan red-zones and leak-tracking state that only appears in instrumented builds.

> **File: [`osfmk/kern/zalloc_internal.h:227-578`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc_internal.h#L227-L578)** (excerpted)
>
> ```c
> struct zone {
>     /* cacheline 0: readonly / config */
>     struct zone   *z_self;
>     const char    *z_name;
>     uint16_t       z_elem_size;
>     uint16_t       z_chunk_pages;
>     uint32_t       /* bitfield flags */ ;
>
>     uint8_t z_cacheline1[0] __attribute__((aligned(64)));
>
>     /* cacheline 1: caching (HOT for fast path) */
>     struct zone_cache *__zpercpu z_pcpu_cache;
>     struct zone_depot  z_recirc;
>     hw_lck_ticket_t    z_recirc_lock;
>     uint16_t           z_depot_size;
>
>     uint8_t z_cacheline2[0] __attribute__((aligned(64)));
>
>     /* cacheline 2: page accounting (slow path) */
>     hw_lck_ticket_t    z_lock;
>     zone_pva_t         z_pageq_empty;
>     zone_pva_t         z_pageq_partial;
>     zone_pva_t         z_pageq_full;
>     zone_pva_t         z_pageq_va;
>     uint32_t           z_elems_free;
>     uint32_t           z_elems_rsv;
>     /* ... */
> } __attribute__((aligned(64)));
> ```

The split isn't decorative. `z_pcpu_cache` on cacheline 1 is read on every fast-path alloc; `z_wired_cur` and the page queues on cacheline 2 are mutated by expansion and GC. If both sat on the same line, every slow-path write would invalidate every CPU's fast-path read. The deliberate padding (`uint8_t z_cachelineN[0] __attribute__((aligned(64)))`) forces the compiler to separate them.

Four page queues show up on cacheline 2: `z_pageq_empty` (all slots free), `z_pageq_partial` (some free), `z_pageq_full` (all in use), and `z_pageq_va` (VA reserved but physical pages not populated). The last is the one that makes sequestering work — more on that below.

## 4. Freelist pop: the three-instruction fast path

Someone told me the zalloc fast path is three instructions with no lock and no atomic. I didn't believe it. Linux SLUB has a per-CPU `cmpxchg` on the hot path; I assumed XNU would too. Following the call from the top:

> **File: [`osfmk/kern/zalloc.c:7095-7118`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L7095-L7118)**
>
> ```c
> __attribute__((always_inline))
> void *
> zalloc(zone_t zov)
> {
>     return zalloc_flags(zov, Z_WAITOK);
> }
>
> void *
> (zalloc_flags)(zone_t zov, zalloc_flags_t flags)
> {
>     zone_t zone = zov->z_self;
>     zone_stats_t zstats = zov->z_stats;
>
>     assert(zone > &zone_array[ZONE_ID__LAST_RO]);
>     assert(!zone->z_percpu && !zone->z_permanent);
>     return zalloc_ext(zone, zstats, flags).addr;
> }
> ```

Two asserts in `zalloc_flags` are worth noting up front: they declare that **`zalloc()` only handles regular zones**. Per-CPU (`z_percpu`), permanent (`z_permanent`), and read-only zones (IDs ≤ `ZONE_ID__LAST_RO`) take separate entry points — `zalloc_percpu`, `zalloc_permanent`, `zalloc_ro` — which don't flow through the fast path described below. The three-instruction story in the rest of this section is specific to regular zones.

Otherwise these are thin wrappers; the real work is in `zalloc_ext`.

> **File: [`osfmk/kern/zalloc.c:6850+`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L6850)** (`zalloc_ext`, fast-path excerpt; the full function extends beyond what's quoted)
>
> ```c
> disable_preemption();                                   // [A]
>
> #if ZALLOC_ENABLE_ZERO_CHECK
>     if (zalloc_skip_zero_check()) {
>         flags |= Z_NOZZC;         /* probabilistic: skip the UAF zero-check */
>     }
> #endif
>
> if (zone->z_pcpu_cache) {
>     zone_cache_t cache;
>     vm_offset_t index, addr, esize;
>     int cpu = cpu_number();                             // [B]
>
>     cache = zalloc_cached_get_pcpu_cache(zone, NULL, cpu, flags);
>     if (__probable(cache)) {
>         esize = zone_elem_inner_size(zone);
>         zpercpu_get_cpu(zstats, cpu)->zs_mem_allocated += esize;
>
>         index = --cache->zc_alloc_cur;                  // [1]
>         addr  = cache->zc_alloc_elems[index];           // [2]
>         cache->zc_alloc_elems[index] = 0;               // [3]
>
>         enable_preemption();                            // [C]
>         return zalloc_return(zone, addr, flags, esize);
>     }
> }
>
> __attribute__((musttail))
> return zalloc_item(zone, zstats, flags);
> ```

Three memory operations — post-decrement, load, store-zero — and none of them are atomic. What makes that safe is the combination of [A]+[B] and a property of `zone_cache` itself:

> **File: [`osfmk/kern/zalloc.c:378-387`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L378-L387)**
>
> ```c
> typedef struct zone_cache {
>     hw_lck_ticket_t   zc_depot_lock;
>     uint16_t          zc_alloc_cur;
>     uint16_t          zc_free_cur;
>     vm_offset_t      *zc_alloc_elems;
>     vm_offset_t      *zc_free_elems;
>     struct zone_depot zc_depot;
>     smr_t             zc_smr;
>     zone_smr_free_cb_t XNU_PTRAUTH_SIGNED_FUNCTION_PTR("zc_free") zc_free;
> } __attribute__((aligned(64))) *zone_cache_t;
> ```

`zone_cache` is `aligned(64)`, so each CPU's instance occupies its own cacheline. Combined with `disable_preemption()` pinning the thread to `cpu_number()` for the window, the critical section only touches memory that no other CPU is writing. The guarantee isn't "we locked the data"; it's "no other thread is legally allowed to touch this data right now." That's why there's no CAS, no ticket lock, not even a memory barrier on the hot path.

Step [3] is worth singling out. At first it looks cosmetic — why bother zeroing the slot you just popped? Because:

> **File: [`osfmk/kern/zalloc.c:3130-3152`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L3130-L3152)**
>
> ```c
> static void
> zalloc_validate_element(
>     zone_t zone, vm_offset_t elem,
>     vm_size_t size, zalloc_flags_t flags)
> {
>     if (flags & Z_NOZZC) {
>         return;                   /* bypass — zero-check skipped */
>     }
>     if (memcmp_zero_ptr_aligned((void *)elem, size)) {
>         zalloc_uaf_panic(zone, elem, size);
>     }
>     if (flags & Z_PCPU) {
>         for (size_t i = zpercpu_count(); --i > 0;) {
>             elem += PAGE_SIZE;
>             if (memcmp_zero_ptr_aligned((void *)elem, size)) {
>                 zalloc_uaf_panic(zone, elem, size);
>             }
>         }
>     }
> }
> ```

And its mirror in `zfree`:

> **File: [`osfmk/kern/zalloc.c:6272`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L6272)**
>
> ```c
> vm_memtag_bzero(addr, esize);   // zero the element body before free
> ```

The post-pop zeroing at step [3] and the pre-free zeroing in `zfree` together maintain an invariant: every element sitting in the magazine array is zero, and every slot above `zc_alloc_cur` is zero. `zalloc_validate_element` runs on the next alloc and asserts the element body is still zero — if it isn't, someone wrote to a freed element and we panic with `zalloc_uaf_panic`. The detector isn't always-on, though: it's compile-gated behind `ZALLOC_ENABLE_ZERO_CHECK`, and even when enabled, `zalloc_skip_zero_check()` injects `Z_NOZZC` on a fraction of allocs to skip the check. When it *does* run (which is most of the time in a `ZALLOC_ENABLE_ZERO_CHECK` build), a tampered freed element gets caught immediately; the statistical-sampling design keeps the cost down while preserving the signal.

## 5. Two magazines per CPU, and why

`zone_cache` has two magazine pointers: `zc_alloc_elems` (the "(a)" magazine, allocated from) and `zc_free_elems` (the "(f)" magazine, freed into). I expected one buffer. The choice to split them is deliberate, and the reason is in a "Security considerations" block inside the `zone_cache_t` doc comment:

> **File: [`osfmk/kern/zalloc.c:360-368`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L360-L368)**
>
> ```
>  * <h2>Security considerations</h2>
>  *
>  * The zone caching layer has been designed to avoid returning elements in
>  * a strict LIFO behavior: @c zalloc() will allocate from the (a) magazine,
>  * and @c zfree() free to the (f) magazine, and only swap them when the
>  * requested operation cannot be fulfilled.
>  *
>  * The per-cpu overflow depot or the recirculation depots are similarly used
>  * in FIFO order.
> ```

The swap is in `zone_cache_swap_magazines`:

> **File: [`osfmk/kern/zalloc.c:2720-2734`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L2720-L2734)**
>
> ```c
> static void
> zone_cache_swap_magazines(zone_cache_t cache)
> {
>     uint16_t count_a = cache->zc_alloc_cur;
>     uint16_t count_f = cache->zc_free_cur;
>     vm_offset_t *elems_a = cache->zc_alloc_elems;
>     vm_offset_t *elems_f = cache->zc_free_elems;
>
>     cache->zc_alloc_cur   = count_f;
>     cache->zc_free_cur    = count_a;
>     cache->zc_alloc_elems = elems_f;
>     cache->zc_free_elems  = elems_a;
> }
> ```

Four field writes. No lock — still per-CPU, still preempt-off.

```
     BEFORE:                               AFTER:
     ┌──────────────────┐                  ┌──────────────────┐
     │ zc_alloc_cur = 0 │                  │ zc_alloc_cur = 5 │
     │ zc_free_cur  = 5 │                  │ zc_free_cur  = 0 │
     │ zc_alloc_elems──▶(a:empty)          │ zc_alloc_elems──▶(f:5 elems) │
     │ zc_free_elems ──▶(f:5 elems)        │ zc_free_elems ──▶(a:empty)   │
     └──────────────────┘                  └──────────────────┘
```

A single-buffer design gives strict LIFO — free, and the next alloc returns the same slot. Every UAF becomes a reliable reuse primitive. With the split, a freed pointer has to wait for (a) to drain before it can cycle back, and the swap happens at a point the attacker doesn't directly control. On a quiet zone you can drain (a) yourself with spray allocations. On a noisy zone — mbufs, `vm_map_entry`, `ipc_port` under load — drain timing is unpredictable enough that landing a specific reuse becomes spray-and-pray.

Is it worth it? My honest take: against some bug classes it meaningfully raises the cost; against others it barely does anything. But it costs one extra pointer and one extra count per per-CPU cache, which is cheap enough that the defense pays for itself even if it only helps occasionally.

## 6. Fast-path miss: the tiered refill

When (a) is empty, the dispatch function decides where to look next:

> **File: [`osfmk/kern/zalloc.c:6822-6841`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L6822-L6841)**
>
> ```c
> __attribute__((always_inline))
> static inline zone_cache_t
> zalloc_cached_get_pcpu_cache(
>     zone_t zone, zone_cache_ops_t ops, int cpu, zalloc_flags_t flags)
> {
>     zone_cache_t cache = zpercpu_get_cpu(zone->z_pcpu_cache, cpu);
>
>     if (__probable(cache->zc_alloc_cur != 0)) {              // HOT
>         return cache;
>     }
>     if (__probable(cache->zc_free_cur != 0 && !cache->zc_smr)) {  // WARM
>         zone_cache_swap_magazines(cache);
>         return cache;
>     }
>     return zalloc_cached_prime(zone, ops, flags, cache);     // COLD
> }
> ```

Three tiers just in this function. HOT returns; WARM swaps then returns; COLD calls `zalloc_cached_prime`, which adds three more tiers on top:

> **File: [`osfmk/kern/zalloc.c:6771-6818`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L6771-L6818)**
>
> ```c
> zalloc_cached_prime(
>     zone_t zone, zone_cache_ops_t ops,
>     zalloc_flags_t flags, zone_cache_t cache)
> {
>     zone_magazine_t mag = NULL;
>     uint32_t depot_max;
>     smr_t smr;
>
>     depot_max = os_atomic_load(&zone->z_depot_size, relaxed);
>     if (depot_max) {
>         smr = zone_cache_smr(cache);
>         zone_depot_lock_nopreempt(cache);                    /* per-CPU depot */
>         if (!zone_depot_poll(&cache->zc_depot, smr)) {
>             zalloc_cached_depot_recirculate(zone, depot_max, cache, smr);
>         }
>         if (__probable(cache->zc_depot.zd_full)) {
>             mag = zone_depot_pop_head_full(&cache->zc_depot, NULL);
>             if (zone_cache_smr(cache)) {
>                 zalloc_cached_reuse_smr(zone, cache, mag);
>             }
>             mag = zone_magazine_replace(cache, mag, false);
>             zone_depot_insert_head_empty(&cache->zc_depot, mag);
>         }
>         zone_depot_unlock_nopreempt(cache);
>     } else if (zone->z_recirc.zd_full) {
>         zalloc_cached_recirculate(zone, cache);              /* z_recirc_lock */
>     }
>
>     if (__probable(cache->zc_alloc_cur)) return cache;
>
>     if (ops == NULL) {
>         zalloc_cached_import(zone, flags, cache);            /* z_lock */
>         if (__probable(cache->zc_alloc_cur)) return cache;
>     }
>
>     return NULL;
> }
> ```

Tier ordering: per-CPU depot → cross-CPU recirc → zone's own pages. Each tier adds a lock that's progressively more contended.

The depot-vs-recirc tradeoff is auto-tuned. Contention on `z_recirc_lock` ticks up a counter; a periodic pass reads the WMA of that counter and adjusts `z_depot_size`:

> **File: [`osfmk/kern/zalloc.c:8140-8163`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L8140-L8163)** (grow / shrink branch from `compute_zone_working_set_size`)
>
> ```c
> if (zone_exhausted(z)) {
>     if (z->z_depot_size) {
>         z->z_depot_size = 0;
>         z->z_depot_cleanup = true;
>     }
> } else if (size < z->z_depot_limit && cur > zc_grow_level()) {
>     cur  = (zc_grow_level() + zc_shrink_level()) / 2;
>     size = size ? (3 * size + 2) / 2 : 2;           /* grow ~1.5x */
>     z->z_depot_size = MIN(z->z_depot_limit, size);
> } else if (size > 0 && cur <= zc_shrink_level()) {
>     cur = (zc_grow_level() + zc_shrink_level()) / 2;
>     z->z_depot_size = size - 1;                     /* shrink by 1 */
>     z->z_depot_cleanup = true;
> }
> ```

This is one of the more interesting pieces and I can't find documentation for it anywhere outside the source. Most comparable allocators use a static or manually tuned depot size — you pick something, you live with it. XNU adjusts per-zone, per-contention, without operator input. High contention → the private depots grow, trips to the recirc drop, and the allocator rides out the burst. Low contention → depots shrink, memory goes back. After each adjustment `cur` is snapped to the midpoint between the grow and shrink thresholds, which kills the oscillation you'd otherwise get near a threshold. Neat trick.

Tier 4 is the first time cross-CPU serialization kicks in:

> **File: [`osfmk/kern/zalloc.c:6665-6687`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L6665-L6687)**
>
> ```c
> zalloc_cached_import(zone_t zone, zalloc_flags_t flags, zone_cache_t cache)
> {
>     uint16_t n_elems = zc_mag_size();
>
>     zone_lock_nopreempt(zone);                       /* z_lock */
>
>     if (__probable(!zone_caching_disabled &&
>         zone->z_elems_free > zone->z_elems_rsv / 2)) {
>         if (__improbable(zone->z_elems_free <= zone->z_elems_rsv)) {
>             zone_expand_async_schedule_if_allowed(zone);
>         }
>         if (zone->z_elems_free < n_elems) {
>             n_elems = (uint16_t)zone->z_elems_free;
>         }
>         zalloc_import(zone, cache->zc_alloc_elems, flags, n_elems);
>         cache->zc_alloc_cur = n_elems;
>     }
>
>     zone_unlock_nopreempt(zone);
> }
> ```

`z_lock` is a ticket lock — FIFO under contention. Past this point, all CPUs wanting to touch this zone's pages line up.

## 7. `zone_page_metadata`: the 10-bit identity

There's one `zone_page_metadata` per zone-owned physical page, living in a side array indexed by PFN — not inline with the page it describes.

> **File: [`osfmk/kern/zalloc.c:194-263`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L194-L263)**
>
> ```c
> struct zone_page_metadata {
>     union {
>         struct {
>             zone_id_t zm_index : 10;          /* which zone owns this page */
>             uint16_t  zm_guarded : 1;
>             uint16_t  zm_inline_bitmap : 1;
>             zm_len_t  zm_chunk_len : 4;
>         };
>         uint16_t zm_bits;
>     };
>     union {
>         uint16_t zm_alloc_size;
>         struct { uint8_t zm_page_index; uint8_t zm_subchunk_len; };
>         uint16_t zm_oob_offs;
>     };
>     union {
>         uint32_t zm_bitmap;
>         uint32_t zm_bump;
>     };
>     union {
>         struct { zone_pva_t zm_page_next; zone_pva_t zm_page_prev; };
>         vm_offset_t zm_pgz_orig_addr;
>         struct zone_page_metadata *zm_pgz_slot_next;
>     };
> };
> static_assert(sizeof(struct zone_page_metadata) == 16, "validate packing");
> ```

Address-to-metadata resolution:

> **File: [`osfmk/kern/zalloc.c:960-964`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L960-L964)**
>
> ```c
> __header_always_inline struct zone_page_metadata *
> zone_meta_from_addr(vm_offset_t addr)
> {
>     return zone_pva_to_meta(zone_pva_from_addr(addr));
> }
> ```

The helpers are thin. `zone_pva_from_addr` converts the address to a packed `zone_pva_t` — a signed 32-bit value derived from `(int32_t)(addr >> PAGE_SHIFT)` — and `zone_pva_to_meta` indexes `zone_info.zi_meta_base` by that signed index. The `int32_t` step matters: kernel addresses have their high bits set, so treating the PFN as unsigned would overflow past the metadata array. Sign-extending makes the arithmetic land on the right slot. O(1) resolution from any zone-map address.

The 10-bit width of `zm_index` caps the kernel at 1024 zones. The current count is defined at [`zalloc_internal.h:585`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc_internal.h#L585):

> ```c
> #define MAX_ZONES       690
> ```

690 in `xnu-11215.41.3` (iOS 18.1 / macOS 15.1). The value grows across releases as Apple adds zones, but the hard ceiling is 1024 — whatever fits in the 10-bit `zm_index`. Wider would cost cache pressure on every validation; narrower would hit the limit.

Bitmap scan has an anti-determinism property:

> **File: [`osfmk/kern/zalloc.c:2115-2131`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L2115-L2131)**
>
> ```c
> static vm_offset_t
> zone_meta_find_and_clear_bit(
>     zone_t zone, zone_stats_t zs,
>     struct zone_page_metadata *meta, zalloc_flags_t flags)
> {
>     vm_offset_t eidx = zs->zs_alloc_rr + 1;
>
>     if (meta->zm_inline_bitmap) {
>         eidx = zba_scan_bitmap_inline(zone, meta, flags, eidx);
>     } else {
>         eidx = zba_scan_bitmap_ref(zone, meta, eidx);
>     }
>     zs->zs_alloc_rr = (uint16_t)eidx;
>     return eidx;
> }
> ```

The scan starts at `zs->zs_alloc_rr + 1`, not slot 0. That cursor is per-CPU and advances past the last-returned slot, so the allocator won't return the same slot twice in immediate succession — a freed slot can't come back as the very next allocation on the same CPU. What the cursor *doesn't* do is prevent adjacent allocations: if slots N and N+1 are both free and the cursor lands on N+1, you'll get N+1 right after N. "Alloc two to get neighbors" is still a working grooming pattern; what this breaks is strict LIFO reuse within a page.

## 8. Page-layer allocator: `vm_page_grab_options`

The zone allocator's expansion path consumes physical pages one at a time from `vm_page_grab_options`. That function has its own two-tier structure — per-CPU fast path, global slow path.

> **File: [`osfmk/vm/vm_resident.c:3218`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/vm/vm_resident.c#L3218)** (paraphrased)
>
> ```c
> restart:
>     disable_preemption();
>     mem = *PERCPU_GET(free_pages);
>
>     if (mem) {
>         *PERCPU_GET(free_pages) = mem->vmp_snext;
>         mem->vmp_q_state = VM_PAGE_NOT_ON_Q;
>         enable_preemption();
>         return mem;                                    /* HOT */
>     }
>     enable_preemption();
>
>     vm_free_page_lock_spin();                          /* global lock */
>
>     /* ... compute pages_to_steal ... */
>
>     while (pages_to_steal--) {
>         while (vm_page_queue_empty(&vm_page_queue_free[color].qhead)) {
>             color = (color + 1) & vm_color_mask;
>         }
>         vm_page_queue_remove_first(
>             &vm_page_queue_free[color].qhead, mem, vmp_pageq);
>
>         #if defined(__arm64__)
>         color = (color + 1) & vm_color_mask;           /* rotate INSIDE */
>         #endif
>
>         tail->vmp_snext = mem; tail = mem;
>     }
>
>     *PERCPU_GET(free_pages) = head;
>     vm_free_page_unlock();
>     goto restart;
> ```

The hot path is a per-CPU linked list: pop the head, no lock. The cold path refills from `vm_page_queue_free[color]` under `vm_free_page_lock`. Colors partition free pages by `(phys_page_num & vm_color_mask)` — pages with the same color map to the same L2/L3 cache set.

The architectural split in the inner loop is worth flagging. On x86, the dequeue is `vm_page_queue_remove_first_with_clump` — it drains a *clump* (a run of physically-adjacent pages from the same color) and advances color only when a clump boundary is hit. Consecutive allocations share a color across the clump, then rotate. On arm64 the dequeue is plain `vm_page_queue_remove_first`, and `color = (color + 1) & vm_color_mask` runs **every iteration** — so N consecutive allocations come from N different cache sets. The tradeoff is apparently different on Apple Silicon — likely because M-series L2 pressures against same-color allocations more than Intel's does, but I don't have the profiling numbers to prove it.

## 9. Zone expansion: how an exhausted zone gets new pages

Everything above is what happens when the zone has memory. At some point it runs out — every CPU cache dry, both depots empty, and the zone's own `z_pageq_partial` has nothing usable. Then it has to grow.

The trigger is in `zalloc_item`, under `z_lock`:

> **File: [`osfmk/kern/zalloc.c:6619-6662`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L6619-L6662)** (decision block)
>
> ```c
> zone_lock_nopreempt_check_contention(zone);
>
> if (__improbable(zone->z_elems_free <= zone->z_elems_rsv / 2)) {
>     if ((flags & Z_NOWAIT) || zone->z_elems_free) {
>         zone_expand_async_schedule_if_allowed(zone);
>     } else {
>         zone_expand_locked(zone, flags);        /* grow now */
>     }
>     if (__improbable(zone->z_elems_free == 0)) {
>         zs->zs_alloc_fail++;
>         zone_unlock(zone);
>         if (__improbable(flags & Z_NOFAIL)) {
>             zone_nofail_panic(zone);
>         }
>         return (struct kalloc_result){ };
>     }
> }
> ```

Two paths. If the caller can block and the zone is truly empty, grow inline via `zone_expand_locked`. If the caller can't block but the zone has some elements left, schedule an async growth and satisfy this alloc from the remaining reserve — the async worker runs `zone_expand_locked` later, hopefully before the zone runs out for real.

`zone_expand_locked` is where the actual work happens, and it's worth walking carefully.

### Step 1 — VA acquisition: `z_pageq_va` first, then the submap

Before asking VM for anything, the allocator checks if it already has reserved VA sitting around with no physical backing. This is what `z_pageq_va` tracks:

> **File: [`osfmk/kern/zalloc.c:4859-4870`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L4859-L4870)**
>
> ```c
> if (zone_pva_is_null(z->z_pageq_va)) {
>     zone_allocate_va_locked(z, flags);
> }
>
> meta = zone_meta_queue_pop(z, &z->z_pageq_va);
> addr = zone_meta_to_addr(meta);
> if (meta->zm_chunk_len == ZM_SECONDARY_PAGE) {
>     cur_pages = meta->zm_page_index;
>     meta -= cur_pages;
>     addr -= ptoa(cur_pages);
>     zone_meta_lock_in_partial(z, meta, cur_pages);
> }
> ```

Read that carefully — the structure is subtler than "sequestered vs fresh." The `z_pageq_va` queue is the single VA source either way. When it's empty, `zone_allocate_va_locked` repopulates it; when it's non-empty, the queue already has what we need. The branch is *whether we need to refill*, not *which allocator to call*. `zone_allocate_va_locked` itself (not shown) dispatches internally: for sequestered submaps it carves from the sequester pool, for data submaps it calls `kmem_alloc` on the submap. Either way, the VA lands on `z_pageq_va` before the pop below.

The `ZM_SECONDARY_PAGE` rewind is load-bearing. If the queue hands us a metadata pointer that's a *secondary* page of a chunk (because an earlier expansion populated only a subset), we walk `meta` and `addr` back to the chunk's primary page — the rest of expansion operates on the whole chunk, not just the partial tail.

This is where *submap sequestering* earns its keep. When GC released this zone's physical pages earlier, sequestered submaps retained the VA on `z_pageq_va` rather than returning it to the submap. Reusing that VA here means the zone grows within its own pre-allocated address space. A sequestered zone's VAs are owned by *that zone* forever — different zones never share VA. This is the layer-below-zone-allocator defense against page-level cross-cache (section 11).

### Step 2 — Physical pages via `vm_page_grab_options`

The allocator loops calling the primitive from section 8, one physical page per iteration:

> **File: [`osfmk/kern/zalloc.c:4894-4910`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L4894-L4910)**
>
> ```c
> while (pages < z->z_chunk_pages - cur_pages) {
>     uint_t grab_options = VM_PAGE_GRAB_OPTIONS_NONE;
>     vm_page_t m = vm_page_grab_options(grab_options);
>
>     if (m) {
>         pages++;
>         m->vmp_snext = page_list;
>         page_list = m;
>         vm_page_zero_fill(m);
>         continue;
>     }
>
>     if (pages >= min_pages &&
>         !zone_expand_wait_for_pages(waited)) {
>         break;
>     }
>
>     if ((flags & Z_NOPAGEWAIT) == 0) {
>         VM_PAGE_WAIT();
>         continue;
>     }
> }
> ```

Pages are chained locally via `vmp_snext` into a singly-linked list and zero-filled before being handed to the wiring step. Each successful call drains one page from VM's per-CPU free list (section 8's hot path) — which is how the two allocators compose cleanly: the zone allocator's fast path leans on the page allocator's fast path, and neither takes a global lock on the happy path.

### Step 3 — Wire physical into VA: `kernel_memory_populate_object_and_unlock`

> **File: [`osfmk/kern/zalloc.c:4962-4966`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L4962-L4966)**
>
> ```c
> kernel_memory_populate_object_and_unlock(object,
>     addr + ptoa(cur_pages), addr + ptoa(cur_pages),
>     ptoa(pages), page_list,
>     zone_kma_flags(z, zsflags, flags), VM_KERN_MEMORY_ZONE,
>     zone_page_prot(zsflags), zone_mapping_type(z));
> ```

This is where the physical pages get installed into the submap's vm_map. PTEs are written, pages are wired (pageout daemon can't steal them), and the VA becomes dereferenceable.

The `zone_page_prot(zsflags)` call is the permission bit that distinguishes read-only zones (`Z_SUBMAP_IDX_READ_ONLY`) from writable ones. For a `proc_ro` zone, this returns `VM_PROT_READ` — you can't write to allocations from that zone after initialization. That's how `ZONE_ID_PROC_RO`, `ZONE_ID_CS_BLOB`, and `ZONE_ID_AMFI_OSENTITLEMENTS` get their immutability guarantee — enforced at the pagetable level, not by convention.

### Step 4 — The binding: `zcram_and_lock` writes `zm_index`

This is the step that answers "how does a new page become owned by a specific zone." The metadata was described in section 7; here is where it gets written.

> **File: [`osfmk/kern/zalloc.c:3946-3999`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L3946-L3999)** (excerpt)
>
> ```c
> zcram_and_lock(zone_t zone, vm_offset_t addr, uint32_t pg_va_new,
>                uint32_t pg_start, uint32_t pg_end, uint16_t lock)
> {
>     zone_id_t zindex = zone_index(zone);
>     /* ... */
>     struct zone_page_metadata *meta = zone_meta_from_addr(addr);
>     uint32_t chunk_pages = zone->z_chunk_pages;
>     /* ... */
>
>     if (pg_start == 0) {
>         uint16_t chunk_len = (uint16_t)pg_end;
>         /* ... */
>
>         meta[0] = (struct zone_page_metadata){
>             .zm_index         = zindex,               // THE binding
>             .zm_guarded       = guarded,
>             .zm_inline_bitmap = inline_bitmap,
>             .zm_chunk_len     = chunk_len,
>             .zm_alloc_size    = lock,
>         };
>
>         for (uint16_t i = 1; i < chunk_pages; i++) {
>             meta[i] = (struct zone_page_metadata){
>                 .zm_index          = zindex,          // same for secondaries
>                 .zm_guarded        = guarded,
>                 .zm_inline_bitmap  = inline_bitmap,
>                 .zm_chunk_len      = secondary_len,   // ZM_SECONDARY_PAGE
>                 .zm_page_index     = (uint8_t)i,
>                 /* ... */
>             };
>         }
>     }
>     /* ... push meta onto z_pageq_empty or z_pageq_partial ... */
>     zone_lock(zone);                /* caller gets lock back */
> }
> ```

The line `.zm_index = zindex` (where `zindex = zone_index(zone)`) is where the page-to-zone binding happens. Before this write, the page is just memory mapped at some VA in the submap. After, every `zfree()` targeting any address on this page will compare its caller-zone against `zone_array[zm_index]`. Any cross-type attempt panics.

`zone_index(z)` is not quite the bare `(z - zone_array)` subtraction you'd guess. The actual definition at [`zalloc_internal.h:610-624`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc_internal.h#L610-L624):

> ```c
> __pure2
> static inline zone_id_t
> zone_index(zone_t z)
> {
>     unsigned long delta;
>     uint64_t quo;
>
>     delta = (unsigned long)z - (unsigned long)zone_array;
>     if (delta >= MAX_ZONES * sizeof(*z)) {
>         zone_invalid_panic(z);
>     }
>     quo = Z_FAST_QUO(delta, Z_MAGIC_QUO(sizeof(*z)));
>     __builtin_assume(quo < MAX_ZONES);
>     return (zone_id_t)quo;
> }
> ```

Three things worth calling out. First, the input is sanitized: anything outside `[zone_array, zone_array + MAX_ZONES)` panics via `zone_invalid_panic`, so a corrupted `zone_t` can't produce an out-of-bounds `zm_index`. Second, `struct zone` is not a power-of-two size, so the compiler would emit a real division for `delta / sizeof(struct zone)` — `Z_FAST_QUO` with a precomputed magic number turns that into a multiply-and-shift, shaving the hot path. Third, `zone_has_index` (section 10) performs the inverse check — given a `zm_index`, does `&zone_array[zid] == z`? — which is why the 10-bit field is the sole identity claim the page makes about its zone.

Everything the zone allocator knows about ownership is encoded in that one 10-bit field. GC later reads it to decide "can this page go back to VM?" (section 12). `zfree` reads it to decide "is this caller allowed to free into this zone?" (section 10). And expansion writes it here, in exactly one place.

### Step 5 — The async variant: `zone_expand_async_schedule_if_allowed`

If the caller couldn't block (`Z_NOWAIT` in a caller that saw the zone dipping under reserve), a kernel thread picks up the work — but only if a handful of eligibility checks pass:

> **File: [`osfmk/kern/zalloc.c:4644-4663`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L4644-L4663)**
>
> ```c
> static inline void
> zone_expand_async_schedule_if_allowed(zone_t zone)
> {
>     if (zone->z_async_refilling || zone->no_callout) {
>         return;
>     }
>     if (zone_exhausted(zone)) {
>         return;
>     }
>     if (__improbable(startup_phase < STARTUP_SUB_EARLY_BOOT)) {
>         return;
>     }
>     if (!vm_pool_low() || zone_supports_vm(zone)) {
>         zone->z_async_refilling = true;
>         thread_call_enter(&zone_expand_callout);
>     }
> }
> ```

Four gates before the thread-call fires: already-refilling, no-callout zones, exhausted zones, and (crucially) early-boot phase. The last condition — `!vm_pool_low() || zone_supports_vm(zone)` — is the one with load-bearing consequences: under memory pressure, async refill is suppressed for most zones (only those that set `z_supports_vm` proceed). When the thread-call does fire, it eventually runs `zone_expand_locked` on a worker thread, going through Steps 1-4 above. So the "async expansion has been running ahead of demand" guarantee is a *steady-state* property; under pressure, a `Z_NOWAIT` alloc on a draining zone can legitimately fail.

### Summary of the expansion pipeline

```
  zalloc → zalloc_item (z_elems_free <= z_elems_rsv / 2)
             │
             ├── Z_WAITOK ── zone_expand_locked
             │                │
             │                ├─ Step 1: VA
             │                │     z_pageq_va  (pop; refill via
             │                │     zone_allocate_va_locked if empty)
             │                │
             │                ├─ Step 2: phys pages
             │                │     vm_page_grab_options × N
             │                │     (hot path: per-CPU free list)
             │                │
             │                ├─ Step 3: wire
             │                │     kernel_memory_populate_object_and_unlock
             │                │     (writes PTEs, applies zone_page_prot)
             │                │
             │                └─ Step 4: bind
             │                      zcram_and_lock
             │                      meta->zm_index = zone_index(z)   ← THE binding
             │                      push onto z_pageq_empty
             │
             └── Z_NOWAIT ── zone_expand_async_schedule_if_allowed
                               └─ worker thread later runs zone_expand_locked
```

One writer of `zm_index` in normal operation: Step 4. One reader per `zfree`: the validation chain in the next section.

## 10. `zfree()`: poisoning, validation, freelist return

Now that `zone_page_metadata` (section 7) and the expansion-time binding (section 9) are in hand, the validation path on `zfree` is readable.

Entry point:

> **File: [`osfmk/kern/zalloc.c:6263-6275`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L6263-L6275)**
>
> ```c
> void
> (zfree)(zone_t zov, void *addr)
> {
>     zone_t zone = zov->z_self;
>     zone_stats_t zstats = zov->z_stats;
>     vm_offset_t esize = zone_elem_inner_size(zone);
>
>     assert(zone > &zone_array[ZONE_ID__LAST_RO]);
>     assert(!zone->z_percpu && !zone->z_permanent && !zone->z_smr);
>     vm_memtag_bzero(addr, esize);
>
>     zfree_ext(zone, zstats, addr, ZFREE_PACK_SIZE(esize, esize));
> }
> ```

The `vm_memtag_bzero` is the poisoning step (pairing with `zalloc_validate_element` from section 4). Every byte of a freed element is zeroed before it reaches the magazine.

Then validation:

> **File: [`osfmk/kern/zalloc.c:6073-6111`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L6073-L6111)**
>
> ```c
> void
> zfree_ext(zone_t zone, zone_stats_t zstats, void *addr, uint64_t combined_size)
> {
>     vm_offset_t esize = ZFREE_ELEM_SIZE(combined_size);
>     vm_offset_t elem = (vm_offset_t)addr;
>
>     elem = __zcache_mark_invalid(zone, elem, combined_size);  /* VALIDATE */
>
>     disable_preemption();
>     int cpu = cpu_number();
>     zpercpu_get_cpu(zstats, cpu)->zs_mem_freed += esize;
>
>     if (zone->z_pcpu_cache) {
>         zone_cache_t cache = zfree_cached_get_pcpu_cache(zone, cpu);
>         if (__probable(cache)) {
>             cache->zc_free_elems[cache->zc_free_cur++] = elem;    /* push */
>             return enable_preemption();
>         }
>     }
>
>     return zfree_item(zone, elem);
> }
> ```

One-line push on the fast path. Everything interesting is inside `__zcache_mark_invalid`:

> **File: [`osfmk/kern/zalloc.c:6006-6052`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L6006-L6052)**
>
> ```c
> __attribute__((always_inline))
> static inline vm_offset_t
> __zcache_mark_invalid(zone_t zone, vm_offset_t elem, uint64_t combined_size)
> {
>     struct zone_page_metadata *meta;
>     vm_offset_t offs;
>
> #pragma unused(combined_size)
> #if CONFIG_PROB_GZALLOC
>     if (__improbable(pgz_owned(elem))) {
>         elem = pgz_unprotect(elem, __builtin_frame_address(0));
>     }
> #endif /* CONFIG_PROB_GZALLOC */
>
>     meta = zone_meta_from_addr(elem);
>     if (!from_zone_map(elem, 1) || !zone_has_index(zone, meta->zm_index)) {
>         zone_invalid_element_panic(zone, elem);          /* CHECK 1 + 2 */
>     }
>
>     offs = (elem & PAGE_MASK) - zone_elem_inner_offs(zone);
>     if (meta->zm_chunk_len == ZM_SECONDARY_PAGE) {
>         offs += ptoa(meta->zm_page_index);
>     }
>
>     if (!Z_FAST_ALIGNED(offs, zone->z_align_magic)) {
>         zone_invalid_element_panic(zone, elem);          /* CHECK 3 */
>     }
>
>     /* ... KASan quarantine bookkeeping, VM-tag updates when z_uses_tags ... */
>     elem = zone_tag_free_element(zone, elem, ZFREE_ELEM_SIZE(combined_size));
>     return elem;
> }
> ```

Before any validation runs, the function first handles the PGZ case. If the pointer belongs to a PGZ-shadowed page (`pgz_owned(elem)` — true when the address falls inside the `zi_pgz_range`), `pgz_unprotect` translates it back to the real allocation address. The checks that follow run on the unwrapped pointer; without this step they'd land on PGZ-slot metadata instead of the original page's metadata and panic on a legitimate free.

Then the three actual checks:

First, `from_zone_map(elem, 1)` — is the address even inside the zone submap region? If someone passes a stack pointer or an attacker-crafted address outside the zone map, that fails and panics. Arbitrary-pointer frees blocked.

Second, `zone_has_index(zone, meta->zm_index)` — does the caller's claimed zone match what the page metadata says? This is the important one. This is what makes `kalloc_type` a real guarantee rather than a naming convention.

Third, `Z_FAST_ALIGNED` — does the pointer land on an element boundary, or is it somewhere inside an element? Intra-element frees panic too. Less exploitable in practice but still a sanity check.

The identity check itself:

> **File: [`osfmk/kern/zalloc.c:742-746`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L742-L746)**
>
> ```c
> static inline bool
> zone_has_index(zone_t z, zone_id_t zid)
> {
>     return zone_array + zid == z;
> }
> ```

One pointer comparison. `zone_array` is the global array of `struct zone`; `zid` is the page's 10-bit `zm_index` — the value written by `zcram_and_lock` in section 9, step 4. If `&zone_array[zid] != z`, the page doesn't belong to this zone. On arm64 this compiles to about three instructions (`madd`, `cmp`, `cset`). This is the load-bearing primitive for the "you cannot zfree into the wrong zone" claim.

When check 2 fails, the panic gives you both sides:

> **File: [`osfmk/kern/zalloc.c:773-803`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L773-L803)**
>
> ```c
> static void
> zone_page_metadata_index_confusion_panic(zone_t zone, vm_offset_t addr,
>     struct zone_page_metadata *meta)
> {
>     /* ... zid = meta->zm_index; resolve src_zone ... */
>     panic("%p not in the expected zone %s%s[%d], but found in %s%s[%d]",
>         (void *)addr, zone_heap_name(zone), zone->z_name, zone_index(zone),
>         zone_heap_name(src_zone), src_zone->z_name, zidx);
> }
> ```

Useful when triaging panics from the wild — the expected-vs-found zone pair tells you which type was being freed into which.

## 11. Cross-cache attacks: object-level vs page-level

A note on terminology. "Cross-cache" gets used as a catch-all in exploit writeups, but it actually covers two very different attacks. The allocator's defenses target one of them. The other is outside its remit.

**Object-level cross-cache.** Within a single zone, can a freed object of type A come back as type B? This is what SLUB was vulnerable to before `CONFIG_RANDOM_KMALLOC_CACHES`. A `kmalloc-64` cache held every 64-byte allocation regardless of type, so `free(struct_A*); alloc() -> struct B*` trivially confused types.

**Page-level cross-cache.** Different question: can a whole page migrate from zone A's ownership to zone B's ownership through GC, such that a stale A-pointer now points into a page owned by B? The zones stay internally pure; the page ownership flipped underneath.

These are fundamentally different, and crucially, **the zone allocator is responsible for defending against object-level cross-cache only.**

### What the zone allocator actually prevents

Object-level cross-cache is blocked completely, and the mechanism is the combination from sections 9 and 10:

- `kalloc_type` routes each type to its own zone. `struct A` and `struct B` of the same size are in *different zones* from the start. There is no single zone holding both. (How that routing actually works — the signature hash, boot-time shuffle, per-callsite stub patching — is its own topic; here I'll just treat "different types live in different zones" as a given.)
- Expansion (section 9, step 4) writes `meta->zm_index = zone_index(z)` for every freshly-granted page. That 10-bit field is the zone's sole identity claim over the page.
- `zfree` (section 10) reads `meta->zm_index` and panics if the caller's zone doesn't match. Every free is checked; there is no fast-path bypass.

So within the zone allocator's domain, a slot that belongs to zone A can never be handed out as an allocation for zone B. This is absolute. Object-level cross-cache is a solved problem, at O(1) cost per free.

### What the zone allocator cannot prevent, by design

Page-level cross-cache is outside the allocator's responsibility. It has to be, because the allocator has to be able to hand pages back to VM — otherwise every zone leaks pages forever, and a kernel that allocated 100 million `vm_map_entry`s during a stress test would hold those pages until reboot.

The sequence that constitutes a page-level cross-cache:

1. Attacker drains zone A of allocations by freeing everything.
2. All of A's pages move to `z_pageq_empty`.
3. `zone_gc` (section 12) runs — `zone_reclaim_chunk` releases A's empty pages back to VM.
4. VM later hands one of those pages to zone B via `zone_expand_locked` → Step 2 (`vm_page_grab_options`).
5. Step 4 (`zcram_and_lock`) rewrites `meta->zm_index` to zone B's ID. The page now legitimately belongs to B.
6. A dangling pointer the attacker saved from step 1 now points at a slot inside zone B's space.

From the allocator's perspective, every step above is correct behavior. `zcram_and_lock` *must* be allowed to overwrite `zm_index` or fresh pages couldn't be granted. GC *must* be allowed to release pages or memory would leak. `zfree`'s check on `zm_index` has no standing here because the attack uses a stale pointer directly, bypassing `zfree` altogether.

### Where page-level defenses live

The defenses exist, but they live at *layers outside* the zone allocator — the VM/submap layer and the `kalloc_type` routing layer:

**Submap sequestering.** For sequestered submaps, `zone_reclaim_chunk` releases physical pages back to VM but *keeps the VA* on `z_pageq_va`. A VA that once served zone A is permanently reserved to zone A's submap. When zone B later expands, its expansion (section 9, step 1) asks the submap for fresh VA and cannot receive a VA that was previously reserved to a different zone's use. Page-level cross-cache through VA reuse is blocked at the submap level, before the zone allocator ever sees the page.

**`kalloc_type` submap segregation under SAD_FENG_SHUI.** Different types of the same size land in different submaps (`GENERAL_0..3`). For a page-level cross-cache to succeed between two distinct types, the pages would have to migrate across submap boundaries, which the sequestered-VA mechanism above prevents by submap.

**The zone allocator's role in this defense.** It honors `z_pageq_va` in Step 1 of expansion, and it honors the sequester flag in `zone_reclaim_chunk`. But the *decision* that a submap is sequestered is made at submap setup; the *decision* that a type goes to submap X is made at `kalloc_type` registration. The zone allocator is a cooperative consumer of these policies, not their author.

### Why the framing matters

I got this wrong the first time I tried to explain it — described "kernel heap sequestering" as a zone-allocator feature, which it isn't. Sequestering is a submap contract that the allocator cooperates with. The line between the two looks fuzzy from above but becomes sharp once you see that `zone_submap_is_sequestered()` is what drives every sequestering-related decision, and that function is tiny — it checks the submap index, period. The allocator's job is to *honor* sequestering when the submap layer requests it, not to invent it.

When an exploit writeup says "we achieved a cross-cache reuse," the first question to ask is which class. Object-level would mean a bug in the allocator itself — a real surprise, and big news. Page-level is much more common and is what the sequestering / segregation machinery is designed against. The full page-level chain is worth a separate writeup; I'll sketch the shape in §13.

## 12. Garbage collection and how pages leave

Pages don't automatically leave a zone. They accumulate on `z_pageq_full`, drift to `z_pageq_partial` as elements free, arrive on `z_pageq_empty` when fully free — but they stay bound to the zone until GC runs.

> **File: [`osfmk/kern/zalloc.c:7969-8003`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L7969-L8003)**
>
> ```c
> void
> zone_gc(zone_gc_level_t level)
> {
>     zone_reclaim_mode_t mode;
>
>     switch (level) {
>     case ZONE_GC_TRIM:  mode = ZONE_RECLAIM_TRIM; break;
>     case ZONE_GC_DRAIN: mode = ZONE_RECLAIM_DRAIN; break;
>     case ZONE_GC_JETSAM:
>         kill_process_in_largest_zone();
>         mode = ZONE_RECLAIM_TRIM;
>         break;
>     }
>
>     current_thread()->options |= TH_OPT_ZONE_PRIV;
>     lck_mtx_lock(&zone_gc_lock);
>     zone_reclaim_all(mode);
>     lck_mtx_unlock(&zone_gc_lock);
> }
> ```

Per-page reclaim:

> **File: [`osfmk/kern/zalloc.c:7453-7475`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.c#L7453-L7475)**
>
> ```c
> zone_reclaim_chunk(
>     zone_t z, struct zone_page_metadata *meta, uint32_t free_count)
> {
>     zone_security_flags_t zsflags = zone_security_config(z);
>     bool sequester = !z->z_destroyed;
>
>     if (zone_submap_is_sequestered(zsflags)) {
>         /*
>          * If the entire map is sequestered, we can't return the VA.
>          * It stays pinned to the zone forever.
>          */
>         sequester = true;
>     }
>
>     zone_meta_queue_pop(z, &z->z_pageq_empty);
>     /* ... release physical pages to VM; keep VA on z_pageq_va if sequester ... */
> }
> ```

GC is the symmetric counterpart to expansion (section 9). Where expansion writes `zm_index` and pushes to `z_pageq_empty`, reclaim verifies the page is on `z_pageq_empty` with `zm_alloc_size == 0` and releases physical pages to VM. For sequestered submaps (`zone_submap_is_sequestered(zsflags)` returns true), the VA is not released — it goes back to `z_pageq_va` for future reuse by the *same* zone. This is the mechanism that makes page-level cross-cache impossible on sequestered submaps: the VA never reaches another zone.

## 13. Exploitation surface: what the allocator does and doesn't give an attacker

Putting the attacker's view together.

Object-level cross-zone reuse is blocked absolutely — as long as `zm_index` is intact. Every `zfree` validates `zone_has_index(zone, meta->zm_index)`; a freed `struct inpcb *` never gets accepted by `vm_map_entry_zone`. The integrity of `zm_index` itself is platform-scoped and worth stating precisely. `zone_page_metadata` pages are *not* RO-late — they have to be writable for the allocator to work at all (`zm_alloc_size`, `zm_bitmap`, the queue-linkage fields mutate constantly). What protects them on SPTM silicon is the frame-type policy: metadata pages are typed so only allocator-blessed SPTM dispatches (`zcram_and_lock`, GC reclaim) can write them, and a generic EL1 KRW primitive gets refused at the SPTM layer. On older M-series without SPTM, metadata pages are not inside any KTRR/CTRR range — a KRW primitive can forge `zm_index` directly, and this has been used in public exploits. The "object-level isolation" guarantee is therefore absolute on SPTM silicon but only conventional on KTRR-era silicon.

Page-level cross-cache on modern XNU works on non-sequestered submaps only. In practice that means `Z_SUBMAP_IDX_DATA` — the rest are sequestered. But "cross-cache" in exploit writeups covers more ground than this single class. Pre-sequestering XNU (roughly iOS 13-era and earlier) saw page-level cross-cache against type zones directly, and those writeups are still the best reference for what modern sequestering is actually pushing back against. Same-signature collisions inside `kalloc_type` give the closest modern equivalent — two structurally identical types share a zone, and from the allocator's perspective same-zone reuse between them is legitimate. And physical-page reuse via `vm_page_grab` is a separate angle: a page freed by the zone allocator can end up backing an IOKit DMA buffer or a user-space fault on its next life, which is the mechanism behind many info-leak primitives. None of that is the zone allocator's problem to solve, but lumping everything under "cross-cache" without distinguishing these flavors is how writeups end up misattributing what the defenses actually do.

Same-zone reuse is largely untouched by the allocator — but how much protection it has depends on what *kind* of zone the target sits in. `kalloc_type` partitions by type, not by instance, so a dangling `vm_map_entry *` followed by another `vm_map_entry` allocation can land in the same slot; the (a)/(f) magazine split delays it, but doesn't prevent it, and against a noisy zone the delay is often small. Important exception: zones marked `z_smr` (like `ipc_port` in modern XNU) don't follow the (a)/(f) timing rules — freed elements are held by SMR epoch until pre-free readers have exited, which is a genuinely stronger guarantee than the magazine swap. So "same-zone UAF → reuse" works cleanly against ordinary `kalloc_type` zones but runs into a different, stronger defense on SMR zones.

The per-CPU allocation cursor is a statistical hint, not a prediction primitive. `zs->zs_alloc_rr` is per-CPU state, but userland on iOS cannot pin threads to specific CPUs (no `pthread_setaffinity_np`), and the cursor is mutated by any interrupt handler or preempted kernel allocation that runs on the same CPU. Over many allocations, slot placement is biased in ways a determined attacker can observe and exploit, but single-allocation placement isn't predictable from userland.

SAD_FENG_SHUI makes grooming noisier rather than impossible. Submap ASLR, the random `kmem_shuffle` type-to-submap assignment, random chunk sizing, guard-page sprinkling, the round-robin cursor — they multiply into enough uncertainty that simple "spray N, free every other, spray target type" layouts become unreliable. Exploits compensate with bigger sprays, address leaks, and staged grooming. The cost goes up; it doesn't go to infinity.

The allocator's security model isn't "exploitation impossible." It's "every allocator-mediated bug class faces specific, named, O(1)-cost checks, and every randomness source rerolls per boot." Bug classes that don't go through the allocator (info leaks, bounded writes, kernel-object semantic confusion) are the subsystem's job to defend against and are unaffected by any of this. Within the allocator's domain, a couple of things are genuinely absolute on SPTM silicon — object-level cross-type isolation, SPTM-enforced metadata integrity — and everything else adds marginal cost that compounds over a chain. The through-line in modern exploit writeups is always the same: they work, but only by paying attention to each of these properties and planning around them. That's the design target and it holds up.

## 14. Two worked traces: `struct ipc_port` and `struct socket` from userland to `zalloc_ext`

Everything above describes the zone allocator in isolation. This section walks two concrete allocations end-to-end — a Mach-trap allocation and a BSD-syscall allocation — so the fast path, the zone config, and the userland-to-`zalloc_ext` call chain connect in one picture. The two examples are picked deliberately: `ipc_port` uses every allocator feature at once, and `socket` demonstrates what happens when a subsystem opts out of zone caching and builds its own instead.

### Path 1 — `struct ipc_port` via `mach_reply_port()`

#### Userland stub

`mach_reply_port()` is declared in [`mach/mach_traps.h:88`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/mach/mach_traps.h#L88) and registered as Mach trap **-26** at [`mach/syscall_sw.h:103`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/mach/syscall_sw.h#L103):

```c
kernel_trap(mach_reply_port,-26,0)
```

The `kernel_trap` macro on arm64 at [`osfmk/mach/arm/syscall_sw.h:110-117`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/mach/arm/syscall_sw.h#L110-L117) expands to three instructions — no `cerror` branch, because Mach traps don't set `errno`:

```asm
_mach_reply_port:
    mov   x16, #(-26)         ; trap number (negative = Mach trap)
    svc   #SWI_SYSCALL        ; synchronous exception, EL0 → EL1
    ret
```

`#SWI_SYSCALL` is `0x80` ([`vm_param.h:378`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/mach/arm/vm_param.h#L378)), but on arm64 the hardware ignores the SVC immediate — the trap number lives entirely in `x16`. The `0x80` is vestigial, carried over from 32-bit ARM's `swi`, where the immediate *was* the trap number.

#### Kernel trap dispatch

The SVC lands in the arm64 synchronous exception vector. [`sleh.c:2084`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/arm64/sleh.c#L2084) routes by sign of `x16`:

```c
if (trap_no < 0) {
    ...
    mach_syscall(state);              /* negative → Mach trap */
} else {
    unix_syscall(state, thread, p);   /* non-negative → BSD syscall */
}
```

`mach_syscall` itself lives at [`osfmk/arm64/bsd_arm64.c:177`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/arm64/bsd_arm64.c#L177). The first thing it does is flip the sign — the Mach trap table is indexed with a positive number:

```c
int call_number = get_saved_state_svc_number(state);
...
assert(call_number < 0);        /* otherwise it would be a Unix syscall */
call_number = -call_number;     /* -26 → 26 */
...
mach_call = mach_trap_table[call_number].mach_trap_function;
```

Table entry 26 at [`syscall_sw.c:132`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/syscall_sw.c#L132):

```c
/* 26 */ MACH_TRAP(mach_reply_port, 0, 0, NULL, .mach_trap_returns_port = 1),
```

#### Down to the zone

```
userland mach_reply_port()                      libsyscall stub
    │  mov x16,#-26 ; svc #SWI_SYSCALL ; ret
    ▼
EL0 → EL1 synchronous exception                 sleh.c:2084 (sign dispatch)
    │
    ▼
mach_syscall(state)                             bsd_arm64.c:177
    │  call_number = -x16           (-26 → 26)
    │  mach_call = mach_trap_table[26].mach_trap_function
    ▼
mach_reply_port(args)                           ipc_tt.c:1496
    │
    ▼
ipc_port_alloc(space, flags, &name, &port)      ipc_port.c:870
    │
    ▼
ipc_object_alloc(space, IOT_PORT, ...)          ipc_object.c:427
    │  io_alloc(IOT_PORT, Z_WAITOK|Z_ZERO|Z_NOFAIL)
    ▼
zalloc_flags(ipc_object_zones[IOT_PORT], ...)   zalloc.c:7104
    │  assert !z_percpu && !z_permanent
    │  assert zone > &zone_array[ZONE_ID__LAST_RO]
    ▼
zalloc_ext(zone, zstats, flags)                 zalloc.c:6850
    │
    ├── HOT (z_pcpu_cache != NULL):
    │     disable_preemption
    │     cache = zalloc_cached_get_pcpu_cache(...)
    │     index = --cache->zc_alloc_cur
    │     addr  = cache->zc_alloc_elems[index]
    │     cache->zc_alloc_elems[index] = 0
    │     zpercpu_get_cpu(zstats,cpu)->zs_mem_allocated += esize
    │     enable_preemption
    │     return zalloc_return(...)
    │   → lockless, per-CPU, no VM involvement
    │
    └── MISS: musttail → zalloc_item → (zone lock)
              │                       → eventually zone_expand_locked
              │                         Steps 1-4 (VA / pages / wire / zcram)
              ▼
              zcram_and_lock: meta->zm_index = ZONE_ID_IPC_PORT
```

The three flags packed into `io_alloc` each steer a different part of `zalloc_ext`: `Z_WAITOK` allows blocking, `Z_ZERO` zeroes the element after hand-off (redundant on the free-list path of a `ZC_ZFREE_CLEARMEM` zone, but the policy is explicit), and `Z_NOFAIL` combined with `Z_WAITOK` tells the allocator to drive jetsam under pressure rather than return failure. `mach_reply_port` has no clean path to report allocation failure back to userland, so it asks for infinite retry.

Zone config at [`ipc_object.c:125-129`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/ipc/ipc_object.c#L125-L129):

```c
#define IPC_OBJECT_ZC_BASE (ZC_ZFREE_CLEARMEM | ZC_SEQUESTER)
ZONE_INIT(&ipc_object_zones[IOT_PORT],
    "ipc ports", sizeof(struct ipc_port),
    IPC_OBJECT_ZC_BASE | ZC_CACHING, ZONE_ID_IPC_PORT, NULL);
```

Four properties packed in:

- Static early zone ID (`ZONE_ID_IPC_PORT` is an enum value before `ZONE_ID__FIRST_DYNAMIC` at [`zalloc.h:1635`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/kern/zalloc.h#L1635)) — the `zm_index` slot is resolved at compile time, not at `num_zones++` registration.
- `ZC_CACHING` — per-CPU magazines, so the fast path in section 4 fires.
- `ZC_SEQUESTER` — sequestered submap; on GC, VA stays owned by the zone forever.
- `ZC_ZFREE_CLEARMEM` — every `zfree` scrubs the element before it returns to the magazine, which is what lets `zalloc_validate_element` later check "is it still zero?"

### Path 2 — `struct socket` via `socket(2)`

#### Userland stub

BSD syscalls use a different libsyscall macro. [`syscalls.master:156`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/bsd/kern/syscalls.master#L156):

```
97   AUE_SOCKET   ALL   { int socket(int domain, int type, int protocol); }
```

The generated stub expands via `DO_SYSCALL` at [`libsyscall/custom/SYS.h:451-460`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/libsyscall/custom/SYS.h#L451-L460), which **does** carry a `cerror` tail — BSD syscalls must set `errno` and return -1 on failure:

```asm
_socket:
    mov   x16, #97            ; trap number (non-negative = BSD syscall)
    svc   #SWI_SYSCALL
    b.cc  2f                  ; carry-clear = success, skip cerror
    ARM64_STACK_PROLOG
    PUSH_FRAME
    bl    _cerror             ; sets errno, forces return -1
    POP_FRAME
    ARM64_STACK_EPILOG
2:  ret
```

Same SVC instruction, same ignored immediate. The difference is entirely in `x16`'s sign.

#### Kernel trap dispatch

Same exception vector, same sign dispatch in [`sleh.c:2084`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/arm64/sleh.c#L2084), but because `trap_no == 97` is non-negative, control routes to `unix_syscall` instead of `mach_syscall`. `unix_syscall` indexes the BSD `sysent[97]` table → `socket()` at [`uipc_syscalls.c:252`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/bsd/kern/uipc_syscalls.c#L252).

#### Down to the zone

```
userland socket(AF_INET, SOCK_STREAM, 0)        libsyscall stub
    │  mov x16,#97 ; svc #SWI_SYSCALL
    │  b.cc success / else bl _cerror
    ▼
EL0 → EL1 synchronous exception                 sleh.c:2084
    │  trap_no >= 0
    ▼
unix_syscall(state, thread, p)                  (BSD dispatcher)
    │  sysent[97] → socket
    ▼
socket(p, &uap, retval)                         uipc_syscalls.c:252
    │
    ▼
socket_common(p, dom, type, proto, ...)         uipc_syscalls.c:270
    │   falloc(p, &fp, &fd)       ← allocates struct fileproc (ZONE_ID_FILEPROC)
    ▼
socreate(dom, &so, type, proto)                 uipc_socket.c:851
    │
    ▼
socreate_internal(...)                          uipc_socket.c:634
    │
    ▼
soalloc(waitok, dom, type)                      uipc_socket.c:611
    │
    ├── PF_INET && SOCK_STREAM (TCP-v4):
    │     cached_sock_alloc(&so, how)           uipc_socket.c:446
    │     │
    │     ├── so_cache_head STAILQ non-empty:
    │     │     pop element (bzero it first)
    │     │     return — NO zone alloc this call
    │     │
    │     └── empty:
    │           zalloc_flags_buf(so_cache_zone, how|Z_ZERO)
    │           element size (uipc_socket.c:431-432):
    │             sizeof(struct socket) + 4
    │             + get_inpcb_str_size() + 4
    │             + get_tcp_str_size()
    │           → one zone alloc returns socket + inpcb + tcpcb bundled
    │
    └── everything else (UDP, UNIX, raw, …):
          so = zalloc_flags(socket_zone, how|Z_ZERO)   uipc_socket.c:619
```

The TCP-v4 branch is where the subsystem-layer choice becomes visible. Rather than asking for `ZC_CACHING` on `socket_zone`, the socket subsystem built its own recycling scheme: a distinct zone (`so_cache_zone` at [`uipc_socket.c:434-435`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/bsd/kern/uipc_socket.c#L434-L435)), a subsystem-level `STAILQ` freelist (`so_cache_head`) protected by `so_cache_mtx`, and a **bundled element** that packs `struct socket`, `struct inpcb`, and `struct tcpcb` into one allocation. Three allocations collapse into one. The zone allocator only sees the call when the subsystem freelist is empty.

### Zone comparison at a glance

| property                 | `ipc_object_zones[IOT_PORT]`                  | `socket_zone`                          | `so_cache_zone` (TCP-v4)                     |
|--------------------------|-----------------------------------------------|----------------------------------------|----------------------------------------------|
| declared at              | [`ipc_object.c:127`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/osfmk/ipc/ipc_object.c#L127)    | [`uipc_socket.c:245`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/bsd/kern/uipc_socket.c#L245)      | [`uipc_socket.c:434`](https://github.com/apple-oss-distributions/xnu/blob/xnu-11215.41.3/bsd/kern/uipc_socket.c#L434)        |
| zone ID                  | `ZONE_ID_IPC_PORT` (static, early)            | dynamic                                | dynamic                                      |
| flags                    | `ZC_ZFREE_CLEARMEM \| ZC_SEQUESTER \| ZC_CACHING` | `ZC_ZFREE_CLEARMEM`                | `ZC_PGZ_USE_GUARDS \| ZC_ZFREE_CLEARMEM`     |
| per-CPU magazines        | yes                                           | no                                     | no                                           |
| sequestered submap       | yes                                           | no                                     | no                                           |
| zero-on-free             | yes                                           | yes                                    | yes                                          |
| element payload          | `struct ipc_port`                             | `struct socket`                        | socket + inpcb + tcpcb bundled               |
| subsystem-level freelist | —                                             | —                                      | `so_cache_head` STAILQ under `so_cache_mtx`  |

### What these two tell you about the zone-allocator surface

`ipc_port` uses every zone-allocator feature at once: static ID, per-CPU magazines (lockless fast path per section 4), sequestered VA (no cross-type page reuse per section 11), and `zm_index` binding on the physical page. In steady state, a `mach_reply_port` call pops one element off a per-CPU cacheline and returns — no zone lock, no VM involvement.

`socket_zone` has neither caching nor sequestering. Control falls through `zalloc_ext`'s per-CPU block (since `z_pcpu_cache` is NULL) and tail-calls `zalloc_item`, which takes the zone lock. Freed sockets leave their VA in the data submap, where that VA is later eligible to back other data-submap zones. Same-signature collisions inside `kalloc_type` don't apply here (the socket zone isn't a kalloc_type zone), but the page-level cross-cache story (section 11) is relevant: non-sequestered VA is the attack surface.

`so_cache_zone` is what a subsystem builds *instead of* asking the zone allocator for caching. No `ZC_CACHING` on the zone itself — the recycling happens one level up, in `so_cache_head` under `so_cache_mtx`, and each cached element hands back a pre-constructed bundle of three objects. The zone allocator only sees the call when the subsystem-level freelist is empty. It's a reminder that "does this type have a fast path?" is not the same question as "does this zone have `ZC_CACHING`?" — the caching might live at a higher layer entirely.

The `zalloc_ext` code is the same in all three cases. What varies is whether each zone opted into `ZC_CACHING`, and whether the caller added their own freelist on top. Sections 4-10 describe what happens inside the allocator; this section shows what it looks like when two different subsystems reach into it from opposite directions.

---

*Everything above derives from reading `xnu-11215.41.3`. Line numbers and code quotes are verified against the public tree at [`apple-oss-distributions/xnu`](https://github.com/apple-oss-distributions/xnu/tree/xnu-11215.41.3). Where a snippet is shortened for clarity the quote says `(excerpt)` or `(paraphrased)`; where it's a direct quote the file link points to the exact span.*
