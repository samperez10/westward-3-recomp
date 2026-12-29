#include "ww3_runtime.h"
#include "ww3_images.h"
#include "ww3_host.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void ww3_exe_dispatch(CpuContext* ctx, uint32_t va);
void (*ww3_exe_resolve(uint32_t va))(CpuContext*);

/* Zero-overhead crash diagnostics: store raw pointers/args on the hot path,
 * format strings only when dumping a crash/trap or tracing. */
uint32_t g_ww3_last_va;
const char* g_ww3_last_dll;
const char* g_ww3_last_sym;
WWImportRingEntry g_ww3_import_ring[WW_IMPORT_RING_LEN];
unsigned g_ww3_import_ring_pos;
uint32_t g_ww3_esp_now;
uint32_t g_ww3_esp_high;
unsigned g_ww3_import_count;

void ww3_dump_import_ring(FILE* out) {
    if (!out) out = stderr;
    fprintf(out, "  recent imports:");
    unsigned start = g_ww3_import_ring_pos > WW_IMPORT_RING_LEN
        ? g_ww3_import_ring_pos - WW_IMPORT_RING_LEN : 0;
    for (unsigned i = start; i < g_ww3_import_ring_pos; i++) {
        const WWImportRingEntry* e = &g_ww3_import_ring[i % WW_IMPORT_RING_LEN];
        fprintf(out, " %s!%s(%x,%x,%x)@%x",
                e->dll ? e->dll : "?", e->sym ? e->sym : "?",
                e->arg0, e->arg1, e->arg2, e->caller);
    }
    fprintf(out, "\n");
}

static inline void record_import(CpuContext* ctx, const char* dll, const char* sym) {
    g_ww3_last_dll = dll;
    g_ww3_last_sym = sym;
    g_ww3_esp_now = ctx->esp;
    g_ww3_import_count++;
    if (ctx->esp > g_ww3_esp_high) g_ww3_esp_high = ctx->esp;
    WWImportRingEntry* e = &g_ww3_import_ring[g_ww3_import_ring_pos++ & (WW_IMPORT_RING_LEN - 1u)];
    e->dll = dll;
    e->sym = sym;
    e->caller = mem_rd32(ctx->mem, ctx->esp);
    e->arg0 = mem_rd32(ctx->mem, ctx->esp + 4u);
    e->arg1 = mem_rd32(ctx->mem, ctx->esp + 8u);
    e->arg2 = mem_rd32(ctx->mem, ctx->esp + 12u);
}

static bool is_gl_dll_name(const char* dll) {
    return !strcasecmp(dll, "opengl32") || !strcasecmp(dll, "opengl32.dll") ||
           !strcasecmp(dll, "glu32") || !strcasecmp(dll, "glu32.dll") ||
           !strcasecmp(dll, "opengl2d3d") || !strcasecmp(dll, "opengl2d3d.dll") ||
           !strcasecmp(dll, "glu2d3d") || !strcasecmp(dll, "glu2d3d.dll");
}

static bool is_al_dll_name(const char* dll) {
    return !strcasecmp(dll, "openal32") || !strcasecmp(dll, "openal32.dll") ||
           !strcasecmp(dll, "wrap_oal") || !strcasecmp(dll, "wrap_oal.dll");
}

void recomp_dispatch_external(CpuContext* ctx, uint32_t va) {
    WWProcess* p = (WWProcess*)ctx;
    if (__builtin_expect(ww_dispatch_external(p, va), 1)) return;
    recomp_unimplemented(ctx, va, "unresolved indirect call target");
}

static inline bool is_canvas_render_frame(uint32_t va) {
    // Verified WW3: GuiEffectCanvas::renderFrame (0x005dc2d0, vtable 0x007fe574+0x180)
    // and base GuiCanvas::renderFrame (0x0059def0, vtable 0x007f26ec+0x180)
    return va == 0x005dc2d0u || va == 0x0059def0u;
}

void recomp_dispatch(CpuContext* ctx, uint32_t va) {
    g_ww3_last_va = va;
    if (__builtin_expect(is_canvas_render_frame(va), 0)) {
        ww3_hooks_pre_render((WWProcess*)ctx);
    }
    if (__builtin_expect(va - WW3_EXE_IMAGE_BASE < WW3_EXE_IMAGE_SIZE, 1)) {
        ww3_exe_dispatch(ctx, va);
    } else {
        recomp_dispatch_external(ctx, va);
    }
}

/* Fast-path inline-cached indirect call resolver:
 *  - Static .text functions (except hooked GuiEffectCanvas/GuiCanvas::renderFrame) are cached
 *    into the callsite's monomorphic PIC slot for 2-cycle dispatch on subsequent C++ vtable calls.
 *  - Dynamic thunks (GL/AL/Win32) bypass ww3_exe_resolve completely via O(1) array lookup. */
void recomp_dispatch_ic(CpuContext* ctx, uint32_t va, uint32_t* ic_va, void (**ic_fn)(CpuContext*)) {
    g_ww3_last_va = va;
    if (__builtin_expect(is_canvas_render_frame(va), 0)) {
        ww3_hooks_pre_render((WWProcess*)ctx);
        ww3_exe_dispatch(ctx, va);
        return;
    }
    if (__builtin_expect(va - WW3_EXE_IMAGE_BASE < WW3_EXE_IMAGE_SIZE, 1)) {
        void (*fn)(CpuContext*) = ww3_exe_resolve(va);
        if (__builtin_expect(fn != NULL, 1)) {
            *ic_va = va;
            *ic_fn = fn;
            fn(ctx);
            return;
        }
    }
    recomp_dispatch_external(ctx, va);
}

void recomp_import_call(CpuContext* ctx, uint32_t iat_va, const char* dll, const char* sym) {
    WWProcess* p = (WWProcess*)ctx;
    record_import(ctx, dll, sym);
    if (__builtin_expect(p->trace_imports, 0)) {
        const WWImportRingEntry* e = &g_ww3_import_ring[(g_ww3_import_ring_pos - 1u) & (WW_IMPORT_RING_LEN - 1u)];
        fprintf(stderr, "[IMP] %s!%s(%x, %x, %x) @%08x esp=%08x\n",
                dll ? dll : "?", sym ? sym : "?", e->arg0, e->arg1, e->arg2, e->caller, ctx->esp);
    }
    if (dll) {
        if ((dll[0] == 'K' || dll[0] == 'k') && ww_win32_call(p, dll, sym)) return;
        if (is_gl_dll_name(dll) && ww3_gl_dynamic_call(p, dll, sym)) return;
        if (is_al_dll_name(dll) && ww3_al_dynamic_call(p, dll, sym)) return;
        if (ww_gdi_call(p, dll, sym)) return;
        if (ww_win32_call(p, dll, sym)) return;
    }
    char msg[256];
    snprintf(msg, sizeof(msg), "unimplemented import %s!%s", dll ? dll : "?", sym ? sym : "?");
    recomp_unimplemented(ctx, iat_va, msg);
}

void recomp_cpuid(CpuContext* ctx) {
    uint32_t leaf = ctx->eax;
    if (leaf == 0) {
        ctx->eax = 1;
        ctx->ebx = 0x756e6547u; // "Genu"
        ctx->edx = 0x49656e69u; // "ineI"
        ctx->ecx = 0x6c65746eu; // "ntel"
    } else if (leaf == 1) {
        ctx->eax = 0x000006F6u;
        ctx->ebx = 0;
        ctx->ecx = 0;
        // FPU | CMOV | MMX | SSE | SSE2
        ctx->edx = (1u << 0) | (1u << 15) | (1u << 23) | (1u << 25) | (1u << 26);
    } else {
        ctx->eax = ctx->ebx = ctx->ecx = ctx->edx = 0;
    }
}

void recomp_unimplemented(CpuContext* ctx, uint32_t va, const char* msg) {
    WWProcess* p = (WWProcess*)ctx;
    uint32_t ret0 = (ctx->esp >= WW_STACK_BASE && ctx->esp < WW_STACK_TOP) ? mem_rd32(ctx->mem, ctx->esp) : 0;
    uint32_t ret1 = (ctx->esp + 4 >= WW_STACK_BASE && ctx->esp + 4 < WW_STACK_TOP) ? mem_rd32(ctx->mem, ctx->esp + 4) : 0;
    uint32_t ret2 = (ctx->esp + 8 >= WW_STACK_BASE && ctx->esp + 8 < WW_STACK_TOP) ? mem_rd32(ctx->mem, ctx->esp + 8) : 0;
    uint32_t ret3 = (ctx->esp + 12 >= WW_STACK_BASE && ctx->esp + 12 < WW_STACK_TOP) ? mem_rd32(ctx->mem, ctx->esp + 12) : 0;
    snprintf(p->last_error, sizeof(p->last_error),
             "Trap at 0x%08x (ret=0x%08x esp=0x%08x eax=0x%08x ecx=0x%08x last=%s!%s): %s",
             va, ret0, ctx->esp, ctx->eax, ctx->ecx,
             g_ww3_last_dll ? g_ww3_last_dll : "?", g_ww3_last_sym ? g_ww3_last_sym : "?",
             msg ? msg : "unknown");
    fprintf(stderr, "[WW3Recomp] FATAL: %s [stk: %08x %08x %08x %08x]\n",
            p->last_error, ret0, ret1, ret2, ret3);
    ww3_dump_import_ring(stderr);
    if (p->on_error) p->on_error(p->cb_user, p->last_error);
    p->exited = true;
    p->exit_code = -1;
    if (p->exit_jb_valid) {
        longjmp(p->exit_jb, 1);
    }
    abort();
}
