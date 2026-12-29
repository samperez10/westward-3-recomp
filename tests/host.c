/* Deterministic fail-fast headless host test harness for Westward III: Gold Rush (Gate 3). */
#define _GNU_SOURCE
#include "ww3_host.h"
#include <execinfo.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
#include <zlib.h>

static WWProcess* g_crash_proc = NULL;

static void on_crash_sig(int sig, siginfo_t* si, void* uctx) {
    uintptr_t addr = (uintptr_t)si->si_addr;
    uintptr_t base = g_crash_proc ? (uintptr_t)g_crash_proc->cpu.mem : 0;
    int64_t gva = (int64_t)(addr - base);
    fprintf(stderr, "\n[CRASH] sig=%d last_fn=0x%08x last_import=%s!%s\n",
            sig, g_ww3_last_va,
            g_ww3_last_dll ? g_ww3_last_dll : "?",
            g_ww3_last_sym ? g_ww3_last_sym : "?");
    ww3_dump_import_ring(stderr);
    fprintf(stderr, "  si_addr=%p arena=%p guest_va=0x%llx\n",
            si->si_addr, (void*)base, (unsigned long long)gva);
    if (g_crash_proc) {
        CpuContext* c = &g_crash_proc->cpu;
        fprintf(stderr, "  eax=0x%08x ebx=0x%08x ecx=0x%08x edx=0x%08x\n", c->eax, c->ebx, c->ecx, c->edx);
        fprintf(stderr, "  esi=0x%08x edi=0x%08x ebp=0x%08x esp=0x%08x\n", c->esi, c->edi, c->ebp, c->esp);
        fprintf(stderr, "  frames=%llu heap_next=0x%08x esp_now=0x%08x esp_high=0x%08x imports=%u\n",
                (unsigned long long)g_crash_proc->frame_count, g_crash_proc->heap_next,
                g_ww3_esp_now, g_ww3_esp_high, g_ww3_import_count);
    }
    ucontext_t* uc = (ucontext_t*)uctx;
    uintptr_t pc = 0;
#if defined(__aarch64__)
    pc = (uintptr_t)uc->uc_mcontext.pc;
#elif defined(__x86_64__)
    pc = (uintptr_t)uc->uc_mcontext.gregs[REG_RIP];
#endif
    fprintf(stderr, "  fault_pc=0x%lx\n", (unsigned long)pc);
    void* frames[32];
    int nframes = backtrace(frames, 32);
    backtrace_symbols_fd(frames, nframes, 2);
    fflush(stderr);
    _exit(128 + sig);
}

static uint64_t host_mono_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ull + (uint64_t)ts.tv_nsec / 1000ull;
}

static uint32_t crc32_chunk(const char type[4], const uint8_t* data, size_t len) {
    uint32_t c = (uint32_t)crc32(0L, Z_NULL, 0);
    c = (uint32_t)crc32(c, (const Bytef*)type, 4);
    if (len) c = (uint32_t)crc32(c, (const Bytef*)data, (uInt)len);
    return c;
}

static void write_be32(FILE* f, uint32_t v) {
    uint8_t b[4] = { (uint8_t)(v >> 24), (uint8_t)(v >> 16), (uint8_t)(v >> 8), (uint8_t)v };
    fwrite(b, 1, 4, f);
}

static void write_png_chunk(FILE* f, const char type[4], const uint8_t* data, size_t len) {
    write_be32(f, (uint32_t)len);
    fwrite(type, 1, 4, f);
    if (len) fwrite(data, 1, len, f);
    write_be32(f, crc32_chunk(type, data, len));
}

static bool save_rgba_png(const char* path, const uint32_t* rgba, int w, int h) {
    size_t raw_sz = (size_t)h * (1u + (size_t)w * 4u);
    uint8_t* raw = (uint8_t*)malloc(raw_sz);
    if (!raw) return false;
    for (int y = 0; y < h; y++) {
        uint8_t* row = raw + (size_t)y * (1u + (size_t)w * 4u);
        row[0] = 0;
        memcpy(row + 1, rgba + (size_t)y * (size_t)w, (size_t)w * 4u);
    }
    uLongf zsz = compressBound((uLong)raw_sz);
    uint8_t* zbuf = (uint8_t*)malloc(zsz);
    if (!zbuf || compress2(zbuf, &zsz, raw, (uLong)raw_sz, 3) != Z_OK) {
        free(raw); free(zbuf); return false;
    }
    free(raw);
    FILE* f = fopen(path, "wb");
    if (!f) { free(zbuf); return false; }
    static const uint8_t sig[8] = {137,80,78,71,13,10,26,10};
    fwrite(sig, 1, 8, f);
    uint8_t ihdr[13] = {
        (uint8_t)(w >> 24), (uint8_t)(w >> 16), (uint8_t)(w >> 8), (uint8_t)w,
        (uint8_t)(h >> 24), (uint8_t)(h >> 16), (uint8_t)(h >> 8), (uint8_t)h,
        8, 6, 0, 0, 0
    };
    write_png_chunk(f, "IHDR", ihdr, 13);
    write_png_chunk(f, "IDAT", zbuf, zsz);
    write_png_chunk(f, "IEND", NULL, 0);
    fclose(f);
    free(zbuf);
    return true;
}

typedef struct {
    WWProcess* proc;
    const char* dump_dir;
    uint32_t dump_every;
    uint64_t t_first_frame_us;
    uint64_t t_last_frame_us;
    uint64_t nonblack_frames;
    uint32_t last_crc;
    bool click_new_game;
    bool check_sandbox;
    bool clean_exit;
    int wide_test_w;
    int last_fb_w;
    int last_fb_h;

    int stage;
    uint64_t stage_frame;
    char prev_root[64];
    char prev_top[64];
    bool want_snapshot_now;
    char snapshot_tag[48];

    bool saw_main_menu;
    bool saw_ime_visible;
    bool saw_sandbox_gui;
    bool saw_in_game;
    bool saw_exit_dialog;
    bool saw_wide_fb;
    bool saw_classic_restore;
} HostCtx;

static void inject_click(WWProcess* p, int x, int y) {
    ww_inject_mouse_move(p, x, y, true);
    ww_inject_mouse_button(p, 1, true, x, y, false);
    ww_inject_mouse_button(p, 1, false, x, y, false);
}

static void inject_text(WWProcess* p, const char* s) {
    for (const char* c = s; *c; c++) {
        ww_inject_char(p, (uint16_t)(unsigned char)*c);
    }
}

static void request_snap(HostCtx* hc, const char* tag) {
    hc->want_snapshot_now = true;
    snprintf(hc->snapshot_tag, sizeof(hc->snapshot_tag), "%s", tag);
}

static void step_automation(HostCtx* hc, uint64_t f) {
    WWProcess* p = hc->proc;
    if (strcmp(hc->prev_root, p->root_gui_name) != 0 || strcmp(hc->prev_top, p->top_gui_name) != 0) {
        fprintf(stderr, "[host] f=%llu GUI root='%s' top='%s' layers=%d ime=%d in_game=%d\n",
                (unsigned long long)f, p->root_gui_name, p->top_gui_name, p->canvas_layers,
                (int)p->ime_visible, (int)p->in_gameplay_gui);
        snprintf(hc->prev_root, sizeof(hc->prev_root), "%s", p->root_gui_name);
        snprintf(hc->prev_top, sizeof(hc->prev_top), "%s", p->top_gui_name);
        if (hc->dump_dir) {
            char tag[48];
            snprintf(tag, sizeof(tag), "gui_%s", p->top_gui_name[0] ? p->top_gui_name : "none");
            request_snap(hc, tag);
        }
    }

    if (strcmp(p->top_gui_name, "MainMenuGui") == 0) hc->saw_main_menu = true;
    if (p->ime_visible) hc->saw_ime_visible = true;
    if (strcmp(p->top_gui_name, "SandboxMapGui") == 0) hc->saw_sandbox_gui = true;
    if (p->in_gameplay_gui) hc->saw_in_game = true;

    if (!hc->click_new_game && !hc->check_sandbox && !hc->clean_exit) return;

    // Clean exit test: wait until MainMenuGui (layers==1) is unobstructed (after NotificationGui)
    if (hc->clean_exit) {
        if (hc->stage == 0 && strcmp(p->top_gui_name, "MainMenuGui") == 0 && p->canvas_layers == 1) {
            hc->stage = 1; hc->stage_frame = f;
        } else if (hc->stage == 1) {
            if (strcmp(p->top_gui_name, "MainMenuGui") != 0 || p->canvas_layers != 1) {
                hc->stage = 0; // NotificationGui appeared; wait for it to finish
            } else if (f >= hc->stage_frame + 40) {
                fprintf(stderr, "[host] f=%llu clicking Exit (82, 682)\n", (unsigned long long)f);
                inject_click(p, 82, 682);
                hc->stage = 2; hc->stage_frame = f;
            }
        } else if (hc->stage == 2 && strcmp(p->top_gui_name, "MainMenuGui") != 0) {
            hc->saw_exit_dialog = true;
            request_snap(hc, "exit_dlg");
            hc->stage = 3; hc->stage_frame = f;
        } else if (hc->stage == 3 && f >= hc->stage_frame + 15) {
            // ExitGameGui Yes button: pos=(581, 456) extent=(140, 52) -> center (651, 482)
            fprintf(stderr, "[host] f=%llu clicking ExitGameGui Yes (651, 482) (top='%s')\n", (unsigned long long)f, p->top_gui_name);
            inject_click(p, 651, 482);
            hc->stage = 4; hc->stage_frame = f;
        } else if (hc->stage == 4 && f >= hc->stage_frame + 30 && !p->exited) {
            inject_click(p, 651, 482);
            hc->stage_frame = f;
        }
        return;
    }

    // Shared profile creation & Sandbox / New Game flow (exact WW3 .gui.dso coords)
    if (strcmp(p->top_gui_name, "NotificationGui") == 0) {
        if (hc->stage < 2) {
            hc->stage = 0;
            hc->stage_frame = f;
        } else if (f >= hc->stage_frame + 15) {
            fprintf(stderr, "[host] f=%llu dismissing NotificationGui Okay (520, 512)\n", (unsigned long long)f);
            inject_click(p, 520, 512);
            hc->stage_frame = f;
        }
        return;
    }
    if (hc->stage == 0 && strcmp(p->top_gui_name, "MainMenuGui") == 0 && p->canvas_layers == 1) {
        hc->stage = 1; hc->stage_frame = f;
    } else if (hc->stage == 1) {
        if (strcmp(p->top_gui_name, "MainMenuGui") != 0 || p->canvas_layers != 1) {
            hc->stage = 0; // Wait for NotificationGui auto-settings benchmark to finish
        } else if (f >= hc->stage_frame + 40) {
            // Profile btn: (767, 328) 223x53 -> (880, 355); New Game: (774, 84) 215x51 -> (880, 110)
            int cy = hc->check_sandbox ? 355 : 110;
            fprintf(stderr, "[host] f=%llu clicking %s (880, %d)\n",
                    (unsigned long long)f, hc->check_sandbox ? "Profile" : "New Game", cy);
            inject_click(p, 880, cy);
            hc->stage = 2; hc->stage_frame = f;
        }
    } else if (hc->stage == 2 && strcmp(p->top_gui_name, "profileStart") == 0 && f >= hc->stage_frame + 15) {
        request_snap(hc, "profile_start");
        // ProfileCtrl0: (224, 217) 477x57 -> (462, 245)
        fprintf(stderr, "[host] f=%llu clicking ProfileCtrl0 (462, 245)\n", (unsigned long long)f);
        inject_click(p, 462, 245);
        hc->stage = 3; hc->stage_frame = f;
    } else if ((hc->stage == 2 || hc->stage == 3) && strcmp(p->top_gui_name, "createProfile") == 0 && f >= hc->stage_frame + 15) {
        // Focus createProfileTextField: (376, 437) 296x30 -> (524, 452)
        fprintf(stderr, "[host] f=%llu focusing createProfileTextField (524, 452) & typing 'Gold' (ime=%d)\n",
                (unsigned long long)f, (int)p->ime_visible);
        inject_click(p, 524, 452);
        inject_text(p, "Gold");
        hc->stage = 4; hc->stage_frame = f;
    } else if (hc->stage == 4 && strcmp(p->top_gui_name, "createProfile") == 0 && f >= hc->stage_frame + 15) {
        request_snap(hc, "create_profile_typed");
        // Okaybtn: (599, 509) 140x52 -> (669, 535)
        fprintf(stderr, "[host] f=%llu clicking createProfile Okay (669, 535) ime=%d text='%s'\n",
                (unsigned long long)f, (int)p->ime_visible, p->ime_text);
        inject_click(p, 669, 535);
        hc->stage = 5; hc->stage_frame = f;
    } else if (hc->stage == 5 && strcmp(p->top_gui_name, "profileStart") == 0 && f >= hc->stage_frame + 15) {
        // Click Return button on profileStart: (715, 650)
        fprintf(stderr, "[host] f=%llu clicking profileStart Return (715, 650)\n", (unsigned long long)f);
        inject_click(p, 715, 650);
        hc->stage_frame = f;
    } else if (hc->stage == 5 && strcmp(p->top_gui_name, "MainMenuGui") == 0 && p->canvas_layers == 1 && f >= hc->stage_frame + 20) {
        if (hc->check_sandbox) {
            request_snap(hc, "menu_with_profile");
            // Sandbox button on MainMenuGui: (880, 296)
            fprintf(stderr, "[host] f=%llu clicking Sandbox (880, 296)\n", (unsigned long long)f);
            inject_click(p, 880, 296);
            hc->stage = 6; hc->stage_frame = f;
        } else {
            fprintf(stderr, "[host] f=%llu clicking New Game (880, 110)\n", (unsigned long long)f);
            inject_click(p, 880, 110);
            hc->stage = 8; hc->stage_frame = f;
        }
    } else if (hc->stage == 6 && strcmp(p->top_gui_name, "SandboxMapGui") == 0 && f >= hc->stage_frame + 15) {
        request_snap(hc, "sandbox_list");
        // Click Play on SandboxMapGui: (151+534+70, 675+11+26) = (755, 712)
        fprintf(stderr, "[host] f=%llu on SandboxMapGui! Clicking Play (755, 712)\n", (unsigned long long)f);
        inject_click(p, 755, 712);
        hc->stage = 7; hc->stage_frame = f;
    } else if ((hc->stage == 2 || hc->stage == 5 || hc->stage == 8) && strcmp(p->top_gui_name, "selectCharacterGui") == 0 && f >= hc->stage_frame + 15) {
        // Select Amos Cutter (center: 512, 180)
        fprintf(stderr, "[host] f=%llu selecting Amos Cutter (512, 180)\n", (unsigned long long)f);
        inject_click(p, 512, 180);
        hc->stage = 9; hc->stage_frame = f;
    } else if (hc->stage == 9 && strcmp(p->top_gui_name, "selectCharacterGui") == 0 && f >= hc->stage_frame + 15) {
        request_snap(hc, "hero_selected");
        // Click Play (HeroPlay): (707, 686) 140x52 -> (777, 712)
        fprintf(stderr, "[host] f=%llu clicking selectCharacterGui Play (777, 712)\n", (unsigned long long)f);
        inject_click(p, 777, 712);
        hc->stage = 12; hc->stage_frame = f;
    } else if (hc->stage == 12 && strcmp(p->top_gui_name, "TutorialSelectGui") == 0 && f >= hc->stage_frame + 15) {
        request_snap(hc, "tutorial_select");
        // Click Yes (skip tutorial -> ChooseGameStart()): (556, 377) 140x52 -> (626, 403)
        fprintf(stderr, "[host] f=%llu clicking TutorialSelectGui Yes (626, 403)\n", (unsigned long long)f);
        inject_click(p, 626, 403);
        hc->stage = 8; hc->stage_frame = f;
    } else if ((hc->stage == 7 || hc->stage == 8 || hc->stage == 12) && p->in_gameplay_gui && f >= hc->stage_frame + 25) {
        request_snap(hc, "gameplay_hud");
        fprintf(stderr, "[host] f=%llu REACHED LIVE 3D GAMEPLAY (PlayGui)! Testing analog camera pan...\n", (unsigned long long)f);
        ww_set_camera_pad_vec(p, 800, 0);
        hc->stage = 10; hc->stage_frame = f;
    } else if (hc->stage == 10 && f >= hc->stage_frame + 25) {
        ww_set_camera_pad_vec(p, 0, 0);
        request_snap(hc, "gameplay_panned");
        if (hc->wide_test_w > 1024) {
            fprintf(stderr, "[host] f=%llu toggling Hor+ widescreen -> %dx768\n",
                    (unsigned long long)f, hc->wide_test_w);
            atomic_store(&p->wide_game_w, hc->wide_test_w);
            hc->stage = 20; hc->stage_frame = f;
        } else {
            hc->stage = 11; hc->stage_frame = f;
        }
    } else if (hc->stage == 20 && f >= hc->stage_frame + 15) {
        fprintf(stderr, "[host] f=%llu widescreen active? fb=%dx%d screen=%dx%d\n",
                (unsigned long long)f, hc->last_fb_w, hc->last_fb_h, p->screen_w, p->screen_h);
        if (hc->last_fb_w == hc->wide_test_w && hc->last_fb_h == 768) {
            hc->saw_wide_fb = true;
        }
        request_snap(hc, "gameplay_wide");
        hc->stage = 21; hc->stage_frame = f;
    } else if (hc->stage == 21 && f >= hc->stage_frame + 8) {
        fprintf(stderr, "[host] f=%llu toggling back to Classic 4:3 -> 1024x768\n",
                (unsigned long long)f);
        atomic_store(&p->wide_game_w, 0);
        hc->stage = 22; hc->stage_frame = f;
    } else if (hc->stage == 22 && f >= hc->stage_frame + 15) {
        fprintf(stderr, "[host] f=%llu Classic 4:3 restored? fb=%dx%d screen=%dx%d\n",
                (unsigned long long)f, hc->last_fb_w, hc->last_fb_h, p->screen_w, p->screen_h);
        if (hc->last_fb_w == 1024 && hc->last_fb_h == 768) {
            hc->saw_classic_restore = true;
        }
        request_snap(hc, "gameplay_classic");
        hc->stage = 11; hc->stage_frame = f;
    } else if (hc->stage == 11 && f >= hc->stage_frame + 10) {
        p->max_frames = (uint32_t)(f + 5);
        hc->stage = 99;
    }
}

static bool host_want_frame_readback(void* user, uint64_t f) {
    HostCtx* hc = (HostCtx*)user;
    if (hc->proc->headless_no_readback) return false;
    if (hc->want_snapshot_now) return true;
    if (f == 1 || f == 30 || f == 60 || f == hc->proc->max_frames) return true;
    if (hc->dump_every > 0 && (f % hc->dump_every) == 0) return true;
    return hc->nonblack_frames == 0;
}

static void on_host_present(void* user, const uint32_t* rgba, int w, int h) {
    HostCtx* hc = (HostCtx*)user;
    hc->last_fb_w = w;
    hc->last_fb_h = h;
    uint64_t now = host_mono_us();
    uint64_t f = hc->proc->frame_count;
    if (hc->t_first_frame_us == 0) hc->t_first_frame_us = now;
    hc->t_last_frame_us = now;

    uint64_t sum = 0;
    if (rgba) {
        for (int i = 0; i < w * h; i += 37) sum += (rgba[i] & 0x00FFFFFFu);
        if (sum > 0) hc->nonblack_frames++;
        hc->last_crc = (uint32_t)crc32(0L, (const Bytef*)rgba, (uInt)(w * h * 4));
    }

    bool should_dump = hc->dump_dir && rgba &&
        (hc->want_snapshot_now || f == 1 || f == 30 || f == 60 || f == hc->proc->max_frames ||
         (hc->dump_every > 0 && (f % hc->dump_every) == 0));
    if (should_dump) {
        char path[512];
        if (hc->want_snapshot_now && hc->snapshot_tag[0]) {
            snprintf(path, sizeof(path), "%s/frame_%04llu_%s.png", hc->dump_dir,
                     (unsigned long long)f, hc->snapshot_tag);
        } else {
            snprintf(path, sizeof(path), "%s/frame_%04llu.png", hc->dump_dir, (unsigned long long)f);
        }
        save_rgba_png(path, rgba, w, h);
        fprintf(stderr, "[host] Saved %s (%dx%d nonblack_sum=%llu crc=0x%08x)\n",
                path, w, h, (unsigned long long)sum, hc->last_crc);
    }
    hc->want_snapshot_now = false;
    hc->snapshot_tag[0] = '\0';

    step_automation(hc, f);
}

int main(int argc, char** argv) {
    const char* assets_dir = ".";
    const char* freelevels_dir = NULL;
    const char* image_path = "generated/exe/image.bin";
    const char* save_dir   = "./ww3_saves";
    const char* dump_dir   = NULL;
    uint32_t max_frames = 120;
    uint32_t dump_every = 0;
    bool click_new = false, check_sandbox = false, clean_exit = false;
    int wide_test_w = 0;
    bool no_readback = false;
    bool trace_imports = false, trace_gl = false, trace_al = false, trace_vfs = false;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--assets") && i + 1 < argc) assets_dir = argv[++i];
        else if (!strcmp(argv[i], "--freelevels") && i + 1 < argc) freelevels_dir = argv[++i];
        else if (!strcmp(argv[i], "--image") && i + 1 < argc) image_path = argv[++i];
        else if (!strcmp(argv[i], "--save") && i + 1 < argc) save_dir = argv[++i];
        else if (!strcmp(argv[i], "--dump-png") && i + 1 < argc) dump_dir = argv[++i];
        else if (!strcmp(argv[i], "--dump-every") && i + 1 < argc) dump_every = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--frames") && i + 1 < argc) max_frames = (uint32_t)atoi(argv[++i]);
        else if (!strcmp(argv[i], "--click-new")) click_new = true;
        else if (!strcmp(argv[i], "--wide") && i + 1 < argc) { wide_test_w = atoi(argv[++i]); click_new = true; }
        else if (!strcmp(argv[i], "--sandbox")) check_sandbox = true;
        else if (!strcmp(argv[i], "--clean-exit")) clean_exit = true;
        else if (!strcmp(argv[i], "--no-readback")) no_readback = true;
        else if (!strcmp(argv[i], "--trace-imports")) trace_imports = true;
        else if (!strcmp(argv[i], "--trace-gl")) trace_gl = true;
        else if (!strcmp(argv[i], "--trace-al")) trace_al = true;
        else if (!strcmp(argv[i], "--trace-vfs")) trace_vfs = true;
    }

    if (dump_dir) mkdir(dump_dir, 0755);

    FILE* f = fopen(image_path, "rb");
    if (!f) { fprintf(stderr, "Cannot open %s\n", image_path); return 1; }
    fseek(f, 0, SEEK_END);
    size_t img_sz = (size_t)ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t* img_buf = (uint8_t*)malloc(img_sz);
    if (!img_buf || fread(img_buf, 1, img_sz, f) != img_sz) { fprintf(stderr, "Read error\n"); return 1; }
    fclose(f);

    uint8_t* arena = (uint8_t*)mmap(NULL, 1ull << 32, PROT_NONE,
                                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (arena == MAP_FAILED) { perror("mmap 4GB arena"); return 1; }

    WWProcess* proc = (WWProcess*)calloc(1, sizeof(WWProcess));
    g_crash_proc = proc;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = on_crash_sig;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
    if (getenv("WW_ALARM_SEC")) alarm((unsigned)atoi(getenv("WW_ALARM_SEC")));

    if (!ww_process_init(proc, arena, assets_dir, save_dir, NULL)) {
        fprintf(stderr, "ww_process_init failed\n");
        return 1;
    }
    proc->headless_fast = true;
    proc->headless_no_readback = no_readback;
    proc->max_frames = max_frames;
    if (trace_imports) proc->trace_imports = true;
    if (trace_gl) proc->trace_gl = true;
    if (trace_al) proc->trace_al = true;
    if (trace_vfs) proc->trace_vfs = true;
    if (freelevels_dir) ww_vfs_mount_freelevels(proc, freelevels_dir);

    if (!ww_process_load_image(proc, img_buf, img_sz)) {
        fprintf(stderr, "ww_process_load_image failed\n");
        return 1;
    }
    free(img_buf);

    HostCtx hc;
    memset(&hc, 0, sizeof(hc));
    hc.proc = proc;
    hc.dump_dir = dump_dir;
    hc.dump_every = dump_every;
    hc.click_new_game = click_new;
    hc.check_sandbox = check_sandbox;
    hc.clean_exit = clean_exit;
    hc.wide_test_w = wide_test_w;
    proc->on_present = on_host_present;
    proc->want_readback = host_want_frame_readback;
    proc->cb_user = &hc;

    fprintf(stderr, "[host] Booting Westward III: Gold Rush from OEP (max_frames=%u mode=%s)...\n",
            max_frames,
            clean_exit ? "clean_exit" :
            check_sandbox ? "sandbox" :
            click_new ? "click_new" : "boot_and_render");
    uint64_t t0 = host_mono_us();
    int rc = ww_process_run(proc);
    uint64_t t1 = host_mono_us();

    double total_ms = (double)(t1 - t0) / 1000.0;
    double render_ms = (hc.t_last_frame_us > hc.t_first_frame_us && proc->frame_count > 1)
        ? ((double)(hc.t_last_frame_us - hc.t_first_frame_us) / 1000.0) / (double)(proc->frame_count - 1)
        : 0.0;
    fprintf(stderr, "[host] Exit rc=%d exited=%d frames=%llu nonblack=%llu crc=0x%08x total=%.1fms avg_frame=%.2fms (%.1f FPS) "
                    "menu=%d ime=%d sandbox=%d in_game=%d wide=%d restore=%d exit_dlg=%d err='%s'\n",
            rc, (int)proc->exited, (unsigned long long)proc->frame_count, (unsigned long long)hc.nonblack_frames,
            hc.last_crc, total_ms, render_ms, render_ms > 0.01 ? (1000.0 / render_ms) : 0.0,
            (int)hc.saw_main_menu, (int)hc.saw_ime_visible, (int)hc.saw_sandbox_gui,
            (int)hc.saw_in_game, (int)hc.saw_wide_fb, (int)hc.saw_classic_restore,
            (int)hc.saw_exit_dialog, proc->last_error);

    bool pass = (rc == 0 && proc->last_error[0] == '\0');
    if (clean_exit) {
        pass = pass && proc->exited && hc.saw_main_menu && hc.saw_exit_dialog && proc->frame_count < max_frames;
    } else if (check_sandbox) {
        pass = pass && hc.saw_main_menu && hc.saw_sandbox_gui;
    } else if (wide_test_w > 1024) {
        pass = pass && hc.saw_main_menu && hc.saw_in_game && hc.saw_wide_fb && hc.saw_classic_restore;
    } else if (click_new) {
        pass = pass && hc.saw_main_menu && hc.saw_in_game;
    } else {
        pass = pass && proc->frame_count >= max_frames && (no_readback || hc.nonblack_frames > 0);
    }

    ww_process_shutdown(proc);
    free(proc);
    munmap(arena, 1ull << 32);
    return pass ? 0 : 1;
}
