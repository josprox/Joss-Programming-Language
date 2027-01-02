# Plan: Optimización Extrema (≤ 1–2 MiB / KB), Watchdog Preciso (`archivo:línea`) y Adopción de Blood

> **Estado:** Activo — **Fase 1 (Watchdog `archivo:línea`) en análisis.**
> **Continuidad:** Extiende [PLAN_ACELERACION_HTTP_TLS_SIMD_Y_KERNEL.md](PLAN_ACELERACION_HTTP_TLS_SIMD_Y_KERNEL.md) (`0f05987b`) y [PLAN_MAESTRO.md](PLAN_MAESTRO.md).
> **Metodología:** Espiral estricta por fases (`Análisis → Diseño → Implementación → Pruebas → Gate local`), 100 % código compartido en Joss Native (`std/`), cero FFI de terceros, cero ASM manual, sin `git push` hasta cerrar y validar todo en local.

---

## Decisiones confirmadas por el usuario

1. **Compresión en `.rdata`:** **Deflate/Gzip (RFC 1951/1952) 100 % Joss puro** (compresión máxima en compile-time + entrega directa `Content-Encoding: gzip` en HTTP sin descomprimir en CPU).
2. **`allocSiteId` en builds `--release`:** **Activo por defecto** (bits `48..63` libres en `flags` de la cabecera existente de 24 B → 0 bytes extra por objeto, tabla compacta en `.rdata`).
3. **Orden de ejecución:** **Fase 1 → Fase 2 (2A → 2B) → Fase 3 (3A → 3B) → Fase 4 (4A → 4B) → Gate Final local**.

---

## Línea base medida (`0f05987b`, Windows AMD64, `JOSS_NO_BUILD_CACHE=1`)

| Métrica de `ejemplos/Joss-Red-JosSecurity` (`build/d-after2.exe`) | Valor base |
|---|---:|
| Tamaño total del ejecutable PE | **8.614.400 B (8,22 MiB)** |
| Sección `.rdata` | **4.678.656 B (4,46 MiB, 54,3 %)** |
| Sección `.text` | **3.931.136 B (3,75 MiB, 45,7 %)** |
| Sección `.data` | **4.096 B (0,05 %)** |
| Assets embebidos (`assets/docs/` 200 `.md` = 2,66 MiB, `app/views/` 90 = 0,95 MiB) | **~4,01 MiB** sin comprimir |
| Funciones IR enlazadas / instrucciones IR | **2.418 funcs / 247.565 insts** |
| Tiempo AOT sin caché (`WALL_MS` / profiler `total`) | **14.650 ms / 12.257,60 ms** |
| `load` / `link_libs` | **85,46 ms / 361,66 ms (88,6 MB)** |
| RSS en `TestBenchmark_MediaBaseline` | **~8,99 MiB** (`< 30 MiB`) |
| Presupuestos de arquitectura (`ffi_and_unsafe_audit_test.go`) | `unsafe_blocks=316/316`, `explicit_decls=601/601`, `native_structs=11/11` |

---

## Tablero de Fases

| Fase | Nombre | Estado | Meta de salida |
|---|---|---|---|
| **1** | Watchdog de memoria con `archivo:línea` y función (`0 B` extra/obj) | 🔄 En curso (1A ✅) | Top 5 de sitios exactos y slabs anclados al saltar el watchdog + `TestNativeWatchdogReportsExactAllocSite` |
| **2A** | Deflate/Gzip puro en Joss + compresión de `.rdata` | ⏳ Pendiente | `TestNativeDeflatePure` byte a byte vs Go, `Content-Encoding: gzip` HTTP, `.rdata` de `4,46 MiB → ~1,0–1,2 MiB` |
| **2B** | Motor compartido de vistas (`JossViewEngine`) | ⏳ Pendiente | 90 vistas compiladas a bytecode compacto comprimido; reducción de `.text` y `seed_exec` sin caché |
| **3A** | Poda compile-time (`prune_target_blocks`, dialecto SQL, `--release`/`--trap=brief`) | ⏳ Pendiente | Poda de ramas SO/arquitectura/dialecto y mensajes cortos en `--release` |
| **3B** | Escape analysis + `DropCandidate` determinista y SSO | ⏳ Pendiente | Zero-GC para temporales locales no escapados + evaluación/implementación SSO segura |
| **4A** | Consultas incrementales puras (`Stage<R>` + SHA-256 256-bit) | ⏳ Pendiente | Recompilaciones incrementales de 1 archivo en `< 300 ms` con invalidación exacta |
| **4B** | Adelgazamiento profundo de `.text` (outlining, ICF, codificación corta) | ⏳ Pendiente | 6/6 semillas reproducibles (`build/reference-296cb7ae.exe`), ELF Linux validado en WSL2 |
| **5** | Auditoría de `std/`, eliminación de `guard` redundantes y evolución de `match` | ⏳ Pendiente | Pruebas de `match` con guardas / `extends <T>` (preservando `match ===`), jump tables `O(1)` y eliminación automática de `guard` probados |
| **F** | Gate final local (`AGENTS.md` §7 + prueba en vivo + `joss.exe`) | ⏳ Pendiente | Suite completa verde, comparación antes vs después, commit limpio en `main` |

---

## Relevo

- **1 de enero de 2027 (Fase 1A ✅):** Implementado `allocSiteId` en bits `48..63` de `flags` (`std/mem/managed_heap.joss`, `__joss_mem_tag_site` / `__joss_mem_tag_gc_site`), corregido el shift aritmético con signo (`__joss_bit_and($flags >> 8, 1048575)`) y `managed_leaf.joss`. Presupuestos intactos (`316/316 unsafe`, `601/601 explicit`). Verificados `TestNativeHeapAllocSiteTaggingAndSignSafety`, `TestNativeHeapReusesExactClassAcrossSlabs`, `TestNative_MemoryDiagnosticsAndLeakGuard`, `std`, `tests/architecture`, `pkg/analyzer` y `pkg/ir`. Añadida **Fase 5** (auditoría de `std/`, `guard` redundantes y `match` con guardas/`extends <T>` manteniendo `match ===`).
- **1 de enero de 2027 (inicio):** Plan creado a partir de la radiografía de `build/d-after2.exe` (`8,22 MiB`) y el análisis de `C:\Users\joss\Documents\Proyectos\blood`. Arranca **Fase 1 (Watchdog `archivo:línea`)**.
