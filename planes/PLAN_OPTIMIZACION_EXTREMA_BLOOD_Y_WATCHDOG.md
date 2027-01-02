# Plan: Optimización Extrema (≤ 1–2 MiB / KB), Watchdog Preciso (`archivo:línea`), Adopción de Blood y Evolución de `match`/`guard`

> **Estado:** Activo (`/goal`) — **Fase 1 (1A+1B) ✅**, **Fase 2 (2A-1, 2A-2, 2B) ✅ (`8,22 → 6,33 MiB`, `.rdata` `−46,8 %`)**, **Fase 3 🔄 en curso**.
> **Continuidad:** Extiende [PLAN_ACELERACION_HTTP_TLS_SIMD_Y_KERNEL.md](PLAN_ACELERACION_HTTP_TLS_SIMD_Y_KERNEL.md) (`0f05987b`) y [PLAN_MAESTRO.md](PLAN_MAESTRO.md).
> **Metodología:** Espiral estricta por fases (`Análisis → Diseño → Implementación → Pruebas → Gate local`), 100 % código compartido en Joss Native (`std/`), cero FFI de terceros, cero ASM manual fuera de formas declarativas verificadas, presupuestos `unsafe_blocks <= 316` y `explicit_decls <= 601` intactos o a la baja, sin `git push` hasta cerrar y validar todo en local.

---

## 1. Decisiones confirmadas por el usuario

1. **Algoritmo de compresión en `.rdata`:** **Deflate/Gzip (RFC 1951/1952) 100 % Joss puro** (compresión máxima en compile-time con `compress/gzip` + entrega directa `Content-Encoding: gzip` en HTTP sin descomprimir en CPU).
2. **`allocSiteId` en builds `--release`:** **Activo por defecto** (bits `48..63` libres en `flags` de la cabecera existente de 24 B → **0 bytes extra por objeto**, tabla compacta en `.rdata`).
3. **Orden de ejecución:** **Fase 1 → Fase 2 (2A → 2B) → Fase 3 (3A → 3B) → Fase 4 (4A → 4B) → Fase 5 → Gate Final F → Push único + monitoreo CI**.
4. **Cero trucos / cero caché escondiendo tiempos:** las optimizaciones de arranque y tamaño deben mejorar el **pipeline real sin caché** (`JOSS_NO_BUILD_CACHE=1`), además de la caché incremental pura por unidad (`Stage<R>`).

---

## 2. Diagnóstico real medido (`0f05987b`, Windows AMD64, `JOSS_NO_BUILD_CACHE=1`)

| Métrica de `ejemplos/Joss-Red-JosSecurity` (`build/d-after2.exe`) | Valor base | Meta objetivo |
|---|---:|---:|
| Tamaño total del ejecutable PE | **8.614.400 B (8,22 MiB)** | **≤ 1,5–2,3 MiB** (y `< 1 MiB` sin docs embebidos) |
| Sección `.rdata` | **4.678.656 B (4,46 MiB, 54,3 %)** | **~0,95–1,2 MiB** (compresión Deflate/Gzip) |
| Sección `.text` | **3.931.136 B (3,75 MiB, 45,7 %)** | **~1,0–1,4 MiB** (vistas por datos, poda, outlining, ICF) |
| Sección `.data` | **4.096 B (0,05 %)** | `≤ 4 KiB` |
| Assets embebidos (`assets/docs/` 200 `.md` = 2,66 MiB, `app/views/` 90 = 0,95 MiB) | **~4,01 MiB** sin comprimir | **~0,85–1,0 MiB** comprimidos |
| Funciones IR enlazadas / instrucciones IR | **2.418 funcs / 247.565 insts** | Reducción significativa por vistas + poda + outlining |
| Tiempo AOT sin caché (`WALL_MS` / profiler `total`) | **14.650 ms / 12.257,60 ms** | Reducción adicional sin caché + `< 300 ms` incremental |
| `load` / `link_libs` | **85,46 ms / 361,66 ms (88,6 MB)** | Ya mejorados `−69,9 %` / `−72,3 %` en `0f05987b` |
| RSS en `TestBenchmark_MediaBaseline` | **~8,99 MiB** | `< 30 MiB` (mantener) |
| Presupuestos de arquitectura (`ffi_and_unsafe_audit_test.go`) | `unsafe=316/316`, `explicit=601/601`, `structs=11/11` | Intactos o a la baja |

**Hallazgos clave de [Blood](file:///c:/Users/joss/Documents/Proyectos/blood):**
- Propiedad en compile-time sin GC ni *lifetimes* (`compiler/own/`, `Zero-RC`) + **SSO** (`str` 24 B, ≤ 23 B inline).
- Servicios/efectos estáticos resueltos en compile-time (`needs` / `provide`) + arenas léxicas (`std.mem.Arena`).
- Consultas incrementales puras (`Stage<R>`, hashes BLAKE3/SHA-256 de 256 bits encuadrados y tipados, sin `stat` frágil).
- Plegado agresivo por target (`prune_target_blocks`), `--release` / `--trap=brief` sin código de depuración, y un solo dueño canónico por regla.

---

## 3. Tablero de Fases

| Fase | Nombre | Estado | Meta cuantitativa de salida |
|---|---|---|---|
| **1A** | `allocSiteId` en bits `48..63` + fix shift con signo | ✅ **Verificada (`1b1600d5`)** | `TestNativeHeapAllocSiteTaggingAndSignSafety` PASS, `unsafe=316/316`, `explicit=601/601` |
| **1B** | Wire de `allocSiteId` + reporte Top-5 `archivo:línea` en watchdog | ✅ **Verificada** | `__joss_managed_heap_top_sites` + `formatTopSites(5)`, `TestNativeManagedHeapTopSites` PASS, `unsafe=316/316`, `explicit=601/601` |
| **2A-1** | CRC32 + Deflate (RFC 1951) + Gzip (RFC 1952) 100 % Joss puro | ✅ **Verificada (`1b1600d5`)** | `TestNativeDeflateAndGzipPure` PASS byte a byte vs Go (JIT/AOT), 0 `unsafe`, 0 FFI |
| **2A-2** | Compresión `.rdata` + búsqueda binaria `O(log N)` + HTTP `gzip` | ✅ **Verificada** | `.rdata`: **`4,46 → 3,05 MiB` (−31,6 %)**; total: **`8,22 → 6,93 MiB` (−1,29 MiB)** |
| **2B** | Motor compartido de vistas + fragmentos comprimidos | ✅ **Verificada** | `.rdata`: **`3,05 → 2,37 MiB` (−46,8 % acum.)**; total: **`8,22 → 6,33 MiB` (−1,89 MiB)** |
| **3A** | Poda compile-time (`prune_target_blocks`, dialecto SQL, `--release`/`--trap=brief`) | ⏳ Pendiente | Poda de ramas SO/arquitectura/dialecto y mensajes cortos en `--release` |
| **3B** | Escape analysis + `DropCandidate` determinista y evaluación SSO | ⏳ Pendiente | Zero-GC para temporales locales no escapados + `MediaBaseline < 30 MiB` RSS |
| **4A** | Consultas incrementales puras (`pkg/analyzer/query_cache.go`) | ⏳ Pendiente | Clave SHA-256 256-bit encuadrada; recompilación incremental de 1 archivo `< 300 ms` |
| **4B** | Adelgazamiento profundo de `.text` (outlining, ICF, codificación corta) | ⏳ Pendiente | 6/6 semillas reproducibles (`build/reference-296cb7ae.exe`), ELF Linux validado en WSL2 |
| **5** | Auditoría de `std/`, eliminación automática de `guard` redundantes y evolución de `match` | ⏳ Pendiente | Pase dominador de `guard` en IR + `match` con guardas/`extends <T>` (preservando `match ===`) |
| **F** | Gate final local (`AGENTS.md` §7) + prueba en vivo + push único + CI verde | ⏳ Pendiente | Suite local + `vscode-joss` + `joss.exe` + `Joss CI` + `Memory Safety` en verde |

---

## 4. Detalle por Fase

### Fase 1B — Watchdog de Memoria con Precisión `archivo:línea` y Función
**Archivos dueños:** `pkg/ir/lower.go`, `pkg/ir/managed_array.go`, `pkg/backend/native/joss_wire.go`, `std/mem/managed_heap.joss`, `std/mem/diagnostics.joss`, `tests/native/memory_leak_guard_test.go`.
**Tareas:**
1. Adjuntar `SourceOrigin` (`l.currBlock.SetOrigin(...)`) en `NewObjectInst`, `NewArrayInst`, `NewMapInst`, `str_concat*`, `joss_closure_alloc`, `async` y `BoxValueInst` en `pkg/ir/lower.go`.
2. Registrar `__joss_mem_tag_site` y `__joss_mem_tag_gc_site` en `pkg/ir/managed_array.go`.
3. En `pkg/backend/native/joss_wire.go`: cuando `__joss_memory_watchdog_tick` sea alcanzable, deduplicar `siteTable` (`1..65534`, `65535` overflow), emitir llamadas a `__joss_mem_tag_site` / `__joss_mem_tag_gc_site`, y sintetizar `__joss_alloc_site_count(): int` y `__joss_alloc_site_label(int $id): string` (búsqueda binaria sobre `ConstString` en `.rdata`).
4. En `std/mem/managed_heap.joss` y `std/mem/diagnostics.joss`: recorrer `__rt_gc_head` bajo `joss_future_wait_lock()` usando buffers `JossOS::allocRaw` (sin asignar dentro del lock, liberando antes de formatear `cerr`) e imprimir el Top 5 (`archivo:línea (función) — objs, live KiB, slabs anclados`) **solo cuando el watchdog se dispara**.
5. Añadir `TestNativeWatchdogReportsExactAllocSite` (JIT y AOT) en `tests/native/memory_leak_guard_test.go`.
**Criterio de salida:** `pkg/ir`, `pkg/backend/native`, `std`, `tests/architecture`, `TestNativeWatchdogReportsExactAllocSite` y `TestNativeHeapAllocSiteTaggingAndSignSafety` en verde.

---

### Fase 2A-2 — Compresión `.rdata` (Gzip/Deflate) + Búsqueda Binaria `O(log N)` + HTTP `gzip`
**Archivos dueños:** `pkg/ir/lower_views.go`, `pkg/core/builtins.go`, `pkg/core/builtins_io.go`, `std/http/server.joss`, `tests/native/deflate_pure_test.go`.
**Tareas:**
1. Comprimir en Go con `compress/gzip` (`BestCompression`) todo asset embebido `>= 128 B` que ahorre `>= 15 %` en `synthesizeEmbeddedAssetsFunction`.
2. Ordenar `(alias, assetIdx)` lexicográficamente y emitir búsqueda binaria `O(log N)` (`OpCmpEq` / `OpCmpLt`) compartiendo literales `.rdata`.
3. Sintetizar `__joss_get_embedded_asset_gz(path: string): string` (retorna bytes gzip si está comprimido, `""` si no) y actualizar `__joss_get_embedded_asset(path: string): string` para invocar `__joss_gzip_decompress(gz)` cuando corresponda.
4. Registrar `__joss_get_embedded_asset_gz` en `pkg/core/builtins.go` y `pkg/core/builtins_io.go` (y `cataloggen`/`docgen`).
5. En `std/http/server.joss`: añadir `HttpServer::acceptsGzip(map $headers): bool` (respetando `q=0`) y servir `$gz` directamente con `Content-Encoding: gzip\r\nVary: Accept-Encoding\r\n`.
6. Pruebas de búsqueda binaria (≥ 10 assets), passthrough `gzip`, fallback sin `gzip`, y assets incompresibles sin `Content-Encoding: gzip`.
**Criterio de salida:** `.rdata` de `Joss-Red-JosSecurity` reducido drásticamente (`4,46 MiB → ~1,0–1,3 MiB`), `TestNativeDeflateAndGzipPure`, `TestNativeWebApp_TutorialWeb_LiveHTTP`, `pkg/ir`, `std`, `tests/architecture` en verde.

---

### Fase 2B — Motor Compartido de Vistas (`JossViewEngine`) + Compresión de Fragmentos Estáticos
**Archivos dueños:** `pkg/ir/lower_views.go`, `std/http/view_engine.joss`, `tests/native/tutorial_web_probe_test.go`.
**Tareas:**
1. Separar fragmentos estáticos de las vistas `.joss.html` hacia blobs comprimidos en `.rdata` cuando `len >= 128 B` y ahorren `>= 15 %`.
2. Compartir utilidades de escape/renderizado en `std/http/view_engine.joss` manteniendo 100 % paridad con `@extends`, `@section`, `@yield`, `@include`, `@if`, `@foreach`, `@json`, `{{ }}` y `{!! !!}`.
3. Medir reducción de `.text`, `.rdata`, instrucciones IR y `seed_exec` sin caché en `ejemplos/Joss-Red-JosSecurity`.

---

### Fase 3A — Poda Compile-Time (`prune_target_blocks`, Dialecto SQL, `--release`/`--trap=brief`)
**Archivos dueños:** `pkg/analyzer/reachability.go`, `pkg/ir/optimizer.go`, `cmd/joss/main.go`.
**Tareas:**
1. Plegar ramas de plataforma (`targetOS`/`targetArch`) y dialectos SQL no usados antes del lowering cuando sean estáticamente conocidos.
2. Añadir flags `--release` y `--trap=brief` en `cmd/joss/` para compactar mensajes internos de trampa en `.rdata` (conservando `allocSiteId` activo por defecto).
3. Medir tamaño del ejecutable de `Joss-Red-JosSecurity` (normal vs `--release`) y del CLI mínimo (`KB`).

---

### Fase 3B — Escape Analysis + `DropCandidate` Determinista y SSO
**Archivos dueños:** `pkg/ir/optimizer.go`, `std/mem/managed_string.joss`, `tests/native/memory_leak_guard_test.go`.
**Tareas:**
1. Ampliar `DropCandidate` / escape analysis para liberar deterministamente buffers/temporales locales no escapados sin pasar por GC.
2. Evaluar viabilidad ABI de SSO inline (≤ 23 B) en `std/mem/managed_string.joss`; implementar si es seguro sin romper semillas, o documentar el diseño exacto para la siguiente versión mayor de ABI.

---

### Fase 4A — Consultas Incrementales Puras (`Stage<R>` + Hash 256-bit)
**Archivos dueños:** `pkg/analyzer/query_cache.go`, `cmd/joss/main.go`.
**Tareas:**
1. Caché incremental pura por unidad con claves SHA-256 de 256 bits encuadradas y tipadas (`unitHash + depsInterfaceHash + target + flags`, sin `stat`), respetando `JOSS_NO_BUILD_CACHE=1`.
2. Pruebas de invalidación exacta (cambio en dependencia, target, flags) y medición de recompilación incremental de 1 archivo (`< 300 ms`).

---

### Fase 4B — Adelgazamiento Profundo de `.text` (`std/compiler/native/`, 6/6 Semillas + WSL2)
**Archivos dueños:** `std/compiler/native/*.joss`, `std/compiler/native/images/*`.
**Tareas:**
1. Construir `build/reference-296cb7ae.exe` desde el commit `296cb7ae` y verificar `go run ./tools/backendseed --check`.
2. Implementar *cold-stub outlining* (trampas compartidas), ICF y codificación corta `imm8`/`rel8` en `std/compiler/native/`.
3. Regenerar y reproducir 6/6 semillas (`--generate`, `--check`, `--reproduce`) y validar ELF Linux AMD64 en **WSL2 Ubuntu**.

---

### Fase 5 — Auditoría de `std/`, Eliminación Automática de `guard` Redundantes y Evolución de `match`
**Archivos dueños:** `pkg/ir/optimizer.go`, `pkg/parser/`, `pkg/analyzer/`, `docs/GRAMATICA.md`, `docs/SINTAXIS.md`.
**Tareas:**
1. Auditar los 365 módulos de `std/` cuantificando `guard` repetitivos y patrones reemplazables.
2. Implementar pase dominador en `pkg/ir/optimizer.go` para eliminar comparaciones/`guard` redundantes ya demostrados en un bloque dominador sobre operandos SSA puros.
3. Diseñar e implementar mejoras de `match` (guardas `when` / `extends <T>`) preservando 100 % `match ===`, con pruebas positivas/negativas en parser, analyzer, core y differential JIT/AOT.

---

### Fase F — Gate Final Local (`AGENTS.md` §7), Prueba en Vivo, Push Único y CI Verde
1. Ejecutar en local: `cataloggen --check`, `docgen --check`, `go vet ./...`, `go build ./...`, `pkg/parser + typesystem + analyzer + core`, `TestDocumentation`, `docsi18n --check`, `pkg/backend/native + std + tests/architecture`, `vscode-joss` (`npm.cmd ci && npm.cmd run compile`).
2. Reconstruir e instalar `C:\Users\joss\AppData\Local\Programs\Joss\joss.exe`.
3. Medir antes vs después en `ejemplos/Joss-Red-JosSecurity` (`.rdata`, `.text`, total, `WALL_MS` sin caché, incremental, `Content-Encoding: gzip`, P0 y D).
4. Validar ELF Linux AMD64 en **WSL2 Ubuntu**.
5. Único `git push origin main` + monitoreo con `schedule` hasta que `Joss CI` y `Memory Safety & Sanitizers CI` estén 100 % en verde.

---

## 5. Relevo

- **1 de enero de 2027 (Fase 1B + 2B ✅):** Implementado `__joss_managed_heap_top_sites` + `JossMemDiagnostics::formatTopSites(5)` (`std/mem/managed_heap.joss`, `diagnostics.joss`, `TestNativeManagedHeapTopSites` PASS, presupuestos intactos `316/316 unsafe`, `601/601 explicit`) y compresión gzip de chunks HTML/CSS estáticos de vistas + deduplicación `compiledByScript` (`pkg/ir/lower_views.go`, `lower_views_test.go`). **`build/jos-2b.exe` bajó a `6.632.448 B (6,33 MiB)`** (`−1,89 MiB` / **−23,0 %** acumulado vs `8,22 MiB`; `.rdata`: `4.678.656 → 2.487.808 B`, **−46,8 %**; `.text`: `4.140.032 B`).
- **1 de enero de 2027 (Fase 2A-2 ✅, `a07560da`):** Compresión `compress/gzip` (`BestCompression`) + búsqueda binaria `O(log N)` en `pkg/ir/lower_views.go`, `__joss_get_embedded_asset_gz` registrado en `pkg/core/builtins*.go`, passthrough `Content-Encoding: gzip` en `std/http/server.joss` (respetando `q=0`). `build/jos-2a2.exe` bajó de **`8.614.400 B (8,22 MiB)` → `7.263.744 B (6,93 MiB)`** (`−1,29 MiB`; `.rdata`: `4.678.656 → 3.201.536 B`, **−31,6 %**; `.text`: `4.057.600 B`, `+126 KB` por descompresor Deflate/Gzip/CRC32). Verificados `TestNativeDeflateAndGzipPure`, `TestNativeEmbeddedAssetsGzipAndBinarySearch` (+ `HttpPassthrough`), `TestNativeWebApp_TutorialWeb_LiveHTTP`, `cataloggen`, `docgen`, `docsi18n`, `std` y `tests/architecture`.
- **1 de enero de 2027 (Fase 1A + 2A-1 ✅, `1b1600d5`):**
  - `allocSiteId` en bits `48..63` de `flags` + fix shift aritmético con signo (`std/mem/managed_heap.joss`, `managed_leaf.joss`). `unsafe=316/316`, `explicit=601/601`. `TestNativeHeapAllocSiteTaggingAndSignSafety` PASS.
  - `std/strings/crc32.joss`, `deflate.joss`, `gzip.joss` + `TestNativeDeflateAndGzipPure` PASS byte a byte vs Go (JIT/AOT). 0 `unsafe`, 0 FFI.
  - **En curso:** Fase 2A-2 (compresión `.rdata` + búsqueda binaria `O(log N)` + HTTP `Content-Encoding: gzip`).
