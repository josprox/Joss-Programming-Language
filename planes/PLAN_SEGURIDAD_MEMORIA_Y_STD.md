# Plan Maestro de Seguridad de Memoria y Endurecimiento de `std/`

> **Estado:** Completado (Fases 1–5 en verde en local; CI multiplataforma en validación)
> **Coordinación:** `main` (sin ramas secundarias según `AGENTS.md`)
> **Metodología:** Desarrollo ágil en espiral por fases, con subagentes paralelos y puertas de salida verificables
> **Restricción crítica:** No modificar `std/compiler/native/**` sin regeneración controlada de seeds (`JOSS-SEED-002`).

---

## Objetivo

Elevar la seguridad de memoria, concurrencia y determinismo de Joss combinando **lo mejor de Rust (`own<T>`, `struct` en stack, `defer`/RAII y `drop` determinista al salir de scope)** con las **Request Arenas** y el **Mini-GC con devolución de slabs vacíos**, sin romper la ergonomía web/MVC del lenguaje.

Este plan nace de la auditoría real de los **301 archivos `.joss` de `std/`** (excluyendo `std/compiler/`) y de los hallazgos en producción en **Linux ARM64** (OpenSSL, arenas de DB, `__rt_run_arena` y fragmentación de slabs de 256 KiB).

---

## 1. Auditoría real de `std/` (Línea base)

Escaneo directo sobre los **301 archivos `.joss` de `std/`** (sin `std/compiler/`):

| Métrica | Conteo actual | Lectura técnica |
| --- | ---: | --- |
| Bloques `unsafe` | **427** | Superficie privilegiada amplia; concentrada en `std/sys`, `std/net`, `std/database` y `std/mem`. |
| Punteros crudos (`explicit *`) | **636** | Mucha aritmética manual de offsets que debería migrar a `struct` y `slice<T>`. |
| Bloques `extern "C"` | **89** | Fronteras FFI que requieren limpieza garantizada con `defer` y auditoría continua. |
| `own<T>` | **16** | Subutilizado en `std/`; casi todo el runtime sigue delegando al Mini-GC. |
| `slice<T>` | **4** | Casi no se usa para reemplazar puntero + longitud. |
| `struct` nativo | **0** | Ningún layout de `std/` aprovecha aún `struct` tipado con tamaño/alineación del compilador. |
| `region` | **16** | Uso muy limitado fuera de rutas puntuales. |
| `fn_Mutex_lock` | **29** | Varios sin `defer fn_Mutex_unlock(...)` ante excepciones. |
| `joss_req_arena_pause` | **20** | Varios sin `defer joss_req_arena_resume(...)` ante excepciones o retornos tempranos. |
| `defer` | **33** | Bajo respecto al número de locks, pausas de arena y handles FFI. |

### Mapa de mejoras por subsistema de `std/`

| Subsistema | Archivos | Hotspots principales | Qué debe mejorar |
| --- | ---: | --- | --- |
| **`std/sys`** | 86 | `os.joss` (36 `unsafe`), `sqlite.linux.joss` (24 `unsafe`), `file_overlapped.windows.joss` (13 `unsafe`, 27 `explicit *`), `file_control.windows.joss` (7 `unsafe`), `file_reader.joss` (6 `unsafe`) | Reemplazar offsets crudos por `struct`, asegurar `defer` para cerrar handles/FDs y unificar helpers FFI por plataforma. |
| **`std/database`** | 40 | `sqlite_ffi.joss` (26 `unsafe`), `postgres_native.joss` (3 `joss_req_arena_pause`), `mysql_native.joss` (1 `pause`, 1 `scope`), `sqlserver_native.joss` (1 `pause`) | Garantizar `defer` en cada `joss_req_arena_pause`, `joss_owned_scope_begin` y statement SQLite; nunca dejar conexiones por petición fuera de la arena. |
| **`std/mem`** | 36 | `managed_heap.joss` (18 `unsafe`, 107 `explicit *`), `managed_map.joss` (13 `unsafe`, 60 `explicit *`), `managed_array.joss` (8 `unsafe`, 36 `explicit *`), `managed_object.joss` (10 `unsafe`, 24 `explicit *`), `future_wait.joss` (8 `unsafe`, 24 `explicit *`) | Agregar *size-classes* segregadas en el freelist del Mini-GC, telemetría de slabs devueltos al SO y encapsular headers en `struct` nativos. |
| **`std/auth`** | 33 | `rsa_native.windows.joss` (18 `unsafe`), `rsa_native.posix.joss` (5 `unsafe`), `tls13_connection.joss` (2 `pause`), `tls12_connection.joss` (1 `pause`), `crypto_host.joss` | Garantizar `defer JossOS::zeroRaw(...)` sobre llaves privadas, nonces y buffers de contraseña antes de liberar o retornar; blindar `pause/resume` con `defer`. |
| **`std/system`** | 26 | `cache.joss` (6 `Mutex`, 4 `pause`, 1 `scope`), `channel.joss` (7 `Mutex`, 2 `pause`), `cron_scheduler.joss` (6 `Mutex`, 1 `pause`), `worker_pool.joss` (5 `unsafe`, 30 `explicit *`), `worker_tasks.joss` (5 `unsafe`, 29 `explicit *`), `worker_timer.joss` (5 `unsafe`, 21 `explicit *`) | Envolver cada `fn_Mutex_lock` y `joss_req_arena_pause` en `defer`, y migrar layouts de workers a `struct`. |
| **`std/net`** | 21 | `socket_object.joss` (35 `unsafe`, 34 `explicit *`), `tls_library.joss` (15 `unsafe`, 11 `explicit *`), `socket_events.windows.joss` (12 `unsafe`, 20 `explicit *`), `dial.joss` (6 `unsafe`), `listener.joss` (4 `unsafe`) | Reemplazar offsets de `Socket` (96 B) y eventos por `struct` + `slice<u8>`, y asegurar limpieza idempotente ante cualquier `throw`. |
| **`std/http`** | 19 | `runtime_helpers.joss` (6 `Mutex`, 3 `pause`, 1 `scope`), `server.joss` (2 `pause`) | Mover `JossHttpPeer::readPart()` a arena de petición o `own<JossBuffer>` reutilizable (zero-GC-churn), disparo de GC en reposo en `__joss_http_serve_concurrent`, y `defer` en locks/pausas. |
| **`std/websocket`** | 3 | `runtime.joss` (4 `Mutex`) | Garantizar `defer fn_Mutex_unlock(...)` en todas las rutas de suscripción, publicación y desconexión. |

### Candidatos prioritarios para migración a `struct` nativo

Actualmente hay **0 `struct` nativos** en `std/` y **636 `explicit *`** con offsets manuales. Estos son los grupos de mayor impacto para reemplazar por `struct` tipados (más legibles, con tamaño/alineación calculados por el compilador y verificables en x86-64/ARM64):

| Cluster | Archivos | Layout manual actual | `struct` nativo objetivo |
| --- | --- | --- | --- |
| **Socket & TLS** | `std/net/socket_object.joss`, `std/net/tls_library.joss` | Bloque de 96 B con offsets `$base + 8`, slots TLS opcionales | `struct SocketLayout` (fd, tipo, punteros TLS, flags) |
| **Workers y Scheduler** | `std/system/worker_pool.joss`, `worker_tasks.joss`, `worker_timer.joss` | Offsets fijos `$ctx + 512`, `$ctx + 544`, `$ctx + 616` | `struct WorkerContextLayout` / `struct TaskSlot` |
| **Poll y E/S asíncrona** | `std/net/socket_events.*.joss`, `std/sys/file_overlapped.windows.joss` | Buffers crudos de 16–64 B con lecturas manuales de palabras | `struct PollEntry`, `struct OverlappedRecord` |
| **Headers de memoria y colecciones** | `std/mem/managed_heap.joss`, `managed_array.joss`, `managed_map.joss`, `managed_object.joss` | `[next, bytes, flags]` y headers de 24–32 B con `explicit *` | `struct HeapBlockHeader`, `struct ArrayHeader`, `struct MapHeader` (manteniendo ABI exacto donde lo exija el selector) |

---

## 2. Principios y modelo híbrido de memoria

Joss **no** reemplaza las arenas ni el Mini-GC; combina 4 niveles en orden de costo:

1. **Registros / Stack (`struct` nativo):** datos locales pequeños que no escapan.
2. **Propiedad determinista estilo Rust (`own<T>` + `defer` + `drop`):** buffers, sockets, statements DB, estructuras del runtime y del compilador. Liberación inmediata al salir de función o bloque.
3. **Request Arena (`__joss_http_request_begin/end`):** todo el trabajo temporal de una petición HTTP (headers, routing, vistas, JSON). Liberación en O(1) al responder.
4. **Mini-GC con devolución de slabs vacíos:** datos compartidos, closures que escapan y `mixed`. Red de seguridad sin fricción para el usuario final.

### Ciclo ágil en espiral (obligatorio por fase)
`Auditar -> Diseñar -> Codificar en paralelo -> Verificar (Windows + Linux/ARM64) -> Cerrar puerta de salida`

No se abre la siguiente fase mientras exista un fallo, advertencia de formato o regresión sin resolver.

---

## 3. Diagrama de fases y subagentes

```mermaid
flowchart TD
    C["Coordinador (main)"]
    subgraph F1["Fase 1: Blindaje locks, arenas y defer"]
        A1["1A: std/system y std/websocket"]
        A2["1B: std/http y std/database"]
        A3["1C: Guard arquitectura + tests excepcion"]
    end
    subgraph F2["Fase 2: HTTP zero-GC-churn y Mini-GC"]
        B1["2A: std/http (readPart + idle GC)"]
        B2["2B: std/mem (size-classes + telemetria)"]
        B3["2C: Soak HTTP Windows + WSL + ARM64"]
    end
    subgraph F3["Fase 3: Escape analysis y drop determinista"]
        D1["3A: pkg/analyzer (escape + drop)"]
        D2["3B: pkg/ir (lowering RAII automatico)"]
        D3["3C: Tests diferenciales + docs es/en/pt"]
    end
    subgraph F4["Fase 4: Auditoria, struct nativos y reduccion unsafe"]
        E0["4A: Auditoria de offsets y layouts (read-only)"]
        E1["4B: std/net (Socket y eventos -> struct)"]
        E2["4C: std/database y std/auth (defer + zeroRaw)"]
        E3["4D: std/system/worker, std/sys y std/mem"]
        E4["4E: Guard presupuesto unsafe y cobertura struct"]
    end
    subgraph F5["Fase 5: CI multiplataforma y cierre"]
        G1["5A: memory-safety-ci.yml"]
        G2["5B: docs es/en/pt + espejo JosSecurity"]
        G3["5C: Validacion completa AGENTS.md §7"]
    end
    C --> F1 --> F2 --> F3 --> F4 --> F5
```

---

## 4. Fases detalladas en espiral

### Fase 1 — Blindaje de locks, arenas y excepciones (`defer` obligatorio)

**Objetivo:** eliminar cualquier posibilidad de deadlock o fuga de `joss_req_arena_pause()` si una llamada intermedia lanza una excepción o retorna anticipadamente.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **1A** | `std/system/cache.joss`, `std/system/channel.joss`, `std/system/cron_scheduler.joss`, `std/websocket/runtime.joss` | Garantizar `defer fn_Mutex_unlock(...)` y `defer joss_req_arena_resume(...)` en toda función que adquiera lock o pause la arena. |
| **1B** | `std/http/runtime_helpers.joss`, `std/http/server.joss`, `std/database/postgres_native.joss`, `std/database/sqlserver_native.joss` | Unificar limpieza con `defer` en locks de sesión/rate-limiter, pausas de arena y scopes de conexión DB. |
| **1C** | `tests/architecture/ffi_and_unsafe_audit_test.go`, `tests/native/unsafe_audit_test.go` | Nuevo guard `TestArchitecture_MutexAndArenaPauseUseDefer` + test nativo que fuerce excepciones en rutas protegidas. |

**Puerta de salida Fase 1:**
```bash
go run ./cmd/joss fmt std/system/*.joss std/websocket/runtime.joss std/http/*.joss std/database/postgres_native.joss std/database/sqlserver_native.joss
go test -count=1 ./tests/architecture
go test -count=1 ./tests/native -run "TestUnsafeAudit|TestNativeHTTP|TestNativeWebSocket"
```

---

### Fase 2 — HTTP zero-GC-churn, recolección en reposo y size-classes del Mini-GC

**Objetivo:** que una petición HTTP normal prácticamente no genere asignaciones en el Mini-GC, y que bajo ráfagas sostenidas de 900+ req/s en ARM64 la memoria se mantenga estable y se libere en reposo.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **2A** | `std/http/runtime_helpers.joss`, `std/system/cpu.joss` | Ejecutar `JossHttpPeer::readPart()` dentro de una arena o con `own<JossBuffer>` reutilizable; disparar `__joss_memory_collect_if_due()` cuando el poll HTTP quede ocioso (`$events == 0`); capturar `$jossHeapBefore` al inicio de la petición en `anomalyJSON`. |
| **2B** | `std/mem/managed_heap.joss`, `std/mem/diagnostics.joss` | Segregar el freelist por *size-classes* (p. ej. `<=64`, `<=256`, `<=1024`, `<=4096`) para reutilización en O(1) sin recorrer 256 nodos; exponer contador `slabs_released` en `Memory::gcStats()`. |
| **2C** | `tests/native/memory_soak_guard_test.go` | Ampliar el soak HTTP multi-oleada validando `bytes_reserved`, `bytes_reusable` y `RssAnon` en Windows, WSL y ARM64. |

**Puerta de salida Fase 2:**
```bash
go test -count=1 ./tests/architecture
go test -count=1 ./tests/native -run "TestNativeNonArenaStringParsingBoundedRSS|TestNativeMixedWorkloadSoakBoundedRSS|TestNativeHTTP"
# Verificar en WSL y ARM64: >= 4,500 reqs concurrentes, 0 errores, RssAnon < 4 MB en reposo
```

---

### Fase 3 — Estilo Rust en el compilador: Escape Analysis + `drop` determinista

**Objetivo:** que el compilador libere automáticamente al salir de función/bloque los valores `own<T>`, `JossBuffer` y estructuras locales que no escapan, sin exigir anotaciones de *lifetimes* al usuario final.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **3A** | `pkg/analyzer/ownership.go` | Marcar variables locales no-escapantes candidatas a almacenamiento en stack o `drop` determinista en `return`/`throw`/`break`/`continue`. |
| **3B** | `pkg/ir/optimizer.go`, `pkg/ir/lower.go` (secuencial) | Emitir `drop` determinista al cierre de alcance para valores propios no-escapantes, manteniendo verificador IR y dominancia SSA. |
| **3C** | `tests/native/differential_test.go`, `docs/SISTEMA_TIPOS.md`, `docs/DIAGNOSTICOS.md` | Pruebas diferenciales `joss run` vs `joss build` para `drop` determinista, escapes y excepciones; actualizar traducciones `es`/`en`/`pt`. |

**Puerta de salida Fase 3:**
```bash
go test -race ./pkg/parser ./pkg/typesystem ./pkg/analyzer ./pkg/core
go test -count=1 ./pkg/ir ./tests/architecture
go test -count=1 ./tests/native -run "TestDifferential|TestCheckedUnsafe|TestUnsafeAudit"
```

---

### Fase 4 — Auditoría de layouts, migración a `struct` nativos y reducción de `unsafe`

**Objetivo:** analizar todo `std/` para detectar aritmética manual de offsets (`$ptr + N`) y reemplazar progresivamente los layouts de **636 `explicit *`** y **427 bloques `unsafe`** por `struct` nativos, `slice<u8>`, `own<T>` y limpieza criptográfica con `defer`.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **4A — Auditoría de layouts (read-only)** | Todo `std/**` (excepto `std/compiler/**`) | Inventario de offsets manuales (`$base + N`, `$ctx + N`, `$state + N`), validación de alineación/padding y matriz de compatibilidad ABI antes de refactorizar cada cluster. |
| **4B — `std/net`** | `std/net/socket_object.joss`, `std/net/socket_events.windows.joss`, `std/net/socket_events.posix.joss`, `std/net/tls_library.joss` | Reemplazar offsets de `Socket` (96 B) y registros de polling por `struct` nativos + `slice<u8>`; mantener idempotencia de `close()`/`dispose()`. |
| **4C — `std/database` y `std/auth`** | `std/database/sqlite_ffi.joss`, `std/auth/rsa_native.windows.joss`, `std/auth/rsa_native.posix.joss`, `std/auth/crypto_host.joss` | Envolver handles SQLite en `defer` y agregar `defer JossOS::zeroRaw(...)` sobre llaves privadas, nonces y buffers de contraseña. |
| **4D — `std/system`, `std/sys` y `std/mem`** | `std/system/worker_pool.joss`, `std/system/worker_tasks.joss`, `std/system/worker_timer.joss`, `std/sys/file_overlapped.windows.joss`, `std/sys/os.joss`, `std/mem/managed_heap.joss` (secuencial) | Migrar slots de workers, registros overlapped y headers de memoria (donde el ABI lo permita sin tocar seeds) a `struct` nativos y agrupar operaciones `unsafe` auditadas. |
| **4E — Guard de arquitectura** | `tests/architecture/ffi_and_unsafe_audit_test.go` | Guard de presupuesto que impida subir `unsafe`/`explicit *` por encima de la línea base en `std/` y verifique el crecimiento de cobertura de `struct` nativos. |

**Puerta de salida Fase 4:**
```bash
go test -count=1 ./std -run TestStdlib_OfficialLinterAndChecker
go test -count=1 ./tests/architecture
go test -count=1 ./tests/native -run "TestDifferentialStructValueAndMutation|TestDifferentialStructPaddingAndAlias|TestDifferentialUnsafeStructPointerLayout|TestStructEmitsAMD64AndAArch64|TestDifferential_TLS|TestSocketTLS|TestGranDB|TestFileReader|TestUnsafeAudit"
```

---

### Fase 5 — CI de memoria multiplataforma, documentación y cierre

**Objetivo:** blindar todas las garantías en CI para que no vuelvan a entrar regresiones en Linux, Windows, macOS o ARM64.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **5A** | `.github/workflows/memory-safety-ci.yml` | Incorporar soak HTTP multi-oleada y aserción de fragmentación (`bytes_reserved <= 4 * bytes_live` o `<= 4 MB` en reposo). |
| **5B** | `docs/ARQUITECTURA.md`, `docs/DIAGNOSTICOS.md`, `docs/en/`, `docs/pt/`, `ejemplos/Joss-Red-JosSecurity/assets/docs/` | Documentar el modelo híbrido, `slabs_released` y nuevos guards; ejecutar `docsi18n --accept-current` y `--sync`. |
| **5C** | Coordinador | Regenerar `nativeinventory`, `cataloggen`, `docgen` si aplica, y ejecutar la validación completa de `AGENTS.md` §7. |

**Puerta de salida Fase 5 (`AGENTS.md` §7):**
```bash
go run ./tools/cataloggen --check
go run ./tools/docgen --check
go run ./tools/nativeinventory --check
go vet ./...
go test ./...
go test -race ./pkg/parser ./pkg/typesystem ./pkg/analyzer ./pkg/core
go build ./...
go test ./pkg/core -run TestDocumentation -v
go run ./tools/docsi18n --check
go test ./pkg/backend/native ./std ./tests/architecture ./tests/native
```

---

## 5. Reglas de exclusividad de archivos

- **Secuenciales (un solo dueño por turno):** `pkg/analyzer/ownership.go`, `pkg/ir/lower.go`, `std/mem/managed_heap.joss`, `std/http/runtime_helpers.joss`, `std/net/socket_object.joss`.
- **Prohibidos sin regeneración de seeds:** `std/compiler/native/**`.
- **Pruebas pesadas (`go test -race`, `tests/native`, `std`):** solo las ejecuta el coordinador al cerrar cada fase.
- **Formato obligatorio:** ejecutar `go run ./cmd/joss fmt` en todo `.joss` modificado y `gofmt -w` en todo `.go` modificado antes de cerrar cada fase.

---

## Registro de avance

| Fase | Subfase | Estado | Evidencia / Commit | Siguiente paso |
| --- | --- | --- | --- | --- |
| 1 | 1A, 1B, 1C | Completada | `tests/architecture` (incl. `TestArchitecture_MutexAndArenaPauseUseDefer` y `nativeinventory`) + `tests/native` (`TestUnsafeAudit\|TestNativeHTTP\|TestNativeWebSocket`, 101.499s) en verde | Avanzar a Fase 2 |
| 2 | 2A, 2B, 2C | Completada | `tests/architecture` (44.389s) + `tests/native` (`HTTP` + `Soak`, incl. `TestNativeHTTPSoakMultiWaveMemoryStats`, 71.358s) en verde | Avanzar a Fase 3 |
| 3 | 3A, 3B, 3C | Completada | `pkg/ir` (5.465s), `tests/architecture` (67.979s), `TestEscapeDrop` (4/4), `TestDropRAII` (2/2), `TestDifferential_DeterministicDropAndEscape` (6.785s), `-race` parser/typesystem/analyzer/core en verde | Avanzar a Fase 4 |
| 4 | 4A, 4B, 4C, 4D, 4E | Completada | 6 `struct` nativos (`JossSocketLayout`, `JossWorkerQueue`, `JossWorkerContext`, `JossTaskWaitRecord`, `JossTimerState`, `JossTimerRecord`), `defer` + `zeroRaw` en SQLite/RSA, `TestArchitecture_StdUnsafeAndStructBudget` (`unsafe=425`, `explicit=642`, `struct=6`), `std` (87.571s), `tests/architecture` (45.385s), `tests/native` (73.736s) | Avanzar a Fase 5 |
| 5 | 5A, 5B, 5C | Completada | `memory-safety-ci.yml` con `TestNativeHTTPSoakMultiWaveMemoryStats`, `docs/` + `en`/`pt` + espejo `JosSecurity` (`docsi18n --check` 50x3 OK), checks `AGENTS.md` §7 | Push y monitoreo GitHub Actions |

---

## Prompt de arranque sugerido

> Lee `AGENTS.md` y `planes/PLAN_SEGURIDAD_MEMORIA_Y_STD.md`. Ejecuta la **Fase 1** en `main` usando los subagentes **1A, 1B y 1C** en paralelo respetando la exclusividad de archivos. No toques `std/compiler/native/**`. Corre la puerta de salida antes de avanzar a la Fase 2.
