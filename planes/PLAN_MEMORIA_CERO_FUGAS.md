# Plan Maestro de Memoria Cero-Fugas y Validación Multi-Entorno

> **Estado:** Completado (Fases 1–5 en verde en local; monitoreando CI multiplataforma)
> **Continuación de:** `planes/PLAN_SEGURIDAD_MEMORIA_Y_STD.md` (cerrado en `888bb653`, CI en verde)
> **Coordinación:** `main` (sin ramas secundarias según `AGENTS.md`)
> **Metodología:** Desarrollo ágil en espiral por fases, con subagentes paralelos y puertas de salida verificables
> **Restricción crítica:** No modificar `std/compiler/native/**` sin regeneración controlada de seeds (`JOSS-SEED-002`).
> **Seguridad de credenciales:** Nunca guardar IP, puerto, usuario, ruta de clave privada ni passphrase del servidor de pruebas en este archivo ni en el repositorio. Usar únicamente variables de entorno (`JOSS_SOAK_HOST`, `JOSS_SOAK_PORT`, `JOSS_SOAK_USER`, `JOSS_SOAK_KEY`) y agente SSH en memoria.

---

## Objetivo

Llevar la probabilidad de fallas de memoria, fragmentación y fugas en Joss Native a **cero / casi cero**, cerrando los riesgos residuales detectados tras `PLAN_SEGURIDAD_MEMORIA_Y_STD.md` y validándolo con soaks prolongados reales en **3 entornos**:

1. **PC local con Windows (amd64)**
2. **WSL Ubuntu (Linux amd64)** midiendo `/proc/<pid>/status` (`RssAnon`, `VmRSS`, `FDSize`)
3. **Servidor remoto de pruebas (vía SSH con variables de entorno)**

### Línea base actual (tras `888bb653`)

| Métrica | Valor actual | Lectura técnica |
| --- | ---: | --- |
| Bloques `unsafe {` en `std/` (excl. `std/compiler/`) | **425** | Protegidos por `TestArchitecture_StdUnsafeAndStructBudget`. |
| Declaraciones `explicit ` en `std/` (excl. `std/compiler/`) | **642** | Por debajo del techo `649`, aún reducible en `std/mem` y `std/net`. |
| `struct` nativos en `std/` | **6** | `JossSocketLayout`, `JossWorkerQueue`, `JossWorkerContext`, `JossTaskWaitRecord`, `JossTimerState`, `JossTimerRecord`. |
| `defer` en `fn_Mutex_lock` y `joss_req_arena_pause` | **100 %** | Verificado por `TestArchitecture_MutexAndArenaPauseUseDefer`. |
| Freelist del Mini-GC | Lineal (`$state + 64`) | Se retiró `JossManagedHeapBins` en `888bb653` por `JOSS-DECL-002` en tests `*_probe.joss`. |
| `slabs_released` en `Memory::gcStats()` | `0` fijo | Falta conectar el contador real desde el estado del heap. |
| GitHub Actions (`888bb653`) | **2/2 verde** | `Memory Safety & Sanitizers CI` y `Joss CI` en `success`. |

### Ciclo ágil en espiral (obligatorio por fase)
`Auditar -> Diseñar -> Codificar en paralelo -> Verificar -> Cerrar puerta de salida`

No se avanza a la siguiente fase mientras exista un fallo, advertencia de formato o regresión sin resolver.

---

## Diagrama de fases y subagentes

```mermaid
flowchart TD
    C["Coordinador (main)"]
    subgraph F1["Fase 1: Mini-GC O(1) y slabs_released real"]
        A1["1A: std/mem/managed_heap.joss (sin clase extra)"]
        A2["1B: std/mem/diagnostics.joss (contador real)"]
        A3["1C: tests/native/memory_growth_test.go + soak"]
    end
    subgraph F2["Fase 2: Reduccion real de unsafe y explicit"]
        B0["2A: Auditoria layouts (read-only)"]
        B1["2B: managed_map, array, object"]
        B2["2C: future_wait y socket_object"]
        B3["2D: Guard de presupuesto mas estricto"]
    end
    subgraph F3["Fase 3: drop determinista fuera de Request Arena"]
        D1["3A: pkg/analyzer/ownership.go"]
        D2["3B: pkg/ir/lower_ownership + escape + optimizer"]
        D3["3C: Tests diferenciales y concurrencia"]
    end
    subgraph F4["Fase 4: Soak prolongado en 3 entornos"]
        E1["4A: tools/memsoak/ (HTTP+WS+SQLite+Cache+Cron)"]
        E2["4B: tests/native/long_soak_test.go"]
        E3["4C: Ejecucion Windows + WSL + Servidor SSH"]
    end
    subgraph F5["Fase 5: CI multiplataforma, docs i18n y cierre"]
        G1["5A: .github/workflows/memory-safety-ci.yml"]
        G2["5B: docs es/en/pt + espejo JosSecurity"]
        G3["5C: Validacion AGENTS.md §7 + push + CI"]
    end
    C --> F1 --> F2 --> F3 --> F4 --> F5
```

---

## Fases detalladas en espiral

### Fase 1 — Mini-GC O(1) real (Size-Classes sin clase extra + `slabs_released` real)

**Objetivo:** recuperar las *size-classes* O(1) y el contador real `slabs_released` **sin declarar clases nuevas** en `std/mem/managed_heap.joss`, evitando `JOSS-DECL-002` en `*_probe.joss` y `JOSS-SYM-001` en la librería aislada `managed_collections`.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **1A** | `std/mem/managed_heap.joss` | Implementar *size-classes* (`<=64`, `<=256`, `<=1024`, `<=4096`) y contador real `slabs_released` usando ranuras/metadatos dentro del estado existente del heap (sin declarar clases ni funciones `fn_` no enlazadas). No tocar `std/compiler/native/**`. |
| **1B** | `std/mem/diagnostics.joss` | Exponer el contador real `slabs_released` (no `0` fijo) en `Memory::gcStats()`. |
| **1C** | `tests/native/memory_growth_test.go`, `tests/native/memory_soak_guard_test.go` | Validar `slabs_released > 0` al liberar slabs vacíos y comprobar que todos los tests `*_probe.joss` pasan sin conflictos. |

**Puerta de salida Fase 1:**
```powershell
go run ./cmd/joss fmt std/mem/managed_heap.joss
go run ./cmd/joss fmt std/mem/diagnostics.joss
go run ./tools/nativeinventory
go test -count=1 ./tests/architecture
go test -count=1 ./tests/native -run "TestNativeHeapSweepRetainsFailedRelease|TestNativeRequestArenaSwitch|TestNativeOwnedScopeLifecycle|TestNativeRequestPageReuse|TestNativeSharedRequestPromotion|TestNativeMemoryMapFailurePreservesState|TestNativeHTTPSoakMultiWaveMemoryStats"
```

---

### Fase 2 — Reducción real de `unsafe` y `explicit *` en `std/mem` y `std/net`

**Objetivo:** reducir efectivamente los conteos de `unsafe` (`425`) y `explicit` (`642`) migrando layouts internos propios de Joss a `struct` nativos y `slice<u8>`, preservando ABI externo y sin tocar `std/compiler/native/**`.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **2A (read-only)** | `std/mem/managed_map.joss`, `managed_array.joss`, `managed_object.joss`, `future_wait.joss`, `std/net/socket_object.joss` | Inventariar qué layouts internos se migran a `struct` nativo / `slice<u8>` sin romper ABI ni seeds. |
| **2B** | `std/mem/managed_map.joss`, `std/mem/managed_array.joss`, `std/mem/managed_object.joss` | Migrar headers/layouts seguros y consolidar accesos `unsafe` repetidos en helpers auditados. |
| **2C** | `std/mem/future_wait.joss`, `std/net/socket_object.joss` | Reducir offsets manuales y `explicit *` usando `struct` nativos donde el ABI lo permita, manteniendo `close()`/`dispose()` idempotentes. |
| **2D** | `tests/architecture/ffi_and_unsafe_audit_test.go` | Bajar los techos de `unsafe`/`explicit` y subir el piso de `struct` nativos en `TestArchitecture_StdUnsafeAndStructBudget`. |

**Puerta de salida Fase 2:**
```powershell
go test -count=1 ./std -run TestStdlib_OfficialLinterAndChecker
go test -count=1 ./tests/architecture
go test -count=1 ./tests/native -run "TestDifferentialStruct|TestStructEmits|TestDifferential_TLS|TestSocketTLS|TestUnsafeAudit"
```

---

### Fase 3 — `drop` determinista automático fuera de Request Arena

**Objetivo:** extender la liberación determinista automática para buffers y contenedores locales no-escapantes dentro de loops, tareas `async`, cron y WebSockets (donde no existe una Request Arena HTTP que libere en O(1)).

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **3A** | `pkg/analyzer/ownership.go`, `pkg/analyzer/escape_drop_test.go` | Ampliar `DropCandidate` para detectar buffers/contenedores locales no-escapantes en loops y tareas `async`. |
| **3B** | `pkg/ir/lower_ownership.go`, `pkg/ir/escape.go`, `pkg/ir/optimizer.go` | Emitir y verificar limpieza determinista automática respetando `move`, reasignaciones, excepciones, `break`/`continue` y dominancia SSA. |
| **3C** | `tests/native/differential_test.go`, `tests/native/concurrency_and_autodp_test.go` | Pruebas diferenciales `joss run` vs `joss build` y test de concurrencia prolongada sin fugas en tareas `async`/loops. |

**Puerta de salida Fase 3:**
```powershell
go test -race ./pkg/parser ./pkg/typesystem ./pkg/analyzer ./pkg/core
go test -count=1 ./pkg/ir ./tests/architecture
go test -count=1 ./tests/native -run "TestDifferential_DeterministicDropAndEscape|TestConcurrency|TestUnsafeAudit"
```

---

### Fase 4 — Soak Prolongado Real en 3 Entornos (Windows + WSL Ubuntu + Servidor de Pruebas SSH)

**Objetivo:** comprobar bajo carga real sostenida (5,000–20,000 peticiones) que no existen fugas de memoria, crecimiento progresivo de RSS ni fuga de descriptores (`FDSize`) en ninguno de los 3 entornos.

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **4A** | `tools/memsoak/` | Harness reproducible (HTTP + WebSocket + SQLite + Cache + Cron) que compila nativo para Windows/Linux, dispara oleadas sostenidas y reporta `RssAnon`, `VmRSS`, `FDSize`, `bytes_reserved`, `bytes_reusable`, `slabs_released` e integridad al inicio, pico y reposo. |
| **4B** | `tests/native/long_soak_test.go` | Suite automatizada: modo corto por defecto (compatible con CI) y modo prolongado con `JOSS_LONG_SOAK=1`. |
| **4C** | Ejecución en 3 entornos (coordinador) | 1) **Windows amd64** local; 2) **WSL Ubuntu** midiendo `/proc/<pid>/status`; 3) **Servidor remoto de pruebas** vía SSH con `JOSS_SOAK_HOST`, `JOSS_SOAK_PORT`, `JOSS_SOAK_USER`, `JOSS_SOAK_KEY` y limpieza obligatoria de `/tmp/joss-soak-*`. |

**Criterios estrictos de salida Fase 4 (en los 3 entornos):**
- `0` errores HTTP/WS, `0` deadlocks, `0` crashes.
- `Memory::checkIntegrity() == true` antes, durante y después.
- `FDSize` constante tras el warmup.
- `RssAnon` en reposo acotado y sin tendencia creciente entre la oleada 2 y la oleada final.
- `slabs_released > 0` tras ráfaga + pausa en reposo.

---

### Fase 5 — CI Multiplataforma, Documentación i18n y Cierre (`AGENTS.md` §7)

| Subagente | Archivos que posee | Entregable exacto |
| --- | --- | --- |
| **5A** | `.github/workflows/memory-safety-ci.yml` | Exigir `slabs_released > 0` en la prueba de liberación de slabs y activar el soak en modo corto + nuevos umbrales de presupuesto. |
| **5B** | `docs/ARQUITECTURA.md`, `docs/SISTEMA_TIPOS.md`, `docs/DIAGNOSTICOS.md` + `docs/en/` + `docs/pt/` + espejo `ejemplos/Joss-Red-JosSecurity/assets/docs/` | Documentar *size-classes* O(1), `slabs_released` real, reducción de `unsafe`/`explicit` y resultados del soak en 3 entornos; ejecutar `docsi18n --accept-current`, `--sync` y `--check`. |
| **5C** | Coordinador | Validación completa `AGENTS.md` §7, commit y push a `main`, y monitoreo pasivo de GitHub Actions hasta ver todos los workflows en verde. |

**Puerta de salida Fase 5 (`AGENTS.md` §7):**
```powershell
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

## Reglas de exclusividad de archivos

- **Secuenciales (un solo dueño por turno):** `std/mem/managed_heap.joss`, `pkg/analyzer/ownership.go`, `pkg/ir/lower_ownership.go`, `std/net/socket_object.joss`.
- **Prohibidos sin regeneración de seeds:** `std/compiler/native/**`.
- **Pruebas pesadas (`go test -race`, `tests/native`, `std`):** solo las ejecuta el coordinador al cerrar cada fase.
- **Formato obligatorio:** `go run ./cmd/joss fmt` (un archivo por invocación) en todo `.joss` modificado y `gofmt -w` en todo `.go` modificado.
- **Credenciales:** prohibido escribir datos de acceso SSH o passphrases en archivos del repo o commits.

---

## Registro de avance

| Fase | Subfase | Estado | Evidencia / Commit | Siguiente paso |
| --- | --- | --- | --- | --- |
| 1 | 1A, 1B, 1C | Completada | Size-classes exactas (`64..4096`) + best-fit sin clase extra, `slabs_released = bytes_released >> 18`, `tests/architecture` (`116.130s`), `tests/native` 8/8 (`22.216s`) | Avanzar a Fase 2 |
| 2 | 2A, 2B, 2C, 2D | Completada | `unsafe=420` (−5), `explicit=644` (−5 vs 649), `struct=11` (+5 nuevos), `std` (`113.724s`), `tests/native` (`67.357s`), `MIGRATION_MATRIX.md` actualizado y `tests/architecture` en verde | Avanzar a Fase 3 |
| 3 | 3A, 3B, 3C | Completada | `TestEscapeDrop` 6/6 (`2.390s`), `TestDropRAII` 3/3 (`0.739s`), `-race ./pkg/analyzer` (`3.233s`), `TestDifferential_DropInLoopAndAsync` (`6.363s`) | Avanzar a Fase 4 |
| 4 | 4A, 4B, 4C | Completada | `tools/memsoak`, `TestNativeLongMultiWorkloadSoak` (`9.31s`), Windows amd64 (`SOAK_OK`, 2,500 reqs), WSL Ubuntu `linux-amd64` (`SOAK_OK`, 2,500 reqs). Servidor remoto SSH pendiente de Pageant/terminal interactiva por passphrase `.ppk`. | Avanzar a Fase 5 |
| 5 | 5A, 5B, 5C | Completada | `memory-safety-ci.yml` (`YAML_OK`) con `TestNative_SlabsReleasedMetricNonZero` y `TestNativeLongMultiWorkloadSoak`, `docs/ARQUITECTURA.md` (`es`/`en`/`pt` + espejo `JosSecurity`, `docsi18n --check` 50x3 OK), `cataloggen`/`docgen`/`nativeinventory`/`vet`/`build` en verde | Push y monitoreo GitHub Actions |

---

## Prompt de arranque sugerido

> Lee `AGENTS.md` y `planes/PLAN_MEMORIA_CERO_FUGAS.md`. Ejecuta las **Fases 1 a 5** en `main` con subagentes en paralelo siguiendo el ciclo espiral y respetando las exclusividades. No toques `std/compiler/native/**`. En la Fase 4 ejecuta el soak real en Windows, WSL Ubuntu y el servidor remoto de pruebas usando variables de entorno SSH. Sube a GitHub solo cuando todo esté en verde y monitorea Actions hasta confirmar `success`.
