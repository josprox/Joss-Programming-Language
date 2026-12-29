# Plan Maestro: Rendimiento Nativo y Eliminación de Código Muerto

> **Estado** · Fases 0–4 cerradas en local (Linux AMD64) con evidencia medida. Pendiente confirmar `Joss CI` y `Memory Safety & Sanitizers CI` 6/6 en verde sobre el commit de Fase 4 antes de abrir Fase 5. Fases 5–8 y plan Kernel-Only (K1–K3) pendientes.
> **Continuidad:** Extiende [PLAN_CERO_FFI_SOLO_KERNEL.md](PLAN_CERO_FFI_SOLO_KERNEL.md) y respeta los contratos de [PLAN_MAESTRO.md](PLAN_MAESTRO.md) y `AGENTS.md`.
> **Metodología:** Espiral estricta por fases (`Análisis → Diseño → Implementación → Pruebas → Gate local → CI 6/6 en verde`) con **orquestador + subagentes** directamente en `main`.

---

## 1. Misión y Filosofía

**Misión:** llevar el rendimiento de **Joss Native** al nivel de **Rust, Go y C** —operaciones de cómputo e indexación en **nanosegundos**, rutas web/SQL/criptografía en **microsegundos a milisegundos bajos**— manteniendo seguridad de memoria, viabilidad y fiabilidad absolutas, **sin reintroducir FFI de terceros**.

Todo programa escrito en Joss debe beneficiarse automáticamente de estas mejoras: **JosSecurity**, **GranDB**, servidores HTTP/WebSocket, clientes HTTPS/TLS, el propio compilador y futuras aplicaciones.

### Gobierno de ejecución (Orquestador + Subagentes)

- **Rol del Orquestador:** auditar diseño, coordinar subagentes en paralelo cuando sean independientes, ejecutar benchmarks y gates de verificación, actualizar este tablero, hacer commit/push en `main` y vigilar GitHub Actions mediante un **monitor pasivo** (sin quemar tokens haciendo polling).
- **Rol de los Subagentes:** toda edición de código, pruebas, benchmarks y documentación se delega a subagentes `self` o `research`.
- **Prohibido avanzar sin verde:** no se pasa a la siguiente fase si falla una prueba, se detecta una regresión > 3 % en p95/RSS/compilación o queda un aviso estático nuevo en `stderr`.
- **Reglas inviolables:**
  1. **Cero FFI de terceros:** solo primitivas autorizadas del kernel del SO e instrucciones nativas de cada CPU (`TestArchitecture_OnlyOSKernelExterns`).
  2. **Una implementación compartida en Joss:** lógica común en `std/` y diferencias físicas aisladas por ISA/ABI/SO.
  3. **Cero stubs silenciosos ni atajos:** prohibido omitir trabajo real, desactivar validaciones TLS/X.509/SQLite o falsear benchmarks.
  4. **Semillas reproducibles:** todo cambio en `std/compiler/native/**` exige regenerar y comprobar las 6 semillas (`backendseed --generate`, `--check`, `--reproduce`).
  5. **Validación transversal:** `AGENTS.md` §7, `nativeinventory --check`, `TestArchitecture_OnlyOSKernelExterns` y **6/6 runners** en `Joss CI` y `Memory Safety & Sanitizers CI`.

### Alcance de las mejoras inspiradas en Blood

Las propuestas de las fases 4–8 toman como referencia el diseño de Blood en `d756d1afc`. Quedan pendientes de implementación y medición en Joss. Se conserva la evidencia de las fases 0–3. Cada ampliación sigue la misma espiral y se compara por separado con la revisión anterior en verde.

Mantener la política de optimización compartida en Joss Native. Aprovechar los contratos del IR, el verificador y el enlazador propios. El compilador, el JIT y los ejecutables AOT deben seguir funcionando sin Blood, LLVM, Clang, enlazadores externos ni nuevas bibliotecas de terceros. Los compiladores de referencia se usan exclusivamente en el laboratorio. Conservar el Mini-GC, la sintaxis y la semántica observable de Joss.

---

## 2. Diagnóstico Actual y Metas Cuantitativas

### 2.1 Brechas medidas vs objetivos

| Operación | Línea base real (29 dic 2026) | Objetivo inicial | Objetivo estirado |
|---|---:|---:|---:|
| Firma RSA-2048 | `639,95 ms` (previo `1.982,20 ms`) | `< 10 ms` | `< 2 ms` |
| Descarga HTTPS local 512 KiB | `3.068,65 ms` (previo `15.623,05 ms`) | `< 100 ms` | `< 15 ms` |
| Consumo de memoria (prueba de medios) | `118,68 MiB` (~99 MiB en app) | `< 30 MiB` | `< 16 MiB` |
| Bucle entero 3M pasos | `55,20 ms` (`18,4 ns/op`, 3,22× vs C) | `≤ 18 ms` (`≤ 6 ns/op`) | `≤ 17 ms` |
| Bucle indexado `array<int>` 3M pasos | `227,60 ms` (`75,9 ns/op`, 8,39× vs C) | `≤ 30 ms` (`≤ 10 ns/op`) | `≤ 26 ms` |
| Petición HTTP local (`tutorial-web`) | `5,43 ms` CPU / `10,66 ms` p95 | `< 500 µs` CPU / `< 1 ms` p95 | `< 150 µs` CPU |
| Consulta SQL remota | `150–250 ms` | Separar red/servidor vs Joss | Pooling + prepared |

> Estos objetivos orientan la optimización; no son resultados comprobados hasta quedar registrados con evidencia en el **Registro de seguimiento**.

### 2.2 Prioridades técnicas

| Prioridad | Componente | Mejora principal | Fase | Dueños principales |
|---|---|---|---|---|
| 🔴 Crítica | `array<int>` | Almacenamiento contiguo `i64` sin encapsulado dinámico innecesario | Fase 2 | `std/mem/managed_array.joss`, `pkg/ir/lower.go` |
| 🔴 Crítica | Compilador (BCE) | Eliminar comprobaciones de límites redundantes en bucles demostrados | Fase 3 | `pkg/ir/optimizer.go` |
| 🔴 Crítica | Funciones | Inlining automático acotado por coste/tamaño para funciones pequeñas frecuentes | Fase 3 | `pkg/ir/optimizer.go` |
| 🔴 Crítica | Memoria | Reducir asignaciones temporales y reutilizar buffers/capacidad | Fase 2 / 7 | `std/mem/`, `std/http/`, `std/auth/` |
| 🔴 Crítica | Criptografía | Aceleración por CPU: AES-NI, PCLMULQDQ, AVX2, BMI2 (AMD64); NEON, AES, PMULL (ARM64) | Fase 5 | `std/auth/`, `std/compiler/native/` |
| 🟠 Alta | HTTP | Keep-alive y connection pooling acotado por origen | Fase 6 | `std/http/client_host.joss`, `std/auth/tls_pure_http.joss` |
| 🟠 Alta | TLS | Reanudación de sesiones y evitar intento TLS 1.3 redundante cuando el servidor negocia 1.2 | Fase 6 | `std/auth/tls13_connection.joss`, `std/auth/tls12_connection.joss` |
| 🟠 Alta | SQL | Reutilización de conexiones, sentencias preparadas y medición de E/S física | Fase 6 | `std/database/` |
| 🟠 Alta | Backend | Mejorar asignación de registros y reducir accesos/derrames a pila | Fase 4 | `std/compiler/native/selector.joss`, `regalloc.joss` |
| 🟡 Media | Código muerto | Eliminar funciones, importaciones, adaptadores y operaciones inalcanzables | Fase 7 | `pkg/analyzer/reachability.go`, `std/` |

---

### 2.3 Objetivos experimentales de tamaño y velocidad

Medir los bytes del ejecutable autónomo completo con las mismas funcionalidades, destino, datos y opciones de distribución. Registrar por separado código, constantes, datos, metadatos, importaciones y relleno. El peso en disco, el RSS máximo del programa y el pico de memoria del compilador son métricas distintas.

| Carga | Meta experimental | Control |
|---|---:|---|
| Programa mínimo | ≤ 32 KiB | Misma entrada de la prueba de entorno limpio. Conservar el límite vigente de 64 KiB durante la evaluación. |
| Cómputo de `tools/perfbench` | ≤ 128 KiB | Mismo programa y resultados para las dos series de 3 millones de iteraciones. |
| Medios | ≤ 650 KiB | `TestBenchmark_MediaBaseline` completo, con firma, TLS y validaciones activas. |
| `tutorial-web` | ≤ 2 MiB | Aplicación MVC completa con las mismas rutas y recursos. |
| Cómputo frente a C | 1–1,2× | Aspiración por bucle. Se mantienen ≤ 18 ms escalar, ≤ 30 ms indexado y el criterio de fase 4 de ≤ 1,5× frente a C y Go. |

Estas metas orientan los experimentos y se informan por perfil y destino. Mantener los criterios de salida existentes, incluido el RSS de medios < 30 MiB. Evitar compensar una regresión de una carga con la mejora de otra.

---

## 3. Tablero Maestro de Fases

| Fase | Nombre | Estado | Estimación | Métrica clave de salida |
|---|---|---|---:|---|
| 0 | Benchmarks reproducibles vs Go, Rust y C | Evidencia previa Linux AMD64 | 0,5–1 sesión | `report.json` limpio, 13 rondas, MAD estable |
| 1 | Profiler nativo (`joss server start --profile`) | Evidencia previa Linux AMD64 | 1–2 sesiones | `JOSS PERFORMANCE REPORT` por función + overhead < 3 % off |
| 2 | Representación eficiente de tipos y colecciones | Evidencia previa Linux AMD64 | 1–2 sesiones | `array<int>` sin boxing; cero regresiones en `mixed` |
| 3 | Optimización de IR, SSA, inlining, bucles y compilador | Evidencia previa Linux AMD64 | 2–3 sesiones | −50 % en bucle indexado; −25 % en compilación JosSecurity |
| 4 | Optimización de código máquina y registros | 🟢 Cerrada local (CI pendiente) | 2–3 sesiones | Escalar `1,13× C` / Indexado `1,26× C`; 6/6 semillas |
| 5 | SIMD y aceleración criptográfica por hardware | ⬜ Pendiente | 2–4 sesiones | RSA-2048 < 10 ms; AES-GCM/PMULL con paridad portable |
| 6 | HTTP, TLS, SQL y conexiones persistentes | ⬜ Pendiente | 2–3 sesiones | HTTPS 512 KiB < 100 ms; keep-alive + pooling + SQLite E/S |
| 7 | Memoria, código muerto y reducción de binarios | ⬜ Pendiente | 1–2 sesiones | Medios < 30 MiB RSS; inventario de símbolos retirados |
| 8 | Validación transversal en los 6 destinos | ⬜ Pendiente | 1 sesión | §7 completo + `Joss CI` y `Memory Safety` 6/6 en verde |

---

| Fase | Ampliaciones pendientes inspiradas en Blood |
|---|---|
| 4 | 4.1–4.5 · Coste de inlining, límites y alias, funciones idénticas, frecuencia e incrementalidad |
| 5 | Especializaciones por CPU con control del coste de duplicación |
| 6 | Reutilización de buffers y copias masivas para E/S y datos |
| 7 | 7.1–7.4 · Propiedad, presupuestos de memoria, perfiles y poda final |
| 8 | Comparación por perfil, carga y destino con evidencia reproducible |

## 4. Fases Detalladas (Formato Espiral)

### Fase 0 — Benchmarks reproducibles frente a Go, Rust y C

**Misión:** establecer una línea base inmutable, reproducible y libre de ruido para medir cada optimización posterior.

**Subagentes:**
- **0A (`research`):** auditar `tools/perfbench` y confirmar paridad de entradas, tipos (`int64`) y resultados entre Joss, Go, Rust y C.
- **0B (`self`):** repetir en equipo sin carga externa las series marcadas como ruidosas (Fibonacci 28/35, selector potencia-de-dos, `web.log`, `media.log`).
- **0C (`self`):** instrumentar bytes escritos físicos en SQLite (páginas, journal, fsync) y separar negociación TLS de transferencia de cuerpo en `media.log`.

**Reglas de medición:**
1. Partir de una revisión con las seis semillas verificadas. Registrar commit, huella de fuentes de la semilla, sistema, CPU, RAM, versión de Go, opciones y estado de cachés. Comparar siempre en la misma máquina, sin otras suites pesadas en paralelo.
2. Medir por separado construcción del CLI, análisis, lowering y verificación, generación de código, arranque y ejecución. Separar arranque frío de proceso caliente y primera petición de tráfico sostenido.
3. Ejecutar 3 calentamientos y 10 repeticiones alternadas de referencia y candidato (`-count=13`). Para p95 usar al menos 1.000 peticiones por ronda. Guardar muestras crudas en `build/perf/` con mediana, MAD, p95, máximo de RSS y tamaño en bytes.
4. No mezclar resultados de arquitecturas distintas ni comparar cifras históricas de LLVM/Linux contra Windows como si fueran la misma base.

| Carga | Medición principal | Verificación |
|---|---|---|
| Joss AOT, Go, Rust y C | Bucle entero y actualización de `array<int>` indexado con dependencia de datos (3M pasos) | Misma entrada, ancho de entero, orden y resultados. Comparar JIT y AOT sin instrumentación |
| CLI mínimo y JosSecurity | Tiempo de análisis, compilación y primer arranque | Salida, errores, código de salida y migraciones en base temporal |
| IR | `ns/op`, `B/op`, `allocs/op` | Verificador y dominancia SSA |
| HTTP y TLS local | Peticiones/s, p95 y CPU por petición | Cuerpo exacto, cabeceras, rechazo de certificados inválidos y cancelación |
| SQLite | Tiempo por transacción, bytes escritos y RSS | CRUD, reapertura, integridad, claves foráneas, WAL y rollback con lector independiente |
| Tareas y memoria | Tiempo de espera, RSS tras calentamiento y pausas del GC | Aislamiento, cierre, cancelación y ausencia de crecimiento sostenido |

```sh
go run ./tools/backendseed --check
go run ./tools/nativeinventory --check
go test ./tools/perfbench
go run ./tools/perfbench
go test ./pkg/ir -run '^$' -bench '^BenchmarkIR_' -benchmem -count=13
go test -v -count=1 -timeout 45m ./tests/native -run '^TestBenchmark_(NativeVsGo_ComputeAndWeb|Phase4OptimizerGains)$'
go test -v -count=1 -timeout 45m ./tests/native -run '^TestNative(SQLitePureInterop|SQLitePureBoundedRSSSoak|TLSPureHTTPS(BinaryDownload)?|WebApp_TutorialWeb_LiveHTTP)$'
```

```powershell
$env:CGO_ENABLED = '0'
$env:JOSS_PERF_REFERENCE = (Resolve-Path build/perf/reference-de203c9e.exe).Path
go run ./tools/perfbench -reference $env:JOSS_PERF_REFERENCE -gate
$env:JOSS_PERF_BASELINE = '1'
go test -v -count=13 -timeout 45m ./tests/native -run '^TestBenchmark_NativeVsGo_ComputeAndWeb$/^WebApp_TutorialWeb_NativeServer$' *> build/perf/web.log
go test -v -count=1 -timeout 45m ./tests/native -run '^TestBenchmark_MediaBaseline$' *> build/perf/media.log
go test -v -count=1 -timeout 45m ./tests/native -run '^TestBenchmark_SQLiteAndTasks$' *> build/perf/workload.log
go test -v -count=13 -timeout 45m ./tests/native -run '^TestBenchmark_JosSecurityHost$' *> build/perf/jossecurity.log
$env:JOSS_PERF_HTTP_PROFILE = '1'
go test -v -count=1 -timeout 45m ./tests/native -run '^TestBenchmark_NativeVsGo_ComputeAndWeb$/^WebApp_TutorialWeb_NativeServer$' *> build/perf/profile.log
Remove-Item Env:JOSS_PERF_HTTP_PROFILE
$env:JOSS_PERF_HISTORY = '1'
go test -v -count=1 -timeout 45m ./tests/native -run '^TestBenchmark_(JossNativeVsJavaGoCNodePython|Phase4OptimizerGains|NativeVsGo_ComputeAndWeb)$/^Compute_Fib28$' *> build/perf/history.log
```

**Gate de salida:** muestras crudas en `build/perf/`, dispersión MAD estable, cero fallos de verificación y tabla de referencia actualizada.

---

### Fase 1 — Profiler Nativo (`joss server start --profile`)

**Misión:** eliminar las conjeturas midiendo exactamente qué funciones consumen CPU, asignaciones y tiempo de espera en producción y benchmarks.

**Subagentes:**
- **1A (`self`):** diseñar contadores optativos en `std/mem/` / `std/system/cpu.joss` (CPU, tiempo de pared/espera, llamadas, asignaciones) acotados sin fugas de memoria y sin registrar cuerpos, parámetros, claves ni credenciales.
- **1B (`self`):** agregar el flag `--profile` en `cmd/joss` (`joss server start --profile`) y el formateador tabular de salida.
- **1C (`self`):** pruebas de precisión y overhead (perfilado ON vs OFF con diferencia < 3 % en OFF y paridad byte a byte de salida).

**Salida objetivo (ejemplo ilustrativo):**
```text
JOSS PERFORMANCE REPORT
─────────────────────────────────────────
Function                  CPU      Allocs
AESGCM::multiply         38.2%     18,420
AESBlock::encrypt        25.1%     12,540
RSA::sign                16.4%      8,210
TLS::readRecord           8.3%      4,163
GranDB::query             5.2%        310
HTTP::response            2.7%        124
Other                     4.1%        892
─────────────────────────────────────────
```

**Gate de salida:** una carga conocida distingue CPU de espera/E/S, perfiles JIT y AOT coinciden, el modo desactivado no degrada salida/memoria/rendimiento y se adjuntan perfiles de compilación de JosSecurity y de la carga de medios.

---

### Fase 2 — Representación Eficiente de Tipos y Colecciones

**Misión:** eliminar encapsulado dinámico y asignaciones innecesarias en rutas tipadas (`array<int>`, `string`, buffers y mapas).

**Subagentes:**
- **2A (`research`):** inspeccionar el IR emitido para el bucle indexado (`227,60 ms`) y catalogar qué comprobaciones, llamadas y conversiones permanecen en `std/mem/managed_array.joss`.
- **2B (`self`):** especializar almacenamiento contiguo `i64` sin boxing para `array<int>` probado, reutilizar capacidad y reducir copias en `string`/buffers. Mantener intacta la ruta general de `mixed`, nulabilidad, alias y `ref`.
- **2C (`self`):** pruebas diferenciales JIT/AOT de vacíos, último índice, índices inválidos, cambios de capacidad, precisión, excepciones y raíces de GC.

**Gate de salida:** caída drástica de `ns/op` y `allocs/op` en `array<int>`, bytes por elemento documentados, `TestNative_*` y `TestDifferential_*` en verde.

---

### Fase 3 — Optimización de IR, SSA, Inlining, Bucles y Compilador

**Misión:** generar IR más limpio y rápido, y reducir los tiempos de compilación (`lowering` y `emisión`) en proyectos grandes como JosSecurity.

**Subagentes:**
- **3A (`self`):** mejorar pases en `pkg/ir/optimizer.go`: eliminación de comprobaciones de límites (BCE) guiada por dominancia y rangos, inlining automático de hojas pequeñas con presupuesto estricto de tamaño/coste, plegado de constantes, eliminación de cargas/stores muertos y LICM de invariantes puros sin alterar cortocircuitos, overflow ni bucles de 0 iteraciones. Preservar la exclusión de efectos en Auto-DP.
- **3B (`self`):** perfilar el compilador sobre JosSecurity (`lowering 6,95 s`, `emisión 11,60 s`); asegurar reutilización de `PreparedProgram` inmutable sin mezclar plataformas/opciones, reducir copias durante serialización y podar raíces innecesarias por capacidad.
- **3C (`self`):** pruebas de equivalencia con/sin cada pase (incluyendo contraejemplos con mutación, llamadas impuras, ramas, iteraciones vacías y excepciones) y prueba de invalidación de caché al cambiar entrada.

**Gate de salida:** verificación de IR antes y después en verde, reducción de instrucciones en bucles calientes, tiempos por etapa de JosSecurity documentados y mejora ≥ 5 % (sin regresión > 3 % en compilación).

---

### Fase 4 — Optimización del Código Máquina y Registros

**Misión:** acercar los bucles nativos a **1×–1,5× de C/Go** reduciendo cargas, escrituras y derrames a pila en x86-64 y AArch64.

**Subagentes:**
- **4A (`research`):** desensamblar y contar spills/cargas/movimientos en las funciones más calientes de `tools/perfbench` y `media`.
- **4B (`self`):** mejorar selección y asignación de registros en `std/compiler/native/selector.joss` y `regalloc.joss` respetando vidas, llamadas, alineación, ABI y registros preservados para x86-64 y AArch64.
- **4C (`self`):** regenerar y reproducir las 6 semillas (`backendseed --generate`, `--check`, `--reproduce`), ampliar pruebas de presión alta/baja de registros, llamadas anidadas y ramas.

**Punto de partida** · Revalidar primero las correcciones de registros, llamadas de espera y caché de plantillas, incluida la política de desalojo de `ff29d548`. La serie Linux de 1,987× C en indexado es anterior a estos últimos cambios. En Windows, entre `57e0ce90` y `a35d59ba`, cómputo bajó de 223.232 a 194.560 B y medios subió de 823.808 a 967.168 B. Atribuir el crecimiento a funciones y secciones antes de escoger una optimización.

#### 4.1 Inlining con presupuesto ponderado

Partir de los límites por función y por llamador de `pkg/ir/optimizer.go`. Estimar el crecimiento neto en bytes según operaciones, número de sitios, frecuencia, presión de registros y posibilidad de retirar el cuerpo original. Priorizar llamadas pequeñas dentro de bucles y limitar la duplicación en rutas de error. Conservar las exclusiones de plugins, el origen de los diagnósticos y los límites de recursión. Contrastar la estimación con bytes emitidos, derrames y tiempos de cómputo, medios y web.

#### 4.2 Límites de arrays y análisis de alias

Extender las pruebas de rango y dominancia de `pkg/ir/verifier_bounds.go`. Tras un acceso comprobado con éxito, reutilizar la relación `0 ≤ índice < longitud` en accesos dominados al mismo almacenamiento mientras siga siendo válida. Distinguir la validez del índice de la estabilidad del puntero. Invalidar los hechos afectados por alias mutables, `ref`, redimensionamiento, llamadas desconocidas o cambios de propietario.

En `compute.joss`, medir si la lectura y la escritura de `$a[$j]` comparten la comprobación. Exigir prueba de signo antes de deducir el rango de un resto. Cubrir índices negativos, vacío, último elemento, desbordamiento, ramas, excepciones y mutaciones por alias. Conservar la comprobación original cuando falte evidencia.

#### 4.3 Compartir cuerpos de funciones idénticas

En `std/compiler/native/linker.joss`, agrupar candidatos privados tras la selección y antes de fijar direcciones. Confirmar igualdad de instrucciones, ABI, destinos de reubicación, datos referenciados y metadatos de GC, excepciones y depuración. Una huella solo sirve para buscar candidatos. Excluir direcciones observables, exportaciones, callbacks, plugins y cualquier caso con identidad o trazas distinguibles. Probar cuerpos iguales y cuerpos con los mismos bytes pero referencias distintas. Informar cuerpos y bytes ahorrados por formato.

#### 4.4 Optimización por frecuencia

Usar información estática de bucles y ramas, contrastada con el perfilador de fase 1. Favorecer registros y continuidad de ejecución en rutas frecuentes, compartir bloques poco frecuentes compatibles y limitar la expansión de errores. Conservar el orden de efectos y las trazas. La compilación ordinaria debe ser determinista sin perfiles externos. Comparar rutas normales y excepcionales, incluidos p95, tamaño y coste de compilación.

#### 4.5 Compilación incremental sobre las cachés de fase 3

Reutilizar únicamente unidades inmutables con dependencias verificadas. Incluir en la clave fuentes, firmas y cuerpos incorporados, dependencias transitivas relevantes, versión del compilador, semilla, destino, ABI, opciones y perfil. Invalidar consumidores afectados por cambios de tipos, constantes, métodos, plugins o configuración. Mantener fuera de la caché compartida los secretos y el estado de ejecución.

Comparar compilación limpia, repetida, edición local y cambio de firma pública en JosSecurity y `tutorial-web`. Exigir igualdad de diagnósticos, IR verificado y artefactos reproducibles con caché fría y caliente, también al invertir el orden de destinos. Medir tiempo, memoria, espacio en disco y unidades recompiladas. Ante entradas corruptas, descartar y reconstruir.

**Gate de salida:** comparativa de desensamblado, bytes y tiempos frente a Go/Rust/C; 6/6 semillas verificadas y `nativeinventory --check` en verde.

---

### Fase 5 — SIMD y Aceleración Criptográfica por Hardware (Cero FFI)

**Misión:** llevar **RSA-2048 < 10 ms** y acelerar **AES-GCM / SHA-256 / ChaCha20-Poly1305** aprovechando las instrucciones reales de cada CPU sin reintroducir OpenSSL.

| Arquitectura | Extensiones objetivo | Uso principal |
|---|---|---|
| **AMD64** | `AES-NI`, `PCLMULQDQ`, `AVX2`, `BMI2` | Bloques AES, multiplicación GF(2^128) de GCM, aritmética de enteros grandes |
| **AArch64** | `NEON`, `AES`, `PMULL` | Bloques AES, GHASH/GCM vectorizado, operaciones criptográficas |
| **Portable** | Implementación pura en Joss | CPUs sin extensión y oráculo de validación en pruebas |

**Subagentes:**
- **5A (`research`):** detectar soporte de CPU en ejecución (sin ejecutar instrucciones no soportadas) y perfilar `AESGCM::multiply`, `AESBlock::encrypt` y `RSA::sign`.
- **5B (`self`):** agregar soporte de primitivas físicas aisladas por ISA para AMD64 y AArch64 manteniendo una única implementación lógica en `std/auth/`.
- **5C (`self`):** pruebas con vectores conocidos (NIST/RFC), paridad exacta ruta acelerada vs portable, etiquetas GCM inválidas, bloques parciales, resistencia a accesos dependientes de secretos y ejecución sin extensión.

#### 5.1 Especialización por CPU con presupuesto de tamaño

Aplicar los criterios de 4.1 y 4.4 a las variantes aceleradas. Compartir en Joss la lógica del algoritmo y aislar únicamente las operaciones físicas por ISA. Seleccionar una ruta compatible con la CPU en ejecución, incluida la alternativa portable. Evitar duplicar módulos completos para especializar un bucle. Medir bytes añadidos, coste de selección y ganancia por operación. Verificar las mismas entradas con y sin extensiones, sin ejecutar instrucciones incompatibles ni omitir validaciones.

**Gate de salida:** firma RSA-2048 `< 10 ms` (sin OpenSSL), paridad 100 % con ruta portable y `TestArchitecture_OnlyOSKernelExterns` en verde.

---

### Fase 6 — HTTP, TLS, SQL y Conexiones Persistentes

**Misión:** bajar la descarga **HTTPS local de 512 KiB a < 100 ms**, reducir latencia web y separar con precisión latencia de red/SQL vs overhead de Joss.

**Subagentes:**
- **6A (`self`):** implementar HTTP keep-alive y connection pooling acotado por origen en `std/http/client_host.joss` y `std/auth/tls_pure_http.joss`, sin duplicar `Content-Length` y sin reintentar escrituras ante respuestas ambiguas.
- **6B (`self`):** optimizar negociación TLS (`tls13_connection.joss`, `tls12_connection.joss`): reanudación de sesiones compatible y evitar negociación TLS 1.3 fallida innecesaria cuando haya preferencia/caché de versión.
- **6C (`self`):** optimizar reutilización de conexiones y sentencias preparadas SQL por sesión en `std/database/`, y medir páginas/escrituras reales de SQLite.

#### 6.1 Reutilización de buffers y copias masivas

Medir asignaciones, bytes copiados y capacidad retenida por petición, conexión y consulta. Reutilizar buffers de lectura, escritura y serialización dentro de su ámbito de propiedad, con capacidad máxima y liberación al cancelar o cerrar. Evitar que una vista sobreviva a su almacenamiento o que datos de una sesión queden accesibles desde otra. Limpiar material sensible antes de reutilizarlo.

Extender las primitivas de copia en bloque de fase 4 a rangos contiguos de bytes y elementos triviales con longitud y desplazamiento verificados. Admitir solapamiento con semántica de movimiento seguro. Para objetos gestionados conservar barreras, raíces y la ruta por elemento cuando corresponda. Probar tamaños cero y de frontera, lecturas parciales, cancelación, contenido binario y accesos concurrentes. Comparar con la ruta anterior en HTTP, TLS, SQLite y arrays.

**Hipótesis de seguridad obligatorias:**

| Hipótesis | Experimento | Condición de seguridad |
|---|---|---|
| Copias de buffers HTTP y TLS | Cuerpos de 0, 1, 65.535, 65.536, 65.537 B y 1 MiB, con y sin keep-alive | Sin truncamiento, doble `Content-Length` ni bypass TLS |
| Escrituras completas en SQLite | Medir páginas modificadas y bytes escritos por op aislada y lote transaccional | Mantener journal, fsync, exclusión y recuperación |
| Retención por petición | Oleadas con reposo cruzando RSS con `Memory::gcStats()` | Mantener raíces, arenas y limpieza idempotente |
| Planificador | 1 CPU vs varias con tareas cortas, timers y cancelación | Sin esperas indefinidas ni pérdida de excepciones |

**Gate de salida:** transferencia binaria exacta, conteo de conexiones/handshakes reducido, rechazo de certificados inválidos, rollback y aislamiento entre usuarios verificados.

---

### Fase 7 — Memoria, Código Muerto y Reducción de Binarios

**Misión:** bajar el consumo de memoria de la prueba de medios a **`< 30 MiB` RSS** y eliminar de raíz todo símbolo, adaptador o dependencia muerta.

**Subagentes:**
- **7A (`research`):** cruzar `pkg/analyzer/reachability.go`, entradas runtime del IR y símbolos de imágenes emitidas. Crear una ficha por candidato (`alcanzable`, `condicional`, `obsoleto demostrado` o `pendiente`). Solo se retira `obsoleto demostrado`.
- **7B (`self`):** retirar una familia por cambio (adaptadores FFI retirados, callbacks sin consumidores, banderas redundantes y rutas duplicadas), añadiendo prueba positiva del contrato conservado y negativa que impida la reaparición del símbolo.
- **7C (`self`):** optimizar picos y reposo de arenas/buffers tras oleadas de peticiones y tareas; medir tamaño de binarios (CLI mínimo, web, SQLite, TLS).

#### 7.1 Transferencia automática de propiedad

Detectar el último uso en todas las rutas y demostrar exclusividad antes de transferir el almacenamiento de strings, arrays o buffers. Empezar por temporales internos cuyo consumidor ya realiza una copia completa. Conservar la semántica de valor y el Mini-GC. Ante alias, capturas, `ref`, escapes, tareas pendientes o efectos desconocidos, mantener la copia. Limitar las variantes especializadas con el presupuesto de 4.1.

Probar uso posterior, excepciones, retorno anticipado, cancelación y liberación única. Medir copias evitadas, asignaciones, capacidad retenida y RSS en JSON, medios y cargas web.

#### 7.2 Presupuestos de memoria para estructuras frecuentes

Inventariar tamaño, alineación, cantidad de instancias y coste acumulado de nodos de IR, bloques, operandos, intervalos de registros, cabeceras de colecciones y celdas del runtime. Fijar límites por ABI a partir de mediciones de Joss. Añadir pruebas que detecten crecimiento y exigir evidencia para ajustar cada límite. Contrastar el pico de memoria al compilar JosSecurity con el RSS y las estadísticas del Mini-GC de las aplicaciones.

#### 7.3 Perfiles de optimización propuestos

| Interfaz prevista | Política compartida |
|---|---|
| `joss build` | Equilibrio automático según frecuencia y crecimiento estimado. |
| `joss build --optimize=speed` | Priorizar rutas frecuentes dentro de presupuestos medidos de expansión. |
| `joss build --optimize=size` | Reducir duplicación y favorecer cuerpos compartidos. |
| `joss build --optimize=tiny` | Minimizar bytes mediante poda y límites de especialización más estrictos. |

Centralizar la política en Joss Native y transmitir la opción desde la CLI. Conservar ABI, diagnósticos, validaciones, seguridad, autonomía y funcionalidad alcanzable en todos los perfiles. Rechazar opciones inválidas explícitamente. Cubrir ayuda, internacionalización, cachés y compatibilidad con `--target`. Los comandos de la tabla describen el diseño pendiente.

#### 7.4 Poda final de código y datos

Tras inlining, especialización y unificación de cuerpos, recalcular la alcanzabilidad desde los puntos de entrada, inicializadores, tablas de despacho, callbacks, plugins, cierres y raíces del runtime. Retirar funciones, constantes, tablas, importaciones y reubicaciones sin referencias demostradas. Comprobar que cada capacidad aparece al usarla y desaparece al retirarla, incluidas llamadas indirectas y rutas excepcionales. Conciliar los bytes ahorrados con el tamaño final por sección y evitar contar dos veces el ahorro de 4.3.

**Gate de salida:** prueba de medios `< 30 MiB` RSS, tabla de símbolos/bytes antes y después por destino, y verificación de semillas si tocó `std/compiler/native/**`.

---

### Fase 8 — Validación Transversal y Cierre

**Matriz de comparación** · Para cada destino y perfil de 7.3, registrar revisión, huella de semillas, opciones, carga y estado de caché. Comparar programa mínimo, cómputo, medios, `tutorial-web` y JosSecurity con la referencia y con el perfil predeterminado. Separar tamaño del ejecutable, tiempo de compilación limpia e incremental, pico de RAM del compilador, tiempo de ejecución, p95, asignaciones y RSS final y máximo. Marcar explícitamente las combinaciones sin ejecución real.

**Atribución de resultados** · Aislar cada optimización y repetir la serie con todas activas. Publicar medianas, MAD, diferencias en bytes por sección y resultados de paridad JIT/AOT. Contrastar cada objetivo de 2.3 con la medición correspondiente. Documentar los compromisos entre tamaño y velocidad, las regresiones y los casos descartados antes del cierre.

**Criterios de decisión:**
- Mejora ≥ **5 %** en la métrica principal y > **2× MAD**.
- Investigar y corregir cualquier regresión > **3 %** en p95, RSS o tiempo de compilación.
- Para limpiezas sin ganancia medible, exigir reducción demostrable de código o dependencias y cero regresiones.
- Comparar `stdout`, `stderr` byte a byte y código de salida entre `joss run` y el ejecutable de `joss build`.
- Ejecutar la validación completa de `AGENTS.md` §7 y verificar **6/6 runners** en `Joss CI` y `Memory Safety & Sanitizers CI` (Windows/Linux/macOS `amd64` y `arm64`, diferenciando ejecución real de compilación cruzada y Android físico).

---

## Registro de seguimiento

### Windows AMD64 · 29 de diciembre de 2026

Intel Core i5-10300H, 8 procesadores lógicos, 34.188.722.176 bytes de RAM, Windows 10.0.26300, Go 1.27.3, Rust 1.99.1 MSVC y GCC 16.2.0. Cachés de Go y del SO existentes. Procesos nuevos por ronda, sin otras suites de carga simultáneas. Referencia `de203c9e` limpia, candidato local sobre esa revisión con los cambios de AES, GCM y firma RSA anteriores al plan. CLI compilados con `CGO_ENABLED=0` y `-trimpath`. Semillas verificadas con huella de fuentes `9cc70f77cbdd05eb3c02b2e2b8fb0a5316015f6b96d870b9d1210b0959475d52`.

| Carga del candidato | Mediana | MAD | Alcance |
|---|---:|---:|---|
| IR, lowering y verificación | 122.546 ns/op | 1.016 ns/op | 33.490 B/op y 545 asignaciones/op |
| Volcado textual de IR | 21.950 ns/op | 593 ns/op | 8.732 B/op y 167 asignaciones/op |
| tutorial-web, carga | 8,83 ms | 0,66 ms | Lectura de unidades |
| Análisis y alcanzabilidad | 731,01 ms | 80,48 ms | Mismo programa preparado |
| Lowering y verificación | 1.378,74 ms | 93,78 ms | Incluye optimización |
| Emisión y escritura | 5.991,28 ms | 127,74 ms | 2.715.136 bytes |
| Arranque hasta primer 200 | 259,97 ms | 9,45 ms | Incluye sondeo cada 20 ms |
| Tráfico sostenido | 119,26 peticiones/s | 2,11 | 10.000 respuestas medidas y 3.000 de calentamiento |
| p95 de cada lote | 10,66 ms | 0,41 ms | Mediana de diez percentiles |

Los resultados de IR usan la ruta canónica `LowerAndVerify`. Se comprobaron errores de parser, preparación y lowering y el estado de verificación. La versión previa medía una verificación adicional y descartaba un error del segundo benchmark. No comparar esas dos definiciones como si fueran la misma carga.

En la pasada separada de diagnóstico de tutorial-web se registraron 501 respuestas de `/` y 500 de `/saludo/Joss`, sin errores ni registros omitidos. La CPU media por petición fue 5,43 y 4,63 ms respectivamente, con RSS máximo observado de 7,60 y 7,57 MiB. El muestreo de CPU del proceso no permite atribuir ese tiempo a funciones concretas.

### JosSecurity

Aplicación local basada en `ea43ddda`, con el cambio anterior del controlador de medios y el espejo de documentación local. Se comprobaron las vistas, CSS, archivos públicos, formularios y respuestas de error en las 13 rondas. La copia descartable usó SQLite y excluyó secretos y datos originales. Se generaron 2.182 funciones y 8.454.144 bytes de ejecutable en cada ronda.

| Etapa | Mediana | MAD |
|---|---:|---:|
| Lectura y plugins | 648,05 ms | 76,72 ms |
| Análisis y alcanzabilidad | 965,12 ms | 66,27 ms |
| Lowering y verificación | 6.949,03 ms | 683,63 ms |
| Emisión y escritura | 11.602,02 ms | 1.043,99 ms |
| Inicio hasta detectar el puerto | 43,86 ms | 1,74 ms |
| Primera respuesta completa de la portada | 42,77 ms | 9,21 ms |

La detección del puerto incluye un intervalo de sondeo de 30 ms. La primera petición mide la portada de la copia de prueba, sin OCI. Conservar las dos últimas rondas lentas en los datos originales. Perfilar primero emisión y lowering. Los máximos respectivos fueron 19,51 y 18,28 s.

### SQLite y tareas

Se descartó la primera serie al detectar un tiempo de 0,0000 s para 200 tareas. Se aumentó la carga a 2.000 pares de `async` y `await` secuenciales por proceso para superar la resolución del reloj. Cada proceso comprobó los resultados y que no quedaran manejadores de hilos. El lector independiente verificó las 45 filas, integridad y claves foráneas. Se ejecutaron 13 rondas completas.

| Medida por proceso | Mediana | MAD |
|---|---:|---:|
| 40 ciclos SQLite | 2.900,15 ms | 95,25 ms |
| 2.000 tareas | 64,75 ms | 6,85 ms |
| Pausas acumuladas del GC durante ambos lotes | 277,51 ms | 8,61 ms |
| RSS antes de medir | 5.804.032 B | 0 B |
| RSS después de medir | 6.486.016 B | 2.048 B |
| RSS tras la recolección explícita | 6.035.456 B | 2.048 B |

El archivo final ocupó 8.192 bytes. Queda instrumentar los bytes escritos por operación, incluidos journal y sincronización, antes de decidir cambios en la persistencia. La prueba mide SQLite local y no cuantifica MySQL remoto.

### Cómputo compilado antes de optimizar el backend

Medianas en ms y MAD entre paréntesis, 3.000.000 de pasos por bucle. El tiempo de proceso incluye arranque, ambos bucles, salida y cierre.

| Ejecutable | Enteros | Índices y escrituras | Proceso | Bytes |
|---|---:|---:|---:|---:|
| Joss anterior | 55,70 (2,90) | 226,30 (6,55) | 297,84 (3,91) | 222.720 |
| Joss con cambios de medios | 55,20 (2,65) | 227,60 (11,55) | 296,12 (3,26) | 222.720 |
| Go | 17,41 (0,06) | 25,61 (1,07) | 67,65 (0,89) | 2.508.800 |
| Rust | 19,63 (0,18) | 27,00 (0,32) | 66,67 (1,55) | 162.816 |
| C | 17,12 (0,11) | 27,12 (0,20) | 62,08 (0,84) | 89.230 |

Ambos Joss produjeron el mismo SHA-256 del ejecutable de cómputo y un máximo observado de 4.124.672 bytes tras los bucles. Los cambios de medios mantienen el rendimiento de esta carga. Falta cerrar una diferencia de 3,22× frente a C y 3,17× frente a Go en enteros, y de 8,39× y 8,89× en el bucle indexado. El desensamblado de este último muestra dos divisiones enteras, dos llamadas de array y una llamada al comienzo del bucle. Medir cada coste antes de atribuir el total a las colecciones.

La construcción única del CLI tomó 5,10 s y produjo 46.954.496 bytes. La emisión del programa de cómputo desde el CLI tomó 1,39 s. Son observaciones de preparación. Las comparaciones históricas siguientes usan compilaciones repetidas.

### Cargas históricas

Cada una de las 26 compilaciones por programa produjo el mismo SHA-256 para ambas versiones. Se comprobó salida exacta de JIT y AOT. Las diferencias de arranque con ejecutables idénticos ilustran el ruido de medir procesos cortos. Ninguna demuestra mejoras de ejecución del código generado.

| Carga | Compilación anterior y actual, ms | Proceso anterior y actual, ms | Bytes |
|---|---:|---:|---:|
| Fibonacci 28 | 1.101 y 1.195 | 69,70 y 69,53 | 118.784 |
| Fibonacci 35 | 1.250 y 1.434 | 78,10 y 88,01 | 118.784 |
| Estructuras, arrays y Fibonacci | 1.269 y 1.245 | 249,09 y 228,48 | 166.400 |

Repetir las dos series de compilación de Fibonacci. Sus diferencias superaron el 3 % con MAD de 60 y 89 ms para Fibonacci 28 y de 91 y 312 ms para Fibonacci 35. La referencia histórica de Linux con LLVM no es un control de esta prueba de Windows.

### Imágenes y firma

| Carga | Anterior (MAD) | Cambios de medios (MAD) | Diferencia |
|---|---:|---:|---:|
| Firma RSA-2048 | 1.982,20 ms (94,15) | 639,95 ms (27,15) | −67,7 % |
| HTTPS local, 512 KiB | 15.623,05 ms (325,10) | 3.068,65 ms (118,65) | −80,4 % |
| RSS tras la descarga | 265,10 MiB | 118,68 MiB | −55,2 % |
| Binario de medios | 819.200 B | 822.272 B | +3.072 B |

Las 26 firmas se verificaron con una clave pública generada para la prueba y las 26 respuestas coincidieron byte a byte. El servidor de prueba solo admite TLS 1.2 con AES-128-GCM. Se observó un primer intento TLS 1.3 rechazado por el servidor en cada ejecución. El tiempo HTTPS incluye ese intento y la negociación posterior. Medir el coste de negociación por separado en la fase 6. Aún no se cumplen las metas de tiempo y RSS. El máximo de las lecturas finales fue 277.991.424 B antes y 124.461.056 B después.

### Experimentos posteriores a la referencia y fallos abiertos

- El selector nativo sustituye el resto entero con divisor constante positivo potencia de dos por desplazamiento, sesgo y máscara. El sesgo conserva el signo del dividendo. La prueba de selección comprueba que 4.096 evita la división y 4.097 la conserva en AMD64 y ARM64. Se comprobaron 120 combinaciones por JIT y AOT en Windows AMD64, incluidos los extremos de int64 y divisores vecinos. La referencia fijada reprodujo las seis imágenes con huella de fuentes `7f90b28df1544915b140f7948dc0832612d46f49857009ceffc89a706a94c229`. Pasaron inventario y guardia de bibliotecas del SO.
- La primera comparación del selector con el CLI anterior a este cambio tuvo carga externa alta. El bucle de índices pasó de 376,25 ms (MAD 61,95) a 310,45 ms (MAD 20,95), el ejecutable aumentó de 222.720 a 223.232 bytes y el RSS final permaneció igual. Los tres tiempos quedaron marcados para repetición por dispersión. Repetir con el equipo libre antes de aceptar la optimización. No se ha demostrado paridad con C ni Go.
- [Joss CI de de203c9e en macOS Intel](https://github.com/josprox/Joss-Programming-Language/actions/runs/52465632440/job/162304815873) terminó el quinto proceso de 256 tareas tras imprimir 256. En Windows, una comprobación adicional de la cola reprodujo un retorno al bucle de trabajo durante el cierre. Se vuelve a comprobar si hay trabajo pendiente al despertar bajo el bloqueo. Pasaron el caso antes fallido de la cola, las cinco ejecuciones de 256 tareas, el ensayo de interrupción de Darwin y la compilación para seis destinos. Falta confirmar el cierre en el equipo afectado. El tiempo límite se mantiene.
- La fase 0 permanece abierta hasta repetir las series ruidosas y completar las mediciones de escritura y la validación transversal. El resumen de CPU por ruta disponible hoy no implementa todavía el perfilador por función de la fase 1. Las fases 2 a 8 requieren sus propias pruebas de salida.

### Linux AMD64 · 29 de diciembre de 2026 (línea base)

Intel Xeon Platinum 8581C @ 2,10 GHz, 4 núcleos lógicos, 16.787.316.736 B RAM, Linux 6.18.65 x86_64, Go 1.27.3 (`GOAMD64=v1`), Rust 1.100.0, GCC 13.3.0. Base `57e0ce905ce3aecaf963d39f45b7cb81bc01b574` con la instrumentación de escritura física SQLite y `PeakRSSBytes`/ratios en `perfbench`. Semillas verificadas con huella de fuentes `7f90b28df1544915b140f7948dc0832612d46f49857009ceffc89a706a94c229`. Ejecución secuencial sin carga paralela; registros crudos en `build/perf/phase0-linux-amd64/` y `build/perf/_compute-4222652614/report.json`.

| Carga | Mediana | MAD | Alcance |
|---|---:|---:|---|
| IR, lowering y verificación (`n=10`) | 64.023,5 ns/op | 1.980,0 ns/op | 33.227 B/op y 543 allocs/op |
| Volcado textual de IR (`n=10`) | 12.697,5 ns/op | 209,5 ns/op | 8.730 B/op y 167 allocs/op |
| `tutorial-web`, carga / análisis / lowering / emisión (1 lote) | 1,27 / 408,43 / 857,43 / 2.824,26 ms | n/a | binario `2.748.664 B` |
| `tutorial-web`, primer 200 (1 lote) | 22,79 ms | n/a | RSS puntual `4.218.880 B`, `VmHWM` `4.399.104 B` |
| `tutorial-web`, tráfico sostenido / p95 (1.000 req, 1 lote) | 598,26 req/s | n/a | p50 `1,625 ms`, p95 `2,121 ms`, max `3,483 ms` |
| `Compute_Fib28` (Go interp / Native / Auto) | 263,51 / 2,14 / 2,03 ms | n/a | binarios nativos `49.152 B` |
| `Phase4OptimizerGains` | compilación `212,04 ms` / ejec. `6,87 ms` | n/a | binario `73.728 B` |
| `TestBenchmark_JosSecurityHost` | omitida | n/a | `ejemplos/Joss-Red-JosSecurity` ausente en este checkout |

#### Cómputo compilado (`tools/perfbench`, 3.000.000 iteraciones, `n=10` rondas `1..10`)

Build único del CLI: `7.299,49 ms` (`45.655.048 B`). Builds únicos: Joss `864,03 ms`, Go `152,29 ms`, Rust `337,34 ms`, C `57,29 ms`.

| Ejecutable | Enteros (ms) | Índices y escrituras (ms) | Proceso (ms) | Bytes | RSS puntual final (B) |
|---|---:|---:|---:|---:|---:|
| Joss | 21,350 (0,450) | 72,450 (2,800) | 96,029 (4,060) | 229.552 | 833.536 |
| Go | 13,127 (0,085) | 20,782 (0,276) | 36,240 (0,467) | 2.358.172 | n/d |
| Rust | 14,660 (0,768) | 20,932 (1,449) | 37,828 (2,381) | 4.530.768 | n/d |
| C | 13,155 (0,545) | 20,715 (0,541) | 35,765 (0,662) | 16.272 | n/d |

Razones de medianas Joss / control: **Go** `1,626×` / `3,486×` / `2,650×`; **Rust** `1,456×` / `3,461×` / `2,539×`; **C** `1,623×` / `3,497×` / `2,685×` (Enteros / Índices / Proceso). Nota técnica: en Linux `wait4` `ru_maxrss` hereda el `hiwater_rss` del proceso padre (`~97 MiB` en `go run`), por lo que `tools/perfbench/rusage_unix.go` no reporta ese valor en Linux como pico del hijo; la medición de pico real en Linux usa `VmHWM` de `/proc/<pid>/status`.

#### SQLite y tareas (`n=10`, rondas `1..10`)

| Medida por proceso | Mediana | MAD |
|---|---:|---:|
| 40 ciclos SQLite (80 transacciones de escritura) | 2.441,70 ms | 64,55 ms |
| 2.000 tareas (`async`/`await`) | 91,00 ms | 2,75 ms |
| Pausas acumuladas del GC | 145,52 ms | 3,46 ms |
| Archivo final `bench.sqlite` | 8.192 B | 0 B |
| `bytes_written` / `journal_bytes_written` / total físico | 663.360 / 984.320 / 1.647.680 B | 0 B (**201,1×** el tamaño final) |
| `pages_modified` / `sync_calls` | 160 páginas / 320 llamadas | 0 (2 págs y 4 sync por tx) |
| RSS puntual antes / después / tras GC | 2.224.128 / 2.891.776 / 2.371.584 B | 0 / 6.144 / 6.144 B |

#### Imágenes y firma (`n=10`, rondas `1..10`, binario `827.584 B`)

| Carga | Mediana | MAD |
|---|---:|---:|
| Firma RSA-2048 | 300,95 ms | 5,85 ms |
| HTTPS local, 512 KiB (incluye intento TLS 1.3 rechazado) | 1.374,75 ms | 39,70 ms |
| RSS puntual tras la descarga | 115.290.112 B (109,95 MiB) | 4.096 B |

Las pruebas nativas de verificación (`TestNativeSQLitePureInterop`, `TestNativeSQLitePureBoundedRSSSoak`, `TestNativeTLSPureHTTPS`, `TestNativeTLSPureHTTPSBinaryDownload` y `TestNativeWebApp_TutorialWeb_LiveHTTP`) pasaron al 100 %. La línea base Linux AMD64 de fase 0 queda registrada; los objetivos exploratorios (<10 ms RSA, <100 ms HTTPS 512 KiB, <30 MiB RSS) y la paridad con C/Go se abordan en las fases 1 a 7.

### Fase 1 cerrada (Linux AMD64) · Perfilador nativo y costes del compilador

- **Implementación**: relojes monotónicos y CPU por hilo sin asignación por muestra (`std/sys/cpu.{linux,darwin,posix,windows}.joss`, scratch por hilo via TLS en POSIX), perfilador acotado en Joss puro (`std/system/profiler.joss`: 4.096 sitios, pila 1.024, anillo 1.024, contadores locales por hilo sin bloqueos en `enter`/`exit`, sanitización de rutas sin query/headers/body/secretos), seguimiento de `SourceOrigin` tras inlining y pase optativo `InstrumentProfiler` en `pkg/ir/profiler.go` (coste cero cuando está desactivado), `--profile` / `--profile=<ruta>` en `run`/`build`/`server start`, y `--profile-compiler` en `cmd/joss` + `pkg/backend/native`.
- **Verificación**: `std`, `tests/architecture`, `backendseed --check`, `nativeinventory --check`, `TestNativeProfiler_CPUWaitInlineAllocAndParity`, `TestNativeProfiler_HTTPSummaryAndSecretSanitization`, `TestNativeWebApp_TutorialWeb_LiveHTTP`, `TestNativeTLSPureHTTPSBinaryDownload`, y `perfbench -reference build/perf/reference-57e0ce9 -gate` (deltas `+2,09 %` / `+2,39 %` / `+1,89 %` / `+0,00 %`, dentro de tolerancia).
- **Perfil del compilador (`tutorial-web`, `build/perf/phase1/tutorial_web_compiler_profile.log`)**: `total 4.308,93 ms` (`674.718.464 B` alloc Go) — `seed_exec 2.281,99 ms` (53 %), `analyze 475,99 ms`, `wire_encode 434,69 ms`, `opt 385,97 ms`, `lower 357,67 ms`, `link_libs 191,14 ms`, `reachability 95,76 ms`, `verify 73,09 ms`, `write_bin 9,95 ms`, `wire_decode 1,63 ms`, `load 1,05 ms`. Binario sin perfilar `2.785.536 B`; perfilado `3.137.792 B` (`compute.joss`: `229.576 B` con 0 referencias al perfilador).
- **Perfil de medios (RSA-2048 + TLS 1.3 512 KiB, `build/perf/phase1/media_profile.jsonl`)**: `267` sitios activos, `0` desbordamientos/mismatches. Mayores costes: `JossChaCha20_quarter` (`663.760` llamadas, `1,68 s` self), `JossChaCha20_rotate` (`2.655.040` llamadas, `969 ms` self), `JossChaCha20_block` (`8.297` llamadas, `349 ms` self, `11,68 MB`), `__joss_bi_mont_mul` (`3.084` llamadas, `278 ms` self, `6,71 MB`), `JossPoly1305_tag` (`46` llamadas, `19,03 MB`), `JossTLS13RecordCipher_open` (`43` llamadas, `3,45 s` incl, `26,54 MB`).

### Fase 2 cerrada (Linux AMD64) · Tipos y colecciones

- **Implementación**: buffers de datos hoja (`flags | 8`) para arrays escalares (`std/mem/managed_array.joss`, limpiado antes de almacenar punteros plausibles via `mixed`), literales vacíos tipados (`new_array<i64>`/`<f64>`/`<bool>` en `pkg/ir/lower.go`), exención de `ArrayGetInst`/`ArraySetInst` no creciente en `pkg/ir/loop_gc.go`, ruta rápida visible en IR para arrays contiguos de enteros (`pkg/ir/managed_array.go`), operaciones SWAR de 8 bytes en `std/mem/managed_string.joss` y `managed_map.joss` (sin llamadas indirectas en 7 rutas calientes), escritura directa en `std/mem/buffer.joss`, inventario regenerado y pruebas `tests/native/collections_perf_parity_test.go`. Presupuesto de arquitectura reducido: `unsafe_blocks: 316 → 313`, `explicit_decls: 618 → 611`, `native_structs=11`.
- **Telemetría de colección**: `array<int> n=256` (`35` allocs, `7.104 B`), `map<string,string> n=128` (`545` allocs, `43.328 B` incluyendo claves/valores).
- **Verificación**: `pkg/ir`, `std`, `tests/architecture` completo, `backendseed --check`, `nativeinventory --check`, y `tests/native` (`Collections|ManagedArray|ArrayPush|ArraysAndMaps|AutomaticLoopGC|TypedMapOrder|BinaryMapKeys|ManagedByteStrings|JossBuffer`) en verde.
- **`perfbench -reference build/perf/reference-57e0ce9 -gate` (`build/perf/phase2/perfbench_gate.log`)**:
  - `ScalarMS`: `21,800 → 21,950 ms` (`+0,69 %`, dentro de tolerancia; MAD `0,350`).
  - `IndexedMS`: `75,000 → 31,800 ms` (**`−57,60 %`**, mejora; MAD `0,750`).
  - `ProcessMS`: `99,139 → 56,342 ms` (**`−43,17 %`**, mejora; MAD `1,291`).
  - `RSSAfterBytes`: `835.584 → 856.064 B` (`+1,96 %`, dentro de tolerancia).
  - Razones Joss / control: **Go** `1,665× / 1,527× / 1,554×`; **Rust** `1,491× / 1,510× / 1,488×`; **C** `1,641× / 1,514× / 1,548×` (antes vs C: `1,623× / 3,497× / 2,685×`).

### Fase 3 cerrada (Linux AMD64) · IR, SSA, inlining, bucles y costes del compilador

- **Implementación**: `mem2reg` + `LowerPhisOutOfSSA` (`pkg/ir/mem2reg.go`, `cfg.go`), inlining multi-bloque acotado (`<= 6` bloques, `<= 35` insts, protegiendo stubs `isPluginDispatchCallee`), análisis de rangos enteros + LICM por dominadores + hoisting de cabeceras de array, `autodp.joss` con empaquetado entero biyectivo, índices AST O(1) en `Lowerer`, worklist en `lowerMissingReachableStdlibCalls`, `nilIR()` sin reflexión, caché `runtimeTemplateCache` + caché inmutable de stdlib analizada (`pkg/core/analyzer.go`), análisis transitivo exacto `computeMayThrowFuncs` (`pkg/backend/native/joss_wire.go`), codificación wire sin `binary.Write`, `rt.outBuf` predimensionado (`joss_backend.go`), `link_libraries.go` con `indexImageCalls`, raíces de alcanzabilidad ajustadas (`pkg/analyzer/reachability.go`), inventario regenerado (`912` operaciones).
- **Verificación**: `JOSS_VERIFY_IR_PASSES=1 ./pkg/ir`, `pkg/analyzer`, `pkg/backend/native`, `pkg/core`, `cmd/joss` (incl. `TestPluginDispatchIRAndNativeAOTExecution`), `tests/architecture` completo, `backendseed --check`, `nativeinventory --check`, `tests/native` (`Phase4|AutoDP|Optimization|Differential|Pruning|WebApp_TutorialWeb_LiveHTTP`, `450,990 s`) y **`TestCleanEnvironment002_PEAndELFBinaryInspection_ZeroGoZeroInterpreter` (PASS, `<= 64 KiB`, resuelve el fallo de `57e0ce9` en los 6 runners sin relajar el límite)**.
- **Benchmarks (`build/perf/phase3/`)**:
  - `perfbench -reference build/perf/reference-57e0ce9 -gate`: `ScalarMS 21,700 ms` (MAD `0,150`, `−2,03 %`), `IndexedMS 31,850 ms` (MAD `0,550`, **`−58,17 %`**), `ProcessMS 55,993 ms` (MAD `0,966`, **`−44,23 %`**), `RSSAfterBytes 851.968 B` (`+1,72 %`). Razones Joss/C: **`1,624× / 1,458× / 1,503×`**.
  - `BenchmarkIR_LoweringAndVerification`: mediana `72.891 ns/op` (`38.556 B/op`, **`504 allocs/op`** frente a `543`). `BenchmarkIR_TextualDump`: mediana **`6.894 ns/op`** (`4.385 B/op`, **`93 allocs/op`** frente a `12.697,5 ns/op` y `167 allocs/op`).
  - `--profile-compiler` en `tutorial-web`: `lower 357,67 → 168,91 ms` (**−52,8 %**), `reachability 95,76 → 32,31 ms` (**−66,3 %**), `wire_decode 1,63 → 0,70 ms`, `write_bin 9,95 → 1,15 ms`; permanecen como mayores costes `seed_exec 2.691,28 ms` (53,7 %), `opt 665,72 ms`, `wire_encode 525,39 ms` (`16,3 MB`) y `analyze 514,17 ms`. El tamaño de `tutorial-web` subió temporalmente a `3.260.672 B` por expansión/inlining antes de la asignación real de registros y compresión en fase 4 y poda de raíces en fase 7.

### Fase 4 abierta en Windows AMD64

**29 de diciembre de 2026 · Referencias anteriores a las correcciones.** Se compiló cada CLI con Go 1.27.3 y `go build -trimpath` desde una copia limpia de su revisión. Se comprobó `vcs.revision` y `vcs.modified=false` con `go version -m`. Los ejecutables de referencia locales se conservan en `build/perf/reference-<revisión>.exe`.

| Revisión | SHA-256 de la CLI | Tamaño PE de compute.joss |
|---|---|---:|
| `57e0ce90` | `0a4f8495c3fed218c9c7559b9f544369fceaef1b37f970392133381a23418335` | 223.232 B |
| `a35d59ba` | `4a4350df4dc44989218df502a37d84c61b15cdf3de3d6be95ca79d48120b7bcd` | 194.560 B |

**Desensamblado** · Se usó `objdump -d -M intel --no-show-raw-insn` con el corpus de `tools/perfbench/testdata`. El directorio local `build/perf/phase4A/` contiene las huellas, los listados y `loops.csv` con intervalos de direcciones. Cada fila cuenta las instrucciones del bucle hasta el salto de retorno, sin entrar en las funciones llamadas. Las referencias a pila incluyen accesos a variables locales. Los controles proceden de `_compute-28235441` con fuentes idénticas.

| Bucle | Revisión | Bytes | Instrucciones | Lecturas / escrituras de pila | Llamadas | idiv |
|---|---|---:|---:|---:|---:|---:|
| Escalar | `57e0ce90` | 105 | 27 | 4 / 2 | 0 | 1 |
| Escalar | `a35d59ba` | 99 | 24 | 2 / 2 | 0 | 0 |
| Escalar | C | 59 | 17 | 0 / 0 | 0 | 0 |
| Escalar | Go | 72 | 19 | 0 / 0 | 0 | 0 |
| Escalar, dos iteraciones | Rust | 114 | 33 | 0 / 0 | 0 | 0 |
| Indexado | `57e0ce90` | 223 | 55 | 6 / 2 | 3 | 1 |
| Indexado, ruta directa | `a35d59ba` | 361 | 90 | 18 / 8 | 0 | 0 |
| Indexado, todas las rutas | `a35d59ba` | 442 | 108 | 21 / 10 | 3 | 0 |

La ruta directa evita las tres llamadas, pero la cabecera aún copia dos valores entre posiciones de pila en cada vuelta. Medir el efecto de conservarlos en registros y verificar la presión de registros con llamadas y ramas.

**Carga de medios** · Se compiló el programa de `TestBenchmark_MediaBaseline` con la misma URL local fija en ambas revisiones (`https://127.0.0.1:8443/media`). El PE creció de 823.808 a 967.168 B. Se identificaron los bucles por sus constantes, orden en la función y salto de retorno. Los listados, intervalos y huellas están en `build/perf/phase4A/media/`. El recuento estático incluye las rutas alternativas internas y excluye el cuerpo de las funciones llamadas. No se ejecutaron peticiones ni se midieron tiempos en esta inspección.

| Bucle de medios, de `57e0ce90` a `a35d59ba` | Bytes | Instrucciones | Lecturas / escrituras de pila | Movimientos | Llamadas |
|---|---:|---:|---:|---:|---:|
| GHASH, bucle por bit | 649 → 823 | 147 → 140 | 30 / 24 → 51 / 44 | 111 → 108 | 0 → 0 |
| Montgomery, primer bucle interior | 233 → 680 | 53 → 143 | 8 / 2 → 30 / 12 | 32 → 85 | 3 → 3 |
| Montgomery, segundo bucle interior | 245 → 842 | 56 → 176 | 8 / 2 → 38 / 11 | 34 → 103 | 3 → 3 |

**Fallos reproducidos antes de regenerar las semillas**

- `TestPhase4_LiveInAtFirstCallOfReorderedBlock` devolvió 11 en lugar de 49 en JIT. El bloque de uso aparece antes que la definición en el orden físico y empieza por una llamada.
- `TestPhase4_Win64NonvolatileIndexRegisters` detectó que el PE AOT modificaba RSI y RDI sin guardarlos ni restaurarlos bajo presión de registros.
- En `a35d59ba` pasaron `backendseed --check` y `nativeinventory --check`. La reproducción desde Windows mostró diferencias en `linux_amd64` y `windows_amd64`. Al clonar las plantillas de IR en caché se perdían la línea de `throw` y el identificador del bloque `try`. Dos solicitudes JNB1 para Windows AMD64 diferían en 639 bytes según el orden de compilación.

**Reproducción tras corregir la caché** · Con las fuentes `f2db7f18`, Windows AMD64 generó y reprodujo las seis semillas y confirmó el punto fijo. Pasaron `backendseed --check`, `nativeinventory --check`, `go test ./pkg/ir` y la prueba de orden Windows → Linux → Windows. En WSL Ubuntu 26.04, al invertir el orden en una prueba aislada Linux → Windows → Linux, ambas solicitudes Linux AMD64 midieron 8.092.696 bytes con SHA-256 `05c3ea3b564a42ae35a90a14f67cb74eea546f3e4544331021bdcefaee81baf7`.

**Límite en Linux** · Sigue pendiente ejecutar `--reproduce` desde Linux. El commit `d43bd098` registró la huella Linux `b949ff81…` sin detallar la receta para ese host. Al compilar `296cb7ae` con Go 1.27.3, `-trimpath -buildvcs=false`, GCC 15.2, Clang 21 o CGO desactivado, ninguna variante coincidió. Se conserva la verificación original. Para repetir la prueba hace falta el binario con esa huella o su entorno de compilación exacto. Registros locales en `build/seed-order/f2db7f18/`.

**Tras las correcciones** · Con la huella de fuentes `232c0de59d0f282139aab70db7229d1d3a93caadf6d1eff7600f5fd296f6d1de`, en Windows AMD64 pasaron `backendseed --generate`, `--check`, `--reproduce` (6/6 y punto fijo) y `nativeinventory --check`. Pasaron las ocho pruebas `TestPhase4_` en Windows AMD64 (2,630 s) y Linux AMD64 (1,918 s). El paquete completo `pkg/backend/native` pasó en Windows AMD64 con `-count=1` (61,031 s). Registros locales en `build/phase4-regressions.log`, `build/phase4-backend.log` y `build/perf/linux-phase4/linux-phase4.log`. Las seis imágenes se reprodujeron desde Windows. Queda verificar su reproducción y ejecución en los demás hosts.

**Medición Linux AMD64** · Intel Core i5-10300H, 8 CPU lógicas, revisión `4d0636f9` con cambios locales y las semillas corregidas. El informe `build/perf/linux-phase4/report.json` registra tres calentamientos y diez rondas de 3.000.000 de iteraciones. El proceso externo terminó con código 1. El informe completo y `gate.log` muestran tres mejoras y una lectura de RSS dentro de tolerancia. Falta confirmar la salida satisfactoria del proceso completo.

| Métrica | Mediana de referencia | Mediana candidata | MAD candidata | Cambio | Joss / C | Joss / Go | Joss / Rust |
|---|---:|---:|---:|---:|---:|---:|---:|
| Escalar (ms) | 59,700 | 22,650 | 0,450 | −62,06 % | 1,264× | 1,280× | 1,135× |
| Indexado (ms) | 208,250 | 55,300 | 1,000 | −73,45 % | 1,987× | 1,968× | 1,930× |
| Proceso (ms) | 271,332 | 81,246 | 2,290 | −70,06 % | 1,668× | 1,649× | 1,601× |
| RSS final (B) | 1.826.816 | 1.785.856 | 4.096 | −2,24 % | — | — | — |

El tamaño del ELF pasó de 229.552 a 192.688 B. Se compiló dos veces la referencia desde `git archive 57e0ce905ce3aecaf963d39f45b7cb81bc01b574` con Go 1.27.3 y `CGO_ENABLED=0 go build -trimpath -o ../reference ./cmd/joss`. Ambas compilaciones dieron el mismo SHA-256 de CLI `9b001e48c6471892d8353d83543dcab77a5ac00f5f6ec6a3025b8df289f50853`. La anomalía de RSS del +247 % comunicada anteriormente no se reprodujo en esta serie. Su causa original sigue sin determinar. Comparar siempre dentro del mismo host y distinguir el RSS final del pico de memoria.

**Regresión de lectura en tareas, Linux AMD64** · Se reprodujeron los cuatro fallos de HTTP observados en CI en `a35d59ba`. El sistema operativo entregaba los cuatro bytes de la descarga. El selector dejaba el resultado de la lectura en RSI y lo sobrescribía al preparar la llamada que retira la pila publicada ante el recolector. El asignador ahora incluye esa segunda llamada al calcular los intervalos de vida de las esperas. Antes del cambio, `TestDifferential_ParkedReadPreservesByteCount` imprimía solo un salto de línea en JIT y AOT. Con las semillas `6e2eed15` ambas rutas imprimieron `YQD/Yg==` para los bytes `61 00 ff 62`. También pasaron `TestNativeBinaryStreams`, `TestNativeFileStreamPublishesRootsWhileBlocked` y los diez casos de `TestNative_HTTPConcurrentMultipartAndMiddlewareParity` en Ubuntu bajo WSL. Registros en `build/perf/linux-phase4/parked-before.log` y `parked-after.log`.

**Próxima verificación** · El bucle escalar cumple la relación ≤ 1,5× frente a C y Go. El indexado sigue por encima del límite. Revisar las copias entre bloques y el crecimiento del código de medios, repetir la comparación con el equipo libre, completar las suites nativas y validar ambos flujos de CI sobre la misma revisión antes de avanzar. En este entorno WSL se reprodujo un código de salida 1 incluso con `bash -lc 'exit 0'` al cerrar la sesión. Usar `bash -c` con el entorno explícito y comprobar el estado del proceso.

### Fase 4 cerrada en local (Linux AMD64) · 29 de diciembre de 2026

- **Reproducción de semillas en Linux resuelta**: con `build/perf/reference-296cb7ae` (SHA-256 `b949ff813fe5730ce8bd099f2a4942c7cd89b03b8b1c2730c6ab17090928557e`), `backendseed --reproduce` confirmó el punto fijo y reprodujo las 6/6 imágenes tanto en `ca86153` como tras los cambios finales (huella de fuentes `42f5da640f080c78518ac6e24868b071d368aa3db0edb47f3d7a6d61b900177b`). `backendseed --check` y `nativeinventory` (`--matrix`, `--check`) pasaron en verde.
- **Fallos de `Joss CI` en `ca86153` reproducidos y corregidos** (`Memory Safety & Sanitizers CI` `52618272042` ya estaba 7/7 en verde): los 4 fallos provenían de `InlineLeafFunctions` en `pkg/ir/optimizer.go` (`pure_arith` con bucle inlined 3× causando `300.003` llamadas en `TestNativeProfiler_CPUWaitInlineAllocAndParity`; `compute`, `Calculator_calculate` y `live_helper` inlined y podados por DFE). Se rechazaron ciclos/*back-edges* en candidatos multi-bloque de `InlineLeafFunctions` y se actualizaron `architectural_regression_test.go` y `pruning_verification_test.go` con el patrón `OptLevel = 0` de `ca86153` (sin debilitar aserciones, conservando verificación de origen/semántica optimizada y de función con bucle viva tras DFE).
- **Implementación de cierre de Fase 4**:
  - `pkg/ir/{instructions,verifier,verifier_bounds,optimizer,managed_array}.go` + `pkg/backend/native/link_libraries.go`: comparaciones sin signo `OpCmpULt`/`OpCmpUGe` (plegado `uint64`), bloques lentos `arr_get_slow`/`arr_set_slow` emitidos en `coldBlocks` al final de cada región (preservando el *fallthrough* implícito en `TryCatchInst`), y eliminación de cadenas `OpAnd` en `emitManagedArrayHeaderChecks`.
  - `std/compiler/native/{isa/operations,isa/x86_64,regalloc,selector}.joss`: `amd64.SetBelow32`/`SetAboveEqual32` y cableado de `cmp_ult`/`cmp_uge` (cond `6`/`7`, evitando `swapCond` para `>= 6`); promoción de `alloca`s que no escapan a registros virtuales (estrictamente con `!$hasWait`, resguardando bordes `catch` y demoviendo lecturas previas a escritura; usa `map<string, int>` porque `reference-296cb7ae` no sobrescribe `map<string, bool>` de `true` a `false`, verificado que HEAD sí lo hace: `true, false, true`); inmediatos en `__joss_bit_*`, `__joss_bit_not` y `count`/`len`; peso por profundidad de bucle (`1/8/64/256`) y desalojo por coste en `callerPool` y `calleePool`.
- **Verificación local**: `std/compiler/native`, `pkg/backend/native` (`39,99 s`), `pkg/ir` (`JOSS_VERIFY_IR_PASSES=1`), `tools/backendseed`, `tools/nativeindependence`, `tests/architecture` (`45,75 s`), `std` (`120,20 s`), y batería dirigida de `tests/native` (`60,10 s`: `TestCleanEnvironment002`, `TestNativeProfiler_CPUWaitInlineAllocAndParity`, `TestArchitecturalRegression_*`, `TestIR_DeadFunctionElimination_PrunesUnreachableFunctions`, `TestDifferential_ParkedReadPreservesByteCount`, `TestPhase4_*`, SQLite, TLS, tutorial-web, registros/aritmética/comparaciones/excepciones/closures/colecciones).
- **`perfbench -reference build/perf/reference-57e0ce9 -gate` (`build/perf/phase4/perfbench_gate.log`, código `0`, sin anomalía de RSS)**:

| Métrica | Referencia | Candidata (MAD) | Cambio | Joss / Go | Joss / Rust | Joss / C |
|---|---:|---:|---:|---:|---:|---:|
| Escalar (ms) | `20,200` | **`13,850`** (`0,250`) | **`−31,44 %`** | **`1,092×`** | **`0,948×`** | **`1,133×`** |
| Indexado (ms) | `64,200` | **`23,500`** (`1,000`) | **`−63,40 %`** | **`1,143×`** | **`1,131×`** | **`1,260×`** |
| Proceso (ms) | `85,185` | **`39,237`** (`1,028`) | **`−53,94 %`** | **`1,131×`** | **`1,051×`** | **`1,200×`** |
| RSS final (B) | `835.584` | **`802.816`** | **`−4,41 %`** | — | — | — |

- **Desensamblado `compute_joss` (ELF `229.552 → 196.784 B`, `build/perf/phase4/disasm/compute.asm`)**:
  - Escalar (`0x26f18..0x26f7b`): `26` insts, `99 B`, `2` cargas / `1` escritura de pila, `0` llamadas, `0` `idiv`.
  - Indexado (`0x26ff6..0x270f8`): `67` insts, `258 B`, `9` cargas / `3` escrituras de pila, `0` llamadas, `0` `idiv` (vs `a35d59ba`: `361 B`, `90` insts, `18/8` pila; reducción de `−28,5 %` bytes y `−53,8 %` accesos a pila). Caminos lentos fuera de línea tras `ret` (`0x272cb`, `0x272f6`) y único `cmp/jae` sin signo fusionado.
- **Medios pre-Fase 5 (`TestBenchmark_MediaBaseline`, rondas `1..10`, `build/perf/phase4/media_baseline.log`, binario `901.344 B`)**:
  - Firma RSA-2048: `300,95 ms` (Fase 0) → **`57,65 ms`** (MAD `4,00`, **`−80,8 %`** antes de SIMD / base `2^64`).
  - HTTPS local 512 KiB: `1.374,75 ms` (Fase 0) → **`513,30 ms`** (MAD `17,65`, **`−62,7 %`**, aún incluye intento TLS 1.3 rechazado).
  - RSS puntual tras la descarga: `115.146.752 B` (MAD `4.096 B`, ~`109,8 MiB`; objetivo `< 30 MiB` en Fases 5 y 7).
- **Continuidad**: validar `Joss CI` y `Memory Safety & Sanitizers CI` 6/6 sobre este commit antes de iniciar Fase 5 (SIMD/cripto hardware) → Fase 6 (HTTP/TLS/SQL/scheduler) → Fase 7 (memoria/código muerto/binarios) → plan `PLAN_CERO_LIBC_Y_DEPENDENCIAS_SOLO_KERNEL.md` (K1–K3) → Fase 8.
