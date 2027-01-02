# Plan: Aceleración HTTP/TLS, Imágenes Instantáneas, SIMD Criptográfico y Kernel-Only

> **Estado** · **P0 corregida en raíz (`883e1710`)**, **A verificada**, **B (`0e65b0a1`)** y **C** verificadas en metas de Windows AMD64 (`RSA < 10 ms`, `HTTPS 512 KiB < 30 ms`, `RSS < 30 MiB`), y **E1/E2/E4** verificadas en sus suites dirigidas (SQLite 20/20 y arquitectura 9/9). Pendientes para ciclos futuros: **K1** (`clone`/`futex` en Linux con WSL + `reference-296cb7ae.exe`), **K2** (`core.NewRuntime()` en `cmd/joss/seeders.go` y `migrate_fresh.go`), caché persistente en disco de `PreparedProgram`/IR y mediciones de arranque de **D**, despejar bloqueos locales de Defender en `%TEMP%` y el gate final **F** en vivo.
> **Continuidad:** Extiende [PLAN_RENDIMIENTO_Y_CODIGO_MUERTO.md](PLAN_RENDIMIENTO_Y_CODIGO_MUERTO.md) y [PLAN_CERO_FFI_SOLO_KERNEL.md](PLAN_CERO_FFI_SOLO_KERNEL.md).
> **Metodología:** Espiral estricta por fases (`Análisis → Diseño → Implementación → Pruebas → Gate local`), cero FFI de terceros, una única implementación compartida en Joss Native, semillas reproducibles (`backendseed --generate/--check/--reproduce`) y validación transversal en `AGENTS.md` §7.

---

## Relevo de P0 (`883e1710`), Fase B (`0e65b0a1`), Fase C y Fase E (1 de enero de 2027)

- **P0 (`883e1710`) — Causa raíz y corrección.** En el registro de producción `dzmkp3ppoaa0dnwqqshmjrxd-20261231T021145-all-logs-2027-01-01-23-07-25.txt`, `JossX509Store::verifiedAnchor` se ejecutaba bajo `joss_req_arena_pause()`, intercalando ~20 MiB de temporales de handshake TLS/X.509 con objetos duraderos en los slabs globales no móviles de 256 KiB (`live: 2-5 MiB | reserved: 21-22 MiB` durante más de 80k peticiones). Se corrigió mediante `verifiedAnchorValidThrough()` usando un ámbito desechable `joss_owned_scope_begin()`/`end()`/`destroy()` en `std/auth/x509_store.joss`.
  - **Verificación en Windows AMD64:** `TestNativeX509StoreDoesNotFragmentSlabs` PASS (`reserved_bytes=1572864`, ~1,5 MiB tras 12 verificaciones X.509 con fallo de caché); `TestBenchmark_MediaBaseline` PASS (mediana de RSS ~8,98 MiB); control AOT consecutivo pareado limpio de 10.000 peticiones con `p95_global_us` de 6.218 vs 6.963 µs, pausa máxima de GC de 4.591 vs 9.865 µs y RSS en reposo de 7,32 vs 8,78 MiB.
  - **Bloqueos locales de seguridad:** Microsoft Defender bloqueó por heurística ML (`Wacatac.B!ml` / `Sabsik.FL.A!ml`) 3 ejecutables temporales `.exe` de prueba en `%TEMP%`.
- **Fase B (`0e65b0a1`).** La consulta a la caché X.509 pasó antes del parseo DER de la cadena (`leafCertificate` en acierto) y la atribución de CPU por petición se cambió a tiempo por hilo mediante `CPUWatch::threadMicros()` / `__joss_clock_thread_cpu_ns()` para `JOSS-CPU-005`.
- **Fase C.** `TestNativeRSARepeatedSigning` PASS (**9,277 ms** en JIT / **9,766 ms** en AOT, cumpliendo la meta `< 10 ms`), `TestDifferential_X25519` PASS y `TestBenchmark_MediaBaseline` PASS con mediana HTTPS de 512 KiB de **25,57 ms** (mínimo **20,87 ms**, `< 30 ms`) y mediana de RSS de **8,98 MiB** (`< 30 MiB`).
- **Fase E.** E1 pruebas nativas de SQLite **20/20 PASS** (el journaling de páginas sucias ya estaba activo en `std/database/sqlite_rollback_journal.joss`; `TestNativeSQLitePureBoundedRSSSoak` registró `rss_delta=20480` B). E2/E4 pruebas de arquitectura kernel-only y auditoría FFI/unsafe **9/9 PASS** (`dynamic-loader=0`, `unsafe_blocks=316/316`, `explicit_decls=601/618`, `native_structs=11/11`, 99 declaraciones `extern` de biblioteca).
- **Pendientes para ciclos futuros.** Quedan pendientes **K1** `clone`/`futex` en Linux (requiere WSL/Linux + `reference-296cb7ae.exe`), **K2** `core.NewRuntime()` en `cmd/joss/seeders.go` y `migrate_fresh.go` (`FrameworkSchema::dropAllTables()`), la caché persistente en disco de `PreparedProgram`/IR y las mediciones de arranque en **D**, además de la validación transversal completa y prueba real en **F**.

---

## Relevo de la beta 9

**P0 abierta en validación local.** Se reprodujeron la baja ocupación tras las ráfagas y el aplazamiento del GC bajo carga continua. Falta acreditar estabilidad, pausas y latencia en las series largas con el candidato final. La distribución fue comunicada por el usuario. La revisión `2b00daa5` pasó [Joss CI](https://github.com/josprox/Joss-Programming-Language/actions/runs/52876620843) y [Memory Safety](https://github.com/josprox/Joss-Programming-Language/actions/runs/52876620809). Esas ejecuciones son anteriores a los cambios de P0.

**Última medición de Windows AMD64.** La copia de prueba precede a la fusión de la corrección de GET y al ajuste para cumplir el presupuesto de arquitectura. Repetir el recorrido y las mediciones monotónicas tras la publicación.

| Medición | Resultado |
|---|---|
| JosSecurity con `reach-final.exe` | 15 medios con HTTP 200, un handshake TLS, cero `JOSS-CPU-001` y cinco `JOSS-CPU-005` |
| CPU del proceso | 359,375 ms en total, 23,958 ms por medio de promedio y 78,125 ms en el primero. Resolución de 15,625 ms |
| Arranque | `process_us_at_listen=16218750` como dato diagnóstico. La fase D exige medir hasta la primera respuesta válida |
| Medianas monotónicas de `bench-final.log` | RSA de 11,6702 ms y HTTPS de 512 KiB de 24,515 ms. Máximo HTTPS de 33,8868 ms |

**Integración y pruebas dirigidas.** El selector de bucles quedó integrado con 6/6 semillas reproducibles. El recuento fue de 316 bloques `unsafe`, 617 declaraciones `explicit` y 11 estructuras nativas, sin ampliar el presupuesto. Pasaron las pruebas dirigidas del selector, del lector HTTP y de cuerpos truncados. `Http::get` vuelve a propagar los errores de lectura y `Http::request` conserva el mapa de error.

El servidor permite arrancar el primer trabajador y suspende las altas adicionales bajo presión de memoria. Cuando no queda trabajo, retira un trabajador por segundo tras 30 segundos de reposo o desde la siguiente revisión si hay presión, hasta conservar uno. El planificador reutiliza los hilos del sistema. Pasaron 32 ciclos en JIT y AOT y el servidor real pasó de cuatro tareas a una y volvió a cuatro. El cliente HTTPS revisa la caducidad al reservar y descarta las conexiones inactivas bajo presión. El servidor activo también intenta cerrar periódicamente las conexiones con 30 segundos de inactividad. En las pruebas JIT y AOT el cierre ocurrió entre 30,64 y 30,76 segundos. Fuera del servidor no hay temporizador global.

### Historial de mediciones

**Referencia anterior del 30 de diciembre de 2026.** La fase **A queda verificada en Windows AMD64**, y las pruebas de HTTPS/X.509 también pasaron en Linux AMD64 bajo WSL (`build/bc-linux-http.log`, 424,545 s, medición anterior a los commits del usuario). B y C siguen abiertas; **D, E y F quedan bloqueadas** hasta cerrar las metas pendientes de B y C. La medición anterior, `build/bc-stream.exe` sobre JosSecurity real en Windows AMD64, sirvió 15 imágenes distintas del storage (todas HTTP 200), con un solo handshake, cero avisos `JOSS-CPU-001` y nueve avisos `JOSS-CPU-005` (incluido `/blog`). El proceso consumió **421,875 ms de CPU total (28,125 ms de promedio por imagen)**; la primera imagen de 535.570 bytes tomó 125 ms, de los cuales 62,5 ms fueron HTTP, y las otras 14 quedaron entre 15,625 y 31,25 ms. `process_us_at_listen=20671875` queda registrado como diagnóstico, **sin concluir D**.

El control de `f29447a7` dio 41,667 ms por imagen y 156,25 ms en la primera. `build/bc-stream-idle.log` aporta 11 muestras después de dos calentamientos: HTTPS de 512 KiB con mediana monotónica de **24,1983 ms** (rango 23,0372–39,8662 ms), RSA con mediana **12,2862 ms** (11,7532–18,0502 ms) y RSS de **9.469.952 bytes**. La prueba de 32 firmas verificadas dio **12,695 ms por firma** en JIT/AOT. El lector CRLF por bloques y el transcript SHA-384 incremental de TLS 1.3 están probados (`build/transcript/final.log`); las 6/6 semillas se reprodujeron tras `Test64Imm32`. QEMU ARM64 sigue siendo emulación, no ejecución física.

Se conserva la evidencia histórica: `build/bc-workers.exe` dio 531,25 ms (35,42 ms por imagen), y `build/bc-user-control.exe` dio 625 ms (41,67 ms por imagen), primera imagen en 156,25 ms y otra en 62,5 ms, con `process_us_at_listen=18375000`; `build/bc-hrr.exe` dio 656,25 ms (43,75 ms por imagen), primera imagen de 535.570 bytes en 156,25 ms y las otras 14 entre 15,625 y 46,875 ms, con `process_us_at_listen=21140625`; `bc-revision.exe` dio 43,75 y 48,958 ms de promedio, con primeras imágenes de 171,875 y 203,125 ms.

En Windows AMD64 pasaron `TestDifferential_X25519` (aprox. 3,3–3,4 ms por operación en JIT/AOT frente a 8,6–9,4 ms previos), la prueba de HRR con cookie PSK, el rechazo tras alerta 70 sin segundo socket y `TestDifferential_TLS13Hello`. En Linux AMD64, `TestNativeRSARepeatedSigning` registró 17,384 ms en JIT y 17,621 ms en AOT; también se conserva la paridad de aceleración P-256/X25519 ya acreditada. Las metas C siguen pendientes. Los tiempos de arranque de referencia no cambian: 1 s en frío y 2 ms en caliente; este recorrido no acredita D.

**A · Verificada en Windows AMD64.** `JossPureTLSSession::dial("api.github.com", 443, null)` completó el handshake. `GET https://api.github.com/zen` y `GET /api/v2/version/com.josprox.authenticator` respondieron 200. En la ejecución de cierre de A pasaron la descarga binaria, 14 subpruebas de `TestNativeTLSPureHTTPS` y 6 de `TestNativeX509Store` en 89,232 s. El primer intento detectó que TLS 1.2 puede elegir un hash ECDSA independiente de la curva. La corrección preserva la asociación estricta de TLS 1.3 y las pruebas cubren ambas combinaciones cruzadas en TLS 1.2.

**B · En curso.** El flujo activo se confirmó en `std/http/client_host.joss` y los hooks de `std/net/socket_tls_pure.joss`. El antiguo ayudante de `std/auth/tls_pure_http.joss` no tenía llamadores. El pool se integra en la ruta de `Http::request` y su concurrencia debe depender de la CPU y la RAM disponibles, sin cuotas por origen o conexiones ni opciones que impongan máximos. Las conexiones inactivas vencen a los **30 s** o se liberan cuando hay presión de RAM. Se probaron 5 solicitudes concurrentes y 17 orígenes. El trabajador se inicia bajo demanda: con `JOSS_HTTP_WORKERS=4096` se demostró una sola tarea al servir una petición, sin arrancar 4096. Pasaron el modo serie y la recuperación de respuestas 404/500. El lector consume `Content-Length` o los bloques y trailers completos sin esperar el cierre. Ante un error se descarta la conexión y no se repiten escrituras. La incorporación tardía del registro TLS al IR exigió normalizar las operaciones de colecciones después de resolver los dueños alcanzables.

| Recorrido de almacenamiento en JosSecurity | CPU del proceso para 15 imágenes | Promedio por petición |
|---|---:|---:|
| Antes del pool | 5.109,375 ms | 340,625 ms |
| Con reutilización | 3.343,75 ms | 222,917 ms |
| Tras optimizar registros, firmas y raíces, con alta contención | 1.531,25 ms | 102,08 ms |
| Mismo ejecutable, sin alta contención | 968,75 ms | 64,58 ms |

La primera medición con reutilización registró avisos `JOSS-CPU-005`. En una muestra anterior, HTTP consumió 437,5 ms y SQL 15,625 ms. Se observó un handshake y cero avisos `JOSS-CPU-001`. Una segunda carga consumió 250 ms de CPU del proceso con solo dos GET al almacenamiento, por lo que se reporta por separado. Las cifras del apartado 1 corresponden al diagnóstico inicial.

El almacén incrustado selecciona candidatos por el Subject DER exacto, preserva duplicados y conserva la validación exhaustiva como respaldo. Pasaron `go run ./tools/caindex --check`, las pruebas dirigidas de X.509, HTTPS, ciclo de vida, reutilización y el tutorial web en Windows AMD64. La compilación cruzada a Windows ARM64 queda diferenciada de la ejecución en ese destino. Falta ejecutar en Linux.

**C · Avance parcial autorizado por el usuario.** Joss Native incorpora las formas declarativas de AES y multiplicación sin acarreo, el selector, el verificador y las consultas de capacidades. `backendseed --generate`, `--check` y `--reproduce` confirmaron las seis imágenes y el punto fijo con `build/reference-296cb7ae.exe`. Pasaron las pruebas dirigidas de arquitectura, incluidas las de importaciones del SO y el análisis de los siete destinos. Se verificó paridad criptográfica en Windows AMD64 JIT y en Linux AMD64. En Linux AArch64, QEMU ejecutó el binario AOT con CPU `max` y también con AES y CLMUL desactivados para validar la ruta portable. La emulación queda diferenciada del hardware ARM físico.

Como evidencia histórica previa al cambio de usuario, `build/bc-x2-media.log` registró 11 muestras HTTPS entre 24,5 y 28,1 ms, con mediana de 25,1 ms, y `build/bc-ult-media.log` registró RSA con mediana de 11,9 ms. La serie de `build/bc-stream-idle.log` también es anterior al selector de bucles integrado.

**Metas abiertas tras la beta 9.** En B, reducir el coste del primer medio de 78,125 ms a menos de 50 ms e investigar los cinco avisos `JOSS-CPU-005`. En C, llevar RSA por debajo de 10 ms por firma y repetir HTTPS de 512 KiB para comprobar el objetivo de menos de 30 ms, dado el máximo observado de 33,8868 ms. En capturas previas a los últimos cambios, `build/bc-all-win.log` registra 44 pruebas dirigidas en Windows AMD64 (416,789 s) y `build/bc-adaptive-linux.log` registra 22 en WSL Linux AMD64 (498,934 s). **D no ha comenzado. D, E y F esperan el cierre de P0, B y C.** Los nuevos criterios de arranque de D y F se documentan como metas pendientes.

## 1. Diagnóstico Real Medido en `Joss-Red-JosSecurity` (`fc1bf1d7`)

| Síntoma observado | Evidencia exacta | Causa raíz |
|---|---|---|
| **API de GitHub rota (`502 Bad Gateway`)** | `GET /api/v2/version/com.josprox.authenticator` → `502` (`Failed to fetch data from Github`). Reproducido en vivo: `joss.exe eval` sobre `JossPureTLSSession::dial("api.github.com", 443, null)` devuelve **`Unsupported X.509 algorithm`**. | El verificador X.509 puro actual solo soporta un subconjunto (RSA/ECDSA P-256 + SHA-256). GitHub y CDNs modernos usan cadenas con `ecdsa-with-SHA384` (P-384), `RSA-SHA384/512`, `RSA-PSS` y `TLS_AES_256_GCM_SHA384`. |
| **Carga de imágenes extremadamente lenta** | `[JOSS-CPU-001] cpu_pct=469 seconds=12 accepted=4 us_per_accept=14085937 baseline_us=1544471 limit_pct=80 allocs=23834`. Cada una de las ~15 imágenes tarda segundos. | 1) `std/auth/tls_pure_http.joss` fija **`Connection: close`** (15 imágenes = 15 handshakes TLS + 15 verificaciones X.509 completas). 2) La lectura copia bytes uno por uno (`$respBuf->appendByte($chunk[$ci])`). 3) El payload se mueve como `array<int>` (×8 de memoria y presión de GC). 4) AES-GCM / ChaCha20 aún corren en software puro (`~404 ms` / 512 KiB). |
| **Arranque JIT lento en apps grandes** | `[CPU] process_us_at_listen=19875000` (`19,87 s` CPU para `Joss-Red-JosSecurity`, 244 rutas). | No existe caché incremental de IR/unidades analizadas entre arranques de `joss server start`. |
| **Pendientes del plan anterior** | RSS de medios `73,40 MiB` (vs meta `< 30 MiB`), amplificación de escritura SQLite `201×` (`sync_calls=240`), `libc` restante en Linux (`environment`, `channel_events`, `pthread_*`), código muerto familias 1–5 y `docsi18n`. | No se incluyeron aún en el ciclo cerrado de `fc1bf1d7`. |

---

## 2. Tablero de Fases

| Fase | Nombre | Prioridad | Meta cuantitativa de salida |
|---|---|---|---|
| **A** | X.509 y TLS modernos (`api.github.com` 200 OK) | 🔴 Crítica | `JossPureTLSSession::dial("api.github.com", 443, null)` y `/api/v2/version/com.josprox.authenticator` → **`200 OK`** |
| **P0** | Retención del heap y eficacia del GC tras ráfagas de medios | 🔴 **Primera prioridad** | 10.000 y 100.000 peticiones con memoria estable, reserva reutilizable o liberada, sin ciclos de GC improductivos y RSS del benchmark < 30 MiB |
| **B** | Imágenes instantáneas: HTTP Keep-Alive, pool TLS, caché X.509 y copia en bloque | 🔴 Crítica | 15 imágenes desde storage en **`< 50 ms`** de CPU/petición; **0 alertas `[JOSS-CPU-001]`**. La capacidad del pool depende de CPU/RAM y no tiene topes artificiales. |
| **C** | Aceleración criptográfica por hardware (Cero FFI) | 🟠 Alta | `RSA-2048 < 10 ms`, `HTTPS 512 KiB < 30 ms`, paridad 100 % portable, 6/6 semillas |
| **D** | Memoria y arranque JIT y AOT | 🟠 Alta | `TestBenchmark_MediaBaseline` **`< 30 MiB` RSS** y primera respuesta válida en **≤ 1 s en frío y ≤ 2 ms en caliente**, con caché y sin ella |
| **E** | SQLite Dirty-Page + Kernel-Only K1–K3 + Código muerto | 🟡 Media | SQLite write amp **`< 5×`**, cero `libc` en Linux, limpieza `core.NewRuntime()` en `cmd/joss`, docs i18n |
| **F** | Validación local y prueba real de JosSecurity | 🔴 Gate final | `AGENTS.md` §7 completo, ocho mediciones de arranque de D y reinstalación local de `joss.exe` |

---

## 3. Fases Detalladas (Formato Espiral)

### Fase A — X.509 y TLS Modernos (Restaurar API de GitHub y Sitios Reales)

**Objetivo:** eliminar el error `Unsupported X.509 algorithm` en `api.github.com` y cualquier servidor HTTPS moderno (GitHub, Cloudflare, Let's Encrypt, OCI) manteniendo verificación criptográfica estricta.

**Archivos dueños:** `std/auth/sha384.joss` (o extensión de `sha256.joss`), `std/auth/p384.joss`, `std/auth/x509_rsa.joss`, `std/auth/x509_ecdsa.joss`, `std/auth/x509_store.joss`, `std/auth/tls13_connection.joss`, `std/auth/tls12_connection.joss`.

**Tareas:**
1. Capturar la cadena real de `api.github.com:443` y listar exactamente los OIDs de firma, curvas y suites negociadas.
2. Implementar **SHA-384 / SHA-512** en Joss puro y verificar con vectores NIST FIPS 180-4.
3. Implementar **RSA-SHA384**, **RSA-SHA512** y **RSA-PSS** (SHA-256/384) para verificación de certificados y `CertificateVerify` de TLS 1.3.
4. Implementar **ECDSA P-384** (`secp384r1` + `ecdsa-with-SHA384`) en Joss puro usando los mismos patrones sin alocaciones de P-256.
5. Añadir soporte **`TLS_AES_256_GCM_SHA384`** si el servidor negocia esa suite.
6. Ampliar `TestNativeTLSPureHTTPS` con cadenas ECDSA P-384, RSA-SHA384/512 y RSA-PSS, más rechazo estricto de firmas/certificados inválidos.

**Gate de salida:**
- `joss.exe eval` sobre `https://api.github.com/zen` devuelve **`200 OK`**.
- `GET /api/v2/version/com.josprox.authenticator` en `Joss-Red-JosSecurity` devuelve **`200 OK`** (sin `502`).
- `TestNativeTLSPureHTTPS` y `TestNativeX509Store` 100 % en verde.

---

### P0 — Retención de memoria del servidor tras servir imágenes

**Reproducción y diseño completados. Validación en curso.** Esta corrección tiene prioridad sobre B y C. Conservar las metas originales de rendimiento. Avanzar de análisis a diseño, implementación y pruebas solo al cumplir el criterio del paso anterior.

**Evidencia de la beta 9.** El registro de JosSecurity del 31 de diciembre contiene 499 respuestas (495 HTTP 200 y cuatro 404), 11 descargas desde almacenamiento y siete avisos de fragmentación. El primero aparece después de las descargas. Se repite durante tráfico principalmente a `/` y `/api/version/com.josprox.emusic`. La secuencia temporal por sí sola no demuestra que las imágenes sean la causa.

| Muestra | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
|---|---:|---:|---:|---:|---:|---:|---:|
| Heap vivo antes del GC (MiB) | 3 | 4 | 3 | 2 | 3 | 4 | 3 |
| Heap reservado antes del GC (MiB) | 24 | 21 | 21 | 21 | 21 | 21 | 21 |
| Descenso observado del RSS (KiB) | 3116 | 88 | 300 | 260 | 288 | 352 | 36 |
| RSS después del GC (MiB) | 28 | 28 | 28 | 28 | 29 | 28 | 29 |

El watchdog de `std/mem/diagnostics.joss` toma una muestra cada 64 conexiones aceptadas. Avisa cuando la reserva supera 16 MiB y la memoria viva ocupa menos de un cuarto. Las cifras impresas están truncadas. La alerta indica una proporción baja de ocupación. Falta distinguir espacio reutilizable, páginas parcialmente ocupadas, objetos retenidos y memoria externa. Estas siete muestras no demuestran una fuga sostenida ni acotan el pico de RSS.

1. **Análisis.** Reproducir con la beta y un control sin imágenes en el mismo entorno. Alternar tráfico ordinario, ráfagas de medios, reposo superior al TTL de 30 s y nueva carga. Registrar versión, SO, CPU, RAM disponible, límite del contenedor, concurrencia y tiempos. Usar `JOSS_MEM_PROFILE=1` en una ventana controlada y medir el RSS y el consumo del contenedor también desde fuera del proceso, incluso en reposo. Tomar muestras sincronizadas antes y después del GC de bytes vivos, reservados, reutilizables y de arenas, objetos, pausas, CPU y latencia p95. El perfil actual mezcla momentos de muestreo. **Salida:** obtener una reproducción repetible y localizar la categoría de memoria que permanece tras el pico.
2. **Diseño.** Revisar en `std/mem/managed_heap.joss` la ocupación de los bloques de 256 KiB por tamaño y duración, las listas de libres y las páginas vacías devueltas al SO. Contrastar con raíces, arenas por petición, cachés TLS y trabajadores. **Salida:** demostrar qué mantiene la reserva o por qué es reutilizable y definir una prueba de regresión que falle por el problema observado. Evitar mover objetos con referencias o punteros activos.
3. **Implementación.** Corregir en Joss Native el mecanismo confirmado. Según la evidencia, liberar raíces al finalizar la petición, separar temporales de objetos duraderos, reutilizar huecos antes de reservar más páginas o devolver bloques vacíos. Si la reserva es reutilizable, comprobar la eficacia del GC preventivo y evitar barridos repetidos sin beneficio. Conservar la detección de crecimiento real y la respuesta a presión de RAM. No elevar umbrales, silenciar avisos ni imponer cuotas fijas para pasar las pruebas.
4. **Pruebas.** Ampliar `tests/native/memory_leak_guard_test.go` con casos de objetos supervivientes, liberación, reutilización, presión y aislamiento entre peticiones. Comparar JIT y AOT con la misma carga en un entorno de pruebas. Ejecutar 10.000 y 100.000 peticiones con y sin medios, incluyendo concurrencia y reposo. Comprobar integridad de los cuerpos, sesiones, raíces, referencias y ausencia de dobles liberaciones. Registrar por separado ejecución física, emulación y compilación cruzada.

**Cierre de P0.** Documentar antes y después por ciclo. Tras el calentamiento, exigir que los mínimos de memoria viva y RSS en reposo se estabilicen bajo carga equivalente, que la reserva se reutilice o se devuelva al SO y que desaparezca la secuencia de GC improductivos. Verificar que una retención real inducida sigue activando el watchdog. Exigir `TestBenchmark_MediaBaseline` con RSS < 30 MiB, sin regresiones de latencia p95 ni de pausas frente al control, y validación de `AGENTS.md` §7. El límite del benchmark no es una cuota para el servidor. Solo entonces retomar B y C.

**Operación temporal.** Mantener la beta bajo observación con una versión anterior disponible. Vigilar mínimos de RSS tras el reposo, pico y margen del contenedor, pausas, latencia, errores 5xx y reinicios. Volver a la versión estable si el consumo crece de forma sostenida sin recuperarse, se agota el margen de memoria o se degrada el servicio. Evitar pruebas de carga en producción.

#### Relevo P0 del 31 de diciembre de 2026

**Entorno y reproducción.** Windows 11 Pro 10.0.26300 AMD64 físico, Intel i5-10300H con 8 CPU lógicas, 33.387.424 KiB de RAM y 24.821.668 KiB libres al inicio, sin contenedor. Go 1.27.5. Se usó una copia local de JosSecurity con SQLite de prueba, sesiones en memoria y un origen TLS 1.3 en bucle local para las versiones y los medios. El origen retrasa cada medio 5 s y devuelve `524288 + 1021 × id` bytes deterministas. Se activó `JOSS_MEM_PROFILE=1` y se midieron externamente RSS, pico y CPU cada 50 ms, incluido el reposo. Las rutas y los registros en `build/` son artefactos locales descartables.

1. Con `JOSS_HTTP_WORKERS=32` y 32 clientes, calentar con 64 peticiones en serie. Alternar `/` y `/api/version/com.josprox.emusic` en el tráfico ordinario. Usar una conexión nueva por petición para observar el contador de aceptaciones.
2. Lanzar simultáneamente 32 GET a `/admin/cms/media-view/cms-media/{id}` para los identificadores 1 a 32. En el control, sustituirlos por 32 solicitudes ordinarias. Seguir con 16 ordinarias concurrentes, esperar 1 s, servir 400 en serie, dejar reposar 35 s y reanudar con 64 en serie. Repetir el ciclo sin recalentar. Cada ejecución suma 1.088 respuestas.
3. En la beta AOT, `build/p0-load/app-test/large-beta-media` registró siete alertas y pico de 110.436.352 B. Los dos reposos terminaron en 54.452.224 y 32.509.952 B. En `large-beta-control` hubo cero alertas, pico de 47.058.944 B y reposos de 12.169.216 y 12.365.824 B. La segunda ráfaga con medios usó la caché. Hubo 32 descargas en total. Para volver a medir el origen en cada ciclo se necesitan identificadores nuevos.

**Diagnóstico.** En una repetición instrumentada de la beta, `slab-delay.log` registró 100 slabs de 256 KiB en el ciclo 36, 99 ocupados, 54 con ocupación inferior a 4 KiB, 777.376 B vivos y 21.460.160 B reutilizables. Los supervivientes impiden devolver esos slabs completos. Otra captura, `large-delay.log.pairs.csv`, midió seis barridos preventivos entre las aceptaciones 128 y 448. Sumaron 38,9524 ms de pausa y devolvieron al SO 12.288 B cada uno. La lista global solo inspeccionaba los primeros 256 huecos y aceptaba el primero suficiente, incluso si existía otro del tamaño exacto.

En carga continua también se observó aplazamiento del GC con y sin medios. Con 11 clientes, 64 solicitudes de calentamiento, 11 de ráfaga, 300 ordinarias concurrentes y 137 en serie, la beta alcanzó picos de 225.116.160 B con medios y 218.128.384 B en el control (`long-media`, `long-control`). Con tareas activas sin raíces publicadas, la barrera aplaza el marcado. Al volver a serie, el recolector pudo ejecutarse y el RSS cayó. Este fenómeno es distinto de la baja ocupación.

**Cambios del candidato.** El asignador de Joss conserva la cabecera de 24 B y usa siete listas locales por slab para capacidades de 64 a 4096 B. Prefiere la clase exacta, mantiene contadores de ocupación y reconstruye los índices al barrer. Si el SO rechaza la liberación de un slab vacío, sus huecos quedan disponibles y se reintenta después. El watchdog conserva el aviso y los umbrales. Recuerda la mayor reserva comprobada durante el episodio para evitar otro barrido por el mismo motivo cuando hay suficientes huecos. Mantiene las acciones ante crecimiento, presión o recuperación. El perfil indica si hubo actividad concurrente y distingue la solicitud de GC de la colección completada.

**Pruebas dirigidas y límites.**

- `TestNativeHeapReusesExactClassAcrossSlabs` falló en la beta con salida 5 al quedar un bloque de 4096 B detrás de 257 pequeños. Pasó en JIT y AOT Windows AMD64. Pasaron 18 pruebas nativas y seis de arquitectura en `build/p0-heap-green.log`, con 316 bloques `unsafe`, 601 declaraciones `explicit` y 11 estructuras. `TestCheckedMemoryGrowthAcrossTargets` solo compiló para Windows ARM64, Linux y macOS AMD64/ARM64 y Android ARM64.
- Seis pares AOT en orden alternado con 10.240 cadenas, un superviviente cada 32 y cuatro muestras del watchdog conservaron las 320 cadenas y las cuatro alertas en ambas versiones. Los barridos preventivos pasaron de cuatro a uno y la mediana de sus pausas acumuladas de 7,3608 a 1,2408 ms. Una segunda ráfaga de 256 cadenas, incluida la medición, asignó una mediana de 5.916.864 B en la beta y 1.638.528 B en el candidato. Este último reutilizó todo ese espacio. Tras el GC final, ambos recuperaron el nivel inicial de huecos y quedaron 661.312 B vivos. La mediana del último GC explícito subió de 2,851 a 5,990 ms. La beta ya había recolectado durante la segunda ráfaga en cuatro de seis casos (`build/p0-survivors/`).
- `JOSS_PERF_BASELINE=1 go test ./tests/native -run '^TestBenchmark_MediaBaseline$' -count=1 -v` pasó en ambas versiones. Con 11 muestras y dos calentamientos, el máximo de RSS de las 13 ejecuciones pasó de 9.953.280 a 9.924.608 B (`build/p0-baseline.log`, `build/p0-after.log`). Otras compilaciones y pilotos coincidieron con las mediciones. Las medianas RSA y HTTPS del candidato fueron 20,4662 y 50,8798 ms. Repetir sin contención al evaluar C.

**Primeros fallos y siguiente paso.** Dos pruebas HTTP detectaron `JOSS-FLOW-003` por acceso a un pool que admite `null`. Tras verificar el valor, las ocho pruebas dirigidas pasaron en `http-rerun.log`. El primer piloto de sesiones esperaba otro orden de claves JSON. Tras corregir el arnés, el segundo completó 1.000 respuestas en JIT y 1.000 en AOT, incluidas 96 descargas en cada modo. Este piloto usa una aplicación mínima con sesiones y caché. El RSS JIT incluye el CLI y la compilación.

La primera versión del drenaje HTTP aún alcanzó 225.234.944 B (`integrated-long`). En las aceptaciones 128–320, las colecciones permanecieron en 35. Se revisó el drenaje para renovar la espera únicamente cuando termina trabajo y dar paso a una solicitud si transcurren 20 ms sin progreso. Pasó `TestNativeHTTPCollectionUnderContinuousLoad` con solicitudes dependientes en JIT y AOT. En la copia de JosSecurity con 11 clientes, la beta y el tercer piloto registraron respectivamente picos de 225.759.232 y 41.172.992 B y p95 de 2.176.431 y 329.497 µs en las 300 solicitudes concurrentes. En las 137 en serie el p95 subió de 15.149 a 16.606 µs (`progress-jos*.txt`). Con 32 medios se mantuvieron los siete avisos y hubo un solo barrido preventivo (`corrected-media.log`).

**Matriz de carga del tercer piloto en Windows AMD64.** El servidor mínimo de `build/p0-load/stress/main.joss` mantiene 32 sesiones y 32 entradas de caché. Tras 64 solicitudes de calentamiento, cada uno de tres ciclos incluye 32 clientes en ráfaga, cuatro clientes en lotes de 128 con 30 ms entre lotes, 192 peticiones en serie, 35 s de reposo y 64 de reanudación. El origen HTTPS local retrasa 1.250 ms cada medio. Pasaron 16 ejecuciones con 880.000 respuestas verificadas en total, incluyendo contenido y dueño de la sesión. Cada ejecución con medios hizo 96 descargas. No se usó OCI.

En `build/p0-load/run-paired.log` y `stress/pair3-*.log`, las flechas muestran beta → candidato. El p95 es la mediana de los tres p95 de cada tramo. La pausa es el máximo observado en el perfil, ajustando el desplazamiento de 10 bits de la beta por un factor de 1,024 y redondeando a µs. El RSS es la lectura externa al final de cada reposo. En JIT se incluye el proceso del CLI.

| Modo | Solicitudes | Medios | p95 concurrente (µs) | p95 serie (µs) | Pausa máx. (µs) | RSS candidato en reposo (MiB) |
|---|---:|---|---:|---:|---:|---|
| AOT | 10.000 | No | 12.764 → 5.843 | 7.087 → 2.729 | 19.573 → 6.132 | 7,12 / 7,18 / 7,36 |
| AOT | 10.000 | Sí | 8.266 → 7.742 | 5.809 → 4.733 | 305.005 → 55.566 | 34,14 / 31,90 / 33,96 |
| JIT | 10.000 | No | 6.790 → 7.518 | 3.047 → 2.702 | 6.478 → 11.781 | 129,23 / 129,29 / 129,56 |
| JIT | 10.000 | Sí | 26.091 → 7.862 | 5.957 → 4.672 | 165.472 → 97.173 | 150,40 / 169,29 / 167,15 |
| AOT | 100.000 | No | 6.451 → 6.381 | 3.127 → 3.562 | 13.582 → 13.438 | 6,74 / 6,84 / 6,88 |
| AOT | 100.000 | Sí | 10.635 → 10.821 | 3.215 → 3.932 | 251.586 → 75.155 | 30,67 / 32,26 / 34,22 |
| JIT | 100.000 | No | 6.042 → 6.254 | 2.761 → 2.642 | 9.605 → 6.350 | 130,50 / 131,34 / 131,35 |
| JIT | 100.000 | Sí | 7.923 → 7.911 | 3.178 → 3.085 | 101.882 → 46.774 | 156,61 / 158,22 / 157,41 |

**Control de tamaño constante, 31 de diciembre y 1 de enero.** En la serie anterior cada nueva imagen crecía 1.021 B por identificador. Cada ciclo aumentaba el contenido de la caché en 1.045.504 B. Se repitieron las ocho ejecuciones de 10.000 solicitudes con cuerpos distintos de exactamente 512 KiB y orden invertido entre versiones. Pasaron 80.000 respuestas adicionales. En `run-fixed.log` la primera ejecución de la beta AOT sin medios quedó interrumpida en 9.936 peticiones y se excluyó. Se conservó el candidato completado antes de la interrupción y se ejecutaron las siete tandas pendientes en `run-fixed2.log`. El par AOT sin medios se midió en días distintos. Este p95 global usa todas las peticiones de cada ejecución, incluidas las ráfagas.

| Modo | Medios | p95 global beta → candidato (µs) | Pausa máx. beta → candidato (µs) | RSS candidato en reposo (MiB) |
|---|---|---:|---:|---|
| AOT | No | 5.735 → 6.812 | 9.125 → 7.656 | 6,72 / 6,73 / 6,82 |
| AOT | Sí | 9.888 → 7.781 | 207.955 → 44.604 | 30,99 / 31,55 / 41,95 |
| JIT | No | 6.638 → 6.045 | 8.638 → 2.991 | 190,98 / 191,92 / 192,02 |
| JIT | Sí | 8.327 → 7.708 | 156.574 → 45.090 | 163,95 / 164,89 / 164,96 |

En AOT con medios, el RSS tras reanudar pasó a 30,00 / 30,55 / 30,70 MiB. El perfil registró 79 KiB vivos en cada reanudación (aceptaciones 3.328, 6.656 y 9.984, con actividad concurrente). El límite de 30 MiB solo corresponde a `TestBenchmark_MediaBaseline`.

**RSS del proceso JIT sin medios.** En `stress/fixed2-*-jit-control-10000.csv`, la última muestra externa con cero respuestas completadas ya registraba 199.204.864 B en el candidato y 140.447.744 B en la beta. La diferencia precede a las ráfagas. Tras las 64 respuestas de calentamiento se midieron 199.987.200 y 141.225.984 B respectivamente. Desde ahí hasta el final del tercer reposo (192,02 y 137,17 MiB), el incremento fue de 1.355.776 B en el candidato y 2.609.152 B en la beta. En el candidato quedó menos de 1 MiB reservado en el heap administrado al reanudar. Los datos distinguen el coste inicial de la variación bajo carga, sin identificar qué componente del arranque retuvo esas páginas.

**Validación transversal y bloqueo en Windows AMD64.** Las imágenes directas de IR podían quedar sin enlazar al introducir referencias tardías del heap a `__joss_mem_read_word` y `__joss_mem_write_word`. Se enlazan desde `std/mem/byte_view.joss` solo cuando se necesitan y se evita duplicar funciones ya presentes. Se añadió cobertura en `pkg/ir/managed_array_test.go`, se corrigió el formato de la biblioteca estándar y se actualizó `migration/native-inventory.json`. Pasaron el verificador oficial de la biblioteca, los catálogos, `go vet ./...`, `go build ./...`, las pruebas con `-race` de parser, tipos, analizador y core, la documentación y la sincronización de traducciones. En `vscode-joss` pasaron `npm ci` y `npm run compile`. La auditoría de npm informó de una vulnerabilidad moderada.

En `build/p0-full3.log` quedaron tres pruebas fallidas. Microsoft Defender impidió ejecutar los binarios de `TestNative_HTTPPermitDoesNotPromoteTheRequestArena`, `TestDifferential_HTTPParserStringPrimitives/urldecode_utf8` y `TestNative_HTTPConcurrentMultipartAndMiddlewareParity/global_rate_limit_429`. Las amenazas figuraban inactivas y la actualización a las firmas `1.469.75.0` no resolvió el bloqueo. La clasificación de las detecciones queda pendiente de revisión de seguridad.

**P0 sigue abierta.** Las 960.000 respuestas verificadas acreditan la integridad y el aislamiento observados. Hay subidas de p95 y de pausa máxima en algunos tramos. Revisar primero las detecciones de seguridad. Después repetir pares consecutivos en condiciones equivalentes, comprobar la estabilidad de mínimos durante más ciclos y exigir una ejecución completa de la suite sin fallos antes de cerrar.

---

### Fase B — Imágenes Instantáneas (HTTP Keep-Alive, Pool TLS, Caché X.509 y Copia en Bloque)

**Objetivo:** que servir 15+ imágenes desde Object Storage sea casi instantáneo, reutilizando una sola conexión TLS ya verificada en lugar de hacer 15 handshakes completos.

**Archivos dueños:** `std/auth/tls_pure_http.joss`, `std/auth/tls_pure_session.joss`, `std/auth/x509_store.joss`, `std/http/client_host.joss`, `std/mem/buffer.joss`.

**Tareas:**
1. **HTTP/1.1 Keep-Alive + Pool por origen** (`host:port`, con capacidad gobernada por CPU/RAM, TTL de inactividad y mutex seguro): cambiar `Connection: close` por `Connection: keep-alive`, parsear `Content-Length` y `Transfer-Encoding: chunked` sin cerrar el socket, y devolver sesiones limpias al pool. No reintentar escrituras no idempotentes ante errores ambiguos.
2. **Caché de verificación X.509 por huella SHA-256 + TTL acotado**: evitar re-verificar firmas RSA/ECDSA de la misma cadena en conexiones nuevas del mismo origen durante la vida del proceso (respetando `notBefore`/`notAfter` y sin desactivar nunca la primera verificación).
3. **Reanudación de sesiones TLS** (TLS 1.3 PSK/ticket y TLS 1.2 session ID) cuando el origen no tenga conexión idle en el pool.
4. **Copia en bloque y eliminación de `array<int>` en el hot path**:
   - Reemplazar el bucle `$respBuf->appendByte($chunk[$ci])` en `tls_pure_http.joss` por `appendBytes` / escritura directa.
   - Evitar conversiones repetidas `array<int> ↔ string` al leer y descifrar registros TLS.
5. **Pruebas de frontera**: cuerpos de `0, 1, 65.535, 65.536, 65.537 B` y `1 MiB` con y sin keep-alive, `Content-Length` único, rechazo de certificados inválidos y concurrencia.

**Gate de salida:**
- En `Joss-Red-JosSecurity`, cargar `/blog` con todas las imágenes genera **1 solo handshake TLS** al storage (no 15+), baja CPU/petición de `14.085 ms` a **`< 50 ms`** y **desaparecen las alertas `[JOSS-CPU-001]`**. Medir además la concurrencia alcanzable y presión de RAM con la capacidad disponible, sin imponer un tope artificial de conexiones, orígenes, peticiones o imágenes. El recorrido vigente de `build/bc-workers.exe` (531,25 ms total, 35,42 ms de promedio) es evidencia y no reemplaza el objetivo `<50 ms`.
- `TestNativeTLSPureHTTPS*` y `TestNativeWebApp_TutorialWeb_LiveHTTP` 100 % en verde.

---

### Fase C — Aceleración Criptográfica por Hardware (Cero FFI)

**Objetivo:** llevar `RSA-2048 < 10 ms` (hoy `70,4 ms` en Windows / `57,65 ms` en Linux) y `HTTPS 512 KiB < 30 ms` (hoy `~404 ms` en Windows) sin OpenSSL ni librerías de terceros.

**Archivos dueños:** `std/compiler/native/{isa,verifier,selector,encoder}.joss`, `std/auth/{aes128,aes128_gcm,rsa_private_pure}.joss`.

**Tareas:**
1. Detección segura de capacidades de CPU en runtime (`cpuid` en AMD64; probing seguro en AArch64; nunca ejecutar instrucciones no soportadas).
2. Primitivas físicas aisladas por ISA con paridad bit a bit contra la ruta portable:
   - **AMD64**: `AES-NI` (`aesenc`, `aesenclast`) y `PCLMULQDQ` para GHASH.
   - **AArch64**: `AES` y `PMULL`.
3. Regenerar y reproducir las 6 semillas con `build/reference-296cb7ae.exe` (`backendseed --generate`, `--check`, `--reproduce`).
4. Vectores NIST/RFC + pruebas comparando ruta acelerada vs portable forzada, etiquetas GCM inválidas y bloques parciales.

**Gate de salida:** `RSA-2048 < 10 ms`, `HTTPS 512 KiB < 30 ms`, paridad 100 % portable, `TestArchitecture_OnlyOSKernelExterns` y 6/6 semillas verificadas.

---

### Fase D — Memoria `< 30 MiB` RSS y arranque JIT y AOT

El objetivo es reducir la presión sobre el GC y medir el arranque completo de `Joss-Red-JosSecurity` en JIT y AOT hasta la primera respuesta válida.

**Archivos dueños:** `std/mem/`, `std/auth/{tls12_connection,tls13_connection}.joss`, `cmd/joss/`, `pkg/core/analyzer.go`, `pkg/backend/native/`.

**Tareas:**
1. Reusar buffers de registro y texto plano en `tls12_connection.joss` / `tls13_connection.joss` con limpieza de arena por registro/chunk en descargas grandes.
2. Mini-GC con pools por clases de tamaño para objetos pequeños temporales.
3. Caché persistente en disco/memoria de unidades analizadas e IR (`PreparedProgram` inmutable invalidado por hash de fuentes/plataforma/opciones) en `joss server start`.

**Criterio de salida.** `TestBenchmark_MediaBaseline` debe registrar menos de 30 MiB de RSS. El arranque debe cumplir los ocho casos siguientes con el proyecto real.

| Medición de tiempo de pared | Frío con caché | Frío sin caché | Caliente con caché | Caliente sin caché |
|---|---:|---:|---:|---:|
| JIT desde el lanzamiento de `joss server start` | ≤ 1 s | ≤ 1 s | ≤ 2 ms | ≤ 2 ms |
| AOT desde el lanzamiento de `joss build`, incluida la ejecución del binario resultante | ≤ 1 s | ≤ 1 s | ≤ 2 ms | ≤ 2 ms |

Un observador externo mide con reloj monotónico desde antes del lanzamiento hasta recibir la primera respuesta HTTP completa y validar su estado y contenido. AOT incluye en una sola medición la compilación, el enlace, el lanzamiento y el arranque del servidor. En cada muestra se invoca la compilación, incluso con caché habilitada.

Registrar por separado la primera ejecución en un proceso nuevo y las repeticiones después del calentamiento. En cada caso indicar si la caché de Joss está deshabilitada o habilitada, su contenido inicial, los aciertos y el estado conocido de la caché del sistema operativo. Un proceso nuevo puede encontrar archivos en la caché del SO. Si ese estado no se controla, debe anotarse como desconocido. Conservar los tiempos individuales, incluidos los fallos y los arranques que excedan el límite.

Las referencias históricas son 73,40 MiB de RSS y 19,87 s de CPU acumulados hasta la escucha (`process_us_at_listen=19875000`). El contador de CPU sigue disponible para el diagnóstico. La aceptación usa tiempo de pared hasta una respuesta válida.

---

### Fase E — SQLite Dirty-Page, Kernel-Only (K1–K3) y Código Muerto

**Tareas:**
1. **SQLite dirty-page journaling** (`std/database/sqlite_rollback_journal.joss`, `sqlite_pure_engine.joss`): escribir y journalizar únicamente páginas modificadas cuando el tamaño/layout de página coincida, conservando rollback, `fsync`, WAL e interoperabilidad bidireccional con `modernc.org/sqlite`. Meta: bajar amplificación de escritura de **`201×` a `< 5×`**.
2. **K1 — Cero `libc` en Linux/Android**: re-aplicar `std/sys/environment.linux.joss` (`/proc/self/environ`) y `std/sys/channel_events.linux.joss` (`pipe2`/`ppoll`) cableando `abi.posix.joss` / `joss_abi_arm64` en todos los requests de semillas Linux; diseñar e implementar el reemplazo de `pthread_*` (`process_task.posix.joss`, `worker_context.posix.joss`) con `clone` + `futex` + TLS.
3. **K2 — Limpieza residual en `cmd/joss/`**: retirar el uso residual de `core.NewRuntime()` en `cmd/joss/seeders.go` y `cmd/joss/migrate_fresh.go` (ambos ya ejecutan Joss en nativo; solo falta reemplazar helpers de bootstrap de BD/entorno).
4. **Código muerto (familias 1–5)**: cruzar `pkg/analyzer/reachability.go` con las imágenes emitidas, retirar únicamente símbolos `obsoletos demostrados` y ajustar presupuestos en `tests/architecture/ffi_and_unsafe_audit_test.go`.
5. **K3 — Documentación e i18n**: sincronizar `docs/` (`es`/`en`/`pt`), `planes/PLAN_MAESTRO.md`, y pasar `cataloggen --check`, `docgen --check` y `docsi18n --check`.

---

### Fase F — Validación transversal local y prueba real

1. Suite completa de `AGENTS.md` §7 (incluyendo `vscode-joss` `npm ci && npm run compile`).
2. Prueba en vivo de `Joss-Red-JosSecurity`:
   - `GET /api/v2/version/com.josprox.authenticator` → `200 OK`
   - `GET /blog` + carga completa de imágenes sin `[JOSS-CPU-001]`
   - Repetir el escenario de P0 en un despliegue de pruebas y comparar el perfil de memoria con el de la beta 9.
   - Repetir los ocho casos de D en JIT y AOT, con caché y sin ella. Exigir ≤ 1 s en frío y ≤ 2 ms en caliente hasta la primera respuesta válida, incluida la compilación y ejecución en AOT.
3. Registrar los resultados de las pruebas locales, los destinos ejecutados, las omisiones y las mediciones. Registrar también las ejecuciones de CI correspondientes a la revisión evaluada.
4. Reconstruir e instalar `C:\Users\joss\AppData\Local\Programs\Joss\joss.exe`.
