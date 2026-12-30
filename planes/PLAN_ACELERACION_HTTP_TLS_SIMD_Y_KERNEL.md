# Plan: Aceleración HTTP/TLS, Imágenes Instantáneas, SIMD Criptográfico y Kernel-Only

> **Estado** · Fase A verificada en Windows AMD64. B sigue abierta y el usuario autorizó adelantar C. El punto de partida es `main` en **`fc1bf1d7`** (`Joss v3.6.8.7-beta.9 (native)`). Los resultados previos de CI pertenecen a esa revisión. Por indicación del usuario, el trabajo nuevo permanece en local, sin publicación ni CI.
> **Continuidad:** Extiende [PLAN_RENDIMIENTO_Y_CODIGO_MUERTO.md](PLAN_RENDIMIENTO_Y_CODIGO_MUERTO.md) y [PLAN_CERO_FFI_SOLO_KERNEL.md](PLAN_CERO_FFI_SOLO_KERNEL.md).
> **Metodología:** Espiral estricta por fases (`Análisis → Diseño → Implementación → Pruebas → Gate local`), cero FFI de terceros, una única implementación compartida en Joss Native, semillas reproducibles (`backendseed --generate/--check/--reproduce`) y validación transversal en `AGENTS.md` §7.

---

## Relevo local del 29 de diciembre de 2026

**Actualización de cierre local · 29 de diciembre de 2026.** La fase **A queda verificada en Windows AMD64**. B y C siguen abiertas; **D, E y F quedan bloqueadas** hasta cerrar las metas pendientes de B y C. En el último recorrido Windows AMD64, `build/bc-hrr.exe` sirvió 15 imágenes distintas del storage (200 reales) con un solo handshake, cero avisos `JOSS-CPU-001` y cinco avisos `JOSS-CPU-005`. El proceso consumió **656,25 ms de CPU total (43,75 ms de promedio por imagen)**: la primera imagen, de 535.570 bytes, tomó 156,25 ms y las otras 14 quedaron entre 15,625 y 46,875 ms. `process_us_at_listen=21140625` queda registrado como diagnóstico, **sin concluir D**. Las dos mediciones previas de `bc-revision.exe` dieron promedios de 43,75 y 48,958 ms, con primeras imágenes de 171,875 y 203,125 ms, respectivamente.

En Windows AMD64 pasaron `TestDifferential_X25519` (aprox. 3,3–3,4 ms por operación en JIT/AOT frente a 8,6–9,4 ms previos), la prueba de HRR con cookie PSK, el rechazo tras alerta 70 sin segundo socket y `TestDifferential_TLS13Hello`. En Linux AMD64, `TestNativeRSARepeatedSigning` registró 17,384 ms en JIT y 17,621 ms en AOT; también se conserva la paridad de aceleración P-256/X25519 ya acreditada. Las metas C siguen pendientes. Los tiempos de arranque de referencia no cambian: 1 s en frío y 2 ms en caliente; este recorrido no acredita D.

**A · Verificada en Windows AMD64.** `JossPureTLSSession::dial("api.github.com", 443, null)` completó el handshake. `GET https://api.github.com/zen` y `GET /api/v2/version/com.josprox.authenticator` respondieron 200. En la ejecución de cierre de A pasaron la descarga binaria, 14 subpruebas de `TestNativeTLSPureHTTPS` y 6 de `TestNativeX509Store` en 89,232 s. El primer intento detectó que TLS 1.2 puede elegir un hash ECDSA independiente de la curva. La corrección preserva la asociación estricta de TLS 1.3 y las pruebas cubren ambas combinaciones cruzadas en TLS 1.2.

**B · En curso.** El flujo activo se confirmó en `std/http/client_host.joss` y los hooks de `std/net/socket_tls_pure.joss`. El antiguo ayudante de `std/auth/tls_pure_http.joss` no tenía llamadores. El pool se integra en la ruta de `Http::request` con 16 orígenes, un máximo de 4 conexiones por origen y 30 s de inactividad. El lector consume `Content-Length` o los bloques y trailers completos sin esperar el cierre. Ante un error se descarta la conexión y no se repiten escrituras. La incorporación tardía del registro TLS al IR exigió normalizar las operaciones de colecciones después de resolver los dueños alcanzables.

| Recorrido de almacenamiento en JosSecurity | CPU del proceso para 15 imágenes | Promedio por petición |
|---|---:|---:|
| Antes del pool | 5.109,375 ms | 340,625 ms |
| Con reutilización | 3.343,75 ms | 222,917 ms |
| Tras optimizar registros, firmas y raíces, con alta contención | 1.531,25 ms | 102,08 ms |
| Mismo ejecutable, sin alta contención | 968,75 ms | 64,58 ms |

La primera medición con reutilización registró avisos `JOSS-CPU-005`. En la última muestra, HTTP consumió 437,5 ms y SQL 15,625 ms. Se observó un handshake y cero avisos `JOSS-CPU-001`. Una segunda carga consumió 250 ms de CPU del proceso con solo dos GET al almacenamiento, por lo que se reporta por separado. Las cifras del apartado 1 corresponden al diagnóstico inicial.

El almacén incrustado selecciona candidatos por el Subject DER exacto, preserva duplicados y conserva la validación exhaustiva como respaldo. Pasaron `go run ./tools/caindex --check`, las pruebas dirigidas de X.509, HTTPS, ciclo de vida, reutilización y el tutorial web en Windows AMD64. La compilación cruzada a Windows ARM64 queda diferenciada de la ejecución en ese destino. Falta ejecutar en Linux.

**C · Avance parcial autorizado por el usuario.** Joss Native incorpora las formas declarativas de AES y multiplicación sin acarreo, el selector, el verificador y las consultas de capacidades. `backendseed --generate`, `--check` y `--reproduce` confirmaron las seis imágenes y el punto fijo con `build/reference-296cb7ae.exe`. Pasaron las pruebas dirigidas de arquitectura, incluidas las de importaciones del SO y el análisis de los siete destinos. Se verificó paridad criptográfica en Windows AMD64 JIT y en Linux AMD64. En Linux AArch64, QEMU ejecutó el binario AOT con CPU `max` y también con AES y CLMUL desactivados para validar la ruta portable. La emulación queda diferenciada del hardware ARM físico.

La fase B sigue abierta. Falta repetir el recorrido de 15 imágenes y acreditar los objetivos de CPU de B y de rendimiento de RSA y HTTPS de C. **D no ha comenzado. Ninguna fase adicional se abre hasta verificar B y C.** Los nuevos criterios de arranque de D y F se documentan como metas pendientes.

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
| **B** | Imágenes instantáneas: HTTP Keep-Alive, pool TLS, caché X.509 y copia en bloque | 🔴 Crítica | 15 imágenes desde storage en **`< 50 ms`** de CPU/petición; **0 alertas `[JOSS-CPU-001]`** |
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

### Fase B — Imágenes Instantáneas (HTTP Keep-Alive, Pool TLS, Caché X.509 y Copia en Bloque)

**Objetivo:** que servir 15+ imágenes desde Object Storage sea casi instantáneo, reutilizando una sola conexión TLS ya verificada en lugar de hacer 15 handshakes completos.

**Archivos dueños:** `std/auth/tls_pure_http.joss`, `std/auth/tls_pure_session.joss`, `std/auth/x509_store.joss`, `std/http/client_host.joss`, `std/mem/buffer.joss`.

**Tareas:**
1. **HTTP/1.1 Keep-Alive + Pool acotado por origen** (`host:port`, con límite de conexiones, TTL de inactividad y mutex seguro): cambiar `Connection: close` por `Connection: keep-alive`, parsear `Content-Length` y `Transfer-Encoding: chunked` sin cerrar el socket, y devolver sesiones limpias al pool. No reintentar escrituras no idempotentes ante errores ambiguos.
2. **Caché de verificación X.509 por huella SHA-256 + TTL acotado**: evitar re-verificar firmas RSA/ECDSA de la misma cadena en conexiones nuevas del mismo origen durante la vida del proceso (respetando `notBefore`/`notAfter` y sin desactivar nunca la primera verificación).
3. **Reanudación de sesiones TLS** (TLS 1.3 PSK/ticket y TLS 1.2 session ID) cuando el origen no tenga conexión idle en el pool.
4. **Copia en bloque y eliminación de `array<int>` en el hot path**:
   - Reemplazar el bucle `$respBuf->appendByte($chunk[$ci])` en `tls_pure_http.joss` por `appendBytes` / escritura directa.
   - Evitar conversiones repetidas `array<int> ↔ string` al leer y descifrar registros TLS.
5. **Pruebas de frontera**: cuerpos de `0, 1, 65.535, 65.536, 65.537 B` y `1 MiB` con y sin keep-alive, `Content-Length` único, rechazo de certificados inválidos y concurrencia.

**Gate de salida:**
- En `Joss-Red-JosSecurity`, cargar `/blog` con todas las imágenes genera **1 solo handshake TLS** al storage (no 15+), baja CPU/petición de `14.085 ms` a **`< 50 ms`** y **desaparecen las alertas `[JOSS-CPU-001]`**.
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
   - Repetir los ocho casos de D en JIT y AOT, con caché y sin ella. Exigir ≤ 1 s en frío y ≤ 2 ms en caliente hasta la primera respuesta válida, incluida la compilación y ejecución en AOT.
3. Registrar los resultados de las pruebas locales, los destinos ejecutados, las omisiones y las mediciones. Por instrucción expresa del usuario, la fase F excluye push, CI remota y publicación.
4. Reconstruir e instalar `C:\Users\joss\AppData\Local\Programs\Joss\joss.exe`.
