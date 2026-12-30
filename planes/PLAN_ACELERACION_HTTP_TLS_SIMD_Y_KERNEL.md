# Plan: Aceleración HTTP/TLS, Imágenes Instantáneas, SIMD Criptográfico y Kernel-Only

> **Estado** · Fase A verificada en Windows AMD64 y las pruebas de HTTPS/X.509 también verificadas en Linux AMD64 bajo WSL. B y C siguen abiertas. La base actual es **`f29447a7`** (30 de diciembre de 2026); los commits relacionados del usuario son `9880d622` (SQLite, pendiente de verificar en E), `91ac2b74` (ruta square y GHASH) y `abdb6ee9`. La prioridad es publicar la beta 9 en GitHub y comprobar que GitHub Actions quede en verde antes de retomar B y C.
> **Continuidad:** Extiende [PLAN_RENDIMIENTO_Y_CODIGO_MUERTO.md](PLAN_RENDIMIENTO_Y_CODIGO_MUERTO.md) y [PLAN_CERO_FFI_SOLO_KERNEL.md](PLAN_CERO_FFI_SOLO_KERNEL.md).
> **Metodología:** Espiral estricta por fases (`Análisis → Diseño → Implementación → Pruebas → Gate local`), cero FFI de terceros, una única implementación compartida en Joss Native, semillas reproducibles (`backendseed --generate/--check/--reproduce`) y validación transversal en `AGENTS.md` §7.

---

## Relevo del 30 de diciembre de 2026

**Beta 9 pendiente.** La suite integrada está en curso. Revisar sus resultados, publicar la beta en GitHub y comprobar todos los flujos de Actions de la revisión publicada. Registrar el commit, la etiqueta y los enlaces de CI. Corregir cualquier fallo antes de reanudar B y C. D, E y F siguen pendientes.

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

**Metas abiertas tras la beta 9.** En B, reducir el coste del primer medio de 78,125 ms a menos de 50 ms e investigar los cinco avisos `JOSS-CPU-005`. En C, llevar RSA por debajo de 10 ms por firma y repetir HTTPS de 512 KiB para comprobar el objetivo de menos de 30 ms, dado el máximo observado de 33,8868 ms. En capturas previas a los últimos cambios, `build/bc-all-win.log` registra 44 pruebas dirigidas en Windows AMD64 (416,789 s) y `build/bc-adaptive-linux.log` registra 22 en WSL Linux AMD64 (498,934 s). **D no ha comenzado. Ninguna fase adicional se abre hasta verificar B y C.** Los nuevos criterios de arranque de D y F se documentan como metas pendientes.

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
   - Repetir los ocho casos de D en JIT y AOT, con caché y sin ella. Exigir ≤ 1 s en frío y ≤ 2 ms en caliente hasta la primera respuesta válida, incluida la compilación y ejecución en AOT.
3. Registrar los resultados de las pruebas locales, los destinos ejecutados, las omisiones y las mediciones. Registrar también las ejecuciones de CI correspondientes a la revisión evaluada.
4. Reconstruir e instalar `C:\Users\joss\AppData\Local\Programs\Joss\joss.exe`.
