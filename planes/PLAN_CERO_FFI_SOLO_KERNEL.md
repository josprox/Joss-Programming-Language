# Plan: Cero FFI de Terceros — Solo Primitivas del Kernel del SO

> Estado: **Runtime verificado en los seis destinos de escritorio en `8b9c33b5`. Limpieza posterior del compilador reproducida localmente en seis imágenes. Pendiente de CI para este cambio.**
> Alcance: Retirar físicamente las últimas 2 librerías FFI de terceros en `std/` (**OpenSSL** y **SQLite3**) más `malloc_trim` para que los binarios compilados con `joss build` dependan **exclusivamente** de primitivas del kernel del sistema operativo.
> Metodología: Trabajo en espiral por fases (`análisis → diseño → implementación → pruebas`) con subagentes en `main`, sin tocar `std/compiler/native/**` (`JOSS-SEED-002`), y validación en GitHub Actions (**6/6 runners** en `Joss CI` y `Memory Safety & Sanitizers CI`) al cierre de cada bloque.
> Avance Fases 1–2: TLS 100 % Joss puro (RSA-2048/3072/4096 + ECDSA P-256 + 82 raíces embebidas + TLS 1.3/1.2 con fallback + `Socket::tls` y `Http::request`), optimizaciones P-256/X25519 (550x/789x menos allocs), 12 archivos OpenSSL/`crypt32.dll` retirados físicamente, `TestArchitecture_ZeroOpenSSLInStd` activo (296 archivos), `unsafe_blocks: 397 → 366`, `explicit_decls: 642 → 618`. CI verde en commit `57fb858`: `Memory Safety & Sanitizers CI` (`52357175348`) 7/7 y `Joss CI` (`52357175382`) 11/11.
> Avance Fases 3–4: Motor SQLite 100 % Joss puro (`sqlite_value.joss`, `sqlite_sql_lexer.joss`, `sqlite_sql_parser.joss`, `sqlite_pure_catalog.joss`, `sqlite_pure_exec.joss`, `sqlite_pure_engine.joss` + codecs/WAL/journal ampliados), 6 archivos retirados físicamente (`sqlite_ffi.joss`, `std/sys/sqlite.*.joss`, `std/sys/malloc_trim.*.joss`), `db_native.joss` sin `unsafe`, limpieza en Go y `docker.go`, `TestArchitecture_OnlyOSKernelExterns` activo (296 archivos, 98 declaraciones `extern`, `dynamic-loader=0`), `unsafe_blocks: 366 → 316`, `explicit_decls: 618`, `native_structs: 11`, y pruebas `TestNativeSQLitePureInterop` + `TestNativeSQLitePureBoundedRSSSoak` + `TestNative_AggressivePruning_CLIAndSQLiteDependencies`.

---

## Verificación del 29 de diciembre de 2026 UTC

La revisión de `8b9c33b5` confirma [Joss CI, 11/11](https://github.com/josprox/Joss-Programming-Language/actions/runs/52429195597) y [Memory Safety, 7/7](https://github.com/josprox/Joss-Programming-Language/actions/runs/52429195713). Ambos ejecutaron los seis destinos de escritorio, Windows, Linux y macOS en amd64 y arm64. El trabajo Android comprobó una imagen AOT en Linux ARM64. No acredita ejecución en un dispositivo Android.

| Fase | Evidencia y límites |
|---|---|
| 1 | [Pruebas TLS y X.509 en Linux](https://github.com/josprox/Joss-Programming-Language/actions/runs/52429195713/job/162184170485). Pasaron los siete casos HTTPS y los cinco del almacén, incluidas cadenas mixtas, fallback 1.2 y rechazo de certificado inválido. La prueba comprueba el PUT binario, un único Content-Length y los mapas del proceso en Linux. Usa servidores controlados, sin certificar disponibilidad de sitios públicos. |
| 2 | Retirados los adaptadores de OpenSSL y crypt32 del runtime. Pasaron la guardia de símbolos y el presupuesto de memoria insegura. La prueba de mapas complementa la inspección de fuentes. |
| 3 | El motor de `db_native.joss` usa `sqlite_pure_engine.joss`, mutex por ruta y conexión, journal sincronizado y bloqueo por rango. [Joss CI en Linux](https://github.com/josprox/Joss-Programming-Language/actions/runs/52429195597/job/162184170588) incluyó CRUD, tutorial, intercambio con modernc en ambos sentidos, rollback y WAL. El ensayo de RSS permite hasta 12 MiB de crecimiento en 40 ciclos tras 5 de calentamiento. No demuestra crecimiento nulo ni compatibilidad con todo el dialecto SQLite. |
| 4 | Sin adaptadores SQLite ni malloc_trim en el runtime. La guardia original verificó 98 declaraciones en 296 archivos. Las bibliotecas base del SO y los intrínsecos siguen permitidos. El CLI de arranque y el oráculo Go quedan fuera del alcance de los binarios de aplicación. |

**Incidencias de Windows ARM64 en `7cf14260`.** [OAuth](https://github.com/josprox/Joss-Programming-Language/actions/runs/52421266165/job/162157570144) recibió cabeceras HTTP incompletas. [Cancelación de Future](https://github.com/josprox/Joss-Programming-Language/actions/runs/52421266221/job/162157569706) terminó con código 1 y 20 de 22 líneas. El [cambio correctivo](https://github.com/josprox/Joss-Programming-Language/commit/8b9c33b5dc4682c7b4b6794e9ebca543611a25da) agrupó cabeceras y cuerpos pequeños, drenó el cuerpo en el servidor de prueba y evitó consultar excepciones antes de inicializar el almacenamiento local del hilo. Pasaron [la suite general](https://github.com/josprox/Joss-Programming-Language/actions/runs/52429195597/job/162184170855) y [la de memoria](https://github.com/josprox/Joss-Programming-Language/actions/runs/52429195713/job/162184170604) en esa arquitectura.

**Ampliación de la fase 4 después de la CI.** Por petición expresa se extendió la limpieza a la semilla en `std/compiler/native/`. Se retiraron las llamadas indirectas de los antiguos adaptadores, los accesos por desplazamiento a sesiones TLS externas, las traducciones de nombres SQLite en el selector y Mach-O y las dos importaciones de carga dinámica que PE añadía por defecto. Se conserva la resolución de servicios del sistema en el JIT. Los nombres en pruebas negativas e inventarios históricos sirven para detectar regresiones.

**Verificación local en Windows amd64.** Se reconstruyó la referencia de `296cb7ae` con los parámetros de `migration/native-reference.json` y se verificó su SHA-256. El generador usa un perfil temporal por invocación para aislar avisos de actualización. Pasaron `backendseed --generate`, `--check` y `--reproduce` con la huella de fuentes `9cc70f77cbdd05eb3c02b2e2b8fb0a5316015f6b96d870b9d1210b0959475d52`. Se inspeccionaron las seis imágenes JBC1 descomprimidas sin encontrar las referencias retiradas. Las guardias cubren 351 archivos y 98 declaraciones extern con el lexer de Joss. Antes de regenerar, el CLI de `8b9c33b5` aplicó las 27 migraciones de JosSecurity a una base temporal y el segundo pase encontró cero pendientes. Se añadió un paso propio de interoperabilidad y RSS de SQLite a Memory Safety.

**Regresión local de rutas largas.** El caso de rollback con modernc descubrió que el nombre provisional del diario podía superar el límite de Windows. `JossOS::installFileNew` conserva el directorio y el sufijo aleatorio completo cuando la ruta provisional supera 255 bytes. Pasaron la prueba JIT/AOT de publicación exclusiva con destino largo, los tres intercambios SQLite y el ensayo de RSS (12.288 bytes de crecimiento en una ejecución). La prueba de emisión TLS inspeccionó los siete destinos, incluido Android ARM64. Es una verificación de los artefactos, sin ejecución en los otros seis destinos.

## 1. Inventario inicial de `std/` antes de la migración

Al comenzar quedaban dos dependencias FFI de terceros en el runtime. MySQL, PostgreSQL y SQL Server ya usaban Joss sobre TCP.

1. **OpenSSL (`libssl` / `libcrypto` + `crypt32.dll`)**
   - Archivos: `std/net/tls_library.joss`, `std/sys/tls_library.posix.joss`, `std/sys/tls_library.windows.joss`.
   - Enlaces: `pkg/ir/socket_transfer.go`, `pkg/ir/socket_abi.go`, `pkg/backend/native/joss_wire.go`, `std/authority.go`.
   - Tests heredados: `tests/native/tls_lifecycle_test.go`, `std/tls_cache_test.go`.
2. **SQLite3 (`sqlite3` / `libsqlite3.so`)**
   - Archivos: `std/database/sqlite_ffi.joss`, `std/sys/sqlite.darwin+windows.joss`, `std/sys/sqlite.linux.joss`.
   - Uso principal: `std/database/db_native.joss`.

### Bloques 100 % Joss puro ya existentes en el repo
- **`std/auth/`**: `p256.joss`, `p256_field.joss`, `x25519.joss`, `rsa_public.joss`, `rsa_private_pure.joss`, `x509_rsa.joss`, `x509_store.joss`, `tls12_connection.joss`, `tls13_connection.joss`, `tls_pure_http.joss`.
- **`std/database/`**: `sqlite_format.joss`, `sqlite_pager.joss`, `sqlite_pages.joss`, `sqlite_btree.joss`, `sqlite_record.joss`, `sqlite_record_writer.joss`, `sqlite_image_writer.joss`, `sqlite_rollback_journal.joss`, `sqlite_schema_reader.joss`, `sqlite_snapshot.joss`, `sqlite_wal.joss`, `grandb_store.joss`.

---

## 2. Fases de ejecución

### Fase 1 — Completar TLS 100 % Joss puro (RSA + ECDSA P-256, TLS 1.3 + fallback TLS 1.2)
**Objetivo:** que el stack TLS puro de `std/auth/` soporte sitios HTTPS reales (Let's Encrypt, Cloudflare, OCI, GitHub) sin depender de OpenSSL.

- **1A. Verificación X.509 ECDSA P-256 (`std/auth/x509_ecdsa.joss` + `std/auth/x509_store.joss`)**
  - Reusar `std/auth/p256.joss` y `p256_field.joss` para verificar firmas ECDSA-SHA256 en certificados hoja, intermedios y `CertificateVerify` de TLS 1.3/1.2.
  - Unificar `JossX509Store::verifyServerChain` para cadenas mixtas RSA + ECDSA.
- **1B. Almacén de raíces del SO sin `crypt32.dll` ni OpenSSL (`std/auth/x509_store.joss`)**
  - Linux/macOS: lectura directa de bundles PEM del sistema (`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/...`, `/etc/ssl/cert.pem`) + `SSL_CERT_FILE` / `JOSS_CA_BUNDLE`.
  - Windows: bundle PEM embebido/actualizable en `std/auth/` o `JOSS_CA_BUNDLE` (retirando `crypt32.dll`).
- **1C. `Socket::tls` puro y fallback TLS 1.2 (`std/net/socket_object.joss` + `std/auth/tls_pure_http.joss`)**
  - Enrutar `Socket::tls` y `Http::request` por defecto al motor puro (`JossTLS13Connection` con fallback a `JossTLS12Connection` cuando el servidor solo hable TLS 1.2).
- **Verificación de cierre:**
  - `TestNativeTLSPureHTTPS` ampliado con certificados **RSA y ECDSA**, TLS 1.3 y TLS 1.2, PUT binario con `Content-Length` único, y verificación de cero `libssl`/`libcrypto` en `/proc/self/maps` en Linux.

---

### Fase 2 — Retiro físico total de OpenSSL (`libssl` / `libcrypto` / `crypt32.dll`)
**Objetivo:** eliminar físicamente el 100 % del código OpenSSL del repositorio.

- **2A. Retiro en `std/` y `pkg/ir/`**
  - Eliminar `std/net/tls_library.joss`, `std/sys/tls_library.posix.joss`, `std/sys/tls_library.windows.joss`.
  - Limpiar enlaces muertos en `pkg/ir/socket_transfer.go`, `pkg/ir/socket_abi.go`, `pkg/backend/native/joss_wire.go` y `std/authority.go`.
  - Adaptar `tests/native/tls_lifecycle_test.go` y `std/tls_cache_test.go` al contrato de TLS puro.
- **2B. Guardia de arquitectura**
  - Extender `TestArchitecture_ZeroOpenSSLInAuth` → `TestArchitecture_ZeroOpenSSLInStd` (0 referencias a `libssl`, `libcrypto`, `crypt32.dll`, `SSL_CTX` en todo `std/`).
  - Bajar el presupuesto de `unsafe` y `extern` en `TestArchitecture_StdUnsafeAndStructBudget`.
- **Verificación de cierre:**
  - `go test -count=1 ./tests/native ./tests/architecture ./std` y GitHub Actions **6/6** en verde.

---

### Fase 3 — Motor SQLite 100 % Joss puro (conectando `grandb_store.joss` + formato SQLite3 en disco)
**Objetivo:** reemplazar `sqlite_ffi.joss` por el motor SQLite puro en `std/database/`, leyendo y escribiendo archivos `.sqlite` reales compatibles con SQLite3.

- **3A. Auditoría de cobertura de `grandb_store.joss` y `sqlite_*.joss`**
  - Contrastar todas las operaciones actuales de `sqlite_ffi.joss` (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, `CREATE/ALTER TABLE`, `BEGIN/COMMIT/ROLLBACK`, `PRAGMA`, parámetros `int`/`string`/`blob`/`null`, `lastInsertId`, `affectedRows`, migraciones de JosSecurity y sesiones en DB) contra lo que ya implementan `grandb_store.joss`, `sqlite_btree.joss`, `sqlite_pager.joss`, `sqlite_wal.joss` y `sqlite_rollback_journal.joss`.
- **3B. Completar brechas del motor puro (`std/database/sqlite_pure.joss` + `std/database/grandb_store.joss`)**
  - Persistencia atómica en disco (header SQLite3 + B-tree + rollback journal / lock de archivo mediante syscalls de archivo del SO).
  - Paridad total de tipos binarios (`BLOB` con NUL bytes), `INTEGER`, `TEXT`, `REAL`, `NULL` y transacciones concurrentes protegidas por `Mutex` + `defer`.
- **3C. Conmutación en `std/database/db_native.joss`**
  - Cambiar `JossDbState::openSQLite` y las llamadas de `grandb.joss` para usar el motor puro por defecto.
- **Verificación de cierre:**
  - `grandb_and_crypto_native_test.go`, `tutorial_web_probe_test.go`, migraciones de `Joss-Red-JosSecurity`.
  - Test de compatibilidad abriendo un `.sqlite` creado por Joss desde un lector SQLite estándar y viceversa.
  - Test de soak de memoria (RSS plano sin fuga externa).

---

### Fase 4 — Retiro físico total de `sqlite3` FFI, blindaje y cierre
**Objetivo:** cero librerías FFI de terceros en todo el repositorio; solo primitivas del kernel del SO.

- **4A. Retiro físico**
  - Eliminar `std/database/sqlite_ffi.joss`, `std/sys/sqlite.darwin+windows.joss`, `std/sys/sqlite.linux.joss` y cualquier símbolo `sqlite3_*` en `pkg/ir/` y `std/authority.go`.
  - Evaluar y retirar `std/sys/malloc_trim.linux.joss` si ya no hay `dlopen`/FFI que fragmente glibc.
- **4B. Guardia definitiva "Solo Kernel del SO"**
  - Nueva prueba `TestArchitecture_OnlyOSKernelExterns` que permita **únicamente** bibliotecas del sistema operativo:
    - Windows: `KERNEL32.dll`, `ws2_32.dll`, `bcrypt.dll`, `USER32.dll`, `SHELL32.dll`.
    - macOS: `/usr/lib/libSystem.B.dylib`.
    - Linux/POSIX: syscalls y `libc` del SO.
  - Prohibir explícitamente `dlopen`, `LoadLibrary`, `sqlite3`, `libssl`, `libcrypto`, `crypt32.dll` y cualquier `.so`/`.dll`/`.dylib` de terceros en `std/`.
- **4C. Documentación, inventario y validación transversal**
  - Regenerar `migration/native-inventory.json`, `languageCatalog.json` y `CATALOGO_NATIVO.md`.
  - Actualizar `docs/ARQUITECTURA.md` (`es`/`en`/`pt` + espejo `ejemplos/Joss-Red-JosSecurity/assets/docs/`).
  - Ejecutar `docsi18n --check`, validación §7 completa de `AGENTS.md`, y confirmar **6/6 runners** en verde en `Joss CI` y `Memory Safety & Sanitizers CI`.
